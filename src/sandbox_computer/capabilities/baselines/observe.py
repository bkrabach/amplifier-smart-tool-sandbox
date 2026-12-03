"""Observe one owned prepared guest; persist scoped facts without raw identifiers."""

import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
from typing import Literal
import uuid

from pydantic import Field, ValidationError

from sandbox_computer.capabilities.baselines import baselines
from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.providers.qemu import QemuProvider
from sandbox_computer.runtime.store import Store, now
from sandbox_computer.schemas import DataModel, SandboxComputerError


class Program(DataModel):
    path: str = Field(max_length=1024)
    kind: Literal["regular", "link", "missing", "other"]
    bytes: int = Field(ge=0, lt=2**63)
    sha256: str | None = Field(default=None, pattern="^[a-f0-9]{64}$")


class GuestInventory(DataModel):
    protocol: Literal["sandbox-baseline-observation/v1"]
    kernel_system: str = Field(max_length=256)
    architecture: str = Field(max_length=256)
    kernel_release: str = Field(max_length=256)
    python_version: str = Field(max_length=64)
    os_release: dict[str, str] = Field(max_length=4)
    machine_id: str | None = Field(default=None, pattern="^[a-f0-9]{32}$")
    firmware_uuid: str | None = Field(default=None, pattern="^[a-f0-9-]{36}$")
    programs: list[Program] = Field(max_length=32)
    packages: dict[str, str] = Field(max_length=32)
    package_method: Literal["dpkg-query", "unavailable", "not-requested"]


def _key(store):
    with store.lock("identity-key"):
        return _key_locked(store)


def _key_locked(store):
    path = store.root / "identity-hmac.key"
    try:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "wb") as stream:
                stream.write(os.urandom(32))
                stream.flush()
                os.fsync(stream.fileno())
            parent = os.open(store.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) & 0o077
                or info.st_size != 32
            ):
                raise ValueError("Private identity key must be an owned32-byte0600regularfile")
            return stream.read(32)
    except (OSError, ValueError) as error:
        raise SandboxComputerError(
            "identity-key-invalid",
            "The private comparison key is missing or unsafe.",
            "Retain the key with registry backups; it is never forwarded or published. Do not silently rotate identifier comparisons.",
        ) from error


def _arguments(paths, packages):
    if (
        len(paths) > 32
        or len(packages) > 32
        or any(
            not isinstance(p, str)
            or len(p) > 1024
            or "\x00" in p
            or ".." in PurePosixPath(p).parts
            or not p.startswith(("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/opt/", "/usr/local/"))
            for p in paths
        )
        or any(not isinstance(p, str) or not re.fullmatch("[a-z0-9][a-z0-9+.-]{0,79}", p) for p in packages)
    ):
        raise SandboxComputerError(
            "invalid-preparation-inventory",
            "Program paths/package names exceed the fixed guest inventory scope.",
            "Use up to32 explicit program paths and32 simple package names; no shell or arbitrary host path is accepted.",
        )
    return json.dumps({"paths": paths, "packages": packages}).encode()


def observe(
    identity: str,
    owner: str,
    programs: list[str] | None = None,
    packages: list[str] | None = None,
    generation: int | None = None,
    state_root: Path | None = None,
) -> dict:
    paths = programs or []
    names = packages or []
    payload = _arguments(paths, names)
    store = Store(state_root)
    with store.lock(identity):
        value = lifecycle._owned(store, identity, owner, generation)
        if value.pending_action or lifecycle._inspect(store, value).state != "running":
            raise SandboxComputerError(
                "invalid-state",
                "A running reconciled guest is required for live observation.",
                "Inspect/recover this instance before requesting another guest effect.",
            )
        baseline = store.baseline(value.baseline_id, value.baseline_revision)
        spec = baseline.spec
        if (
            spec.provider != "qemu"
            or spec.guest_os != "linux"
            or not spec.guest_agent
            or not (spec.guest_python or spec.network_proxy)
        ):
            raise SandboxComputerError(
                "baseline-observation-unavailable",
                "Live inventory requires explicitly declared prepared Linux Python3/QGA.",
                "Use existing desktop evidence for uninstrumented guests; no helper is installed automatically and file hashes do not establish OS identity.",
            )
        lifecycle._verify_baseline(store, baseline)
        helper = Path(__file__).with_name("guest_inventory.py").read_bytes()
        result = QemuProvider(store.root).execute(
            identity, ["/usr/bin/python3", "-I", "-c", helper.decode()], 30, input_data=payload
        )
        if result.exit_code or len(result.stdout.encode()) > 131072:
            raise SandboxComputerError(
                "baseline-observation-failed",
                "The guest did not return a bounded successful inventory.",
                "Inspect retained guest conditions; no baseline identity was accepted.",
                details={"guest_exit_code": result.exit_code, "stderr": result.stderr[-2048:]},
            )
        try:
            observed = GuestInventory.model_validate_json(result.stdout)
            if (
                [p.path for p in observed.programs] != paths
                or not set(observed.packages) <= set(names)
                or any(len(v) > 1024 for v in observed.os_release.values())
                or any(len(v) > 256 for v in observed.packages.values())
            ):
                raise ValueError("Unexpected inventory scope or size")
        except (ValidationError, ValueError, RecursionError) as error:
            raise SandboxComputerError(
                "malformed-baseline-observation",
                "Guest inventory failed independent shape/scope/bounds checks.",
                "No observation was accepted; guest output remains untrusted data.",
            ) from error
        key = _key(store)
        identifiers = {
            kind: hmac.new(key, (kind + ":" + content).encode(), hashlib.sha256).hexdigest() if content else None
            for kind, content in [("machine_id", observed.machine_id), ("firmware_uuid", observed.firmware_uuid)]
        }
        facts = observed.model_dump(mode="json", exclude={"machine_id", "firmware_uuid"})
        release = observed.os_release
        arch = {"aarch64": "arm64", "arm64": "arm64", "x86_64": "x86_64"}.get(observed.architecture)
        versions = {release.get("VERSION_ID")}
        if release.get("ID") == "ubuntu":
            matched = re.match(r"^([0-9]+(?:\.[0-9]+){1,2})(?:\s|$)", release.get("VERSION", ""))
            if matched:
                versions.add(matched[1])

        def compare(actual, expected):
            return (
                "not-declared"
                if expected is None
                else "not-observed"
                if actual is None
                else "matched"
                if actual == expected
                else "mismatch"
            )

        checks = {
            "guest_os": compare(
                "linux" if observed.kernel_system == "Linux" else observed.kernel_system.lower(), spec.guest_os
            ),
            "architecture": compare(arch, spec.architecture),
            "distribution": compare(release.get("ID"), spec.distribution),
            "release": "not-observed" if not any(versions) else "matched" if spec.release in versions else "mismatch",
        }
        status = (
            "contradicted-instance"
            if "mismatch" in checks.values()
            else "partial"
            if "not-observed" in checks.values()
            else "matched-instance"
        )
        receipt = {
            "id": "obs-" + uuid.uuid4().hex,
            "observed_at": now(),
            "instance_id": identity,
            "generation": value.generation,
            "baseline_id": baseline.id,
            "baseline_revision": baseline.revision,
            "helper_sha256": hashlib.sha256(helper).hexdigest(),
            "status": status,
            "declared_identity_checks": checks,
            "facts": facts,
            "identifier_hmacs": identifiers,
            "identifier_scope": "Private per-registry keyed comparisons; raw machine/firmware IDs discarded and key never enters guest.",
            "preparation": "Disclosed Python3/QGA and requested program/package inventory; no proof of absent guest credentials.",
            "scope": "This instance at this time, descended from the named protected baseline. Guest modifications can explain mismatches; no automatic parent quarantine or kernel attestation.",
            "next_step": "Use observations to review the exact revision; explicitly quarantine contradictions after investigation. Retained private identity is never a secret-free/unique-OS guarantee.",
        }
        with store.lock("baseline-" + baseline.id):
            current = store.baseline(baseline.id, baseline.revision)
            baselines._tables(store)
            with store.connection() as db:
                db.execute(
                    "CREATE TABLE IF NOT EXISTS baseline_observations (id TEXT PRIMARY KEY, baseline_id TEXT, revision INTEGER, data TEXT NOT NULL)"
                )
                db.execute(
                    "INSERT INTO baseline_observations VALUES (?,?,?,?)",
                    (receipt["id"], baseline.id, baseline.revision, json.dumps(receipt)),
                )
            baselines.update(
                store,
                current,
                "instance-observation",
                {"verification": "observed", "last_observation_id": receipt["id"]},
                {"observation_id": receipt["id"], "status": status},
            )
        return receipt
