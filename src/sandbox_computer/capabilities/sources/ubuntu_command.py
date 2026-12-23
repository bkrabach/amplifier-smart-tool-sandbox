"""One reviewed offline Ubuntu command recipe; no engine installation or guest boot."""

import base64
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import platform
import shutil
import subprocess
import tempfile

from sandbox_computer.capabilities.sources import sources
from sandbox_computer.engines import qemu_tools
from sandbox_computer.runtime.models import BootSpec
from sandbox_computer.runtime.store import Store, digest
from sandbox_computer.schemas import SandboxComputerError

NAME = "ubuntu-command"
PACKAGE_HOSTS = {"archive.ubuntu.com", "ports.ubuntu.com"}
SEED_FORMAT = 1
BUILD_OPTIONS = [
    "-as",
    "mkisofs",
    "-quiet",
    "-V",
    "CIDATA",
    "-r",
    "-J",
    "--modification-date=2026101700000000",
    "--set_all_file_dates",
    "2026101700000000",
]
# Run the fixed offline init modules before network-online: bootcmd cannot
# disable a network wait that the default network-stage datasource already took.
META_DATA = "instance-id: sandbox-ubuntu-command-v1\nlocal-hostname: sandbox-command\ndsmode: local\n"
NETWORK_CONFIG = "version: 2\nethernets: {}\n"
USER_DATA = """#cloud-config
hostname: sandbox-command
manage_etc_hosts: true
package_update: false
package_upgrade: false
ssh_pwauth: false
disable_root: true
users:
  - name: sandbox
    gecos: Sandbox command account
    lock_passwd: true
    shell: /bin/bash
write_files:
{packages}
bootcmd:
  - [systemctl, mask, --now, systemd-networkd-wait-online.service]
runcmd:
  - [sh, -eu, -c, {install}]
"""
INSTALL = """systemctl mask --now ssh.service ssh.socket
dpkg --install {paths}
test -z "$(dpkg --audit)"
{versions}
/usr/bin/python3 -c 'import json, os, subprocess'
install -d -m 0700 -o sandbox -g sandbox /workspace
systemctl start qemu-guest-agent.service
"""


def locked_inputs() -> tuple[dict, str]:
    raw = Path(__file__).with_name("ubuntu-command.json").read_bytes()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def source_record(architecture: str) -> sources.SourceRecord:
    lock, _ = locked_inputs()
    if architecture not in lock["architectures"]:
        raise SandboxComputerError(
            "unsupported-architecture",
            "The Ubuntu command preset supports arm64 and x86_64.",
            "Use a supported native host; this preset never substitutes emulation.",
        )
    image = lock["architectures"][architecture]["image"]
    return sources.SourceRecord(
        os="ubuntu",
        architecture=architecture,
        release=lock["release"],
        build=lock["build"],
        selector=NAME,
        catalog_url=lock["catalog_url"],
        catalog_sha256=lock["catalog_sha256"],
        retrieved_at=lock["catalog_retrieved_at"],
        media_url=image["url"],
        expected_sha256=image["sha256"],
        media_bytes=image["bytes"],
        limitations=[
            "Explicitly pinned Ubuntu prepared server recipe, not latest or an untouched installation.",
            "Import does not establish guest command readiness, observed identity or Mac HVF qualification.",
        ],
    )


def select(store: Store, architecture: str | None, firmware: Path | None, firmware_vars: Path | None) -> tuple:
    host_arch = {"aarch64": "arm64", "amd64": "x86_64"}.get(platform.machine().lower(), platform.machine().lower())
    architecture = architecture or host_arch
    record = source_record(architecture)
    assert architecture in ("arm64", "x86_64")
    assert record.media_url is not None
    lock, lock_hash = locked_inputs()
    recipe = lock["architectures"][architecture]
    missing = []
    tools = None
    seed_tool = None
    try:
        tools = qemu_tools.resolve(
            architecture, seed=True, firmware=architecture == "arm64" and firmware is None and firmware_vars is None
        )
        seed_tool = tools.seed_identity()
        if architecture == "arm64" and firmware is None and firmware_vars is None:
            pair = tools.firmware()
            if pair is not None:
                firmware, firmware_vars = pair
    except SandboxComputerError as error:
        needs = error.details.get("missing")
        missing.extend(
            needs if isinstance(needs, list) and all(isinstance(item, str) for item in needs) else [error.message]
        )
    seed_hash = hashlib.sha256(
        json.dumps(
            [
                SEED_FORMAT,
                lock_hash,
                architecture,
                USER_DATA,
                INSTALL,
                META_DATA,
                NETWORK_CONFIG,
                BUILD_OPTIONS,
                seed_tool,
            ],
        ).encode()
    ).hexdigest()
    spec = BootSpec(
        guest_os="linux",
        architecture=architecture,
        release=record.release,
        build=record.build,
        source_url=record.media_url,
        distribution="ubuntu",
        fidelity="prepared",
        firmware=firmware,
        firmware_vars=firmware_vars,
        answer_iso=store.root / "sources" / (seed_hash + ".iso"),
        guest_agent=True,
        guest_python=True,
        memory_mb=2048,
        cpus=2,
        accelerator="hvf" if platform.system() == "Darwin" else "kvm",
        deviations=[
            "Pinned Ubuntu cloud-server image with existing cloud-init and Python3; no desktop or untouched-OS claim.",
            "Fixed read-only NoCloud seed installs locked Canonical QGA/liburing2 offline; no apt, pip or guest network download.",
            "Locked sandbox account and private /workspace; SSH and network wait disabled. No host credentials, shared folders or NIC.",
        ],
    )
    if host_arch != architecture:
        missing.append("same-architecture host")
    if platform.system() not in ("Linux", "Darwin"):
        missing.append("Linux/KVM or macOS/HVF host")
    if spec.accelerator == "kvm" and not os.access("/dev/kvm", os.R_OK | os.W_OK):
        missing.append("read/write access to /dev/kvm")
    if architecture == "arm64" and (firmware is None or firmware_vars is None):
        missing.append("explicit compatible ARM UEFI code and variable-template files")
    minimum = 2 * recipe["image"]["bytes"] + 4 * sum(p["bytes"] for p in recipe["packages"]) + 64 * 1024**2
    if shutil.disk_usage(store.root).free < minimum:
        missing.append(f"{minimum} free bytes for source cache, seed and protected import")
    return (
        record,
        spec,
        {
            "preset": NAME,
            "lock_sha256": lock_hash,
            "seed_recipe_sha256": seed_hash,
            "seed_tool": seed_tool,
            "engine_tools": tools.identity() if tools else None,
            "image": recipe["image"],
            "packages": recipe["packages"],
            "licensing": lock["licensing"],
            "missing_prerequisites": missing,
            "minimum_import_free_bytes": minimum,
            "prerequisite_scope": "One compatible installed or explicitly included tool set and native architecture; guest boot and accelerator readiness remain unverified. Clone growth needs additional storage.",
        },
    )


def seed_files(recipe: dict, packages: list[bytes]) -> dict[str, bytes]:
    """Fixed source-owned configuration; callers cannot inject commands or credentials."""
    entries = []
    paths = []
    versions = []
    for item, raw in zip(recipe["packages"], packages, strict=True):
        if len(raw) != item["bytes"] or hashlib.sha256(raw).hexdigest() != item["sha256"]:
            raise SandboxComputerError(
                "source-hash-mismatch",
                "An offline package differs from the reviewed recipe.",
                "Inspect the verified source cache; no seed is accepted.",
            )
        path = "/var/lib/sandbox-computer/" + item["name"] + ".deb"
        paths.append(path)
        entries.append(
            f"  - path: {path}\n    permissions: '0600'\n    encoding: b64\n    content: {base64.b64encode(raw).decode()}"
        )
        versions.append(f"test \"$(dpkg-query -W -f='${{Version}}' {item['name']})\" = {item['version']}")
    install = INSTALL.format(paths=" ".join(paths), versions="\n".join(versions))
    return {
        "meta-data": META_DATA.encode(),
        "network-config": NETWORK_CONFIG.encode(),
        "user-data": USER_DATA.format(packages="\n".join(entries), install=json.dumps(install)).encode(),
    }


def validate_seed_relpath(name: str) -> tuple[str, ...]:
    """Validate a safe relative POSIX path for a NoCloud ISO seed file."""
    if not isinstance(name, str) or not name or len(name) > 256:
        raise ValueError(f"Invalid seed relative path: {name!r}")
    if "\x00" in name or "\\" in name or name.startswith("/") or name.endswith("/") or "//" in name:
        raise ValueError(f"Invalid seed relative path (disallowed separator or absolute path): {name!r}")
    if PurePosixPath(name).is_absolute():
        raise ValueError(f"Invalid seed relative path (must be relative): {name!r}")
    parts = tuple(name.split("/"))
    if ":" in parts[0]:
        raise ValueError(f"Invalid seed relative path (drive prefix not allowed): {name!r}")
    for segment in parts:
        if not segment or segment in (".", "..") or any(ord(ch) < 32 or ord(ch) == 127 for ch in segment):
            raise ValueError(f"Invalid seed relative path (disallowed segment {segment!r}): {name!r}")
    return parts


def _validate_seed_entries(files: dict[str, bytes]) -> list[tuple[tuple[str, ...], str, bytes]]:
    if not isinstance(files, dict):
        raise ValueError(f"Seed files must be a dict[str, bytes]; got {type(files).__name__}")
    validated: list[tuple[tuple[str, ...], str, bytes]] = []
    seen_files: set[tuple[str, ...]] = set()
    seen_dirs: set[tuple[str, ...]] = set()
    for name, raw in files.items():
        parts = validate_seed_relpath(name)
        if not isinstance(raw, bytes):
            raise ValueError(f"Seed file content for {name!r} must be bytes; got {type(raw).__name__}")
        folded = tuple(segment.lower() for segment in parts)
        if folded in seen_files:
            raise ValueError(f"Duplicate or case-colliding seed path: {name!r}")
        seen_files.add(folded)
        for depth in range(1, len(folded)):
            seen_dirs.add(folded[:depth])
        validated.append((parts, name, raw))
    for parts, name, _raw in validated:
        if tuple(segment.lower() for segment in parts) in seen_dirs:
            raise ValueError(f"Seed file path collides with parent directory: {name!r}")
    return sorted(validated, key=lambda item: item[0])


def _ensure_seed_parent(content_root: Path, root_resolved: Path, parts: tuple[str, ...], name: str) -> Path:
    current = content_root
    for segment in parts[:-1]:
        current = current / segment
        if current.is_symlink():
            raise SandboxComputerError(
                "unsafe-seed-path",
                f"Seed staging directory contains a symlink: {segment}",
                "Use a fresh private staging directory.",
            )
        if current.exists():
            if not current.is_dir():
                raise ValueError(f"Seed directory collides with existing file: {name!r}")
        else:
            current.mkdir(mode=0o700)
    if not current.resolve(strict=True).is_relative_to(root_resolved):
        raise SandboxComputerError(
            "unsafe-seed-path",
            f"Seed staging path escaped staging root: {name}",
            "Use a fresh private staging directory.",
        )
    return current


def stage_seed_tree(content_root: Path, files: dict[str, bytes]) -> None:
    """Safely write flat or nested relative seed files into a private staging root."""
    if content_root.is_symlink() or not content_root.is_dir():
        raise SandboxComputerError(
            "unsafe-seed-path",
            "Seed staging root must be a regular directory, not a symlink.",
            "Use a fresh private staging directory.",
        )
    entries = _validate_seed_entries(files)
    root_resolved = content_root.resolve(strict=True)
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    for parts, name, raw in entries:
        parent = _ensure_seed_parent(content_root, root_resolved, parts, name)
        target = parent / parts[-1]
        if target.is_symlink() or target.exists():
            raise SandboxComputerError(
                "unsafe-seed-path",
                f"Seed staging target already exists or is a symlink: {name}",
                "Use a fresh private staging directory.",
            )
        fd = os.open(target, open_flags, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)


def build_seed_iso(
    xorriso: Path,
    files: dict[str, bytes],
    target: Path,
    *,
    staging_dir: Path | None = None,
    timeout: float = 30.0,
) -> str:
    """Build a deterministic read-only CIDATA ISO from flat or nested relative seed files."""
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError(f"timeout must be a positive finite number; got {timeout!r}")
    target = Path(target)
    if target.is_symlink():
        raise SandboxComputerError(
            "unsafe-seed-path",
            "Seed output path cannot be a symlink.",
            "Inspect the retained cache; no seed is written through a symlink.",
        )
    stage_parent = Path(staging_dir) if staging_dir is not None else target.parent
    stage_parent.mkdir(parents=True, exist_ok=True)
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ubuntu-command-", dir=stage_parent) as directory:
        stage = Path(directory)
        content = stage / "content"
        content.mkdir(mode=0o700)
        stage_seed_tree(content, files)
        output = stage / "seed.iso"
        try:
            subprocess.run(
                [str(xorriso), *BUILD_OPTIONS, "-o", str(output), str(content)],
                check=True,
                capture_output=True,
                timeout=timeout,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise SandboxComputerError(
                "source-seed-failed",
                "The fixed Ubuntu preparation seed could not be built.",
                "Inspect xorriso availability; no baseline was imported or guest booted.",
            ) from error
        output.chmod(0o600)
        expected = digest(output)
        if target.exists() or target.is_symlink():
            from sandbox_computer.capabilities.lifecycle.lifecycle import _regular

            _regular(target)
            if digest(target) != expected:
                raise SandboxComputerError(
                    "cached-seed-changed",
                    "Cached preparation seed differs from the fixed recipe.",
                    "Inspect the retained cache; it is never silently replaced.",
                )
        else:
            os.link(output, target)
        return expected


def materialize_seed(store: Store, spec: BootSpec, selection: dict, *, build_files=seed_files) -> str:
    """Use the shared download cache, then publish one deterministic read-only seed."""
    if selection["missing_prerequisites"]:
        raise SandboxComputerError(
            "missing-prerequisite",
            "Ubuntu command preparation needs: " + "; ".join(selection["missing_prerequisites"]),
            "Install or supply the named prerequisites explicitly, then use the same request. No engine is installed or guest booted.",
        )
    tools = qemu_tools.restore(selection["engine_tools"], spec.architecture)
    xorriso = qemu_tools.seed_program(selection["seed_tool"], tools)
    raw_packages = []
    for item in selection["packages"]:
        result = sources._fetch_verified(
            item["url"],
            item["sha256"],
            store.root,
            item["bytes"],
            PACKAGE_HOSTS,
            suffix=".deb",
            expected_bytes=item["bytes"],
        )
        raw_packages.append(Path(str(result["path"])).read_bytes())
    files = build_files(selection, raw_packages)
    target = spec.answer_iso
    assert target is not None
    with store.lock("seed-" + selection["seed_recipe_sha256"][:32]):
        return build_seed_iso(xorriso, files, target, staging_dir=store.root / "staging", timeout=120.0)
