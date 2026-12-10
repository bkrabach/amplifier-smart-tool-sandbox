"""One reviewed offline Ubuntu command recipe; no engine installation or guest boot."""

import base64
import hashlib
import json
import os
from pathlib import Path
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


def materialize_seed(store: Store, spec: BootSpec, selection: dict) -> str:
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
    files = seed_files(selection, raw_packages)
    target = spec.answer_iso
    assert target is not None
    with (
        store.lock("seed-" + selection["seed_recipe_sha256"][:32]),
        tempfile.TemporaryDirectory(prefix="ubuntu-command-", dir=store.root / "staging") as directory,
    ):
        stage = Path(directory)
        content = stage / "content"
        content.mkdir(mode=0o700)
        for name, raw in files.items():
            (content / name).write_bytes(raw)
        output = stage / "seed.iso"
        try:
            subprocess.run(
                [str(xorriso), *BUILD_OPTIONS, "-o", str(output), str(content)],
                check=True,
                capture_output=True,
                timeout=30,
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
