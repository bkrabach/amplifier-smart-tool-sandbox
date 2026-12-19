"""Opt-in cloud-init provisioning helpers for Reach-in-Sandbox Ubuntu 24.04 guests.

Standard library only (plus internal sandbox_computer helpers). Keeps the default
``ubuntu_command`` baseline preparation untouched while providing fail-closed
cloud-init ``write_files`` / ``runcmd`` generation and SHA-256 verified offline
Amplifier Reach archive installation for opt-in clean-room (``policy="none"``)
and internet-only (``policy="internet-only"``) guests.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import shlex
import stat
import tarfile
from typing import IO

from sandbox_computer.capabilities.sources import ubuntu_command
from sandbox_computer.engines import reach_bridge, reach_guest
from sandbox_computer.runtime.models import BootSpec
from sandbox_computer.schemas import SandboxComputerError

DEFAULT_INSTALL_DIR = "/opt/amplifier-reach"
DEFAULT_ARCHIVE_EXECUTABLE = "amplifier-reach/amplifier-reach"
DEFAULT_ARCHIVE_DIR = "/var/lib/sandbox-computer"
REACH_ARCHIVE_FILENAMES: dict[str, str] = {
    "arm64": "amplifier-reach-linux-aarch64.tar.gz",
    "x86_64": "amplifier-reach-linux-x86_64.tar.gz",
}
REACH_SERVICES: tuple[str, str] = (
    "amplifier-reach.service",
    "amplifier-reach-bridge.service",
)
SCRIPT_PERMISSIONS = "0755"
UNIT_PERMISSIONS = "0644"
FILE_OWNER = "root:root"

_SAFE_ABS_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]+$")
_SAFE_REL_PATH_RE = re.compile(r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ARCHIVE_SUFFIXES = (".tar.gz", ".tgz")

__all__ = [
    "DEFAULT_ARCHIVE_DIR",
    "DEFAULT_ARCHIVE_EXECUTABLE",
    "DEFAULT_INSTALL_DIR",
    "FILE_OWNER",
    "REACH_ARCHIVE_FILENAMES",
    "REACH_SERVICES",
    "SCRIPT_PERMISSIONS",
    "UNIT_PERMISSIONS",
    "ReachArchiveSpec",
    "boot_spec",
    "reach_archive_filename",
    "reach_archive_install_script",
    "reach_runcmd",
    "reach_write_files",
    "render_reach_cloud_config",
    "seed_files",
    "validate_archive_relpath",
    "validate_guest_abs_path",
    "validate_sha256",
    "verify_reach_archive",
]


def validate_guest_abs_path(value: str, label: str, *, min_depth: int = 1) -> str:
    """Validate a strict, injection-free absolute POSIX path inside the guest."""
    if not isinstance(value, str) or not value or len(value) > 256:
        raise ValueError(f"Invalid {label} path: {value!r}")
    if not _SAFE_ABS_PATH_RE.fullmatch(value) or "//" in value:
        raise ValueError(f"Invalid {label} path (disallowed characters or non-absolute): {value!r}")
    stripped = value.rstrip("/")
    if not stripped:
        raise ValueError(f"Invalid {label} path (filesystem root is not allowed): {value!r}")
    segments = stripped.split("/")[1:]
    if any(part in (".", "..") for part in segments):
        raise ValueError(f"Invalid {label} path (dot segments are not allowed): {value!r}")
    if len(segments) < min_depth:
        raise ValueError(f"Invalid {label} path (must be at least {min_depth} levels below /): {value!r}")
    return stripped


def validate_archive_relpath(value: str, label: str = "executable_relpath") -> str:
    """Validate a strict relative POSIX path inside a Reach release archive."""
    if not isinstance(value, str) or not value or len(value) > 256:
        raise ValueError(f"Invalid {label}: {value!r}")
    if not _SAFE_REL_PATH_RE.fullmatch(value):
        raise ValueError(f"Invalid {label} (must be a safe relative POSIX path): {value!r}")
    if any(part in (".", "..") for part in value.split("/")):
        raise ValueError(f"Invalid {label} (dot segments are not allowed): {value!r}")
    return value


def validate_sha256(value: str, label: str = "sha256") -> str:
    """Validate a 64-character lowercase hexadecimal SHA-256 digest."""
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise ValueError(f"Invalid {label}: expected 64 lowercase hexadecimal characters, got {value!r}")
    return value


def reach_archive_filename(architecture: str) -> str:
    """Return the official Linux Reach archive filename for an Ubuntu guest architecture."""
    if not isinstance(architecture, str) or architecture not in REACH_ARCHIVE_FILENAMES:
        supported = ", ".join(sorted(REACH_ARCHIVE_FILENAMES))
        raise ValueError(f"Unsupported Reach guest architecture: {architecture!r} (expected one of {supported})")
    return REACH_ARCHIVE_FILENAMES[architecture]


def _paths_overlap(candidate: str, root: str) -> bool:
    candidate_path = PurePosixPath(candidate)
    root_path = PurePosixPath(root)
    return candidate_path == root_path or candidate_path.is_relative_to(root_path)


@dataclass(frozen=True)
class ReachArchiveSpec:
    """Pinned offline Amplifier Reach Linux archive specification for guest installation."""

    archive_path: str
    sha256: str
    install_dir: str = DEFAULT_INSTALL_DIR
    executable_relpath: str = DEFAULT_ARCHIVE_EXECUTABLE
    symlink_path: str | None = reach_bridge.DEFAULT_REACH_BINARY
    expected_bytes: int | None = None

    def __post_init__(self) -> None:
        archive = validate_guest_abs_path(self.archive_path, "archive_path")
        if not archive.endswith(_ARCHIVE_SUFFIXES):
            raise ValueError(f"Reach archive_path must end with .tar.gz or .tgz; got {self.archive_path!r}")
        digest_hex = validate_sha256(self.sha256, "sha256")
        install = validate_guest_abs_path(self.install_dir, "install_dir", min_depth=2)
        executable = validate_archive_relpath(self.executable_relpath, "executable_relpath")
        staging = f"{install}.staging"
        if _paths_overlap(archive, install) or _paths_overlap(archive, staging):
            raise ValueError(f"archive_path {archive!r} cannot live inside install_dir {install!r} or its staging path")
        symlink: str | None = None
        if self.symlink_path is not None:
            symlink = validate_guest_abs_path(self.symlink_path, "symlink_path", min_depth=2)
            if _paths_overlap(symlink, install) or _paths_overlap(symlink, staging) or symlink == archive:
                raise ValueError(f"symlink_path {symlink!r} conflicts with install_dir {install!r} or archive_path")
        if self.expected_bytes is not None and (type(self.expected_bytes) is not int or self.expected_bytes < 1):
            raise ValueError(f"expected_bytes must be a positive integer; got {self.expected_bytes!r}")
        object.__setattr__(self, "archive_path", archive)
        object.__setattr__(self, "sha256", digest_hex)
        object.__setattr__(self, "install_dir", install)
        object.__setattr__(self, "executable_relpath", executable)
        object.__setattr__(self, "symlink_path", symlink)

    @property
    def installed_executable(self) -> str:
        """Absolute guest path of the extracted Reach executable under ``install_dir``."""
        return f"{self.install_dir}/{self.executable_relpath}"

    @property
    def resolved_executable(self) -> str:
        """Guest executable path targeted by ``amplifier-reach.service``."""
        return self.symlink_path if self.symlink_path is not None else self.installed_executable

    @classmethod
    def for_architecture(
        cls,
        architecture: str,
        sha256: str,
        *,
        archive_dir: str = DEFAULT_ARCHIVE_DIR,
        install_dir: str = DEFAULT_INSTALL_DIR,
        executable_relpath: str = DEFAULT_ARCHIVE_EXECUTABLE,
        symlink_path: str | None = reach_bridge.DEFAULT_REACH_BINARY,
        expected_bytes: int | None = None,
    ) -> ReachArchiveSpec:
        """Construct a pinned spec for ``amplifier-reach-linux-<arch>.tar.gz`` under ``archive_dir``."""
        validated_dir = validate_guest_abs_path(archive_dir, "archive_dir")
        filename = reach_archive_filename(architecture)
        return cls(
            archive_path=f"{validated_dir}/{filename}",
            sha256=sha256,
            install_dir=install_dir,
            executable_relpath=executable_relpath,
            symlink_path=symlink_path,
            expected_bytes=expected_bytes,
        )


def _normalize_tar_member(raw_name: str) -> str:
    if not raw_name or "\x00" in raw_name or raw_name.startswith("/"):
        raise SandboxComputerError(
            "invalid-reach-archive",
            f"Reach archive contains an unsafe member path: {raw_name!r}",
            "Use a verified official Amplifier Reach Linux release archive.",
        )
    stripped = raw_name
    while stripped.startswith("./"):
        stripped = stripped[2:]
    stripped = stripped.rstrip("/")
    if not stripped:
        return "."
    segments = stripped.split("/")
    if any(part in ("", ".", "..") for part in segments):
        raise SandboxComputerError(
            "invalid-reach-archive",
            f"Reach archive contains a path traversal member: {raw_name!r}",
            "Use a verified official Amplifier Reach Linux release archive.",
        )
    return "/".join(segments)


def _validate_tar_link(member: tarfile.TarInfo, normalized_name: str) -> None:
    target = member.linkname
    if not target or "\x00" in target or target.startswith("/"):
        raise SandboxComputerError(
            "invalid-reach-archive",
            f"Reach archive link {member.name!r} targets an unsafe path: {target!r}",
            "Use a verified official Amplifier Reach Linux release archive.",
        )
    if member.issym():
        parent = "" if normalized_name == "." else posixpath.dirname(normalized_name)
        resolved = posixpath.normpath(posixpath.join(parent, target))
    else:
        resolved = posixpath.normpath(target)
    if resolved == ".." or resolved.startswith(("../", "/")):
        raise SandboxComputerError(
            "invalid-reach-archive",
            f"Reach archive link {member.name!r} escapes the archive root via {target!r}",
            "Use a verified official Amplifier Reach Linux release archive.",
        )


def _validate_archive_members(stream: IO[bytes], expected_executable: str) -> None:
    found_executable = False
    try:
        with tarfile.open(fileobj=stream, mode="r:gz") as archive:
            for member in archive.getmembers():
                normalized = _normalize_tar_member(member.name)
                if member.isdev() or member.isfifo():
                    raise SandboxComputerError(
                        "invalid-reach-archive",
                        f"Reach archive contains a disallowed special file: {member.name!r}",
                        "Use a verified official Amplifier Reach Linux release archive.",
                    )
                if member.issym() or member.islnk():
                    _validate_tar_link(member, normalized)
                if normalized == expected_executable and member.isreg():
                    found_executable = True
    except SandboxComputerError:
        raise
    except (tarfile.TarError, EOFError, OSError) as error:
        raise SandboxComputerError(
            "invalid-reach-archive",
            "Reach archive could not be parsed as a valid gzipped tar archive.",
            "Re-stage the verified official Amplifier Reach Linux release archive.",
        ) from error
    if not found_executable:
        raise SandboxComputerError(
            "invalid-reach-archive",
            f"Reach archive does not contain regular executable file {expected_executable!r}.",
            "Verify the archive layout matches the pinned Linux Reach release.",
        )


def verify_reach_archive(
    archive_path: Path,
    expected_sha256: str,
    *,
    expected_bytes: int | None = None,
    executable_relpath: str | None = DEFAULT_ARCHIVE_EXECUTABLE,
) -> str:
    """Verify a local Linux Reach ``.tar.gz`` archive offline before guest staging or extraction."""
    expected_digest = validate_sha256(expected_sha256, "expected_sha256")
    if expected_bytes is not None and (type(expected_bytes) is not int or expected_bytes < 1):
        raise ValueError(f"expected_bytes must be a positive integer; got {expected_bytes!r}")
    validated_exec = (
        validate_archive_relpath(executable_relpath, "executable_relpath") if executable_relpath is not None else None
    )
    path = Path(archive_path)
    if path.is_symlink():
        raise SandboxComputerError(
            "invalid-reach-archive",
            "Reach archive path cannot be a symlink.",
            "Supply a verified regular .tar.gz file.",
        )
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise SandboxComputerError(
            "invalid-reach-archive",
            f"Reach archive is missing or unreadable: {path.name}",
            "Stage the pinned Amplifier Reach Linux archive before verification.",
        ) from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise SandboxComputerError(
                "invalid-reach-archive",
                "Reach archive must be a regular file.",
                "Supply a verified regular .tar.gz file.",
            )
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as stream:
        if expected_bytes is not None and info.st_size != expected_bytes:
            raise SandboxComputerError(
                "source-hash-mismatch",
                f"Reach archive size {info.st_size} differs from expected {expected_bytes} bytes.",
                "Inspect the staged Reach archive; no unverified archive is accepted.",
            )
        actual_digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if actual_digest != expected_digest:
            raise SandboxComputerError(
                "source-hash-mismatch",
                "Reach archive SHA-256 differs from the pinned digest.",
                "Inspect the staged Reach archive; no unverified archive is accepted.",
            )
        if validated_exec is not None:
            stream.seek(0)
            _validate_archive_members(stream, validated_exec)
    return actual_digest


def reach_archive_install_script(spec: ReachArchiveSpec) -> str:
    """Return a POSIX ``sh -eu`` script that verifies SHA-256 and extracts a local Reach archive."""
    if not isinstance(spec, ReachArchiveSpec):
        raise ValueError(f"Expected a ReachArchiveSpec instance; got {type(spec).__name__}")
    archive_q = shlex.quote(spec.archive_path)
    sha_q = shlex.quote(spec.sha256)
    install_q = shlex.quote(spec.install_dir)
    install_parent_q = shlex.quote(str(PurePosixPath(spec.install_dir).parent))
    staging_dir = f"{spec.install_dir}.staging"
    staging_q = shlex.quote(staging_dir)
    staged_exec_q = shlex.quote(f"{staging_dir}/{spec.executable_relpath}")
    installed_exec_q = shlex.quote(spec.installed_executable)

    lines = [
        "umask 022",
        f"test -f {archive_q}",
        f"test ! -L {archive_q}",
    ]
    if spec.expected_bytes is not None:
        lines.append(f'test "$(wc -c < {archive_q})" -eq {spec.expected_bytes}')
    lines.extend(
        [
            f"printf '%s  %s\\n' {sha_q} {archive_q} | sha256sum -c -",
            f"install -d -m 0755 -o root -g root {install_parent_q}",
            f"rm -rf {staging_q}",
            f"install -d -m 0755 -o root -g root {staging_q}",
            f"tar -xzf {archive_q} --no-same-owner -C {staging_q}",
            f"test -f {staged_exec_q}",
            f"test ! -L {staged_exec_q}",
            f"chmod 0755 {staged_exec_q}",
            f"rm -rf {install_q}",
            f"mv {staging_q} {install_q}",
        ]
    )
    if spec.symlink_path is not None:
        symlink_parent_q = shlex.quote(str(PurePosixPath(spec.symlink_path).parent))
        symlink_q = shlex.quote(spec.symlink_path)
        lines.extend(
            [
                f"install -d -m 0755 -o root -g root {symlink_parent_q}",
                f"ln -sfn {installed_exec_q} {symlink_q}",
            ]
        )
    return "\n".join(lines) + "\n"


def _validate_policy(policy: str) -> str:
    if not isinstance(policy, str) or policy not in reach_bridge.ALLOWED_POLICIES:
        raise ValueError(
            f"Unsupported guest Reach network policy: {policy!r} (expected one of {reach_bridge.ALLOWED_POLICIES})"
        )
    return policy


def _validate_proxy_url(proxy_url: str) -> str:
    if not isinstance(proxy_url, str):
        raise ValueError(f"Invalid loopback proxy URL: {proxy_url!r}")
    return reach_bridge._validate_loopback_proxy_url(proxy_url)


def reach_write_files(
    *,
    policy: str = "none",
    port: int = reach_bridge.DEFAULT_TARGET_PORT,
    port_name: str = reach_bridge.REACH_PORT_NAME,
    lib_dir: str = reach_bridge.DEFAULT_GUEST_LIB_DIR,
    executable: str | None = None,
    state_dir: str = reach_bridge.DEFAULT_REACH_STATE_DIR,
    user: str = reach_bridge.DEFAULT_GUEST_USER,
    bridge_user: str | None = None,
    proxy_url: str = reach_bridge.GUEST_PROXY_URL,
    reach_archive: ReachArchiveSpec | None = None,
) -> list[dict[str, str]]:
    """Return cloud-init ``write_files`` entries for the 4 guest Reach helper/unit files."""
    validated_policy = _validate_policy(policy)
    _, validated_port = reach_guest.validate_target(reach_guest.DEFAULT_TARGET_HOST, port)
    validated_port_name = reach_guest.validate_port_name(port_name)
    validated_lib = validate_guest_abs_path(lib_dir, "lib_dir")
    validated_state = validate_guest_abs_path(state_dir, "state_dir")
    validated_proxy = _validate_proxy_url(proxy_url)
    if reach_archive is not None and not isinstance(reach_archive, ReachArchiveSpec):
        raise ValueError(f"Expected reach_archive to be ReachArchiveSpec or None; got {type(reach_archive).__name__}")
    raw_exec = (
        executable
        if executable is not None
        else (reach_archive.resolved_executable if reach_archive is not None else reach_bridge.DEFAULT_REACH_BINARY)
    )
    validated_exec = validate_guest_abs_path(raw_exec, "executable")

    units = reach_bridge.guest_reach_units(
        policy=validated_policy,
        port=validated_port,
        port_name=validated_port_name,
        lib_dir=validated_lib,
        executable=validated_exec,
        state_dir=validated_state,
        user=user,
        bridge_user=bridge_user,
        proxy_url=validated_proxy,
    )
    ordered_specs = [
        (f"{validated_lib}/network_stream.py", SCRIPT_PERMISSIONS),
        (f"{validated_lib}/reach_guest.py", SCRIPT_PERMISSIONS),
        ("/etc/systemd/system/amplifier-reach.service", UNIT_PERMISSIONS),
        ("/etc/systemd/system/amplifier-reach-bridge.service", UNIT_PERMISSIONS),
    ]
    entries: list[dict[str, str]] = []
    for path, permissions in ordered_specs:
        encoded = base64.b64encode(units[path].encode("utf-8")).decode("ascii")
        entries.append(
            {
                "path": path,
                "owner": FILE_OWNER,
                "permissions": permissions,
                "encoding": "b64",
                "content": encoded,
            }
        )
    return entries


def reach_runcmd(
    *,
    reach_archive: ReachArchiveSpec | None = None,
    start_services: bool | None = None,
) -> list[list[str]]:
    """Return cloud-init ``runcmd`` entries for verified Reach installation and systemd activation."""
    if reach_archive is not None and not isinstance(reach_archive, ReachArchiveSpec):
        raise ValueError(f"Expected reach_archive to be ReachArchiveSpec or None; got {type(reach_archive).__name__}")
    if start_services is not None and type(start_services) is not bool:
        raise ValueError(f"start_services must be a bool or None; got {start_services!r}")
    should_start = (reach_archive is not None) if start_services is None else start_services

    commands: list[list[str]] = []
    if reach_archive is not None:
        commands.append(["sh", "-eu", "-c", reach_archive_install_script(reach_archive)])
    commands.append(["systemctl", "daemon-reload"])
    commands.append(["systemctl", "enable", *REACH_SERVICES])
    if should_start:
        commands.append(["systemctl", "start", *REACH_SERVICES])
    return commands


def _render_write_files_yaml(entries: list[dict[str, str]]) -> str:
    blocks = [
        (
            f"  - path: {item['path']}\n"
            f"    owner: {item['owner']}\n"
            f"    permissions: '{item['permissions']}'\n"
            f"    encoding: {item['encoding']}\n"
            f"    content: {item['content']}"
        )
        for item in entries
    ]
    return "\n".join(blocks)


def _render_runcmd_yaml(commands: list[list[str]]) -> str:
    lines = ["  - [" + ", ".join(json.dumps(arg) for arg in argv) + "]" for argv in commands]
    return "\n".join(lines)


def render_reach_cloud_config(
    *,
    policy: str = "none",
    port: int = reach_bridge.DEFAULT_TARGET_PORT,
    port_name: str = reach_bridge.REACH_PORT_NAME,
    lib_dir: str = reach_bridge.DEFAULT_GUEST_LIB_DIR,
    executable: str | None = None,
    state_dir: str = reach_bridge.DEFAULT_REACH_STATE_DIR,
    user: str = reach_bridge.DEFAULT_GUEST_USER,
    bridge_user: str | None = None,
    proxy_url: str = reach_bridge.GUEST_PROXY_URL,
    reach_archive: ReachArchiveSpec | None = None,
    start_services: bool | None = None,
) -> str:
    """Render a standalone ``#cloud-config`` YAML document for guest Reach provisioning."""
    files_yaml = _render_write_files_yaml(
        reach_write_files(
            policy=policy,
            port=port,
            port_name=port_name,
            lib_dir=lib_dir,
            executable=executable,
            state_dir=state_dir,
            user=user,
            bridge_user=bridge_user,
            proxy_url=proxy_url,
            reach_archive=reach_archive,
        )
    )
    runcmd_yaml = _render_runcmd_yaml(reach_runcmd(reach_archive=reach_archive, start_services=start_services))
    return f"#cloud-config\nwrite_files:\n{files_yaml}\nruncmd:\n{runcmd_yaml}\n"


def seed_files(
    recipe: dict,
    packages: list[bytes],
    *,
    policy: str = "none",
    port: int = reach_bridge.DEFAULT_TARGET_PORT,
    port_name: str = reach_bridge.REACH_PORT_NAME,
    lib_dir: str = reach_bridge.DEFAULT_GUEST_LIB_DIR,
    executable: str | None = None,
    state_dir: str = reach_bridge.DEFAULT_REACH_STATE_DIR,
    user: str = reach_bridge.DEFAULT_GUEST_USER,
    bridge_user: str | None = None,
    proxy_url: str = reach_bridge.GUEST_PROXY_URL,
    reach_archive: ReachArchiveSpec | None = None,
    start_services: bool | None = None,
) -> dict[str, bytes]:
    """Compose opt-in Reach guest provisioning onto the offline ``ubuntu_command`` NoCloud seed."""
    # Validate all Reach inputs fail-closed before touching package seed rendering.
    files_yaml = _render_write_files_yaml(
        reach_write_files(
            policy=policy,
            port=port,
            port_name=port_name,
            lib_dir=lib_dir,
            executable=executable,
            state_dir=state_dir,
            user=user,
            bridge_user=bridge_user,
            proxy_url=proxy_url,
            reach_archive=reach_archive,
        )
    )
    runcmd_yaml = _render_runcmd_yaml(reach_runcmd(reach_archive=reach_archive, start_services=start_services))

    base = ubuntu_command.seed_files(recipe, packages)
    base_user_data = base["user-data"].decode("utf-8")
    marker = "\nbootcmd:\n"
    if marker not in base_user_data:
        raise SandboxComputerError(
            "source-seed-failed",
            "Base Ubuntu command cloud-init user-data is missing the expected bootcmd section.",
            "Inspect ubuntu_command.USER_DATA before composing Reach guest units.",
        )
    before_bootcmd, after_bootcmd = base_user_data.split(marker, 1)
    combined = f"{before_bootcmd}\n{files_yaml}{marker}{after_bootcmd.rstrip()}\n{runcmd_yaml}\n"
    return {
        "meta-data": base["meta-data"],
        "network-config": base["network-config"],
        "user-data": combined.encode("utf-8"),
    }


def boot_spec(
    base: BootSpec,
    *,
    policy: str = "none",
    reach_archive: ReachArchiveSpec | None = None,
) -> BootSpec:
    """Return a copy of ``base`` configured for opt-in Reach clean-room or internet-only booting."""
    if not isinstance(base, BootSpec):
        raise ValueError(f"Expected a BootSpec instance; got {type(base).__name__}")
    validated_policy = _validate_policy(policy)
    if reach_archive is not None and not isinstance(reach_archive, ReachArchiveSpec):
        raise ValueError(f"Expected reach_archive to be ReachArchiveSpec or None; got {type(reach_archive).__name__}")
    deviations = list(base.deviations)
    if validated_policy == "internet-only":
        deviations.append(
            "Embedded opt-in Reach internet-only guest units (org.amplifier.reach over virtio-serial; "
            f"{reach_bridge.GUEST_PROXY_URL} remote-DNS proxy via network_proxy=true)."
        )
    else:
        deviations.append(
            "Embedded opt-in Reach clean-room guest units (org.amplifier.reach over virtio-serial; "
            "no proxy or outbound network channel)."
        )
    if reach_archive is not None:
        deviations.append(
            f"Verified offline Reach archive install into {reach_archive.install_dir} "
            "(SHA-256 pinned; no guest download)."
        )
    return base.model_copy(
        update={
            "network_proxy": validated_policy == "internet-only",
            "deviations": deviations,
        }
    )
