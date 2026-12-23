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
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import stat
import subprocess
import tarfile
from typing import IO, Any

from sandbox_computer.capabilities.sources import ubuntu_command
from sandbox_computer.engines import qemu_tools, reach_bridge, reach_guest
from sandbox_computer.runtime.models import BootSpec
from sandbox_computer.runtime.store import digest
from sandbox_computer.schemas import SandboxComputerError

DEFAULT_INSTALL_DIR = "/opt/amplifier-reach"
DEFAULT_ARCHIVE_EXECUTABLE = "amplifier-reach/amplifier-reach"
DEFAULT_ARCHIVE_DIR = "/var/lib/sandbox-computer"
DEFAULT_STAGE_DIR = "/var/lib/amplifier-reach-stage"
DEFAULT_PLAYWRIGHT_BROWSERS_PATH = "/opt/ms-playwright"
_BROWSERS_OWNER_MARKER = ".sandbox-computer-playwright-browsers"
DEFAULT_PROVISION_HTTP_PROXY_URL = "http://127.0.0.1:1080"
REACH_SEED_FORMAT = 1
SEED_ARCHIVE_DIR = "reach"
NOCLOUD_SEED_DIR = "/var/lib/cloud/seed/nocloud"
CIDATA_DEVICE = "/dev/disk/by-label/CIDATA"
_MIN_MEMORY_MB = 512
_MAX_MEMORY_MB = 65536
_HTTP_LOOPBACK_PROXY_RE = re.compile(r"^http://127\.0\.0\.1:([1-9][0-9]{0,4})$")
_UBUNTU_2404_CHROMIUM_DEPS: tuple[str, ...] = (
    "libatomic1",
    "libnss3",
    "libnspr4",
    "libatk1.0-0t64",
    "libatk-bridge2.0-0t64",
    "libcups2t64",
    "libdrm2",
    "libxkbcommon0",
    "libxcomposite1",
    "libxdamage1",
    "libxfixes3",
    "libxrandr2",
    "libgbm1",
    "libasound2t64",
    "libpango-1.0-0",
    "libcairo2",
    "libatspi2.0-0t64",
    "fonts-liberation",
)

open_reach_bridge = reach_bridge.open_reach_bridge
read_guest_reach_connection = reach_bridge.read_guest_reach_connection
wait_for_reach_health = reach_bridge.wait_for_reach_health
REACH_RELEASE_VERSION = "0.6.10"
REACH_ARCHIVE_HOSTS: frozenset[str] = frozenset(
    {
        "github.com",
        "release-assets.githubusercontent.com",
        "objects.githubusercontent.com",
    }
)
REACH_ARCHIVE_FILENAMES: dict[str, str] = {
    "arm64": "amplifier-reach-linux-aarch64.tar.gz",
    "x86_64": "amplifier-reach-linux-x86_64.tar.gz",
}
PINNED_REACH_ARCHIVES: dict[str, dict[str, Any]] = {
    "arm64": {
        "version": REACH_RELEASE_VERSION,
        "url": f"https://github.com/bkrabach/amplifier-smart-tool-reach/releases/download/v{REACH_RELEASE_VERSION}/amplifier-reach-linux-aarch64.tar.gz",
        "sha256": "25d0a28b6249f4a8cd812a240609c76e886aaa626316004cb9b8ad48b613dfbb",
        "bytes": 139022412,
    },
    "x86_64": {
        "version": REACH_RELEASE_VERSION,
        "url": f"https://github.com/bkrabach/amplifier-smart-tool-reach/releases/download/v{REACH_RELEASE_VERSION}/amplifier-reach-linux-x86_64.tar.gz",
        "sha256": "6b000f481c79a3e68d9bd77577909cf457372524b0f344a875ad46373ebbb511",
        "bytes": 142162858,
    },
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
_ALLOWED_INSTALL_ROOTS = (PurePosixPath("/opt"), PurePosixPath("/usr/local"))
_RESERVED_USR_LOCAL_DIRS = frozenset(
    {
        "/usr/local/bin",
        "/usr/local/etc",
        "/usr/local/games",
        "/usr/local/include",
        "/usr/local/lib",
        "/usr/local/man",
        "/usr/local/sbin",
        "/usr/local/share",
        "/usr/local/src",
    }
)
_RESERVED_INSTALL_PREFIXES: tuple[str, ...] = (
    reach_bridge.DEFAULT_GUEST_LIB_DIR,
    "/usr/local/bin",
    "/usr/local/sbin",
)
_ALLOWED_SYMLINK_ROOTS = (PurePosixPath("/usr/local/bin"), PurePosixPath("/opt"))
_RESERVED_SYMLINK_NAMES = frozenset(
    {
        "apt",
        "apt-get",
        "bash",
        "chmod",
        "chown",
        "cp",
        "curl",
        "dash",
        "dpkg",
        "env",
        "git",
        "install",
        "ln",
        "mkdir",
        "mount",
        "mv",
        "pip",
        "pip3",
        "python",
        "python3",
        "qemu-ga",
        "rm",
        "sh",
        "sha256sum",
        "ssh",
        "sshd",
        "su",
        "sudo",
        "systemctl",
        "tar",
        "umount",
        "wget",
        "zsh",
    }
)
_VERSIONED_PYTHON_BIN_RE = re.compile(r"^python\d+(?:\.\d+)*$")

__all__ = [
    "CIDATA_DEVICE",
    "DEFAULT_ARCHIVE_DIR",
    "DEFAULT_ARCHIVE_EXECUTABLE",
    "DEFAULT_INSTALL_DIR",
    "DEFAULT_PLAYWRIGHT_BROWSERS_PATH",
    "DEFAULT_PROVISION_HTTP_PROXY_URL",
    "DEFAULT_STAGE_DIR",
    "FILE_OWNER",
    "NOCLOUD_SEED_DIR",
    "PINNED_REACH_ARCHIVES",
    "REACH_ARCHIVE_FILENAMES",
    "REACH_ARCHIVE_HOSTS",
    "REACH_RELEASE_VERSION",
    "REACH_SEED_FORMAT",
    "REACH_SERVICES",
    "SCRIPT_PERMISSIONS",
    "SEED_ARCHIVE_DIR",
    "UNIT_PERMISSIONS",
    "ReachArchiveSpec",
    "boot_spec",
    "build_reach_seed_iso",
    "chromium_provision_script",
    "open_reach_bridge",
    "reach_archive_filename",
    "reach_archive_install_script",
    "reach_guest_files",
    "reach_provision_script",
    "reach_runcmd",
    "reach_write_files",
    "read_guest_reach_connection",
    "render_reach_cloud_config",
    "seed_archive_key",
    "seed_files",
    "seed_recipe_digest",
    "validate_archive_relpath",
    "validate_guest_abs_path",
    "validate_sha256",
    "verify_reach_archive",
    "wait_for_reach_health",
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


def _is_strictly_beneath(path: str, allowed_roots: tuple[PurePosixPath, ...]) -> bool:
    candidate = PurePosixPath(path)
    return any(candidate != root and candidate.is_relative_to(root) for root in allowed_roots)


def _validate_install_dir(value: str) -> str:
    install = validate_guest_abs_path(value, "install_dir", min_depth=2)
    if not _is_strictly_beneath(install, _ALLOWED_INSTALL_ROOTS) or install in _RESERVED_USR_LOCAL_DIRS:
        raise ValueError(
            f"Invalid install_dir path (must be strictly beneath /opt or /usr/local and not a reserved FHS dir): {value!r}"
        )
    for reserved in _RESERVED_INSTALL_PREFIXES:
        if _paths_overlap(install, reserved) or _paths_overlap(reserved, install):
            raise ValueError(f"Invalid install_dir path (cannot overlap reserved directory {reserved!r}): {value!r}")
    return install


def _validate_symlink_path(value: str) -> str:
    symlink = validate_guest_abs_path(value, "symlink_path", min_depth=2)
    if not _is_strictly_beneath(symlink, _ALLOWED_SYMLINK_ROOTS):
        raise ValueError(f"Invalid symlink_path path (must be strictly beneath /usr/local/bin or /opt): {value!r}")
    name = PurePosixPath(symlink).name
    if name in _RESERVED_SYMLINK_NAMES or _VERSIONED_PYTHON_BIN_RE.fullmatch(name):
        raise ValueError(f"Invalid symlink_path path (cannot target reserved system binary {name!r}): {value!r}")
    return symlink


def seed_archive_key(spec: ReachArchiveSpec) -> str:
    """Return the NoCloud seed relative path for a pinned Reach archive."""
    if not isinstance(spec, ReachArchiveSpec):
        raise ValueError(f"Expected a ReachArchiveSpec instance; got {type(spec).__name__}")
    return validate_archive_relpath(f"{SEED_ARCHIVE_DIR}/{PurePosixPath(spec.archive_path).name}", "seed_relpath")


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
        install = _validate_install_dir(self.install_dir)
        executable = validate_archive_relpath(self.executable_relpath, "executable_relpath")
        staging = f"{install}.staging"
        if (
            _paths_overlap(archive, install)
            or _paths_overlap(archive, staging)
            or _paths_overlap(archive, DEFAULT_STAGE_DIR)
        ):
            raise ValueError(f"archive_path {archive!r} cannot live inside install_dir {install!r} or its staging path")
        symlink: str | None = None
        if self.symlink_path is not None:
            symlink = _validate_symlink_path(self.symlink_path)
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


def _validate_tar_link(member: tarfile.TarInfo) -> None:
    target = member.linkname
    if not target or "\x00" in target or target.startswith("/"):
        raise SandboxComputerError(
            "invalid-reach-archive",
            f"Reach archive link {member.name!r} targets an unsafe path: {target!r}",
            "Use a verified official Amplifier Reach Linux release archive.",
        )
    if any(part == ".." for part in target.split("/")):
        raise SandboxComputerError(
            "invalid-reach-archive",
            f"Reach archive link {member.name!r} contains disallowed '..' traversal via {target!r}",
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
                    _validate_tar_link(member)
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


def _verify_archive_bytes(
    raw: bytes,
    expected_sha256: str,
    *,
    expected_bytes: int | None = None,
    executable_relpath: str | None = DEFAULT_ARCHIVE_EXECUTABLE,
) -> str:
    expected_digest = validate_sha256(expected_sha256, "expected_sha256")
    if expected_bytes is not None and (type(expected_bytes) is not int or expected_bytes < 1):
        raise ValueError(f"expected_bytes must be a positive integer; got {expected_bytes!r}")
    validated_exec = (
        validate_archive_relpath(executable_relpath, "executable_relpath") if executable_relpath is not None else None
    )
    if expected_bytes is not None and len(raw) != expected_bytes:
        raise SandboxComputerError(
            "source-hash-mismatch",
            f"Reach archive size {len(raw)} differs from expected {expected_bytes} bytes.",
            "Inspect the staged Reach archive; no unverified archive is accepted.",
        )
    actual_digest = hashlib.sha256(raw).hexdigest()
    if actual_digest != expected_digest:
        raise SandboxComputerError(
            "source-hash-mismatch",
            "Reach archive SHA-256 differs from the pinned digest.",
            "Inspect the staged Reach archive; no unverified archive is accepted.",
        )
    if validated_exec is not None:
        _validate_archive_members(io.BytesIO(raw), validated_exec)
    return actual_digest


def _verify_and_read_reach_archive(
    archive_path: Path,
    expected_sha256: str,
    *,
    expected_bytes: int | None = None,
    executable_relpath: str | None = DEFAULT_ARCHIVE_EXECUTABLE,
) -> tuple[str, bytes]:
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
        raw = stream.read()
    digest = _verify_archive_bytes(
        raw,
        expected_digest,
        expected_bytes=expected_bytes,
        executable_relpath=validated_exec,
    )
    return digest, raw


def verify_reach_archive(
    archive_path: Path,
    expected_sha256: str,
    *,
    expected_bytes: int | None = None,
    executable_relpath: str | None = DEFAULT_ARCHIVE_EXECUTABLE,
) -> str:
    """Verify a local Linux Reach ``.tar.gz`` archive offline before guest staging or extraction."""
    digest, _ = _verify_and_read_reach_archive(
        archive_path,
        expected_sha256,
        expected_bytes=expected_bytes,
        executable_relpath=executable_relpath,
    )
    return digest


def reach_archive_install_script(spec: ReachArchiveSpec, *, seed_relpath: str | None = None) -> str:
    """Return a POSIX ``sh -eu`` script that stages, verifies SHA-256, and extracts a Reach archive."""
    if not isinstance(spec, ReachArchiveSpec):
        raise ValueError(f"Expected a ReachArchiveSpec instance; got {type(spec).__name__}")
    validated_seed_relpath = (
        validate_archive_relpath(seed_relpath, "seed_relpath") if seed_relpath is not None else None
    )
    archive_q = shlex.quote(spec.archive_path)
    sha_q = shlex.quote(spec.sha256)
    install_q = shlex.quote(spec.install_dir)
    install_parent_q = shlex.quote(str(PurePosixPath(spec.install_dir).parent))
    staging_dir = f"{spec.install_dir}.staging"
    staging_q = shlex.quote(staging_dir)
    staged_exec_q = shlex.quote(f"{staging_dir}/{spec.executable_relpath}")
    installed_exec_q = shlex.quote(spec.installed_executable)
    stage_dir_q = shlex.quote(DEFAULT_STAGE_DIR)
    stage_parent_q = shlex.quote(str(PurePosixPath(DEFAULT_STAGE_DIR).parent))

    lines = [
        "(",
        "  umask 022",
        f"  stage_dir={stage_dir_q}",
        '  staged_archive="$stage_dir/archive.tar.gz"',
    ]
    if validated_seed_relpath is not None:
        lines.extend(
            [
                '  seed_mnt="$stage_dir/cidata"',
                "  cleanup() {",
                '    if [ -d "$seed_mnt" ]; then',
                '      umount "$seed_mnt" >/dev/null 2>&1 || true',
                "    fi",
                f'    rm -rf "$stage_dir" {staging_q}',
                "  }",
            ]
        )
    else:
        lines.extend(
            [
                "  cleanup() {",
                f'    rm -rf "$stage_dir" {staging_q}',
                "  }",
            ]
        )
    lines.extend(
        [
            "  trap cleanup EXIT",
            f"  mkdir -p {stage_parent_q}",
            '  rm -rf "$stage_dir"',
            '  mkdir -m 0700 "$stage_dir"',
        ]
    )
    if validated_seed_relpath is not None:
        nocloud_path = f"{NOCLOUD_SEED_DIR}/{validated_seed_relpath}"
        nocloud_q = shlex.quote(nocloud_path)
        seed_rel_q = shlex.quote(validated_seed_relpath)
        cidata_q = shlex.quote(CIDATA_DEVICE)
        lines.extend(
            [
                f"  if [ -L {archive_q} ]; then",
                f"    printf 'amplifier-reach: archive path must not be a symlink: %s\\n' {archive_q} >&2",
                "    exit 1",
                f"  elif [ -f {archive_q} ]; then",
                f'    cp -P -- {archive_q} "$staged_archive"',
                f"  elif [ -L {nocloud_q} ]; then",
                f"    printf 'amplifier-reach: seed archive path must not be a symlink: %s\\n' {nocloud_q} >&2",
                "    exit 1",
                f"  elif [ -f {nocloud_q} ]; then",
                f'    cp -P -- {nocloud_q} "$staged_archive"',
                f"  elif [ -b {cidata_q} ]; then",
                '    mkdir -m 0700 "$seed_mnt"',
                f'    if ! mount -o ro,nodev,nosuid,noexec {cidata_q} "$seed_mnt"; then',
                f"      printf 'amplifier-reach: failed to mount CIDATA seed device for %s\\n' {seed_rel_q} >&2",
                "      exit 1",
                "    fi",
                f'    cidata_archive="$seed_mnt/"{seed_rel_q}',
                '    if [ -L "$cidata_archive" ]; then',
                f"      printf 'amplifier-reach: CIDATA archive path must not be a symlink: %s\\n' {seed_rel_q} >&2",
                "      exit 1",
                "    fi",
                '    if [ ! -f "$cidata_archive" ]; then',
                f"      printf 'amplifier-reach: missing archive %s on CIDATA seed device\\n' {seed_rel_q} >&2",
                "      exit 1",
                "    fi",
                '    cp -P -- "$cidata_archive" "$staged_archive"',
                '    umount "$seed_mnt"',
                "  else",
                f"    printf 'amplifier-reach: missing archive at %s and NoCloud seed %s\\n' {archive_q} {nocloud_q} >&2",
                "    exit 1",
                "  fi",
            ]
        )
    else:
        lines.extend(
            [
                f"  if [ -L {archive_q} ]; then",
                f"    printf 'amplifier-reach: archive path must not be a symlink: %s\\n' {archive_q} >&2",
                "    exit 1",
                "  fi",
                f"  if [ ! -f {archive_q} ]; then",
                f"    printf 'amplifier-reach: missing archive at %s\\n' {archive_q} >&2",
                "    exit 1",
                "  fi",
                f'  cp -P -- {archive_q} "$staged_archive"',
            ]
        )
    lines.extend(
        [
            '  if [ -L "$staged_archive" ] || [ ! -f "$staged_archive" ]; then',
            f"    printf 'amplifier-reach: staged archive is not a regular file: %s\\n' {archive_q} >&2",
            "    exit 1",
            "  fi",
            '  chmod 0600 "$staged_archive"',
        ]
    )
    if spec.expected_bytes is not None:
        lines.extend(
            [
                '  actual_bytes="$(wc -c < "$staged_archive" | tr -d \'[:space:]\')"',
                f'  if [ "$actual_bytes" -ne {spec.expected_bytes} ]; then',
                f"    printf 'amplifier-reach: archive size mismatch (got %s bytes, expected {spec.expected_bytes})\\n' \"$actual_bytes\" >&2",
                "    exit 1",
                "  fi",
            ]
        )
    lines.extend(
        [
            f"  if ! printf '%s  %s\\n' {sha_q} \"$staged_archive\" | sha256sum -c - >/dev/null; then",
            f"    printf 'amplifier-reach: archive SHA-256 verification failed for %s\\n' {archive_q} >&2",
            "    exit 1",
            "  fi",
            f"  mkdir -p {install_parent_q}",
            f"  rm -rf {staging_q}",
            f"  mkdir -p {staging_q}",
            f"  chmod 0755 {staging_q}",
            f'  tar -xzf "$staged_archive" --no-same-owner -C {staging_q}',
            f"  if [ ! -f {staged_exec_q} ] || [ -L {staged_exec_q} ]; then",
            f"    printf 'amplifier-reach: extracted archive missing regular executable %s\\n' {staged_exec_q} >&2",
            "    exit 1",
            "  fi",
            f"  chmod 0755 {staged_exec_q}",
            f"  rm -rf {install_q}",
            f"  mv {staging_q} {install_q}",
        ]
    )
    if spec.symlink_path is not None:
        symlink_parent_q = shlex.quote(str(PurePosixPath(spec.symlink_path).parent))
        symlink_q = shlex.quote(spec.symlink_path)
        lines.extend(
            [
                f"  mkdir -p {symlink_parent_q}",
                f"  ln -sfn {installed_exec_q} {symlink_q}",
            ]
        )
    lines.append(")")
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


def _validate_http_loopback_proxy_url(proxy_url: str) -> str:
    if not isinstance(proxy_url, str):
        raise ValueError(f"Invalid loopback HTTP proxy URL: {proxy_url!r}")
    match = _HTTP_LOOPBACK_PROXY_RE.fullmatch(proxy_url)
    if not match or not (1 <= int(match.group(1)) <= 65535):
        raise ValueError(
            f"Provisioning proxy URL must be a credential-free http://127.0.0.1:<port> URL; got {proxy_url!r}"
        )
    return proxy_url


def chromium_provision_script(
    *,
    reach_bin: str = reach_bridge.DEFAULT_REACH_BINARY,
    browsers_path: str = DEFAULT_PLAYWRIGHT_BROWSERS_PATH,
    proxy_url: str = DEFAULT_PROVISION_HTTP_PROXY_URL,
) -> str:
    """Return a deterministic, fail-fast ``sh -eu`` script to provision Playwright Chromium inside a prep guest."""
    validated_bin = validate_guest_abs_path(reach_bin, "reach_bin")
    validated_browsers = reach_bridge._validate_playwright_browsers_path(browsers_path)
    for label, reserved_dir in (
        ("staging dir", DEFAULT_STAGE_DIR),
        ("state_dir", reach_bridge.DEFAULT_REACH_STATE_DIR),
        ("install_dir", DEFAULT_INSTALL_DIR),
        ("install_dir staging", f"{DEFAULT_INSTALL_DIR}.staging"),
    ):
        if _paths_overlap(validated_browsers, reserved_dir) or _paths_overlap(reserved_dir, validated_browsers):
            raise ValueError(f"playwright_browsers_path {validated_browsers!r} cannot overlap {label} {reserved_dir!r}")
    if _paths_overlap(validated_bin, validated_browsers):
        raise ValueError(f"playwright_browsers_path {validated_browsers!r} cannot contain reach_bin {validated_bin!r}")
    validated_proxy = _validate_http_loopback_proxy_url(proxy_url)
    proxy_port = validated_proxy.rsplit(":", 1)[1]
    apt_proxy_url = f"socks5h://127.0.0.1:{proxy_port}"

    bin_q = shlex.quote(validated_bin)
    browsers_q = shlex.quote(validated_browsers)
    proxy_q = shlex.quote(validated_proxy)
    apt_proxy_q = shlex.quote(apt_proxy_url)
    apt_proxy_opts = f"-o Acquire::http::Proxy={apt_proxy_q} -o Acquire::https::Proxy={apt_proxy_q}"
    fallback_pkgs = " ".join(_UBUNTU_2404_CHROMIUM_DEPS)
    lines = [
        "#!/bin/sh",
        "set -eu",
        "umask 022",
        f"browsers_path={browsers_q}",
        f'browsers_marker="$browsers_path/{_BROWSERS_OWNER_MARKER}"',
        f"if [ ! -e {bin_q} ]; then",
        f"  printf 'amplifier-reach: executable not found: %s\\n' {bin_q} >&2",
        "  exit 1",
        "fi",
        'if [ -L "$browsers_path" ]; then',
        "  printf 'amplifier-reach: browsers_path must not be a symlink: %s\\n' \"$browsers_path\" >&2",
        "  exit 1",
        'elif [ -e "$browsers_path" ]; then',
        '  if [ ! -d "$browsers_path" ] || [ -L "$browsers_marker" ] || [ ! -f "$browsers_marker" ]; then',
        "    printf 'amplifier-reach: refusing to modify pre-existing unowned browsers_path: %s\\n' \"$browsers_path\" >&2",
        "    exit 1",
        "  fi",
        "else",
        '  mkdir -p -- "$browsers_path"',
        "  printf 'sandbox-computer-playwright-browsers\\n' > \"$browsers_marker\"",
        "fi",
        'apt_proxy_conf="/etc/apt/apt.conf.d/99sandbox-provision-proxy"',
        "cleanup() {",
        '  rm -f "$apt_proxy_conf"',
        "}",
        "trap cleanup EXIT",
        f'printf \'Acquire::http::Proxy "%s";\\nAcquire::https::Proxy "%s";\\n\' {apt_proxy_q} {apt_proxy_q} > "$apt_proxy_conf"',
        "export DEBIAN_FRONTEND=noninteractive",
        f"export HTTP_PROXY={proxy_q}",
        f"export HTTPS_PROXY={proxy_q}",
        f"export http_proxy={proxy_q}",
        f"export https_proxy={proxy_q}",
        "export NO_PROXY='127.0.0.1,localhost'",
        "export no_proxy='127.0.0.1,localhost'",
        f"export PLAYWRIGHT_BROWSERS_PATH={browsers_q}",
        "export PLAYWRIGHT_SKIP_BROWSER_GC=1",
        f'reach_real="$(readlink -f {bin_q})"',
        'reach_root="$(dirname "$reach_real")"',
        'pw_node=""',
        'pw_cli=""',
        'for pw_dir in "$reach_root/_internal/playwright/driver" "$reach_root/playwright/driver"; do',
        '  if [ -x "$pw_dir/node" ] && [ -f "$pw_dir/package/cli.js" ]; then',
        '    pw_node="$pw_dir/node"',
        '    pw_cli="$pw_dir/package/cli.js"',
        "    break",
        "  fi",
        "done",
        f"apt-get {apt_proxy_opts} update",
        'if [ -n "$pw_node" ] && [ -n "$pw_cli" ]; then',
        f"  apt-get {apt_proxy_opts} install -y --no-install-recommends libatomic1",
        '  "$pw_node" "$pw_cli" install-deps chromium',
        '  "$pw_node" "$pw_cli" install chromium',
        "else",
        f"  apt-get {apt_proxy_opts} install -y --no-install-recommends {fallback_pkgs}",
        f"  {bin_q} setup browser",
        "fi",
        "chromium_found=0",
        'for entry in "$browsers_path"/*chromium* "$browsers_path"/*/*chromium*; do',
        '  if [ -e "$entry" ]; then',
        "    chromium_found=1",
        "    break",
        "  fi",
        "done",
        'if [ ! -d "$browsers_path" ] || [ "$chromium_found" -ne 1 ]; then',
        "  printf 'amplifier-reach: no provisioned Chromium entries found in %s\\n' \"$browsers_path\" >&2",
        "  exit 1",
        "fi",
        'if [ -L "$browsers_path" ] || [ -L "$browsers_marker" ] || [ ! -f "$browsers_marker" ]; then',
        "  printf 'amplifier-reach: browsers_path ownership marker missing or invalid: %s\\n' \"$browsers_path\" >&2",
        "  exit 1",
        "fi",
        'chmod -R -- a+rX "$browsers_path"',
        "apt-get clean",
        "rm -rf /var/lib/apt/lists/*",
        "systemctl restart amplifier-reach.service",
    ]
    return "\n".join(lines) + "\n"


def reach_guest_files(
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
    playwright_browsers_path: str | None = None,
) -> dict[str, str]:
    """Return validated guest file paths and contents for the 4 Reach helper and systemd unit files."""
    validated_policy = _validate_policy(policy)
    _, validated_port = reach_guest.validate_target(reach_guest.DEFAULT_TARGET_HOST, port)
    validated_port_name = reach_guest.validate_port_name(port_name)
    validated_lib = validate_guest_abs_path(lib_dir, "lib_dir")
    validated_state = validate_guest_abs_path(state_dir, "state_dir")
    if _paths_overlap(validated_state, DEFAULT_STAGE_DIR) or _paths_overlap(DEFAULT_STAGE_DIR, validated_state):
        raise ValueError(f"state_dir {validated_state!r} cannot overlap staging dir {DEFAULT_STAGE_DIR!r}")
    validated_proxy = _validate_proxy_url(proxy_url)
    validated_browsers = (
        reach_bridge._validate_playwright_browsers_path(playwright_browsers_path)
        if playwright_browsers_path is not None
        else None
    )
    if validated_browsers is not None and (
        _paths_overlap(validated_browsers, DEFAULT_STAGE_DIR)
        or _paths_overlap(DEFAULT_STAGE_DIR, validated_browsers)
        or _paths_overlap(validated_browsers, validated_state)
        or _paths_overlap(validated_state, validated_browsers)
    ):
        raise ValueError(f"playwright_browsers_path {validated_browsers!r} cannot overlap state_dir or staging dir")
    if reach_archive is not None:
        if not isinstance(reach_archive, ReachArchiveSpec):
            raise ValueError(
                f"Expected reach_archive to be ReachArchiveSpec or None; got {type(reach_archive).__name__}"
            )
        staging_dir = f"{reach_archive.install_dir}.staging"
        if (
            _paths_overlap(validated_lib, reach_archive.install_dir)
            or _paths_overlap(reach_archive.install_dir, validated_lib)
            or _paths_overlap(validated_lib, staging_dir)
            or _paths_overlap(staging_dir, validated_lib)
        ):
            raise ValueError(
                f"lib_dir {validated_lib!r} cannot overlap install_dir {reach_archive.install_dir!r} or its staging path"
            )
        if validated_browsers is not None and (
            _paths_overlap(validated_browsers, reach_archive.install_dir)
            or _paths_overlap(reach_archive.install_dir, validated_browsers)
            or _paths_overlap(validated_browsers, staging_dir)
            or _paths_overlap(staging_dir, validated_browsers)
        ):
            raise ValueError(
                f"playwright_browsers_path {validated_browsers!r} cannot overlap install_dir "
                f"{reach_archive.install_dir!r} or its staging path"
            )
    raw_exec = (
        executable
        if executable is not None
        else (reach_archive.resolved_executable if reach_archive is not None else reach_bridge.DEFAULT_REACH_BINARY)
    )
    validated_exec = validate_guest_abs_path(raw_exec, "executable")

    return reach_bridge.guest_reach_units(
        policy=validated_policy,
        port=validated_port,
        port_name=validated_port_name,
        lib_dir=validated_lib,
        executable=validated_exec,
        state_dir=validated_state,
        user=user,
        bridge_user=bridge_user,
        proxy_url=validated_proxy,
        playwright_browsers_path=validated_browsers,
    )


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
    playwright_browsers_path: str | None = None,
) -> list[dict[str, str]]:
    """Return cloud-init ``write_files`` entries for the 4 guest Reach helper/unit files."""
    validated_lib = validate_guest_abs_path(lib_dir, "lib_dir")
    units = reach_guest_files(
        policy=policy,
        port=port,
        port_name=port_name,
        lib_dir=validated_lib,
        executable=executable,
        state_dir=state_dir,
        user=user,
        bridge_user=bridge_user,
        proxy_url=proxy_url,
        reach_archive=reach_archive,
        playwright_browsers_path=playwright_browsers_path,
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


def reach_provision_script(
    *,
    reach_archive: ReachArchiveSpec | None = None,
    start_services: bool | None = None,
    seed_relpath: str | None = None,
) -> str:
    """Return a single fail-fast POSIX ``sh -eu`` script for Reach archive install and systemd activation."""
    if reach_archive is not None and not isinstance(reach_archive, ReachArchiveSpec):
        raise ValueError(f"Expected reach_archive to be ReachArchiveSpec or None; got {type(reach_archive).__name__}")
    if start_services is not None and type(start_services) is not bool:
        raise ValueError(f"start_services must be a bool or None; got {start_services!r}")
    if seed_relpath is not None and reach_archive is None:
        raise ValueError("seed_relpath cannot be provided without reach_archive")
    should_start = (reach_archive is not None) if start_services is None else start_services

    services_arg = " ".join(REACH_SERVICES)
    parts: list[str] = []
    if reach_archive is not None:
        parts.append(reach_archive_install_script(reach_archive, seed_relpath=seed_relpath).rstrip())
    parts.append("systemctl daemon-reload")
    parts.append(f"systemctl enable {services_arg}")
    if should_start:
        parts.append(f"systemctl start {services_arg}")
    return "\n".join(parts) + "\n"


def reach_runcmd(
    *,
    reach_archive: ReachArchiveSpec | None = None,
    start_services: bool | None = None,
    seed_relpath: str | None = None,
) -> list[list[str]]:
    """Return a single fail-fast cloud-init ``runcmd`` entry for Reach installation and systemd activation."""
    script = reach_provision_script(
        reach_archive=reach_archive,
        start_services=start_services,
        seed_relpath=seed_relpath,
    )
    return [["sh", "-eu", "-c", script]]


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
    playwright_browsers_path: str | None = None,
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
            playwright_browsers_path=playwright_browsers_path,
        )
    )
    runcmd_yaml = _render_runcmd_yaml(reach_runcmd(reach_archive=reach_archive, start_services=start_services))
    return f"#cloud-config\nwrite_files:\n{files_yaml}\nruncmd:\n{runcmd_yaml}\n"


def _stage_verified_archive(spec: ReachArchiveSpec, archive_source: Path | bytes) -> tuple[str, bytes]:
    if isinstance(archive_source, bytes):
        _verify_archive_bytes(
            archive_source,
            spec.sha256,
            expected_bytes=spec.expected_bytes,
            executable_relpath=spec.executable_relpath,
        )
        return seed_archive_key(spec), archive_source
    if isinstance(archive_source, Path):
        _, raw = _verify_and_read_reach_archive(
            archive_source,
            spec.sha256,
            expected_bytes=spec.expected_bytes,
            executable_relpath=spec.executable_relpath,
        )
        return seed_archive_key(spec), raw
    raise ValueError(f"archive_source must be a Path or bytes; got {type(archive_source).__name__}")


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
    archive_source: Path | bytes | None = None,
    start_services: bool | None = None,
    playwright_browsers_path: str | None = None,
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
            playwright_browsers_path=playwright_browsers_path,
        )
    )
    if reach_archive is not None and archive_source is None:
        raise ValueError(
            "archive_source is required when reach_archive is provided so the verified archive is staged into the seed."
        )
    if reach_archive is None and archive_source is not None:
        raise ValueError("archive_source cannot be provided without reach_archive.")

    archive_seed_key: str | None = None
    staged_archive_bytes: bytes | None = None
    if reach_archive is not None and archive_source is not None:
        archive_seed_key, staged_archive_bytes = _stage_verified_archive(reach_archive, archive_source)

    reach_script = reach_provision_script(
        reach_archive=reach_archive,
        start_services=start_services,
        seed_relpath=archive_seed_key,
    )

    base = ubuntu_command.seed_files(recipe, packages)
    base_user_data = base["user-data"].decode("utf-8")
    bootcmd_marker = "\nbootcmd:\n"
    runcmd_marker = "\nruncmd:\n"
    if bootcmd_marker not in base_user_data or runcmd_marker not in base_user_data:
        raise SandboxComputerError(
            "source-seed-failed",
            "Base Ubuntu command cloud-init user-data is missing the expected bootcmd/runcmd sections.",
            "Inspect ubuntu_command.USER_DATA before composing Reach guest units.",
        )
    before_bootcmd, rest = base_user_data.split(bootcmd_marker, 1)
    bootcmd_body, runcmd_body = rest.split(runcmd_marker, 1)
    runcmd_line = runcmd_body.strip()
    runcmd_prefix = "- [sh, -eu, -c, "
    if not (runcmd_line.startswith(runcmd_prefix) and runcmd_line.endswith("]")):
        raise SandboxComputerError(
            "source-seed-failed",
            "Base Ubuntu command cloud-init user-data has an unexpected runcmd structure.",
            "Inspect ubuntu_command.USER_DATA before composing Reach guest units.",
        )
    base_install_script = json.loads(runcmd_line[len(runcmd_prefix) : -1])
    qga_start = "systemctl start qemu-guest-agent.service"
    if not isinstance(base_install_script, str) or qga_start not in base_install_script:
        raise SandboxComputerError(
            "source-seed-failed",
            "Base Ubuntu command install script is missing qemu-guest-agent startup.",
            "Inspect ubuntu_command.INSTALL before composing Reach guest units.",
        )
    before_qga, after_qga = base_install_script.split(qga_start, 1)
    combined_install_script = f"{before_qga.rstrip()}\n{reach_script.rstrip()}\n{qga_start}{after_qga}"
    runcmd_yaml = _render_runcmd_yaml([["sh", "-eu", "-c", combined_install_script]])
    combined = f"{before_bootcmd}\n{files_yaml}{bootcmd_marker}{bootcmd_body}{runcmd_marker}{runcmd_yaml}\n"

    result: dict[str, bytes] = {
        "meta-data": base["meta-data"],
        "network-config": base["network-config"],
        "user-data": combined.encode("utf-8"),
    }
    if archive_seed_key is not None and staged_archive_bytes is not None:
        result[archive_seed_key] = staged_archive_bytes
    return result


def seed_recipe_digest(
    recipe: dict[str, Any],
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
    seed_tool: dict[str, Any] | None = None,
    playwright_browsers_path: str | None = None,
) -> str:
    """Compute a deterministic SHA-256 covering the base recipe and all Reach seed inputs."""
    if not isinstance(recipe, dict):
        raise ValueError(f"Expected recipe to be a dict; got {type(recipe).__name__}")
    validated_policy = _validate_policy(policy)
    entries = reach_write_files(
        policy=validated_policy,
        port=port,
        port_name=port_name,
        lib_dir=lib_dir,
        executable=executable,
        state_dir=state_dir,
        user=user,
        bridge_user=bridge_user,
        proxy_url=proxy_url,
        reach_archive=reach_archive,
        playwright_browsers_path=playwright_browsers_path,
    )
    archive_seed_key = seed_archive_key(reach_archive) if reach_archive is not None else None
    provision_script = reach_provision_script(
        reach_archive=reach_archive,
        start_services=start_services,
        seed_relpath=archive_seed_key,
    )
    archive_meta = (
        {
            "archive_path": reach_archive.archive_path,
            "sha256": reach_archive.sha256,
            "install_dir": reach_archive.install_dir,
            "executable_relpath": reach_archive.executable_relpath,
            "symlink_path": reach_archive.symlink_path,
            "expected_bytes": reach_archive.expected_bytes,
            "seed_relpath": archive_seed_key,
        }
        if reach_archive is not None
        else None
    )
    payload: dict[str, Any] = {
        "format": REACH_SEED_FORMAT,
        "base_format": ubuntu_command.SEED_FORMAT,
        "base_templates": [
            ubuntu_command.USER_DATA,
            ubuntu_command.INSTALL,
            ubuntu_command.META_DATA,
            ubuntu_command.NETWORK_CONFIG,
            ubuntu_command.BUILD_OPTIONS,
        ],
        "recipe": recipe,
        "seed_tool": seed_tool,
        "policy": validated_policy,
        "port": port,
        "port_name": port_name,
        "lib_dir": lib_dir,
        "executable": executable,
        "state_dir": state_dir,
        "user": user,
        "bridge_user": bridge_user,
        "proxy_url": proxy_url,
        "start_services": start_services,
        "stage_dir": DEFAULT_STAGE_DIR,
        "nocloud_seed_dir": NOCLOUD_SEED_DIR,
        "cidata_device": CIDATA_DEVICE,
        "reach_archive": archive_meta,
        "write_files": entries,
        "provision_script": provision_script,
    }
    if playwright_browsers_path is not None:
        payload["playwright_browsers_path"] = reach_bridge._validate_playwright_browsers_path(playwright_browsers_path)
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _resolve_xorriso(xorriso: Path | None, architecture: str | None) -> tuple[Path, dict[str, str]]:
    if xorriso is not None:
        try:
            resolved = qemu_tools._program(xorriso)
            version = qemu_tools._version(resolved, "xorriso")
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise SandboxComputerError(
                "missing-prerequisite",
                f"Specified xorriso executable could not be verified: {error}",
                "Supply a verified xorriso 1.5.6 or later executable.",
                details={"missing": ["xorriso"]},
            ) from error
        return resolved, {"path": str(resolved), "sha256": digest(resolved), "version": version}

    try:
        tools = qemu_tools.resolve(architecture, seed=True)
        assert tools.xorriso is not None
        return tools.xorriso, tools.seed_identity()
    except SandboxComputerError:
        pass

    installed = shutil.which("xorriso")
    if installed:
        try:
            resolved = qemu_tools._program(installed)
            version = qemu_tools._version(resolved, "xorriso")
            return resolved, {"path": str(resolved), "sha256": digest(resolved), "version": version}
        except (OSError, ValueError, subprocess.SubprocessError):
            pass

    supplied = os.environ.get(qemu_tools.PREFIX_ENV)
    if supplied:
        try:
            prefix = Path(supplied)
            if not prefix.is_absolute() or ".." in prefix.parts:
                raise ValueError("Included engine prefix must be an exact absolute path")
            prefix = prefix.resolve(strict=True)
            resolved = qemu_tools._program(prefix / "bin" / "xorriso", prefix)
            version = qemu_tools._version(resolved, "xorriso")
            return resolved, {"path": str(resolved), "sha256": digest(resolved), "version": version}
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise SandboxComputerError(
                "missing-prerequisite",
                f"Included xorriso executable could not be verified: {error}",
                "Supply compatible installed xorriso or a verified SANDBOX_COMPUTER_ENGINE_PREFIX.",
                details={"missing": ["xorriso"]},
            ) from error

    raise SandboxComputerError(
        "missing-prerequisite",
        "Reach seed ISO creation requires xorriso 1.5.6 or later.",
        "Install xorriso or set SANDBOX_COMPUTER_ENGINE_PREFIX to a verified engine prefix.",
        details={"missing": ["xorriso"]},
    )


def build_reach_seed_iso(
    recipe: dict[str, Any],
    packages: list[bytes],
    output: Path,
    *,
    xorriso: Path | None = None,
    architecture: str | None = None,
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
    archive_source: Path | bytes | None = None,
    start_services: bool | None = None,
    playwright_browsers_path: str | None = None,
    staging_dir: Path | None = None,
    timeout: float = 120.0,
) -> dict[str, Any]:
    """Build a deterministic read-only CIDATA NoCloud ISO with embedded Reach units and archive."""
    xorriso_path, seed_tool = _resolve_xorriso(xorriso, architecture)
    recipe_sha256 = seed_recipe_digest(
        recipe,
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
        start_services=start_services,
        seed_tool=seed_tool,
        playwright_browsers_path=playwright_browsers_path,
    )
    files = seed_files(
        recipe,
        packages,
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
        archive_source=archive_source,
        start_services=start_services,
        playwright_browsers_path=playwright_browsers_path,
    )
    target = Path(output)
    iso_sha256 = ubuntu_command.build_seed_iso(
        xorriso_path,
        files,
        target,
        staging_dir=staging_dir,
        timeout=timeout,
    )
    return {
        "path": str(target),
        "iso_sha256": iso_sha256,
        "seed_recipe_sha256": recipe_sha256,
        "seed_tool": seed_tool,
        "policy": policy,
        "files": sorted(files),
    }


def boot_spec(
    base: BootSpec,
    *,
    policy: str = "none",
    reach_archive: ReachArchiveSpec | None = None,
    answer_iso: Path | None = None,
    memory_mb: int | None = None,
    reach_channel: bool = True,
) -> BootSpec:
    """Return a copy of ``base`` configured for opt-in Reach clean-room or internet-only booting."""
    if not isinstance(base, BootSpec):
        raise ValueError(f"Expected a BootSpec instance; got {type(base).__name__}")
    validated_policy = _validate_policy(policy)
    if reach_archive is not None and not isinstance(reach_archive, ReachArchiveSpec):
        raise ValueError(f"Expected reach_archive to be ReachArchiveSpec or None; got {type(reach_archive).__name__}")
    if type(reach_channel) is not bool:
        raise ValueError(f"reach_channel must be a bool; got {reach_channel!r}")
    if memory_mb is not None and (type(memory_mb) is not int or not (_MIN_MEMORY_MB <= memory_mb <= _MAX_MEMORY_MB)):
        raise ValueError(
            f"memory_mb must be an integer between {_MIN_MEMORY_MB} and {_MAX_MEMORY_MB}; got {memory_mb!r}"
        )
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
    updates: dict[str, Any] = {
        "network_proxy": validated_policy == "internet-only",
        "reach_channel": reach_channel,
        "deviations": deviations,
    }
    if memory_mb is not None:
        updates["memory_mb"] = memory_mb
    if answer_iso is not None:
        updates["answer_iso"] = Path(answer_iso)
    return base.model_copy(update=updates)
