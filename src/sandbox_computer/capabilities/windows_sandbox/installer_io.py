"""Explicit flat installer inputs and post-disposal data exports; never host execution."""

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path, PureWindowsPath
import re
import stat

from sandbox_computer.capabilities.transfer.transfer import MAX_BYTES, stage_export
from sandbox_computer.schemas import SandboxComputerError

MAX_INPUT_FILES = 32
MAX_INPUT_BYTES = 8 * 1024**3
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}\Z")
_DEVICES = {"CON", "PRN", "AUX", "NUL", *(f"{p}{n}" for p in ("COM", "LPT") for n in range(1, 10))}


def name(value: str | None) -> str:
    if (
        not isinstance(value, str)
        or not _NAME.fullmatch(value)
        or value.endswith(".")
        or value.split(".", 1)[0].upper() in _DEVICES
    ):
        raise SandboxComputerError(
            "unsafe-installer-name",
            "Installer I/O requires a plain file name.",
            "Use one ordinary filename, without paths or Windows device names.",
        )
    return value


def _info(path: Path, directory: bool = False):
    value = path.lstat()
    if (
        value.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
        if hasattr(value, "st_file_attributes")
        else stat.S_ISLNK(value.st_mode)
    ):
        raise ValueError("Linked entry")
    if not (stat.S_ISDIR(value.st_mode) if directory else stat.S_ISREG(value.st_mode) and value.st_nlink == 1):
        raise ValueError("Not an unlinked regular entry")
    return value


def identity(path: Path) -> list[int]:
    value = _info(path, directory=True)
    return [value.st_dev, value.st_ino]


def _open_read(path: Path) -> int:
    if os.name != "nt":
        return os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))

    import ctypes
    from ctypes import wintypes
    import msvcrt

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    create.restype = wintypes.HANDLE
    close = kernel.CloseHandle
    close.argtypes = [wintypes.HANDLE]
    close.restype = wintypes.BOOL
    # Read only, sharing with readers only, existing entry, open reparse point.
    # A timestamp can coalesce: deny concurrent writes/replacement while reading.
    handle = create(str(path), 0x80000000, 0x00000001, None, 3, 0x00200000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY | os.O_NOINHERIT)
    except BaseException:
        close(handle)
        raise


@contextmanager
def _file(path: Path, limit: int):
    before = _info(path)
    if before.st_size > limit:
        raise ValueError("Input exceeds bound")
    fd = _open_read(path)
    try:
        opened = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            opened.st_dev,
            opened.st_ino,
            opened.st_size,
            opened.st_mtime_ns,
        ):
            raise ValueError("Input changed before open")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            yield stream
        after = os.fstat(fd)
        named = _info(path)
        # Windows path and handle stats can give ctime different meanings.
        # Compare change witnesses only within the same stat family.
        if (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ) or (named.st_dev, named.st_ino, named.st_size, named.st_mtime_ns, named.st_ctime_ns) != (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ):
            raise ValueError("Input changed during read")
    finally:
        os.close(fd)


def _input(source: Path, destination: Path | None = None, limit: int = MAX_INPUT_BYTES) -> dict:
    checksum = hashlib.sha256()
    count = 0
    with _file(source, limit) as stream:
        output = destination.open("xb") if destination else None
        try:
            while chunk := stream.read(1024 * 1024):
                count += len(chunk)
                if count > limit:
                    raise ValueError("Growing input exceeds bound")
                checksum.update(chunk)
                if output:
                    output.write(chunk)
        finally:
            if output:
                output.close()
    return {"name": name(source.name), "bytes": count, "sha256": checksum.hexdigest()}


def inputs(files: list[Path]) -> list[Path]:
    if len(files) > MAX_INPUT_FILES:
        raise SandboxComputerError(
            "too-many-inputs",
            "At most 32 explicit installer files may be supplied.",
            "Use the prepared package files; recursive host-folder sharing is unavailable.",
        )
    result = [Path(path).absolute() for path in files]
    names = [name(path.name).casefold() for path in result]
    if len(set(names)) != len(names):
        raise SandboxComputerError(
            "duplicate-input", "Input file names must be unique on Windows.", "Choose distinct prepared files."
        )
    return result


def prepare(root: Path, session: str, files: list[Path], allow_output: bool) -> dict:
    # Only tool-created directories are mapped, never the supplied parent folders.
    if any(c in str(root) for c in ("%", "\n", "\r", "\x00")):
        raise SandboxComputerError(
            "unsafe-state-root",
            "Mapped paths cannot contain environment substitutions or line breaks.",
            "Use a plain private native registry path.",
        )
    value: dict = {}
    try:
        if files:
            folder = root / (session + ".inputs")
            folder.mkdir(mode=0o700)
            value["input_identity"] = identity(folder)
            value["inputs"] = []
            remaining = MAX_INPUT_BYTES
            for source in files:
                destination = folder / source.name
                row = _input(source, destination, remaining)
                if _input(destination, limit=remaining) != row:
                    raise ValueError("Copied input differs")
                value["inputs"].append(row)
                remaining -= row["bytes"]
        if allow_output:
            folder = root / (session + ".outputs")
            folder.mkdir(mode=0o700)
            value["output_identity"] = identity(folder)
        return value
    except (OSError, ValueError) as error:
        raise SandboxComputerError(
            "installer-staging-failed",
            "The explicit installer files could not be staged safely.",
            "Inspect the reserved operation and its partial staging; no guest was started and no retry replays preparation.",
        ) from error


def verify_sources(value: dict, files: list[Path]) -> None:
    try:
        if value.get("inputs", []) != [_input(source) for source in files]:
            raise ValueError("Input changed")
    except (OSError, ValueError) as error:
        raise SandboxComputerError(
            "operation-conflict",
            "The input files differ from this operation's retained copies.",
            "Keep the original operation; use a new identity only for a separately authorized trial.",
        ) from error


def export(root: Path, session: str, value: dict, filename: str | None) -> dict:
    # Called only after the engine confirms absence. No guest may race host reads.
    filename = name(filename)
    directory = root / (session + ".outputs")
    try:
        if not isinstance(value, dict):
            raise ValueError("Invalid I/O record")
        expected = value.get("output_identity")
        if expected is None or identity(directory) != expected:
            raise ValueError("Output directory changed")
        with _file(directory / filename, MAX_BYTES) as stream:
            data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES or identity(directory) != expected:
            raise ValueError("Output changed or exceeded bound")
    except (OSError, ValueError) as error:
        raise SandboxComputerError(
            "unsafe-output",
            "The result is not an unchanged ordinary file of at most 4 MiB in this operation's output directory.",
            "Keep the original output for inspection; links, directories and replaced output roots are not exported.",
        ) from error
    staging = root / "staging"
    staging.mkdir(mode=0o700, exist_ok=True)
    identity(staging)
    return stage_export(
        staging,
        data,
        {
            "instance_id": session,
            "guest_path": str(PureWindowsPath("C:/sandbox/output") / filename),
            "guest_scope_observation": {"output_identity": expected, "guest_absent": True},
        },
    )
