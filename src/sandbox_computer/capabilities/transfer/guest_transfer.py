"""One-shot guest-only Linux file helper; standard library, no host authority.

Scope is the directory object opened as /workspace. Held descriptors remain
anchored when names change. Guest kernel/root can still forge observations.
"""

import base64
import ctypes
import errno
import hashlib
import json
import os
from pathlib import PurePosixPath
import platform
import stat
import sys

MAX_BYTES = 4 * 1024 * 1024
ALLOWED_MODES = (0o600, 0o644)
RESOLVE = 0x01 | 0x02 | 0x04 | 0x08  # NO_XDEV, NO_MAGICLINKS, NO_SYMLINKS, BENEATH


class OpenHow(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64)]


class TransferError(Exception):
    def __init__(self, code: str, message: str):
        self.code, self.message = code, message


def opened(root: int, relative: str, flags: int) -> int:
    if platform.system() != "Linux" or platform.machine() not in ("aarch64", "arm64", "x86_64"):
        raise TransferError("atomic-staging-unavailable", "This guest architecture has no qualified openat2 helper.")
    library = ctypes.CDLL(None, use_errno=True)
    library.syscall.restype = ctypes.c_long
    how = OpenHow(flags=flags, mode=0, resolve=RESOLVE)
    fd = library.syscall(
        ctypes.c_long(437),
        ctypes.c_int(root),
        ctypes.c_char_p(os.fsencode(relative)),
        ctypes.byref(how),
        ctypes.sizeof(how),
    )
    if fd < 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number))
    return fd


def publish(fd: int, parent: int, name: str) -> None:
    library = ctypes.CDLL(None, use_errno=True)
    library.linkat.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
    library.linkat.restype = ctypes.c_int
    if library.linkat(fd, b"", parent, os.fsencode(name), 0x1000):  # AT_EMPTY_PATH: held anonymous file only
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number))


def path_parts(path: str) -> tuple[str, str]:
    value = PurePosixPath(path)
    if (
        not value.is_absolute()
        or len(value.parts) < 3
        or value.parts[1] != "workspace"
        or ".." in value.parts
        or "\x00" in path
        or len(os.fsencode(path)) > 1024
    ):
        raise TransferError("unsafe-guest-path", "Use an explicit file beneath /workspace without traversal.")
    return "/".join(value.parts[2:-1]) or ".", value.parts[-1]


def open_parent(root: int, parent_path: str, *, create_parents: bool = False) -> int:
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    if not create_parents or parent_path == ".":
        return opened(root, parent_path, dir_flags)
    current = root
    try:
        for segment in parent_path.split("/"):
            created = False
            try:
                nxt = opened(current, segment, dir_flags)
            except OSError as error:
                if error.errno != errno.ENOENT:
                    raise
                try:
                    os.mkdir(segment, 0o755, dir_fd=current)
                    created = True
                except FileExistsError:
                    pass
                nxt = opened(current, segment, dir_flags)
                if created:
                    try:
                        os.fchmod(nxt, 0o755)
                    except BaseException:
                        os.close(nxt)
                        raise
            if current != root:
                os.close(current)
            current = nxt
        return current
    except BaseException:
        if current != root:
            os.close(current)
        raise


def transfer(header: dict, content: bytes) -> dict:
    parent_path, name = path_parts(header["path"])
    direction = header["direction"]
    if direction not in ("upload", "export"):
        raise TransferError("invalid-transfer", "Direction must be upload or export.")
    create_parents = header.get("create_parents", False)
    if type(create_parents) is not bool:
        raise TransferError("invalid-transfer", "create_parents must be a boolean.")
    if direction == "export" and create_parents:
        raise TransferError("invalid-transfer", "Export cannot create parent directories.")
    mode = header.get("mode", 0o600)
    if type(mode) is not int or mode not in ALLOWED_MODES:
        raise TransferError("invalid-transfer", "Transfer mode must be 0o600 or 0o644.")
    if len(content) > MAX_BYTES:
        raise TransferError("input-too-large", "Atomic staging is bounded to4MiB.")
    if direction == "upload" and (
        header.get("bytes") != len(content) or header.get("sha256") != hashlib.sha256(content).hexdigest()
    ):
        raise TransferError("transfer-incomplete", "Upload input did not match the caller's bound/checksum.")
    if direction == "export" and content:
        raise TransferError("invalid-transfer", "Export does not accept a payload.")
    root = os.open("/workspace", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    parent = None
    fd = None
    committed = False
    try:
        parent = open_parent(root, parent_path, create_parents=create_parents)
        root_info, parent_info = os.fstat(root), os.fstat(parent)
        scope = {
            "root_device": root_info.st_dev,
            "root_inode": root_info.st_ino,
            "parent_device": parent_info.st_dev,
            "parent_inode": parent_info.st_ino,
            "resolution": "openat2 beneath/no-links/no-mount-crossing; held directory descriptors",
        }
        if direction == "upload":
            anonymous = getattr(os, "O_TMPFILE", None)
            if anonymous is None:
                raise TransferError("atomic-staging-unavailable", "Guest Python lacks anonymous-file support.")
            fd = os.open(".", anonymous | os.O_RDWR | os.O_CLOEXEC, mode, dir_fd=parent)
            remaining = memoryview(content)
            while remaining:
                count = os.write(fd, remaining)
                if not count:
                    raise TransferError("transfer-incomplete", "Guest file write made no progress.")
                remaining = remaining[count:]
            os.fchmod(fd, mode)
            os.fsync(fd)
            publish(fd, parent, name)
            committed = True
            os.fsync(parent)
            return {
                "direction": direction,
                "bytes": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
                "scope": scope,
            }
        fd = opened(parent, name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise TransferError("unsafe-guest-file", "Only a regular file may be exported.")
        if info.st_size > MAX_BYTES:
            raise TransferError("artifact-too-large", "Export exceeds4MiB.")
        chunks = []
        count = 0
        while True:
            block = os.read(fd, min(32768, MAX_BYTES + 1 - count))
            if not block:
                break
            chunks.append(block)
            count += len(block)
            if count > MAX_BYTES:
                raise TransferError("artifact-too-large", "Export grew beyond4MiB.")
        data = b"".join(chunks)
        return {
            "direction": direction,
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "data": base64.b64encode(data).decode(),
            "scope": {**scope, "file_device": info.st_dev, "file_inode": info.st_ino},
        }
    except OSError as error:
        if committed:
            raise TransferError(
                "uncertain-transfer-effect",
                "The new guest file was linked but its final durability acknowledgement failed.",
            ) from error
        codes = {
            errno.EXDEV: "unsafe-guest-path",
            errno.ELOOP: "unsafe-guest-path",
            errno.ENOTDIR: "unsafe-guest-path",
            errno.ENAMETOOLONG: "unsafe-guest-path",
            errno.EAGAIN: "unsafe-guest-path",
            errno.ENOSYS: "atomic-staging-unavailable",
            errno.EOPNOTSUPP: "atomic-staging-unavailable",
            errno.EPERM: "atomic-staging-unavailable",
            errno.EEXIST: "guest-target-exists",
            errno.ENOENT: "guest-path-missing",
            errno.EACCES: "guest-file-access-denied",
        }
        raise TransferError(codes.get(error.errno, "guest-transfer-failed"), str(error)) from error
    finally:
        if fd is not None:
            os.close(fd)
        if parent is not None:
            os.close(parent)
        os.close(root)


def main() -> None:
    try:
        line = sys.stdin.buffer.readline(8193)
        if len(line) > 8192 or not line.endswith(b"\n"):
            raise TransferError("invalid-transfer", "Missing bounded transfer header.")
        header = json.loads(line)
        if not isinstance(header, dict) or not isinstance(header.get("path"), str):
            raise TransferError("invalid-transfer", "Invalid transfer header.")
        content = sys.stdin.buffer.read(MAX_BYTES + 1)
        print(json.dumps(transfer(header, content)))
    except TransferError as error:
        print(json.dumps({"code": error.code, "message": error.message}), file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(json.dumps({"code": "atomic-staging-unavailable", "message": str(error)}), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
