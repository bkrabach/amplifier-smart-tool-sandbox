"""Host response guards and real-kernel descriptor scope; guest live tests are separate."""

import base64
import errno
import hashlib
import json
import os
import stat
import sys
from typing import Any

import pytest

from sandbox_computer import lib
from sandbox_computer.capabilities.transfer import guest_transfer
from sandbox_computer.capabilities.transfer.transfer import MAX_BYTES, _guest_result, guest_transfer_bytes
from sandbox_computer.runtime.models import ExecutionResult
from sandbox_computer.schemas import SandboxComputerError


def answer(value, exit_code=0, stderr=""):
    return ExecutionResult(instance_id="fixture", exit_code=exit_code, stdout=json.dumps(value), stderr=stderr)


def payload():
    return {
        "direction": "export",
        "bytes": 3,
        "sha256": hashlib.sha256(b"abc").hexdigest(),
        "data": base64.b64encode(b"abc").decode(),
        "scope": {
            "root_device": 1,
            "root_inode": 2,
            "parent_device": 1,
            "parent_inode": 12,
            "file_device": 1,
            "file_inode": 15,
            "resolution": "test-only descriptor observation",
        },
    }


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("direction", "upload"),
        ("bytes", True),
        ("bytes", MAX_BYTES + 1),
        ("bytes", 2),
        ("sha256", "0" * 64),
        ("scope", []),
        ("data", "%%%"),
        ("data", 5),
    ],
)
def test_untrusted_guest_transfer_reply_never_becomes_success(field, value):
    data = payload()
    data[field] = value
    with pytest.raises(SandboxComputerError) as failed:
        _guest_result(answer(data), "export", b"")
    assert failed.value.code == "malformed-transfer-response"


def test_encoded_output_is_bounded_before_decoding():
    data = payload()
    data["data"] = "A" * (((MAX_BYTES + 2) // 3) * 4 + 4)
    with pytest.raises(SandboxComputerError) as failed:
        _guest_result(answer(data), "export", b"")
    assert failed.value.code == "malformed-transfer-response"


def test_guest_provenance_cannot_smuggle_unbounded_or_nested_metadata():
    data = payload()
    data["scope"]["resolution"] = {"untrusted": "x" * 65536}
    with pytest.raises(SandboxComputerError) as failed:
        _guest_result(answer(data), "export", b"")
    assert failed.value.code == "malformed-transfer-response"


def test_export_bytes_and_upload_ack_are_independently_checked():
    _, data = _guest_result(answer(payload()), "export", b"")
    assert data == b"abc"
    upload = payload()
    upload["direction"] = "upload"
    del upload["data"]
    del upload["scope"]["file_device"]
    del upload["scope"]["file_inode"]
    with pytest.raises(SandboxComputerError) as failed:
        _guest_result(answer(upload), "upload", b"def")
    assert failed.value.code == "malformed-transfer-response"


def test_guest_error_cannot_create_a_new_host_error_category():
    with pytest.raises(SandboxComputerError) as failed:
        _guest_result(answer({}, 1, json.dumps({"code": "grant-host-access"})), "upload", b"")
    assert failed.value.code == "guest-transfer-failed"


@pytest.mark.skipif(sys.platform != "linux", reason="openat2 is a Linux guest/host kernel interface")
def test_held_directory_does_not_follow_a_concurrent_replacement(tmp_path):
    root = tmp_path / "scope"
    root.mkdir()
    selected = root / "selected"
    selected.mkdir()
    (selected / "file").write_text("inside")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "file").write_text("outside-canary")
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    parent = None
    fd = None
    try:
        try:
            parent = guest_transfer.opened(root_fd, "selected", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError as error:
            if error.errno == errno.ENOSYS:
                pytest.skip("Host kernel has no openat2; live guest qualification remains separate")
            raise
        selected.rename(root / "park")
        selected.symlink_to(outside, target_is_directory=True)
        fd = guest_transfer.opened(parent, "file", os.O_RDONLY | os.O_NOFOLLOW)
        assert os.read(fd, 32) == b"inside"
        for path in ("selected/file", "../outside/file"):
            with pytest.raises(OSError, match=r"Too many levels|Invalid cross-device|Not a directory") as failed:
                guest_transfer.opened(root_fd, path, os.O_RDONLY | os.O_NOFOLLOW)
            assert failed.value.errno in (errno.ELOOP, errno.EXDEV, errno.ENOTDIR)
        assert (outside / "file").read_text() == "outside-canary"
    finally:
        if fd is not None:
            os.close(fd)
        if parent is not None:
            os.close(parent)
        os.close(root_fd)


@pytest.mark.parametrize("bad_mode", [0o777, 0o666, 0o755, 0, -1, True, "0644", None])
def test_invalid_transfer_mode_is_rejected_in_guest_and_host(bad_mode: Any):
    content = b"hello"
    header = {
        "direction": "upload",
        "path": "/workspace/file.txt",
        "bytes": len(content),
        "sha256": hashlib.sha256(content).hexdigest(),
        "mode": bad_mode,
    }
    with pytest.raises(guest_transfer.TransferError) as guest_failed:
        guest_transfer.transfer(header, content)
    assert guest_failed.value.code == "invalid-transfer"

    class DummyEngine:
        def execute(self, *args: Any, **kwargs: Any) -> ExecutionResult:
            raise AssertionError("Engine must not be invoked for invalid mode")

    with pytest.raises(SandboxComputerError) as host_failed:
        guest_transfer_bytes(DummyEngine(), "inst-1", "upload", "/workspace/file.txt", content=content, mode=bad_mode)
    assert host_failed.value.code == "invalid-transfer"

    with pytest.raises(SandboxComputerError) as lib_failed:
        lib.transfer("inst-1", "upload", "/workspace/file.txt", "owner", mode=bad_mode)
    assert lib_failed.value.code == "invalid-transfer"


@pytest.mark.parametrize("bad_flag", [1, 0, "true", None])
def test_non_bool_create_parents_and_export_create_parents_are_rejected(bad_flag: Any):
    content = b"hello"
    header = {
        "direction": "upload",
        "path": "/workspace/sub/file.txt",
        "bytes": len(content),
        "sha256": hashlib.sha256(content).hexdigest(),
        "create_parents": bad_flag,
    }
    with pytest.raises(guest_transfer.TransferError) as guest_failed:
        guest_transfer.transfer(header, content)
    assert guest_failed.value.code == "invalid-transfer"

    class DummyEngine:
        def execute(self, *args: Any, **kwargs: Any) -> ExecutionResult:
            raise AssertionError("Engine must not be invoked")

    with pytest.raises(SandboxComputerError) as host_failed:
        guest_transfer_bytes(
            DummyEngine(), "inst-1", "upload", "/workspace/sub/file.txt", content=content, create_parents=bad_flag
        )
    assert host_failed.value.code == "invalid-transfer"

    with pytest.raises(SandboxComputerError) as export_failed:
        guest_transfer_bytes(DummyEngine(), "inst-1", "export", "/workspace/sub/file.txt", create_parents=True)
    assert export_failed.value.code == "invalid-transfer"

    with pytest.raises(guest_transfer.TransferError) as guest_export_failed:
        guest_transfer.transfer({"direction": "export", "path": "/workspace/sub/file.txt", "create_parents": True}, b"")
    assert guest_export_failed.value.code == "invalid-transfer"


def test_guest_transfer_bytes_upload_and_export_with_create_parents_and_mode():
    calls: list[tuple[str, list[str], float, bytes | None]] = []

    class FakeEngine:
        def execute(
            self, identity: str, argv: list[str], timeout: float, input_data: bytes | None = None
        ) -> ExecutionResult:
            calls.append((identity, argv, timeout, input_data))
            assert input_data is not None
            raw_header, _, body = input_data.partition(b"\n")
            header = json.loads(raw_header)
            if header["direction"] == "upload":
                return answer(
                    {
                        "direction": "upload",
                        "bytes": len(body),
                        "sha256": hashlib.sha256(body).hexdigest(),
                        "scope": {
                            "root_device": 1,
                            "root_inode": 2,
                            "parent_device": 1,
                            "parent_inode": 9,
                            "resolution": "openat2 test",
                        },
                    }
                )
            return answer(payload())

    engine = FakeEngine()
    default_res = lib.guest_transfer_bytes(engine, "inst-1", "upload", "/workspace/a.txt", content=b"hi")
    assert default_res["bytes"] == 2
    assert default_res["sha256"] == hashlib.sha256(b"hi").hexdigest()
    assert default_res["guest_path"] == "/workspace/a.txt"
    _, argv0, timeout0, raw0 = calls[0]
    assert argv0[:3] == ["/usr/bin/python3", "-B", "-I"]
    assert argv0[3] == "-c"
    assert timeout0 == 60.0
    assert raw0 is not None
    header0 = json.loads(raw0.partition(b"\n")[0])
    assert "create_parents" not in header0
    assert "mode" not in header0

    staged = lib.guest_transfer_bytes(
        engine,
        "inst-1",
        "upload",
        "/workspace/stage-1/sub/index.html",
        content=b"<h1>ok</h1>",
        create_parents=True,
        mode=0o644,
        timeout=15.0,
    )
    assert staged["bytes"] == 11
    _, _, timeout1, raw1 = calls[1]
    assert timeout1 == 15.0
    assert raw1 is not None
    header1, _, body1 = raw1.partition(b"\n")
    parsed1 = json.loads(header1)
    assert parsed1["create_parents"] is True
    assert parsed1["mode"] == 0o644
    assert body1 == b"<h1>ok</h1>"

    exported = lib.guest_transfer_bytes(engine, "inst-1", "export", "/workspace/out.txt")
    assert exported["direction"] == "export"
    assert exported["data"] == b"abc"
    assert exported["bytes"] == 3
    assert exported["sha256"] == hashlib.sha256(b"abc").hexdigest()


def test_guest_transfer_bytes_wraps_uncertain_upload_failures():
    class TimeoutEngine:
        def execute(
            self, identity: str, argv: list[str], timeout: float, input_data: bytes | None = None
        ) -> ExecutionResult:
            raise SandboxComputerError("guest-command-timeout", "timed out", "inspect")

    with pytest.raises(SandboxComputerError) as failed:
        guest_transfer_bytes(TimeoutEngine(), "inst-9", "upload", "/workspace/x.txt", content=b"payload")
    assert failed.value.code == "uncertain-transfer-effect"
    assert failed.value.details["instance_id"] == "inst-9"
    assert failed.value.details["expected_bytes"] == 7
    assert failed.value.details["expected_sha256"] == hashlib.sha256(b"payload").hexdigest()
    assert failed.value.details["cause"] == "guest-command-timeout"


def test_guest_transfer_open_parent_creates_segments_and_refuses_symlinks(monkeypatch):
    created_dirs: list[tuple[int, str, int]] = []
    fchmod_calls: list[tuple[int, int]] = []
    closed_fds: list[int] = []
    existing: dict[tuple[int, str], int] = {}
    next_fd = 100

    def fake_opened(dir_fd: int, rel: str, flags: int) -> int:
        if rel == "symlink-seg":
            raise OSError(errno.ELOOP, "Too many levels of symbolic links")
        key = (dir_fd, rel)
        if key not in existing:
            raise OSError(errno.ENOENT, "No such file or directory")
        return existing[key]

    def fake_mkdir(name: str, mode: int = 0o777, *, dir_fd: int | None = None) -> None:
        nonlocal next_fd
        assert dir_fd is not None
        created_dirs.append((dir_fd, name, mode))
        existing[(dir_fd, name)] = next_fd
        next_fd += 1

    monkeypatch.setattr(guest_transfer.os, "O_DIRECTORY", getattr(os, "O_DIRECTORY", 0x10000), raising=False)
    monkeypatch.setattr(guest_transfer.os, "O_NOFOLLOW", getattr(os, "O_NOFOLLOW", 0x20000), raising=False)
    monkeypatch.setattr(guest_transfer.os, "O_CLOEXEC", getattr(os, "O_CLOEXEC", 0x80000), raising=False)
    monkeypatch.setattr(guest_transfer, "opened", fake_opened)
    monkeypatch.setattr(guest_transfer.os, "mkdir", fake_mkdir)
    monkeypatch.setattr(guest_transfer.os, "fchmod", lambda fd, mode: fchmod_calls.append((fd, mode)), raising=False)
    monkeypatch.setattr(guest_transfer.os, "close", lambda fd: closed_fds.append(fd))

    parent_fd = guest_transfer.open_parent(10, "stage-1/nested/dir", create_parents=True)
    assert parent_fd == 102
    assert created_dirs == [(10, "stage-1", 0o755), (100, "nested", 0o755), (101, "dir", 0o755)]
    assert fchmod_calls == [(100, 0o755), (101, 0o755), (102, 0o755)]
    assert closed_fds == [100, 101]

    # Existing segments are opened without mkdir or fchmod; intermediate symlink aborts and closes held fds.
    created_dirs.clear()
    fchmod_calls.clear()
    closed_fds.clear()
    with pytest.raises(OSError, match=r"Too many levels") as failed:
        guest_transfer.open_parent(10, "stage-1/symlink-seg/leaf", create_parents=True)
    assert failed.value.errno == errno.ELOOP
    assert created_dirs == []
    assert fchmod_calls == []
    assert closed_fds == [100]


@pytest.mark.parametrize("mode", [0o600, 0o644])
def test_guest_transfer_upload_applies_fchmod_for_allowed_modes(monkeypatch, mode):
    written = bytearray()
    fchmod_calls: list[tuple[int, int]] = []
    published: list[tuple[int, int, str]] = []
    open_modes: list[int] = []

    def fake_open(path: Any, flags: int, file_mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        if path == "/workspace":
            return 10
        assert path == "."
        assert dir_fd == 20
        open_modes.append(file_mode)
        return 30

    monkeypatch.setattr(guest_transfer.os, "O_DIRECTORY", getattr(os, "O_DIRECTORY", 0x10000), raising=False)
    monkeypatch.setattr(guest_transfer.os, "O_NOFOLLOW", getattr(os, "O_NOFOLLOW", 0x20000), raising=False)
    monkeypatch.setattr(guest_transfer.os, "O_CLOEXEC", getattr(os, "O_CLOEXEC", 0x80000), raising=False)
    monkeypatch.setattr(guest_transfer.os, "O_TMPFILE", 0x410000, raising=False)
    monkeypatch.setattr(guest_transfer.os, "open", fake_open)
    monkeypatch.setattr(guest_transfer, "open_parent", lambda root, parent_path, *, create_parents: 20)
    monkeypatch.setattr(guest_transfer.os, "fstat", lambda fd: os.stat_result((0o040755, fd, 1, 1, 0, 0, 0, 0, 0, 0)))
    monkeypatch.setattr(guest_transfer.os, "write", lambda fd, data: (written.extend(data), len(data))[1])
    monkeypatch.setattr(guest_transfer.os, "fchmod", lambda fd, m: fchmod_calls.append((fd, m)), raising=False)
    monkeypatch.setattr(guest_transfer.os, "fsync", lambda fd: None)
    monkeypatch.setattr(guest_transfer.os, "close", lambda fd: None)
    monkeypatch.setattr(guest_transfer, "publish", lambda fd, parent, name: published.append((fd, parent, name)))

    content = b"hello world"
    result = guest_transfer.transfer(
        {
            "direction": "upload",
            "path": "/workspace/stage/index.html",
            "bytes": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
            "create_parents": True,
            "mode": mode,
        },
        content,
    )
    assert result["bytes"] == len(content)
    assert bytes(written) == content
    assert open_modes == [mode]
    assert fchmod_calls == [(30, mode)]
    assert published == [(30, 20, "index.html")]


@pytest.mark.skipif(sys.platform != "linux", reason="openat2 is a Linux guest/host kernel interface")
def test_open_parent_creates_nested_dirs_and_rejects_intermediate_symlink_on_linux(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "escape").symlink_to(outside, target_is_directory=True)
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    parent_fd = None
    try:
        try:
            parent_fd = guest_transfer.open_parent(root_fd, "stage-1/sub/deep", create_parents=True)
        except OSError as error:
            if error.errno == errno.ENOSYS:
                pytest.skip("Host kernel has no openat2; live guest qualification remains separate")
            raise
        assert (root / "stage-1/sub/deep").is_dir()
        assert stat.S_IMODE((root / "stage-1/sub/deep").stat().st_mode) == 0o755
        with pytest.raises(OSError, match=r"Too many levels|Invalid cross-device|Not a directory") as failed:
            guest_transfer.open_parent(root_fd, "escape/sub", create_parents=True)
        assert failed.value.errno in (errno.ELOOP, errno.EXDEV, errno.ENOTDIR)
        assert not (outside / "sub").exists()
    finally:
        if parent_fd is not None:
            os.close(parent_fd)
        os.close(root_fd)
