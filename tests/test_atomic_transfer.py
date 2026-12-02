"""Host response guards and real-kernel descriptor scope; guest live tests are separate."""

import base64
import errno
import hashlib
import json
import os
import sys

import pytest

from sandbox_computer.capabilities.transfer import guest_transfer
from sandbox_computer.capabilities.transfer.transfer import MAX_BYTES, _guest_result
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
