"""Protocol/trust guards precede dispatch; no transport failure implies replay."""

import hashlib
import io
import json
import shlex
import sys

from pydantic import ValidationError
import pytest

from sandbox_computer import lib
from sandbox_computer.capabilities.remote import remote
from sandbox_computer.schemas import SandboxComputerError


@pytest.fixture
def profile(tmp_path):
    key = tmp_path / "key"
    trust = tmp_path / "known_hosts"
    key.write_text("synthetic-only")
    trust.write_text("synthetic-only")
    key.chmod(0o600)
    trust.chmod(0o600)
    return remote.RemoteProfile(
        label="fixture",
        hostname="example.invalid",
        user="tester",
        known_hosts=trust,
        identity_file=key,
        executable="/private/path with spaces/tool",
        state_root="/private/state",
        expected_host_id="local-" + "a" * 32,
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("hostname", "-oProxyCommand=bad"),
        ("hostname", "host;echo bad"),
        ("user", "user@other"),
        ("port", True),
        ("expected_host_id", "invented"),
        ("executable", "relative"),
        ("state_root", "/private\nother"),
    ],
)
def test_profile_rejects_unsafe_or_coerced_fields(profile, field, value):
    with pytest.raises(ValidationError):
        remote.RemoteProfile.model_validate({**profile.model_dump(), field: value})


@pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX SSH transport")
def test_ssh_config_is_closed_and_remote_command_quotes_literal_owner(profile):
    owner = "literal ' ; $(never-run)"
    command = remote.command(profile, owner)
    assert command[1:4] == ["-F", "/dev/null", "-T"]
    for option in [
        "StrictHostKeyChecking=yes",
        "ForwardAgent=no",
        "ClearAllForwardings=yes",
        "ProxyCommand=none",
        "ControlPath=none",
        "BatchMode=yes",
        "PermitLocalCommand=no",
    ]:
        assert option in command
    assert shlex.split(command[-1]) == [
        profile.executable,
        "remote-serve",
        "--owner",
        owner,
        "--state-root",
        profile.state_root,
    ]
    profile.known_hosts.chmod(0o666)
    with pytest.raises(SandboxComputerError) as failure:
        remote.command(profile, "me")
    assert failure.value.code == "remote-trust-invalid"


@pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX SSH trust")
@pytest.mark.parametrize("name", ["trust-${HOME}", "trust-%h", "key~name", "key{var}"])
def test_existing_literal_files_cannot_trigger_ssh_path_expansion(profile, name):
    path = profile.known_hosts.parent / name
    path.write_text("synthetic-only")
    path.chmod(0o600)
    with pytest.raises(SandboxComputerError) as failure:
        remote.command(profile.model_copy(update={"known_hosts": path}), "me")
    assert failure.value.code == "remote-trust-invalid"


@pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX SSH transport")
def test_client_preserves_hard_host_scope_and_named_errors(profile, monkeypatch):
    seen = []

    def exchange(argv, content, timeout):
        request = json.loads(content)
        seen.append(request)
        return json.dumps(
            {
                "protocol": remote.PROTOCOL,
                "version": lib.version(),
                "host_id": profile.expected_host_id,
                "response": {
                    "error": {
                        "code": "stale-generation",
                        "message": "fixture stale",
                        "remedy": "Inspect.",
                        "details": {},
                    }
                },
            }
        ).encode()

    monkeypatch.setattr(remote, "_exchange", exchange)
    payload = {"operation": "select", "request": {"guest_os": "linux", "host_ids": ["different-required-host"]}}
    with pytest.raises(SandboxComputerError) as failure:
        lib.remote_call(profile, payload, "me")
    assert failure.value.code == "stale-generation"
    assert seen[0]["request"]["request"]["host_ids"] == ["different-required-host"]
    with pytest.raises(SandboxComputerError):
        lib.remote_call(profile, {"operation": "shell", "command": "bad"}, "me")
    assert len(seen) == 1


@pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX private registry")
def test_server_identity_version_and_frame_guards_before_state_or_dispatch(tmp_path, monkeypatch):
    root = tmp_path / "state"
    monkeypatch.setattr(lib, "adapter_call", lambda *args: pytest.fail("guarded input dispatched"))
    envelope = {
        "protocol": remote.PROTOCOL,
        "version": "wrong",
        "expected_host_id": "local-" + "a" * 32,
        "request": {"operation": "inventory"},
    }
    output = io.BytesIO()
    remote.serve("me", root, io.BytesIO(json.dumps(envelope).encode() + b"\n"), output)
    assert json.loads(output.getvalue())["response"]["error"]["code"] == "remote-version-mismatch"
    assert not root.exists()
    actual = lib.inventory(root).host_id
    before = hashlib.sha256((root / "registry.sqlite3").read_bytes()).hexdigest()
    envelope["version"] = lib.version()
    output = io.BytesIO()
    remote.serve("me", root, io.BytesIO(json.dumps(envelope).encode() + b"\n"), output)
    reply = json.loads(output.getvalue())
    assert reply["response"]["error"]["code"] == "remote-host-mismatch"
    assert reply["host_id"] == actual
    assert hashlib.sha256((root / "registry.sqlite3").read_bytes()).hexdigest() == before
    for content in [b"{\n", b"x" * (remote.INPUT_LIMIT + 1), b"{}"]:
        output = io.BytesIO()
        remote.serve("me", root, io.BytesIO(content), output)
        assert json.loads(output.getvalue())["response"]["error"]["code"] == "remote-input-invalid"


@pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX child transport")
def test_real_transport_timeout_and_oversize_are_uncertain():
    with pytest.raises(SandboxComputerError) as failure:
        remote._exchange([sys.executable, "-c", "import time;time.sleep(10)"], b"", 0.05)
    assert failure.value.code == "remote-response-uncertain"
    with pytest.raises(SandboxComputerError) as failure:
        remote._exchange([sys.executable, "-c", f"print('x'*{remote.OUTPUT_LIMIT + 1})"], b"", 10)
    assert failure.value.code == "remote-response-uncertain"


@pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX private registry")
def test_matching_server_delegates_bound_owner_and_unmodified_request(tmp_path, monkeypatch):
    root = tmp_path / "state"
    host_id = lib.inventory(root).host_id
    calls = []
    monkeypatch.setattr(lib, "adapter_call", lambda *args: calls.append(args) or {"result": {"ok": True}})
    payload = {"operation": "policy", "profile": "automation"}
    envelope = {"protocol": remote.PROTOCOL, "version": lib.version(), "expected_host_id": host_id, "request": payload}
    output = io.BytesIO()
    remote.serve("bound-owner", root, io.BytesIO(json.dumps(envelope).encode() + b"\n"), output)
    assert json.loads(output.getvalue())["response"] == {"result": {"ok": True}}
    assert calls == [(payload, "bound-owner", root)]
