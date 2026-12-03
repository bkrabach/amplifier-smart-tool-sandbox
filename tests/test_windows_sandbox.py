"""Native-provider contracts; fake clients are not live Windows qualification."""

import os
import subprocess
import sys
import time
from types import SimpleNamespace
import uuid
from xml.etree import ElementTree as ET

import pytest

from sandbox_computer import lib
from sandbox_computer.capabilities.windows_sandbox import windows_sandbox as native
from sandbox_computer.schemas import SandboxComputerError


def test_generated_config_disables_every_host_integration():
    result = lib.windows_sandbox()
    root = ET.fromstring(result["configuration"])
    expected = {
        "vGPU": "Disable",
        "Networking": "Disable",
        "AudioInput": "Disable",
        "VideoInput": "Disable",
        "ProtectedClient": "Enable",
        "PrinterRedirection": "Disable",
        "ClipboardRedirection": "Disable",
        "MemoryInMB": "4096",
    }
    assert {child.tag: child.text for child in root} == expected
    assert root.find("MappedFolders") is None
    assert root.find("LogonCommand") is None
    assert result["evidence"] == "requested-policy-only"


@pytest.mark.parametrize("memory", [True, 0, 2047, 65537, "4096"])
def test_configuration_rejects_unbounded_or_coerced_memory(memory):
    with pytest.raises(SandboxComputerError) as invalid:
        native.configuration(memory)
    assert invalid.value.code == "invalid-memory"


@pytest.fixture
def managed_native(tmp_path, monkeypatch):
    sessions = set()
    calls = []

    class Client:
        def sessions(self):
            return set(sessions)

        def command(self, args, timeout=45):
            calls.append(args)
            if args[0] == "start":
                sessions.add(args[args.index("--id") + 1])
            elif args[0] == "stop":
                sessions.remove(args[args.index("--id") + 1])
            return {}

    monkeypatch.setattr(native, "_root", lambda value: tmp_path)
    monkeypatch.setattr(native, "WindowsSandboxProvider", Client)
    return tmp_path, sessions, calls


def test_native_start_retry_is_idempotent_and_does_not_restart_closed_session(managed_native):
    root, sessions, calls = managed_native
    first = lib.windows_sandbox("start", "alice", "one", state_root=root)
    assert first["state"] == "present"
    assert first["readiness"] == "client-session-present; desktop-not-observed"
    sessions.clear()
    retried = lib.windows_sandbox("start", "alice", "one", state_root=root)
    assert retried["id"] == first["id"]
    assert retried["state"] == "absent"
    assert len(calls) == 1
    with pytest.raises(SandboxComputerError) as conflict:
        lib.windows_sandbox("start", "bob", "one", state_root=root)
    assert conflict.value.code == "ownership-conflict"


def test_existing_unrelated_native_session_is_untouched(managed_native):
    root, sessions, calls = managed_native
    unrelated = str(uuid.uuid4())
    sessions.add(unrelated)
    with pytest.raises(SandboxComputerError) as busy:
        lib.windows_sandbox("start", "alice", "mine", state_root=root)
    assert busy.value.code == "provider-busy"
    assert sessions == {unrelated}
    assert calls == []
    assert not list(root.glob("*.json"))


def test_only_owned_native_session_can_be_destroyed(managed_native):
    root, sessions, _calls = managed_native
    value = lib.windows_sandbox("start", "alice", "one", state_root=root)
    with pytest.raises(SandboxComputerError) as conflict:
        lib.windows_sandbox("destroy", "bob", session_id=value["id"], state_root=root)
    assert conflict.value.code == "ownership-conflict"
    assert sessions == {value["id"]}
    assert lib.windows_sandbox("destroy", "alice", session_id=value["id"], state_root=root)["state"] == "destroyed"
    assert not sessions


def test_lost_native_start_acknowledgement_never_replays(managed_native, monkeypatch):
    root, sessions, calls = managed_native

    class Lost:
        def sessions(self):
            return set(sessions)

        def command(self, args, timeout=45):
            sessions.add(args[args.index("--id") + 1])
            calls.append(args)
            raise SandboxComputerError("uncertain-native-effect", "Lost acknowledgement", "Inspect")

    monkeypatch.setattr(native, "WindowsSandboxProvider", Lost)
    with pytest.raises(SandboxComputerError):
        lib.windows_sandbox("start", "alice", "one", state_root=root)
    recovered = lib.windows_sandbox("start", "alice", "one", state_root=root)
    assert recovered["state"] == "present"
    assert recovered["replayed"] is False
    assert len(calls) == 1


def test_native_mutation_lock_blocks_two_callers(managed_native):
    root, *_ = managed_native
    with native._lock(root), pytest.raises(SandboxComputerError) as busy:
        lib.windows_sandbox("start", "alice", "one", state_root=root)
    assert busy.value.code == "operation-busy"


@pytest.mark.parametrize("action", ["suspend", "resume", "capture", "share"])
def test_native_session_never_claims_unsupported_continuity_or_host_sharing(action):
    with pytest.raises(SandboxComputerError) as unsupported:
        lib.windows_sandbox(action, "alice", operation_id="one")
    assert unsupported.value.code == "unsupported-operation"


def test_malformed_native_list_is_rejected(monkeypatch):
    provider = native.WindowsSandboxProvider()
    monkeypatch.setattr(provider, "command", lambda args: {"unexpected": []})
    with pytest.raises(SandboxComputerError) as invalid:
        provider.sessions()
    assert invalid.value.code == "native-response-unsupported"


@pytest.mark.parametrize("action", ["start", "stop", "connect", "list"])
def test_empty_success_ack_is_limited_to_effect_commands(monkeypatch, action):
    provider = native.WindowsSandboxProvider()
    provider.binary = "wsb.exe"
    provider.edition = "Professional"
    monkeypatch.setattr(native.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=0, stdout="", stderr=""))
    if action == "list":
        with pytest.raises(SandboxComputerError) as error:
            provider.command([action])
        assert error.value.code == "native-response-unsupported"
    else:
        assert provider.command([action])["response"] == "empty-success"


def test_native_private_acl_checks_owner_independently_of_owner_rights():
    user = "S-1-12-1-1-2-3-4"
    acl = {"user": user, "owner": user, "allow": [user, "S-1-3-4", "S-1-5-18", "S-1-5-32-544"]}
    assert native._private_acl(acl)
    assert not native._private_acl({**acl, "owner": "S-1-5-21-foreign"})
    for sid in ("S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-21-foreign"):
        assert not native._private_acl({**acl, "allow": [*acl["allow"], sid]})
    for malformed in ({}, {**acl, "allow": user}, {**acl, "allow": []}, {**acl, "allow": [None]}):
        assert not native._private_acl(malformed)


def test_native_acknowledgement_does_not_wait_for_gui_descendant_stdio(tmp_path):
    marker = tmp_path / "stdio-held"
    marker.touch()
    child = (
        "from pathlib import Path;import sys,time;end=time.monotonic()+8;"
        "\nwhile Path(sys.argv[1]).exists() and time.monotonic()<end:time.sleep(.05)"
    )
    command = (
        "import subprocess,sys;"
        f"subprocess.Popen([sys.executable,'-c',{child!r},{str(marker)!r}],stdin=subprocess.DEVNULL);"
        "print('{\"WindowsSandboxEnvironments\": []}',flush=True)"
    )
    provider = native.WindowsSandboxProvider()
    provider.binary = sys.executable
    provider.edition = "Professional"
    began = time.monotonic()
    try:
        assert provider.command(["-c", command], timeout=3) == {"WindowsSandboxEnvironments": []}
        assert time.monotonic() - began < 4
    finally:
        marker.unlink()


def test_native_timeout_remains_bounded_and_preserves_uncertain_effect():
    provider = native.WindowsSandboxProvider()
    provider.binary = sys.executable
    provider.edition = "Professional"
    began = time.monotonic()
    with pytest.raises(SandboxComputerError) as error:
        provider.command(["-c", "import time;time.sleep(8)"], timeout=0.2)
    assert error.value.code == "uncertain-native-effect"
    assert time.monotonic() - began < 4


@pytest.mark.skipif(os.name != "nt", reason="Needs actual Windows PowerShell and filesystem ACLs")
def test_native_acl_uses_builtin_module_with_ambient_module_path_and_still_rejects_public_access(tmp_path, monkeypatch):
    modules = tmp_path / "ambient-modules"
    security = modules / "Microsoft.PowerShell.Security"
    security.mkdir(parents=True)
    marker = tmp_path / "ambient-module-was-executed"
    quoted_marker = str(marker).replace("'", "''")
    (security / "Microsoft.PowerShell.Security.psm1").write_text(
        f"[IO.File]::WriteAllText('{quoted_marker}', 'executed');throw 'Unexpected ambient module'", encoding="utf-8"
    )
    (security / "Microsoft.PowerShell.Security.psd1").write_text(
        "@{RootModule='Microsoft.PowerShell.Security.psm1';ModuleVersion='99.0.0';"
        "GUID='475722ce-c86a-4b9d-a234-80edc8d8bf48';CmdletsToExport=@('Get-Acl')}",
        encoding="utf-8",
    )
    monkeypatch.setenv("PSModulePath", str(modules))
    root = tmp_path / "native"
    assert native._root(root) == root
    assert not marker.exists()
    grant = subprocess.run(
        ["icacls.exe", str(root), "/grant", "*S-1-1-0:(R)"], capture_output=True, text=True, check=False
    )
    assert grant.returncode == 0, grant.stderr
    with pytest.raises(SandboxComputerError) as rejected:
        native._root(root)
    assert rejected.value.code == "unsafe-state-root"
    assert not marker.exists()


@pytest.mark.parametrize("edition", ["Core", "ServerStandard", "unknown"])
def test_ineligible_or_unverified_windows_edition_is_rejected_before_launch(monkeypatch, edition):
    monkeypatch.setattr(native.platform, "system", lambda: "Windows")
    monkeypatch.setattr(native.platform, "win32_edition", lambda: edition)
    monkeypatch.setattr(native.shutil, "which", lambda binary: "wsb.exe")
    provider = native.WindowsSandboxProvider()
    assert not provider.facts().host_compatible
    with pytest.raises(SandboxComputerError) as rejected:
        provider.command(["start"])
    assert rejected.value.code == "unsupported-or-unverified-edition"
