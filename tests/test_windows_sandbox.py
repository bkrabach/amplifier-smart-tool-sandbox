"""Native-engine contracts; fake clients are not live Windows qualification."""

import hashlib
import json
import os
from pathlib import Path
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


def test_public_state_location_does_not_open_or_create_state(tmp_path, monkeypatch):
    from sandbox_computer.runtime import store

    location = tmp_path / "absent" / "state"
    monkeypatch.setattr(store, "default_state_root", lambda: location)
    monkeypatch.setattr(store, "Store", lambda *a, **kw: pytest.fail("passive location opened state"))
    assert lib.state_location() == location.absolute()
    assert not location.parent.exists()


def test_generated_config_disables_every_host_integration():
    result = lib.windows_sandbox()
    assert (
        result["configuration"]
        == """<Configuration>
  <vGPU>Disable</vGPU>
  <Networking>Disable</Networking>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <ProtectedClient>Enable</ProtectedClient>
  <PrinterRedirection>Disable</PrinterRedirection>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <MemoryInMB>4096</MemoryInMB>
</Configuration>
"""
    )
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


def test_enabling_networking_changes_only_the_requested_network_configuration():
    offline = lib.windows_sandbox()["configuration"]
    enabled = lib.windows_sandbox(networking="enable")
    assert enabled["configuration"] == offline.replace(
        "<Networking>Disable</Networking>", "<Networking>Enable</Networking>"
    )
    assert enabled["evidence"] == "requested-policy-only"


@pytest.mark.parametrize("networking", [True, False, None, 1, "", "Enable", "internet-only"])
@pytest.mark.parametrize("action", ["config", "start", "discover"])
def test_invalid_networking_is_not_coerced_and_has_no_effect(monkeypatch, networking, action):
    monkeypatch.setattr(native, "_root", lambda *args: pytest.fail("invalid choice opened state"))
    monkeypatch.setattr(native, "WindowsSandboxEngine", lambda: pytest.fail("invalid choice accessed native client"))
    with pytest.raises(SandboxComputerError) as invalid:
        lib.windows_sandbox(action, "alice", "one", networking=networking)
    assert invalid.value.code == "invalid-networking"
    with pytest.raises(SandboxComputerError) as direct:
        native.configuration(networking=networking)
    assert direct.value.code == "invalid-networking"


@pytest.mark.parametrize("action", ["discover", "inspect", "connect", "destroy", "export"])
def test_networking_cannot_be_enabled_by_an_existing_session_action(monkeypatch, action):
    monkeypatch.setattr(native, "_root", lambda *args: pytest.fail("network change opened state"))
    monkeypatch.setattr(native, "WindowsSandboxEngine", lambda: pytest.fail("network change accessed native client"))
    with pytest.raises(SandboxComputerError) as invalid:
        lib.windows_sandbox(action, "alice", "one", networking="enable")
    assert invalid.value.code == "invalid-networking"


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
    monkeypatch.setattr(native, "WindowsSandboxEngine", Client)
    return tmp_path, sessions, calls


@pytest.mark.parametrize(("with_input", "allow_output"), [(False, False), (True, False), (False, True), (True, True)])
def test_default_networking_preserves_original_operation_fingerprints(managed_native, with_input, allow_output):
    root, _sessions, _calls = managed_native
    files = []
    if with_input:
        source = root / "setup.exe"
        source.write_bytes(b"offline installer")
        files.append(source)
    expected: list[object] = ["legacy", "alice", 4096]
    if files or allow_output:
        expected += [[str(p) for p in files], allow_output]
    first = lib.windows_sandbox(
        "start", "alice", "legacy", state_root=root, input_files=files, allow_output=allow_output
    )
    assert first["fingerprint"] == hashlib.sha256(json.dumps(expected).encode()).hexdigest()
    assert ET.fromstring(first["configuration"]).findtext("Networking") == "Disable"


@pytest.mark.parametrize("networking", ["disable", "enable"])
@pytest.mark.parametrize("with_io", [False, True])
def test_networking_is_bound_to_the_operation_and_existing_actions_keep_it(managed_native, networking, with_io):
    root, sessions, calls = managed_native
    files = []
    if with_io:
        source = root / "setup.exe"
        source.write_bytes(b"offline installer")
        files.append(source)

    def start(choice: str):
        return lib.windows_sandbox(
            "start",
            "alice",
            "network-test",
            state_root=root,
            input_files=files,
            allow_output=with_io,
            networking=choice,
        )

    first = start(networking)
    config = ET.fromstring(first["configuration"])
    assert config.findtext("Networking") == ("Enable" if networking == "enable" else "Disable")
    assert calls[0][calls[0].index("--config") + 1] == first["configuration"]
    assert len(config.findall("MappedFolders/MappedFolder")) == (2 if with_io else 0)
    for key in ("ClipboardRedirection", "vGPU", "AudioInput", "VideoInput", "PrinterRedirection"):
        assert config.findtext(key) == "Disable"
    assert config.findtext("ProtectedClient") == "Enable"
    record = root / (first["id"] + ".json")
    original = record.read_bytes()
    assert start(networking)["replayed"] is False
    assert len(calls) == 1
    with pytest.raises(SandboxComputerError) as changed:
        start("enable" if networking == "disable" else "disable")
    assert changed.value.code == "operation-conflict"
    assert record.read_bytes() == original
    assert len(calls) == 1
    observed = lib.windows_sandbox("inspect", "alice", operation_id="network-test", state_root=root)
    assert observed["configuration"] == first["configuration"]
    lib.windows_sandbox("connect", "alice", session_id=first["id"], state_root=root)
    assert record.read_bytes() == original
    destroyed = lib.windows_sandbox("destroy", "alice", session_id=first["id"], state_root=root)
    assert destroyed["configuration"] == first["configuration"]
    assert destroyed["state"] == "destroyed"
    assert not sessions
    retried = start(networking)
    assert retried["state"] == "absent"
    assert retried["replayed"] is False
    assert [call[0] for call in calls] == ["start", "connect", "stop"]
    new = lib.windows_sandbox("start", "alice", "next-offline", state_root=root)
    assert ET.fromstring(new["configuration"]).findtext("Networking") == "Disable"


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

    monkeypatch.setattr(native, "WindowsSandboxEngine", Lost)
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


@pytest.mark.parametrize("still_present", [True, False])
@pytest.mark.parametrize("networking", ["disable", "enable"])
def test_inspect_lost_start_by_operation_reads_without_replay(managed_native, monkeypatch, still_present, networking):
    root, sessions, calls = managed_native

    class Lost:
        def sessions(self):
            return set(sessions)

        def command(self, args, timeout=45):
            sessions.add(args[args.index("--id") + 1])
            calls.append(args)
            raise SandboxComputerError("uncertain-native-effect", "Lost acknowledgement", "Inspect")

    monkeypatch.setattr(native, "WindowsSandboxEngine", Lost)
    with pytest.raises(SandboxComputerError):
        lib.windows_sandbox("start", "alice", "lost", state_root=root, networking=networking)
    record = next(root.glob("*.json"))
    original = record.read_bytes()
    assert json.loads(original)["state"] == "starting"
    if not still_present:
        sessions.clear()
    observed = lib.windows_sandbox("inspect", "alice", operation_id="lost", state_root=root)
    assert observed["state"] == ("present" if still_present else "absent")
    assert observed["id"] == record.stem
    assert observed["operation_id"] == "lost"
    assert ET.fromstring(observed["configuration"]).findtext("Networking") == (
        "Enable" if networking == "enable" else "Disable"
    )
    assert record.read_bytes() == original
    assert len(calls) == 1


def test_inspect_missing_operation_creates_no_record_or_session(managed_native):
    root, sessions, calls = managed_native
    with pytest.raises(SandboxComputerError) as missing:
        lib.windows_sandbox("inspect", "alice", operation_id="missing", state_root=root)
    assert missing.value.code == "native-state-unreadable"
    assert not list(root.iterdir())
    assert not sessions
    assert not calls


def test_inspect_operation_requires_owner_and_matching_explicit_identity(managed_native):
    root, sessions, calls = managed_native
    first = lib.windows_sandbox("start", "alice", "one", state_root=root)
    record = root / (first["id"] + ".json")
    original = record.read_bytes()
    with pytest.raises(SandboxComputerError) as foreign:
        lib.windows_sandbox("inspect", "bob", operation_id="one", state_root=root)
    assert foreign.value.code == "ownership-conflict"
    with pytest.raises(SandboxComputerError) as mismatch:
        lib.windows_sandbox("inspect", "alice", operation_id="two", session_id=first["id"], state_root=root)
    assert mismatch.value.code == "operation-conflict"
    assert lib.windows_sandbox("inspect", "alice", "one", first["id"], state_root=root)["id"] == first["id"]
    assert sessions == {first["id"]}
    assert len(calls) == 1
    assert record.read_bytes() == original


@pytest.mark.parametrize("action", ["connect", "destroy"])
def test_effectful_operations_still_require_returned_session_identity(managed_native, action):
    root, sessions, calls = managed_native
    first = lib.windows_sandbox("start", "alice", "one", state_root=root)
    with pytest.raises(SandboxComputerError) as invalid:
        lib.windows_sandbox(action, "alice", operation_id="one", state_root=root)
    assert invalid.value.code == "invalid-identity"
    assert sessions == {first["id"]}
    assert len(calls) == 1


def test_explicit_installer_files_are_copied_and_only_operation_directories_are_mapped(managed_native):
    root, _sessions, calls = managed_native
    source = root / "prepared.zip"
    source.write_bytes(b"prepared offline application")
    unrelated = root / "private-user-file"
    unrelated.write_bytes(b"not shared")
    result = lib.windows_sandbox(
        "start", "alice", "installer", state_root=root, input_files=[source], allow_output=True
    )
    config = ET.fromstring(result["configuration"])
    folders = config.findall("MappedFolders/MappedFolder")
    assert len(folders) == 2
    assert [(row.findtext("SandboxFolder"), row.findtext("ReadOnly")) for row in folders] == [
        (r"C:\sandbox\input", "true"),
        (r"C:\sandbox\output", "false"),
    ]
    copied_name = folders[0].findtext("HostFolder")
    output_name = folders[1].findtext("HostFolder")
    assert isinstance(copied_name, str)
    assert isinstance(output_name, str)
    copied = Path(copied_name)
    output = Path(output_name)
    assert copied != source.parent
    assert list(copied.iterdir()) == [copied / source.name]
    assert (copied / source.name).read_bytes() == source.read_bytes()
    assert list(output.iterdir()) == []
    assert config.find("LogonCommand") is None
    for key in ("Networking", "ClipboardRedirection", "vGPU", "AudioInput", "VideoInput", "PrinterRedirection"):
        assert config.findtext(key) == "Disable"
    assert config.findtext("ProtectedClient") == "Enable"
    assert result["installer_io"]["inputs"] == [
        {"name": source.name, "bytes": source.stat().st_size, "sha256": hashlib.sha256(source.read_bytes()).hexdigest()}
    ]
    source.write_bytes(b"changed source")
    with pytest.raises(SandboxComputerError) as changed:
        lib.windows_sandbox("start", "alice", "installer", state_root=root, input_files=[source], allow_output=True)
    assert changed.value.code == "operation-conflict"
    assert len(calls) == 1
    assert (copied / source.name).read_bytes() == b"prepared offline application"


def test_partial_staging_never_starts_or_replays(managed_native, monkeypatch):
    from sandbox_computer.capabilities.windows_sandbox import installer_io

    root, sessions, calls = managed_native
    first, second = root / "first.zip", root / "second.zip"
    first.write_bytes(b"1234")
    second.write_bytes(b"5678")
    monkeypatch.setattr(installer_io, "MAX_INPUT_BYTES", 6)
    with pytest.raises(SandboxComputerError) as failed:
        lib.windows_sandbox("start", "alice", "bounded", state_root=root, input_files=[first, second])
    assert failed.value.code == "installer-staging-failed"
    assert not sessions
    assert not calls
    assert next(root.glob("*.inputs")).joinpath("first.zip").read_bytes() == b"1234"
    retried = lib.windows_sandbox("start", "alice", "bounded", state_root=root, input_files=[first, second])
    assert retried["replayed"] is False
    assert retried["state"] == "absent"
    assert not calls


def test_output_is_staged_as_untrusted_data_only_after_confirmed_owned_disposal(managed_native):
    root, sessions, _calls = managed_native
    result = lib.windows_sandbox("start", "alice", "output", state_root=root, allow_output=True)
    folder = root / (result["id"] + ".outputs")
    content = b'{"passed":true}'
    (folder / "result.json").write_bytes(content)
    for active in (True, False):
        if not active:
            sessions.clear()
        with pytest.raises(SandboxComputerError) as busy:
            lib.windows_sandbox("export", "alice", session_id=result["id"], state_root=root, output_name="result.json")
        assert busy.value.code == "guest-not-disposed"
    lib.windows_sandbox("destroy", "alice", session_id=result["id"], state_root=root)
    with pytest.raises(SandboxComputerError) as foreign:
        lib.windows_sandbox("export", "bob", session_id=result["id"], state_root=root, output_name="result.json")
    assert foreign.value.code == "ownership-conflict"
    exported = lib.windows_sandbox(
        "export", "alice", session_id=result["id"], state_root=root, output_name="result.json"
    )
    assert Path(exported["artifact"]).read_bytes() == content
    assert exported["sha256"] == hashlib.sha256(content).hexdigest()
    assert exported["bytes"] == len(content)
    assert exported["authority"].startswith("untrusted staged data only")
    assert exported["guest_scope_observation"]["guest_absent"] is True
    assert json.loads(Path(exported["artifact"]).with_name("provenance.json").read_text()) == exported
    sessions.add(str(uuid.uuid4()))
    with pytest.raises(SandboxComputerError) as unrelated:
        lib.windows_sandbox("export", "alice", session_id=result["id"], state_root=root, output_name="result.json")
    assert unrelated.value.code == "guest-not-disposed"


@pytest.mark.parametrize(
    "filename",
    [
        None,
        "../outside",
        r"..\outside",
        "nested/result.json",
        "C:result",
        "CON",
        "nul.txt",
        "LPT1.json",
        "result.",
        "result:stream",
        "",
    ],
)
def test_native_export_name_cannot_escape_or_name_a_device(filename):
    from sandbox_computer.capabilities.windows_sandbox import installer_io

    with pytest.raises(SandboxComputerError) as refused:
        installer_io.name(filename)
    assert refused.value.code == "unsafe-installer-name"


@pytest.mark.parametrize("kind", ["directory", "hardlink", "large", "replaced-root"])
def test_native_export_rejects_unsafe_output_without_creating_export(managed_native, monkeypatch, kind):
    from sandbox_computer.capabilities.windows_sandbox import installer_io

    root, _sessions, _calls = managed_native
    result = lib.windows_sandbox("start", "alice", "unsafe", state_root=root, allow_output=True)
    folder = root / (result["id"] + ".outputs")
    if kind == "directory":
        (folder / "result.json").mkdir()
    elif kind == "hardlink":
        outside = root / "outside"
        outside.write_bytes(b"protected")
        os.link(outside, folder / "result.json")
    else:
        (folder / "result.json").write_bytes(b"1234")
        if kind == "large":
            monkeypatch.setattr(installer_io, "MAX_BYTES", 3)
        else:
            folder.rename(folder.with_suffix(".parked"))
            folder.mkdir()
            (folder / "result.json").write_bytes(b"replacement")
    lib.windows_sandbox("destroy", "alice", session_id=result["id"], state_root=root)
    with pytest.raises(SandboxComputerError) as refused:
        lib.windows_sandbox("export", "alice", session_id=result["id"], state_root=root, output_name="result.json")
    assert refused.value.code == "unsafe-output"
    assert not (root / "staging").exists()


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="Symlink creation needs a separate Windows privilege; actual reparse refusal has its own case",
)
def test_native_export_rejects_symlink(managed_native):
    root, _sessions, _calls = managed_native
    result = lib.windows_sandbox("start", "alice", "linked", state_root=root, allow_output=True)
    outside = root / "outside"
    outside.write_text("protected")
    (root / (result["id"] + ".outputs") / "result.json").symlink_to(outside)
    lib.windows_sandbox("destroy", "alice", session_id=result["id"], state_root=root)
    with pytest.raises(SandboxComputerError) as refused:
        lib.windows_sandbox("export", "alice", session_id=result["id"], state_root=root, output_name="result.json")
    assert refused.value.code == "unsafe-output"
    assert outside.read_text() == "protected"


def test_reparse_attribute_is_refused_even_when_mode_reports_regular(monkeypatch):
    import stat

    from sandbox_computer.capabilities.windows_sandbox import installer_io

    monkeypatch.setattr(
        Path,
        "lstat",
        lambda *a: SimpleNamespace(
            st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT, st_mode=stat.S_IFREG, st_nlink=1
        ),
    )
    with pytest.raises(ValueError, match="Linked"):
        installer_io._info(Path("result.json"))


@pytest.mark.parametrize("handle_changes", [False, True])
def test_installer_reader_compares_change_times_within_stat_family(tmp_path, monkeypatch, handle_changes):
    from sandbox_computer.capabilities.windows_sandbox import installer_io

    source = tmp_path / "input.zip"
    source.write_bytes(b"prepared input")
    original = os.fstat
    calls = 0

    def handle_stat(fd):
        nonlocal calls
        calls += 1
        value = original(fd)
        # Windows lstat can expose creation time while fstat exposes change time.
        return SimpleNamespace(
            st_dev=value.st_dev,
            st_ino=value.st_ino,
            st_size=value.st_size,
            st_mtime_ns=value.st_mtime_ns,
            st_ctime_ns=value.st_ctime_ns + 100 + (1 if handle_changes and calls > 1 else 0),
        )

    monkeypatch.setattr(installer_io.os, "fstat", handle_stat)
    if handle_changes:
        with pytest.raises(ValueError, match="Input changed during read"):
            installer_io._input(source)
    else:
        assert installer_io._input(source)["sha256"] == hashlib.sha256(b"prepared input").hexdigest()


def test_installer_reader_prevents_or_rejects_actual_change(tmp_path):
    from sandbox_computer.capabilities.windows_sandbox import installer_io

    source = tmp_path / "input.zip"
    source.write_bytes(b"before")
    before = source.stat()

    if os.name == "nt":
        with source.open("r+b"), pytest.raises(PermissionError):
            installer_io._input(source)
        with installer_io._file(source, 100) as stream:
            assert not os.get_inheritable(stream.fileno())
            assert stream.read() == b"before"
            with pytest.raises(PermissionError):
                source.write_bytes(b"after!")
            with pytest.raises(PermissionError):
                source.unlink()
        # The source is released on exit, not left pinned after the operation.
        assert source.read_bytes() == b"before"
        source.write_bytes(b"after!")
        source.unlink()
        return

    def read_and_change():
        with installer_io._file(source, 100) as stream:
            assert stream.read() == b"before"
            source.write_bytes(b"after!")
            os.utime(source, ns=(before.st_atime_ns, before.st_mtime_ns))

    with pytest.raises(ValueError, match="Input changed during read"):
        read_and_change()


def test_changed_copied_input_never_starts_guest(managed_native, monkeypatch):
    from sandbox_computer.capabilities.windows_sandbox import installer_io

    root, sessions, calls = managed_native
    source = root / "prepared.zip"
    source.write_bytes(b"original")
    original = installer_io._input

    def copy_then_change(path, destination=None, limit=installer_io.MAX_INPUT_BYTES):
        result = original(path, destination, limit)
        if destination is not None:
            destination.write_bytes(b"replaced")
        return result

    monkeypatch.setattr(installer_io, "_input", copy_then_change)
    with pytest.raises(SandboxComputerError) as refused:
        lib.windows_sandbox("start", "alice", "changed-copy", state_root=root, input_files=[source])
    assert refused.value.code == "installer-staging-failed"
    assert not sessions
    assert not calls
    assert source.read_bytes() == b"original"


@pytest.mark.parametrize("args", [{"allow_output": "false"}, {"input_files": "file.zip"}, {"allow_output": True}])
def test_installer_permissions_are_explicit(args):
    with pytest.raises(SandboxComputerError) as refused:
        lib.windows_sandbox("config", **args)
    assert refused.value.code == "invalid-installer-io"


def test_installer_inputs_are_flat(tmp_path):
    from sandbox_computer.capabilities.windows_sandbox import installer_io

    with pytest.raises(SandboxComputerError) as duplicate:
        installer_io.inputs([tmp_path / "input.zip", tmp_path / "INPUT.ZIP"])
    assert duplicate.value.code == "duplicate-input"
    with pytest.raises(SandboxComputerError) as excessive:
        installer_io.inputs([tmp_path / f"{i}.zip" for i in range(33)])
    assert excessive.value.code == "too-many-inputs"


@pytest.mark.parametrize("action", ["suspend", "resume", "capture", "share"])
def test_native_session_never_claims_unsupported_continuity_or_host_sharing(action):
    with pytest.raises(SandboxComputerError) as unsupported:
        lib.windows_sandbox(action, "alice", operation_id="one")
    assert unsupported.value.code == "unsupported-operation"


def test_malformed_native_list_is_rejected(monkeypatch):
    engine = native.WindowsSandboxEngine()
    monkeypatch.setattr(engine, "command", lambda args: {"unexpected": []})
    with pytest.raises(SandboxComputerError) as invalid:
        engine.sessions()
    assert invalid.value.code == "native-response-unsupported"


@pytest.mark.parametrize("action", ["start", "stop", "connect", "list"])
def test_empty_success_ack_is_limited_to_effect_commands(monkeypatch, action):
    engine = native.WindowsSandboxEngine()
    engine.binary = "wsb.exe"
    engine.edition = "Professional"
    monkeypatch.setattr(native.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=0, stdout="", stderr=""))
    if action == "list":
        with pytest.raises(SandboxComputerError) as error:
            engine.command([action])
        assert error.value.code == "native-response-unsupported"
    else:
        assert engine.command([action])["response"] == "empty-success"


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
    engine = native.WindowsSandboxEngine()
    engine.binary = sys.executable
    engine.edition = "Professional"
    began = time.monotonic()
    try:
        assert engine.command(["-c", command], timeout=3) == {"WindowsSandboxEnvironments": []}
        assert time.monotonic() - began < 4
    finally:
        marker.unlink()


def test_native_timeout_remains_bounded_and_preserves_uncertain_effect():
    engine = native.WindowsSandboxEngine()
    engine.binary = sys.executable
    engine.edition = "Professional"
    began = time.monotonic()
    with pytest.raises(SandboxComputerError) as error:
        engine.command(["-c", "import time;time.sleep(8)"], timeout=0.2)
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
    engine = native.WindowsSandboxEngine()
    assert not engine.facts().host_compatible
    with pytest.raises(SandboxComputerError) as rejected:
        engine.command(["start"])
    assert rejected.value.code == "unsupported-or-unverified-edition"
