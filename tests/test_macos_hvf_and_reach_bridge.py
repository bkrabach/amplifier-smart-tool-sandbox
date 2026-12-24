"""Focused tests for macOS HVF, short AF_UNIX sockets, QEMU 11 file: migration, and Reach virtio-serial bridge."""

import inspect
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from sandbox_computer.engines import gateway, network, network_stream, qemu, qemu_tools, reach_bridge
from sandbox_computer.engines.qmp import QMP
from sandbox_computer.runtime.models import BootSpec
from sandbox_computer.schemas import SandboxComputerError

pytestmark = pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX QEMU tests")


def _fake_toolset(tmp_path: Path, version: str = "11.1.4", architecture: str = "arm64") -> qemu_tools.ToolSet:
    prefix = tmp_path / "tools"
    (prefix / "bin").mkdir(parents=True, exist_ok=True)
    (prefix / "share/qemu").mkdir(parents=True, exist_ok=True)
    sys_name = "qemu-system-aarch64" if architecture == "arm64" else "qemu-system-x86_64"
    system_bin = prefix / "bin" / sys_name
    image_bin = prefix / "bin" / "qemu-img"
    system_bin.write_text(f"#!/bin/sh\necho 'QEMU emulator version {version}'\n")
    image_bin.write_text(f"#!/bin/sh\necho 'qemu-img version {version}'\n")
    system_bin.chmod(0o755)
    image_bin.chmod(0o755)
    return qemu_tools.ToolSet(
        architecture=architecture, system=system_bin, image=image_bin, version=version, prefix=prefix
    )


def test_accelerator_accessible_macos_checks_sysctl_and_qemu_accel_help(tmp_path, monkeypatch):
    tools = _fake_toolset(tmp_path)
    monkeypatch.setattr(qemu.platform, "system", lambda: "Darwin")

    def run_ok(argv, **_kwargs):
        if argv == ["/usr/sbin/sysctl", "-n", "kern.hv_support"]:
            return subprocess.CompletedProcess(argv, 0, stdout="1\n", stderr="")
        if argv == [str(tools.system), "-accel", "help"]:
            return subprocess.CompletedProcess(
                argv, 0, stdout="Accelerators supported in QEMU binary:\nhvf\ntcg\n", stderr=""
            )
        raise AssertionError(f"Unexpected command: {argv}")

    monkeypatch.setattr(qemu.subprocess, "run", run_ok)
    assert qemu._accelerator_accessible(tools) is True

    def run_no_hv(argv, **_kwargs):
        if argv == ["/usr/sbin/sysctl", "-n", "kern.hv_support"]:
            return subprocess.CompletedProcess(argv, 0, stdout="0\n", stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout="hvf\ntcg\n", stderr="")

    monkeypatch.setattr(qemu.subprocess, "run", run_no_hv)
    assert qemu._accelerator_accessible(tools) is False

    def run_tcg_only(argv, **_kwargs):
        if argv == ["/usr/sbin/sysctl", "-n", "kern.hv_support"]:
            return subprocess.CompletedProcess(argv, 0, stdout="1\n", stderr="")
        return subprocess.CompletedProcess(argv, 0, stdout="Accelerators supported in QEMU binary:\ntcg\n", stderr="")

    monkeypatch.setattr(qemu.subprocess, "run", run_tcg_only)
    assert qemu._accelerator_accessible(tools) is False
    assert qemu._accelerator_accessible(None) is False


def test_accelerator_accessible_linux_uses_dev_kvm(tmp_path, monkeypatch):
    tools = _fake_toolset(tmp_path, architecture="x86_64")
    monkeypatch.setattr(qemu.platform, "system", lambda: "Linux")
    monkeypatch.setattr(qemu.subprocess, "run", lambda *_a, **_k: pytest.fail("Linux must not invoke sysctl"))
    monkeypatch.setattr(qemu.os, "access", lambda path, mode: path == "/dev/kvm" and mode == (os.R_OK | os.W_OK))
    assert qemu._accelerator_accessible(tools) is True
    monkeypatch.setattr(qemu.os, "access", lambda _path, _mode: False)
    assert qemu._accelerator_accessible(tools) is False


def test_macos_socket_paths_stay_under_104_bytes_for_deep_tempdir_and_long_identity(tmp_path, monkeypatch):
    deep_tmp = tmp_path / "var" / "folders" / "ab" / ("0123456789abcdef" * 2) / "T"
    deep_tmp.mkdir(parents=True)
    monkeypatch.setattr(qemu.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(qemu.tempfile, "gettempdir", lambda: str(deep_tmp))
    engine = qemu.QemuEngine(tmp_path / "deep-state-root")
    long_identity = "inst-" + "a" * 75
    try:
        for name in ("qmp", "agent", "vnc", "serial", "tpm", "network", "network-ctl", "reach-vm", "reach"):
            sock_path = engine.socket(long_identity, name)
            assert len(str(sock_path).encode()) < 104, f"{sock_path} exceeds macOS AF_UNIX 104-byte limit"
        test_sock = engine.socket(long_identity, "network-ctl")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(test_sock))
            assert test_sock.is_socket()
        test_sock.unlink(missing_ok=True)
    finally:
        if engine.sockets.exists():
            for child in engine.sockets.iterdir():
                child.unlink(missing_ok=True)
            engine.sockets.rmdir()


def test_migrate_via_fd_uses_add_fd_file_fdset_and_removes_fd():
    calls = []

    class FakeQMP(QMP):
        def __init__(self) -> None:
            pass

        def call(self, execute, arguments=None, fd=None):
            calls.append((execute, arguments, fd))
            if execute == "add-fd":
                return {"fdset-id": 7, "fd": 42}
            if execute == "query-migrate":
                return {"status": "completed"}
            if execute == "query-status":
                return {"status": "running"}
            return {}

    qemu._migrate_via_fd(FakeQMP(), 19, incoming=False, timeout=5)
    assert calls == [
        ("add-fd", None, 19),
        ("migrate", {"uri": "file:/dev/fdset/7"}, None),
        ("query-migrate", None, None),
        ("remove-fd", {"fdset-id": 7}, None),
    ]

    calls.clear()
    qemu._migrate_via_fd(FakeQMP(), 21, incoming=True, timeout=5)
    assert calls == [
        ("add-fd", None, 21),
        ("migrate-incoming", {"uri": "file:/dev/fdset/7"}, None),
        ("query-status", None, None),
        ("remove-fd", {"fdset-id": 7}, None),
    ]


def test_migrate_via_fd_falls_back_to_getfd_only_on_unsupported_file_uri():
    calls = []

    class OldQemuQMP(QMP):
        def __init__(self) -> None:
            pass

        def call(self, execute, arguments=None, fd=None):
            calls.append((execute, arguments, fd))
            if execute == "add-fd":
                return {"fdset-id": 3, "fd": 12}
            if execute == "migrate" and arguments == {"uri": "file:/dev/fdset/3"}:
                raise SandboxComputerError("provider-operation-failed", "migrate: unknown migration protocol", "retry")
            if execute == "query-migrate":
                return {"status": "completed"}
            return {}

    qemu._migrate_via_fd(OldQemuQMP(), 11, incoming=False, timeout=5)
    assert calls == [
        ("add-fd", None, 11),
        ("migrate", {"uri": "file:/dev/fdset/3"}, None),
        ("remove-fd", {"fdset-id": 3}, None),
        ("getfd", {"fdname": "saved"}, 11),
        ("migrate", {"uri": "fd:saved"}, None),
        ("query-migrate", None, None),
    ]


def test_migrate_via_fd_does_not_fallback_on_generic_unsupported_error():
    calls = []

    class UnsupportedDeviceQMP(QMP):
        def __init__(self) -> None:
            pass

        def call(self, execute, arguments=None, fd=None):
            calls.append((execute, arguments, fd))
            if execute == "add-fd":
                return {"fdset-id": 5, "fd": 14}
            if execute == "migrate" and arguments == {"uri": "file:/dev/fdset/5"}:
                raise SandboxComputerError(
                    "provider-operation-failed",
                    "migrate: Device virtio-gpu migration is unsupported",
                    "inspect",
                )
            return {}

    with pytest.raises(SandboxComputerError) as failed:
        qemu._migrate_via_fd(UnsupportedDeviceQMP(), 14, incoming=False, timeout=5)
    assert failed.value.code == "provider-operation-failed"
    assert calls == [
        ("add-fd", None, 14),
        ("migrate", {"uri": "file:/dev/fdset/5"}, None),
        ("remove-fd", {"fdset-id": 5}, None),
    ]
    assert qemu._unsupported_file_uri("Parameter 'uri' expects a valid migration protocol") is True
    assert qemu._unsupported_file_uri("migrate: invalid uri: file:/dev/fdset/3") is True
    assert qemu._unsupported_file_uri("Device virtio-gpu migration is unsupported") is False


@pytest.mark.parametrize("policy", ["none", "internet-only"])
def test_qemu_start_attaches_reach_channel_in_clean_room_and_internet_only_modes(tmp_path, monkeypatch, policy):
    tools = _fake_toolset(tmp_path, architecture="x86_64")
    monkeypatch.setattr(qemu_tools, "resolve", lambda *_a, **_k: tools)
    monkeypatch.setattr(network, "supported", lambda: True)
    seen_versions = []

    def fake_network_start(_id, _dir, ep, *, qemu_version=None):
        seen_versions.append(qemu_version)
        return [
            "-chardev",
            f"socket,path={ep},id=restricted,{network._reconnect_option(qemu_version)}",
            "-device",
            "virtserialport,chardev=restricted,name=org.sandbox-computer.network",
        ]

    monkeypatch.setattr(network, "start", fake_network_start)

    directory = tmp_path / "guest"
    directory.mkdir()
    engine = qemu.QemuEngine(tmp_path / "state")
    launched = []

    def fake_popen(argv, **_kwargs):
        launched.append(argv)
        engine.socket(directory.name, "qmp").touch()
        return SimpleNamespace(pid=1073741824, poll=lambda: None)

    class FakeQMP:
        def __init__(self, *_a, **_k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            pass

        def call(self, *_a, **_k):
            return {}

    monkeypatch.setattr(qemu.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(qemu, "QMP", FakeQMP)
    monkeypatch.setattr(qemu.process, "record", lambda *_a, **_k: None)

    spec = BootSpec(
        guest_os="linux",
        architecture="x86_64",
        release="test",
        fidelity="prepared",
        source_url="fixture",
        accelerator="tcg",
        guest_agent=(policy == "internet-only"),
        network_proxy=(policy == "internet-only"),
    )
    try:
        engine.start(directory.name, directory, spec, policy=policy, reach_channel=True)
        argv = launched[0]
        assert argv.count("virtio-serial-pci") == 1
        assert f"virtserialport,chardev=reach,name={reach_bridge.REACH_PORT_NAME}" in argv
        assert f"socket,path={engine.socket(directory.name, 'reach-vm')},server=on,wait=off,id=reach" in argv
        if policy == "none":
            assert "-nic" in argv
            assert argv[argv.index("-nic") + 1] == "none"
            assert not any("org.sandbox-computer.network" in item for item in argv)
        else:
            assert seen_versions == ["11.1.4"]
            assert any("org.sandbox-computer.network" in item for item in argv)
            assert any("reconnect-ms=1000" in item for item in argv)
    finally:
        engine.socket(directory.name, "qmp").unlink(missing_ok=True)
        if engine.sockets.exists():
            for child in engine.sockets.iterdir():
                child.unlink(missing_ok=True)
            engine.sockets.rmdir()


def test_reach_bridge_is_host_initiator_only_and_rejects_guest_outbound_streams(tmp_path):
    engine = qemu.QemuEngine(tmp_path / "state")
    identity = "inst-reach-bridge-test"
    vm_sock = engine.socket(identity, "reach-vm")
    local_sock = engine.reach_socket(identity)

    def guest_reach_handler(channel):
        with channel:
            req = channel.recv(1024)
            channel.sendall(b"reach-reply:" + req)
            channel.shutdown(socket.SHUT_WR)

    vm_listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    vm_listener.bind(str(vm_sock))
    vm_listener.listen(1)
    vm_listener.settimeout(5)
    guest_holder: list[network_stream.Multiplexer | None] = [None]

    def run_guest_vm_side():
        conn, _ = vm_listener.accept()
        with conn:
            mux = network_stream.Multiplexer(conn.fileno(), accept=guest_reach_handler)
            guest_holder[0] = mux
            mux.run()

    guest_thread = threading.Thread(target=run_guest_vm_side, daemon=True)
    guest_thread.start()

    try:
        with engine.open_reach_bridge(identity, connect_timeout=3) as bridge:
            assert local_sock.is_socket()
            assert (local_sock.stat().st_mode & 0o777) == 0o600
            assert bridge.wait_ready(timeout=3)

            for idx in range(4):
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                    client.settimeout(3)
                    client.connect(str(local_sock))
                    payload = f"ping-{idx}".encode()
                    client.sendall(payload)
                    client.shutdown(socket.SHUT_WR)
                    assert gateway.receive(client, len(b"reach-reply:") + len(payload)) == b"reach-reply:" + payload

            # A compromised guest sending kind=1 (OPEN) toward the host must be rejected immediately.
            guest_mux = guest_holder[0]
            assert guest_mux is not None
            guest_mux.send(1, 999)
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and not guest_mux.closed.is_set():
                time.sleep(0.02)
            assert guest_mux.closed.is_set(), "Host ReachBridge must reject guest-initiated streams"
        assert not local_sock.exists()
    finally:
        if guest_holder[0] is not None:
            guest_holder[0].close()
        vm_listener.close()
        guest_thread.join(timeout=2)
        if engine.sockets.exists():
            for child in engine.sockets.iterdir():
                child.unlink(missing_ok=True)
            engine.sockets.rmdir()


@pytest.mark.skipif(
    platform.system() != "Darwin" or platform.machine().lower() not in ("arm64", "aarch64"),
    reason="Live Apple Silicon HVF test requires arm64 macOS",
)
def test_live_apple_silicon_hvf_boot_suspend_and_resume(tmp_path):
    try:
        qemu_tools.resolve("arm64")
    except SandboxComputerError:
        pytest.skip("No arm64 QEMU tool set available in PATH or SANDBOX_COMPUTER_ENGINE_PREFIX")

    state_root = tmp_path / "state"
    state_root.mkdir(mode=0o700)
    engine = qemu.QemuEngine(state_root)
    facts = engine.facts()
    assert facts.installed is True
    assert facts.accelerator_accessible is True
    assert "internet-only" in facts.policies

    identity = "inst-live-hvf-suspend-resume-" + "x" * 35
    directory = state_root / identity
    directory.mkdir(mode=0o700)
    engine.clone(None, directory / "disk.qcow2", size_gb=1, architecture="arm64")

    spec = BootSpec(
        guest_os="linux",
        architecture="arm64",
        release="hvf-live-probe",
        fidelity="prepared",
        source_url="live-test",
        accelerator="hvf",
        memory_mb=256,
        cpus=1,
    )

    try:
        pid = engine.start(identity, directory, spec, policy="none", reach_channel=True)
        assert pid > 0
        assert engine.status(identity) == "running"
        assert engine.socket(identity, "reach-vm").is_socket()

        with QMP(engine.socket(identity, "qmp")) as qmp:
            chardevs = qmp.call("query-chardev")
            assert any(item.get("label") == "reach" for item in chardevs)

        engine.suspend(identity, directory, spec)
        assert (directory / "session.bin").is_file()
        assert (directory / "session.bin").stat().st_size > 0
        assert (directory / "session.json").is_file()

        deadline = time.monotonic() + 5
        while engine.status(identity) != "unreachable" and time.monotonic() < deadline:
            time.sleep(0.05)
        assert engine.status(identity) == "unreachable"

        with pytest.raises(SandboxComputerError) as mismatched:
            engine.start(identity, directory, spec, resume=True, policy="none", reach_channel=False)
        assert mismatched.value.code == "saved-state-incompatible"

        resumed_pid = engine.start(identity, directory, spec, resume=True, policy="none", reach_channel=True)
        assert resumed_pid > 0
        assert resumed_pid != pid
        assert engine.status(identity) == "running"
        assert engine.socket(identity, "reach-vm").is_socket()
    finally:
        if engine.status(identity) != "unreachable":
            engine.stop(identity, force=True)
        deadline = time.monotonic() + 5
        while engine.status(identity) != "unreachable" and time.monotonic() < deadline:
            time.sleep(0.05)
        if engine.sockets.exists():
            for child in engine.sockets.iterdir():
                child.unlink(missing_ok=True)
            engine.sockets.rmdir()


def test_reach_bridge_refuses_live_socket_conflict_and_preserves_other_owners_socket(tmp_path):
    engine = qemu.QemuEngine(tmp_path / "state")
    identity = "inst-reach-ownership"
    local_sock = engine.reach_socket(identity)
    vm_sock = engine.socket(identity, "reach-vm")
    try:
        # Stale leftover socket (no live listener) is safely cleaned up on start.
        stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        stale.bind(str(local_sock))
        stale.close()
        assert local_sock.is_socket()

        bridge1 = reach_bridge.ReachBridge(vm_sock, local_sock, connect_timeout=1)
        bridge1.start()
        try:
            ino1 = local_sock.lstat().st_ino
            # A second bridge targeting the same live socket MUST refuse without unlinking bridge1's socket.
            bridge2 = reach_bridge.ReachBridge(vm_sock, local_sock, connect_timeout=1)
            with pytest.raises(SandboxComputerError) as conflict:
                bridge2.start()
            assert conflict.value.code == "reach-bridge-conflict"
            bridge2.close()
            assert local_sock.is_socket()
            assert local_sock.lstat().st_ino == ino1

            # Inode guard: if another owner replaced the path with a new socket, closing bridge1 must NOT unlink it.
            local_sock.unlink()
            other_owner = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            other_owner.bind(str(local_sock))
            other_owner.listen(1)
            try:
                other_ino = local_sock.lstat().st_ino
                bridge1.close()
                assert local_sock.is_socket()
                assert local_sock.lstat().st_ino == other_ino
            finally:
                other_owner.close()
                local_sock.unlink(missing_ok=True)
        finally:
            bridge1.close()
    finally:
        if engine.sockets.exists():
            for child in engine.sockets.iterdir():
                child.unlink(missing_ok=True)
            engine.sockets.rmdir()


def test_reach_channel_stays_out_of_persisted_instance_schema_and_bound_in_saved_state(tmp_path, monkeypatch):
    import json

    from pydantic import ValidationError

    from sandbox_computer import lib
    from sandbox_computer.capabilities.lifecycle import lifecycle
    from sandbox_computer.capabilities.recovery import recovery
    from sandbox_computer.engines import saved_state
    from sandbox_computer.runtime.models import ManagedInstance
    from sandbox_computer.runtime.store import Store

    # Persisted ManagedInstance schema stays backward-compatible with older readers (no reach_channel field).
    assert "reach_channel" not in ManagedInstance.model_fields

    state = tmp_path / "state"
    binary = tmp_path / "qemu-reach-test"
    binary.write_bytes(b"fake-qemu-reach-binary")

    class FakeEngine:
        def __init__(self, _root):
            pass

        def clone(self, _src, destination, _size_gb, *, architecture=None):
            destination.write_bytes(b"disk")

        def status(self, _identity):
            return "unreachable"

        def binary(self, _spec, _directory=None):
            return str(binary)

    monkeypatch.setattr(lifecycle, "QemuEngine", FakeEngine)
    monkeypatch.setattr(lifecycle, "_process_alive", lambda *_a: False)
    monkeypatch.setattr(recovery, "_process", lambda *_a: None)

    kernel = tmp_path / "kernel"
    kernel.write_bytes(b"kernel")
    spec = BootSpec(
        guest_os="linux",
        architecture="arm64",
        release="test",
        fidelity="prepared",
        source_url="test",
        kernel=kernel,
        guest_agent=True,
    )
    baseline = lib.baseline_import("reach-base", spec, state)
    instance = lib.acquire("reach-base", "op-reach-rec", "owner", state_root=state, start=False)
    assert "reach_channel" not in instance.model_dump()
    with pytest.raises(ValidationError):
        ManagedInstance.model_validate({**instance.model_dump(), "reach_channel": True})

    store = Store(state)
    directory = store.directory(instance.id)

    # Sealing with reach_channel=False omits reach_channel from session.json for v0.20 compatibility.
    (directory / "session.partial").write_bytes(b"saved-ram-standard")
    saved_state.seal(directory, str(binary), baseline.spec, reach_channel=False)
    standard_receipt = json.loads((directory / "session.json").read_text())
    assert "reach_channel" not in standard_receipt

    # Sealing with reach_channel=True records reach_channel=True and validates only when reach_channel=True.
    (directory / "session.json").unlink()
    (directory / "session.partial").write_bytes(b"saved-ram-with-reach")
    saved_state.seal(directory, str(binary), baseline.spec, reach_channel=True)
    reach_receipt = json.loads((directory / "session.json").read_text())
    assert reach_receipt["reach_channel"] is True
    assert (
        saved_state.validate(directory, str(binary), baseline.spec, partial=True, reach_channel=True)["reach_channel"]
        is True
    )

    # Validating a reach_channel=True saved state with reach_channel=False still fails closed.
    with pytest.raises(SandboxComputerError) as mismatch:
        saved_state.validate(directory, str(binary), baseline.spec, partial=True, reach_channel=False)
    assert mismatch.value.code == "saved-state-incompatible"

    # Tampering reach_channel in session.json without matching signature fails closed in recovery.
    tampered = dict(reach_receipt)
    tampered.pop("reach_channel")
    (directory / "session.json").write_text(json.dumps(tampered))
    pending = instance.model_copy(update={"state": "unknown", "pending_action": "suspend"})
    store.save_instance(pending)
    with pytest.raises(SandboxComputerError) as failed:
        lib.recover(instance.id, "owner", pending.generation, "finalize-suspend", state)
    assert failed.value.code == "saved-state-incompatible"

    # A valid reach_channel=True receipt finalizes cleanly in recovery (matching lifecycle resume).
    (directory / "session.json").write_text(json.dumps(reach_receipt))
    recovered = lib.recover(instance.id, "owner", pending.generation, "finalize-suspend", state)
    assert recovered.instance.state == "suspended"


@pytest.mark.skipif(
    platform.system() != "Darwin" or platform.machine().lower() not in ("arm64", "aarch64"),
    reason="Live Apple Silicon HVF internet-only test requires arm64 macOS",
)
def test_live_apple_silicon_hvf_internet_only_boots_and_stops_cleanly(tmp_path):
    from sandbox_computer.runtime import process

    try:
        tools = qemu_tools.resolve("arm64")
    except SandboxComputerError:
        pytest.skip("No arm64 QEMU tool set available in PATH or SANDBOX_COMPUTER_ENGINE_PREFIX")

    state_root = tmp_path / "state"
    state_root.mkdir(mode=0o700)
    engine = qemu.QemuEngine(state_root)
    identity = "inst-live-hvf-inet-" + "y" * 30
    directory = state_root / identity
    directory.mkdir(mode=0o700)
    engine.clone(None, directory / "disk.qcow2", size_gb=1, architecture="arm64")

    spec = BootSpec(
        guest_os="linux",
        architecture="arm64",
        release="hvf-internet-only-live-probe",
        fidelity="prepared",
        source_url="live-test",
        accelerator="hvf",
        guest_agent=True,
        network_proxy=True,
        memory_mb=256,
        cpus=1,
    )

    try:
        pid = engine.start(identity, directory, spec, policy="internet-only", reach_channel=True)
        assert pid > 0
        assert engine.status(identity) == "running"

        receipt = process.verified(directory, "network-process.json", identity)
        assert receipt is not None
        control = Path(receipt["control_socket"])
        info = network._control_call(control, "query-identity")
        assert info == {"instance_id": identity, "pid": receipt["pid"]}

        with QMP(engine.socket(identity, "qmp")) as qmp:
            chardevs = qmp.call("query-chardev")
            labels = {item.get("label") for item in chardevs}
            assert "restricted" in labels
            assert "reach" in labels
            restricted = next(item for item in chardevs if item.get("label") == "restricted")
            assert str(engine.socket(identity, "network")) in restricted.get("filename", "")

        engine.stop(identity, force=True)
        deadline = time.monotonic() + 5
        while engine.status(identity) != "unreachable" and time.monotonic() < deadline:
            time.sleep(0.05)
        assert engine.status(identity) == "unreachable"

        network.stop(directory, identity)
        assert process.verified(directory, "network-process.json", identity) is None
        assert not engine.socket(identity, "network").exists()
        assert not control.exists()
        assert tools.version
    finally:
        if engine.status(identity) != "unreachable":
            engine.stop(identity, force=True)
        deadline = time.monotonic() + 5
        while engine.status(identity) != "unreachable" and time.monotonic() < deadline:
            time.sleep(0.05)
        network.stop(directory, identity)
        if engine.sockets.exists():
            for child in engine.sockets.iterdir():
                child.unlink(missing_ok=True)
            engine.sockets.rmdir()


def test_suspend_stops_vcpus_before_migrate_and_quits_after_seal(tmp_path, monkeypatch):
    from sandbox_computer.engines import saved_state
    from sandbox_computer.runtime import process

    state_root = tmp_path / "state"
    state_root.mkdir(mode=0o700)
    engine = qemu.QemuEngine(state_root)
    directory = state_root / "inst-stop-first"
    directory.mkdir(mode=0o700)
    spec = BootSpec(
        guest_os="linux",
        architecture="arm64",
        release="test",
        fidelity="prepared",
        source_url="test",
        memory_mb=256,
        cpus=1,
    )
    events: list[str] = []

    class FakeQMP:
        def __init__(self, path, timeout=10, guest_agent=False):
            events.append("qmp-open")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            events.append("qmp-close")

        def call(self, execute, arguments=None, fd=None):
            events.append(execute)
            return {}

    def fake_migrate(qmp, fd, *, incoming, timeout=180):
        assert incoming is False
        events.append("migrate-via-fd")
        os.write(fd, b"consistent paused snapshot")

    def fake_seal(directory_arg, binary_arg, spec_arg, **kwargs):
        events.append("seal")
        return {"runtime_signature": kwargs["runtime_signature"]}

    monkeypatch.setattr(process, "verified", lambda *args: {"runtime_signature": "sig-1", "engine_tools": None})
    monkeypatch.setattr(qemu.shutil, "disk_usage", lambda _path: SimpleNamespace(total=10**12, used=0, free=10**12))
    monkeypatch.setattr(qemu, "QMP", FakeQMP)
    monkeypatch.setattr(qemu, "_migrate_via_fd", fake_migrate)
    monkeypatch.setattr(saved_state, "seal", fake_seal)
    monkeypatch.setattr(process, "sync_directory", lambda _dir: None)

    try:
        engine.suspend("inst-stop-first", directory, spec)
        assert events == ["qmp-open", "stop", "migrate-via-fd", "seal", "quit", "qmp-close"]
        assert (directory / "session.bin").read_bytes() == b"consistent paused snapshot"
    finally:
        if engine.sockets.exists():
            engine.sockets.rmdir()


@pytest.mark.parametrize(
    ("migrate_reply", "cont_fails"),
    [
        ({"status": "failed"}, False),
        ({"status": "cancelled"}, False),
        ({"status": "none"}, False),
        ({}, False),
        ({"status": "failed"}, True),
    ],
)
def test_suspend_resumes_guest_with_cont_only_when_migration_is_inactive(
    tmp_path, monkeypatch, migrate_reply, cont_fails
):
    from sandbox_computer.engines import saved_state
    from sandbox_computer.runtime import process

    state_root = tmp_path / "state"
    state_root.mkdir(mode=0o700)
    engine = qemu.QemuEngine(state_root)
    directory = state_root / "inst-cont-on-error"
    directory.mkdir(mode=0o700)
    spec = BootSpec(
        guest_os="linux",
        architecture="arm64",
        release="test",
        fidelity="prepared",
        source_url="test",
        memory_mb=256,
        cpus=1,
    )
    events: list[str] = []

    class FakeQMP:
        def __init__(self, path, timeout=10, guest_agent=False):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def call(self, execute, arguments=None, fd=None):
            events.append(execute)
            if execute == "query-migrate":
                return migrate_reply
            if execute == "cont" and cont_fails:
                raise SandboxComputerError("provider-operation-failed", "cont failed", "inspect")
            return {}

    def fake_migrate(qmp, fd, *, incoming, timeout=180):
        events.append("migrate-via-fd")
        raise SandboxComputerError("suspend-failed", "migration aborted", "inspect")

    monkeypatch.setattr(process, "verified", lambda *args: {"runtime_signature": "sig-1", "engine_tools": None})
    monkeypatch.setattr(qemu.shutil, "disk_usage", lambda _path: SimpleNamespace(total=10**12, used=0, free=10**12))
    monkeypatch.setattr(qemu, "QMP", FakeQMP)
    monkeypatch.setattr(qemu, "_migrate_via_fd", fake_migrate)
    monkeypatch.setattr(saved_state, "seal", lambda *args, **kwargs: {})

    try:
        with pytest.raises(SandboxComputerError) as failed:
            engine.suspend("inst-cont-on-error", directory, spec)
        assert failed.value.code == "suspend-failed"
        assert events == ["stop", "migrate-via-fd", "query-migrate", "cont"]
        assert "quit" not in events
        assert not (directory / "session.bin").exists()
        assert (directory / "session.partial").exists()
    finally:
        if engine.sockets.exists():
            engine.sockets.rmdir()


@pytest.mark.parametrize(
    ("failure_stage", "migrate_reply", "query_raises"),
    [
        ("migrate", {"status": "active"}, False),
        ("migrate", {"status": "setup"}, False),
        ("seal", {"status": "completed"}, False),
        ("migrate", None, True),
    ],
)
def test_suspend_does_not_call_cont_when_migration_is_active_complete_or_unknown(
    tmp_path, monkeypatch, failure_stage, migrate_reply, query_raises
):
    from sandbox_computer.engines import saved_state
    from sandbox_computer.runtime import process

    state_root = tmp_path / "state"
    state_root.mkdir(mode=0o700)
    engine = qemu.QemuEngine(state_root)
    directory = state_root / "inst-no-cont-on-active"
    directory.mkdir(mode=0o700)
    spec = BootSpec(
        guest_os="linux",
        architecture="arm64",
        release="test",
        fidelity="prepared",
        source_url="test",
        memory_mb=256,
        cpus=1,
    )
    events: list[str] = []

    class FakeQMP:
        def __init__(self, path, timeout=10, guest_agent=False):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def call(self, execute, arguments=None, fd=None):
            events.append(execute)
            if execute == "query-migrate":
                if query_raises:
                    raise SandboxComputerError("provider-operation-failed", "qmp lost", "inspect")
                return migrate_reply
            return {}

    def fake_migrate(qmp, fd, *, incoming, timeout=180):
        events.append("migrate-via-fd")
        if failure_stage == "migrate":
            raise SandboxComputerError("continuity-timeout", "migration timed out", "inspect")
        os.write(fd, b"complete snapshot bytes")

    def fake_seal(directory_arg, binary_arg, spec_arg, **kwargs):
        events.append("seal")
        if failure_stage == "seal":
            raise SandboxComputerError("saved-state-seal-failed", "seal failed", "inspect")
        return {}

    monkeypatch.setattr(process, "verified", lambda *args: {"runtime_signature": "sig-1", "engine_tools": None})
    monkeypatch.setattr(qemu.shutil, "disk_usage", lambda _path: SimpleNamespace(total=10**12, used=0, free=10**12))
    monkeypatch.setattr(qemu, "QMP", FakeQMP)
    monkeypatch.setattr(qemu, "_migrate_via_fd", fake_migrate)
    monkeypatch.setattr(saved_state, "seal", fake_seal)

    try:
        with pytest.raises(SandboxComputerError) as failed:
            engine.suspend("inst-no-cont-on-active", directory, spec)
        expected_code = "continuity-timeout" if failure_stage == "migrate" else "saved-state-seal-failed"
        assert failed.value.code == expected_code
        assert "query-migrate" in events
        assert "cont" not in events
        assert "quit" not in events
        assert not (directory / "session.bin").exists()
        assert (directory / "session.partial").exists()
    finally:
        if engine.sockets.exists():
            engine.sockets.rmdir()


def test_stop_default_graceful_window_waits_past_early_boot_window(tmp_path, monkeypatch):
    assert qemu.GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS == 60.0
    assert qemu.GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS >= 45.0
    assert (
        inspect.signature(qemu.QemuEngine.stop).parameters["timeout"].default == qemu.GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS
    )

    state_root = tmp_path / "state"
    state_root.mkdir(mode=0o700)
    engine = qemu.QemuEngine(state_root)
    identity = "inst-graceful-window"
    commands: list[str] = []
    clock = {"now": 1000.0}

    class FakeQMP:
        def __init__(self, path, timeout=10, guest_agent=False):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def call(self, execute, arguments=None, fd=None):
            commands.append(execute)
            if execute == "query-name":
                return {"name": identity}
            return {}

    def fake_monotonic() -> float:
        return clock["now"]

    def fake_sleep(seconds: float) -> None:
        clock["now"] += seconds

    monkeypatch.setattr(qemu, "QMP", FakeQMP)
    monkeypatch.setattr(qemu.time, "monotonic", fake_monotonic)
    monkeypatch.setattr(qemu.time, "sleep", fake_sleep)

    try:
        # 1. Guest completes graceful shutdown at 36s (past the old 30s limit, within the 60s default).
        start = clock["now"]
        monkeypatch.setattr(
            engine,
            "status",
            lambda _id: "unreachable" if (clock["now"] - start) >= 36.0 else "running",
        )
        engine.stop(identity)
        assert commands == ["query-name", "system_powerdown"]
        assert 36.0 <= (clock["now"] - start) < 60.0

        # 2. Guest that never exits times out only after the full 60s default window.
        commands.clear()
        start = clock["now"]
        monkeypatch.setattr(engine, "status", lambda _id: "running")
        with pytest.raises(SandboxComputerError) as failed:
            engine.stop(identity)
        assert failed.value.code == "shutdown-timeout"
        assert commands == ["query-name", "system_powerdown"]
        assert (clock["now"] - start) >= 60.0

        # 3. Explicit timeout override still applies.
        commands.clear()
        start = clock["now"]
        with pytest.raises(SandboxComputerError) as failed_short:
            engine.stop(identity, timeout=5.0)
        assert failed_short.value.code == "shutdown-timeout"
        assert 5.0 <= (clock["now"] - start) < 6.0

        # 4. force=True calls quit immediately without waiting.
        commands.clear()
        start = clock["now"]
        engine.stop(identity, force=True)
        assert commands == ["query-name", "quit"]
        assert clock["now"] == start
    finally:
        if engine.sockets.exists():
            engine.sockets.rmdir()
