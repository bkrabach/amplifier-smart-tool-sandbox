"""Focused tests for macOS HVF, short AF_UNIX sockets, QEMU 11 file: migration, and Reach virtio-serial bridge."""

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

    class FakeQMP:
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

    class OldQemuQMP:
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


@pytest.mark.parametrize("policy", ["none", "internet-only"])
def test_qemu_start_attaches_reach_channel_in_clean_room_and_internet_only_modes(tmp_path, monkeypatch, policy):
    tools = _fake_toolset(tmp_path, architecture="x86_64")
    monkeypatch.setattr(qemu_tools, "resolve", lambda *_a, **_k: tools)
    monkeypatch.setattr(network, "supported", lambda: True)
    monkeypatch.setattr(
        network,
        "start",
        lambda _id, _dir, ep: [
            "-chardev",
            f"socket,path={ep},id=restricted,reconnect=1",
            "-device",
            "virtserialport,chardev=restricted,name=org.sandbox-computer.network",
        ],
    )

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
            assert "-nic" in argv and argv[argv.index("-nic") + 1] == "none"
            assert not any("org.sandbox-computer.network" in item for item in argv)
        else:
            assert any("org.sandbox-computer.network" in item for item in argv)
    finally:
        engine.socket(directory.name, "qmp").unlink(missing_ok=True)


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
        assert resumed_pid > 0 and resumed_pid != pid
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
