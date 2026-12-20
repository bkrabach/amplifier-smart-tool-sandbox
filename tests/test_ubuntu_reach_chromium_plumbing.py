"""Focused tests for Reach+Chromium HVF vertical-slice plumbing."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from typing import Any

import pytest
import yaml

from sandbox_computer import lib
from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.capabilities.sources import ubuntu_command, ubuntu_reach
from sandbox_computer.engines import qemu, qemu_tools, qmp, reach_bridge, saved_state
from sandbox_computer.runtime.models import BootSpec, ExecutionResult
from sandbox_computer.runtime.store import Store
from sandbox_computer.schemas import SandboxComputerError

_VALID_SHA256 = "c" * 64


def _synthetic_ubuntu_recipe() -> tuple[dict[str, Any], list[bytes]]:
    lock = copy.deepcopy(ubuntu_command.locked_inputs()[0])
    recipe = lock["architectures"]["arm64"]
    packages: list[bytes] = []
    for index, item in enumerate(recipe["packages"]):
        raw = f"synthetic-pkg-{index}".encode()
        item["sha256"] = hashlib.sha256(raw).hexdigest()
        item["bytes"] = len(raw)
        packages.append(raw)
    return recipe, packages


def _synthetic_boot_spec(*, memory_mb: int = 2048, reach_channel: bool = False) -> BootSpec:
    return BootSpec(
        guest_os="linux",
        architecture="arm64",
        release="24.04",
        build="20261017",
        fidelity="prepared",
        source_url="https://cloud-images.ubuntu.com/server/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-arm64.img",
        distribution="ubuntu",
        guest_agent=True,
        guest_python=True,
        network_proxy=False,
        memory_mb=memory_mb,
        accelerator="hvf",
        reach_channel=reach_channel,
        deviations=["Pinned Ubuntu cloud-server image."],
    )


def test_playwright_browsers_path_emission_and_byte_identity() -> None:
    baseline_none = reach_bridge.reach_systemd_unit(policy="none")
    explicit_none = reach_bridge.reach_systemd_unit(policy="none", playwright_browsers_path=None)
    assert explicit_none == baseline_none
    assert "PLAYWRIGHT_BROWSERS_PATH" not in baseline_none

    baseline_inet = reach_bridge.reach_systemd_unit(policy="internet-only")
    assert reach_bridge.reach_systemd_unit(policy="internet-only", playwright_browsers_path=None) == baseline_inet

    for valid_path, expected in [
        ("/opt/ms-playwright", "/opt/ms-playwright"),
        ("/opt/ms-playwright/", "/opt/ms-playwright"),
        ("/usr/local/share/ms-playwright", "/usr/local/share/ms-playwright"),
        ("/var/lib/ms-playwright", "/var/lib/ms-playwright"),
    ]:
        unit_none = reach_bridge.reach_systemd_unit(policy="none", playwright_browsers_path=valid_path)
        assert f"Environment=PLAYWRIGHT_BROWSERS_PATH={expected}" in unit_none
        assert "AMPLIFIER_REACH_PROXY" not in unit_none

        unit_inet = reach_bridge.reach_systemd_unit(policy="internet-only", playwright_browsers_path=valid_path)
        assert f"Environment=PLAYWRIGHT_BROWSERS_PATH={expected}" in unit_inet
        assert f"Environment=AMPLIFIER_REACH_PROXY={reach_bridge.GUEST_PROXY_URL}" in unit_inet


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "/",
        "/opt",
        "/usr/local",
        "/var/lib",
        "opt/ms-playwright",
        "/tmp/ms-playwright",
        "/etc/ms-playwright",
        "/home/sandbox/ms-playwright",
        "/opt/../etc/passwd",
        "/opt/./ms-playwright",
        "/opt//ms-playwright",
        "/opt/ms playwright",
        "/opt/ms-playwright\nExecStart=/bin/sh",
        "/opt/ms-playwright\r",
        "/opt/$HOME",
        "/opt/%i",
        "/opt/ms;id",
        123,
    ],
)
def test_playwright_browsers_path_rejects_unsafe_paths_fail_closed(bad_path: Any) -> None:
    with pytest.raises(ValueError, match="playwright_browsers_path"):
        reach_bridge.reach_systemd_unit(playwright_browsers_path=bad_path)
    with pytest.raises(ValueError, match="playwright_browsers_path"):
        ubuntu_reach.reach_guest_files(playwright_browsers_path=bad_path)


def test_playwright_browsers_path_threaded_through_ubuntu_reach_helpers() -> None:
    recipe, packages = _synthetic_ubuntu_recipe()

    # None preserves exact byte-identity across all ubuntu_reach helpers.
    assert ubuntu_reach.reach_write_files(policy="none") == ubuntu_reach.reach_write_files(
        policy="none", playwright_browsers_path=None
    )
    assert ubuntu_reach.render_reach_cloud_config(policy="none") == ubuntu_reach.render_reach_cloud_config(
        policy="none", playwright_browsers_path=None
    )
    assert ubuntu_reach.seed_files(recipe, packages, policy="none") == ubuntu_reach.seed_files(
        recipe, packages, policy="none", playwright_browsers_path=None
    )
    digest_default = ubuntu_reach.seed_recipe_digest(recipe, policy="none")
    assert digest_default == ubuntu_reach.seed_recipe_digest(recipe, policy="none", playwright_browsers_path=None)

    # Setting playwright_browsers_path threads into reach_guest_files, cloud-config, seed_files, and digest.
    browsers = "/opt/ms-playwright"
    guest_files = ubuntu_reach.reach_guest_files(policy="internet-only", playwright_browsers_path=browsers)
    assert (
        f"Environment=PLAYWRIGHT_BROWSERS_PATH={browsers}" in guest_files["/etc/systemd/system/amplifier-reach.service"]
    )

    cloud_cfg = yaml.safe_load(ubuntu_reach.render_reach_cloud_config(policy="none", playwright_browsers_path=browsers))
    units_by_path = {
        entry["path"]: base64.b64decode(entry["content"]).decode("utf-8") for entry in cloud_cfg["write_files"]
    }
    assert (
        f"Environment=PLAYWRIGHT_BROWSERS_PATH={browsers}"
        in units_by_path["/etc/systemd/system/amplifier-reach.service"]
    )

    seeded = ubuntu_reach.seed_files(recipe, packages, policy="internet-only", playwright_browsers_path=browsers)
    seeded_cfg = yaml.safe_load(seeded["user-data"].decode("utf-8"))
    seeded_by_path = {
        entry["path"]: base64.b64decode(entry["content"]).decode("utf-8") for entry in seeded_cfg["write_files"]
    }
    assert (
        f"Environment=PLAYWRIGHT_BROWSERS_PATH={browsers}"
        in seeded_by_path["/etc/systemd/system/amplifier-reach.service"]
    )

    digest_with_browsers = ubuntu_reach.seed_recipe_digest(recipe, policy="none", playwright_browsers_path=browsers)
    assert digest_with_browsers != digest_default

    # Overlap with state_dir, staging dir, or reach_archive install_dir fails closed.
    archive = ubuntu_reach.ReachArchiveSpec.for_architecture("arm64", _VALID_SHA256)
    for conflicting in (
        reach_bridge.DEFAULT_REACH_STATE_DIR,
        ubuntu_reach.DEFAULT_STAGE_DIR,
        archive.install_dir,
        f"{archive.install_dir}/sub",
    ):
        with pytest.raises(ValueError, match="playwright_browsers_path"):
            ubuntu_reach.reach_guest_files(reach_archive=archive, playwright_browsers_path=conflicting)


def test_ubuntu_reach_boot_spec_memory_mb_and_reach_channel() -> None:
    base = _synthetic_boot_spec(memory_mb=2048, reach_channel=False)

    default_reach = ubuntu_reach.boot_spec(base, policy="none")
    assert default_reach.memory_mb == 2048
    assert default_reach.reach_channel is True
    assert default_reach.network_proxy is False
    assert base.reach_channel is False
    assert base.memory_mb == 2048

    custom = ubuntu_reach.boot_spec(base, policy="internet-only", memory_mb=4096, reach_channel=False)
    assert custom.memory_mb == 4096
    assert custom.reach_channel is False
    assert custom.network_proxy is True

    for bad_mem in (True, False, 0, -1024, 511, 65537, "4096", 2048.5):
        with pytest.raises(ValueError, match="memory_mb"):
            ubuntu_reach.boot_spec(base, memory_mb=bad_mem)  # type: ignore[arg-type]

    for bad_flag in (1, 0, "true", None):
        with pytest.raises(ValueError, match="reach_channel"):
            ubuntu_reach.boot_spec(base, reach_channel=bad_flag)  # type: ignore[arg-type]


def test_boot_spec_reach_channel_default_and_v020_serialization() -> None:
    fixture = json.loads((Path(__file__).parent / "fixtures/v020-engine-compatibility.json").read_text())
    legacy = BootSpec.model_validate_json(json.dumps(fixture["boot_spec"]))
    assert legacy.reach_channel is False
    assert "reach_channel" not in legacy.model_dump()
    assert "reach_channel" not in legacy.model_dump(mode="json", by_alias=True)
    assert legacy.model_dump(mode="json", by_alias=True) == fixture["boot_spec"]
    assert legacy.model_dump_json(by_alias=True) == json.dumps(fixture["boot_spec"], separators=(",", ":"))

    enabled = legacy.model_copy(update={"reach_channel": True})
    assert enabled.reach_channel is True
    assert enabled.model_dump()["reach_channel"] is True
    assert json.loads(enabled.model_dump_json(by_alias=True))["reach_channel"] is True
    roundtripped = BootSpec.model_validate_json(enabled.model_dump_json(by_alias=True))
    assert roundtripped.reach_channel is True


@pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX lifecycle tests")
def test_lifecycle_passes_reach_channel_on_start_and_resume(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = tmp_path / "state"
    kernel = tmp_path / "vmlinuz"
    kernel.write_bytes(b"kernel")

    start_calls: list[dict[str, Any]] = []
    engine_state = {"value": "stopped"}

    class FakeQemuEngine:
        def __init__(self, _root: Path) -> None:
            pass

        def clone(
            self, _src: Path | None, destination: Path, _size_gb: int, *, architecture: str | None = None
        ) -> None:
            destination.write_bytes(b"qcow2")

        def status(self, _identity: str) -> str:
            return engine_state["value"]

        def start(
            self,
            identity: str,
            directory: Path,
            spec: BootSpec,
            resume: bool = False,
            **options: Any,
        ) -> int:
            start_calls.append({"identity": identity, "resume": resume, "options": dict(options), "spec": spec})
            engine_state["value"] = "running"
            return 4242

        def wait_agent(self, _identity: str, timeout: float = 60) -> None:
            return None

        def suspend(self, _identity: str, directory: Path, _spec: BootSpec) -> None:
            (directory / "session.bin").write_bytes(b"saved-ram")
            engine_state["value"] = "suspended"

    monkeypatch.setattr(lifecycle, "QemuEngine", FakeQemuEngine)
    monkeypatch.setattr(lifecycle, "_process_identity", lambda pid: f"fake-{pid}")
    monkeypatch.setattr(lifecycle, "_process_alive", lambda *_a: False)

    # 1. Default BootSpec (reach_channel=False): lifecycle must NOT pass reach_channel option.
    plain_spec = BootSpec(
        guest_os="linux",
        architecture="arm64",
        release="24.04",
        fidelity="prepared",
        source_url="test",
        kernel=kernel,
        guest_agent=True,
    )
    lib.baseline_import("plain-base", plain_spec, state)
    plain_inst = lib.acquire("plain-base", "op-plain", "owner", state_root=state, start=True)
    assert start_calls[-1]["options"] == {}
    assert plain_inst.state == "running"

    # 2. BootSpec with reach_channel=True: lifecycle passes reach_channel=True on start AND resume.
    reach_spec = plain_spec.model_copy(update={"reach_channel": True})
    lib.baseline_import("reach-base", reach_spec, state)
    engine_state["value"] = "stopped"
    reach_inst = lib.acquire("reach-base", "op-reach", "owner", state_root=state, start=True)
    assert start_calls[-1]["resume"] is False
    assert start_calls[-1]["options"] == {"reach_channel": True}

    lib.lifecycle(reach_inst.id, "suspend", "owner", state_root=state)
    lib.lifecycle(reach_inst.id, "resume", "owner", state_root=state)
    assert start_calls[-1]["resume"] is True
    assert start_calls[-1]["options"] == {"reach_channel": True}

    # 3. Resume on a reach_channel=False BootSpec whose session.json recorded reach_channel=True.
    engine_state["value"] = "running"
    lib.lifecycle(plain_inst.id, "suspend", "owner", state_root=state)
    store = Store(state)
    plain_dir = store.directory(plain_inst.id)
    (plain_dir / "session.partial").write_bytes(b"saved-ram-reach")
    fake_bin = tmp_path / "qemu-bin"
    fake_bin.write_bytes(b"qemu")
    saved_state.seal(plain_dir, str(fake_bin), plain_spec, reach_channel=True)
    (plain_dir / "session.partial").replace(plain_dir / "session.bin")
    lib.lifecycle(plain_inst.id, "resume", "owner", state_root=state)
    assert start_calls[-1]["resume"] is True
    assert start_calls[-1]["options"] == {"reach_channel": True}


@pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX QEMU tests")
def test_qemu_engine_start_defaults_reach_channel_from_boot_spec(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    prefix = tmp_path / "tools"
    (prefix / "bin").mkdir(parents=True)
    (prefix / "share/qemu").mkdir(parents=True)
    sys_bin = prefix / "bin" / "qemu-system-aarch64"
    img_bin = prefix / "bin" / "qemu-img"
    sys_bin.write_text("#!/bin/sh\necho 'QEMU emulator version 11.1.4'\n")
    img_bin.write_text("#!/bin/sh\necho 'qemu-img version 11.1.4'\n")
    sys_bin.chmod(0o755)
    img_bin.chmod(0o755)
    toolset = qemu_tools.ToolSet(architecture="arm64", system=sys_bin, image=img_bin, version="11.1.4", prefix=prefix)

    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    engine = qemu.QemuEngine(state)
    directory = state / "inst-reach-spec"
    directory.mkdir(mode=0o700)
    (directory / "disk.qcow2").write_bytes(b"disk")

    captured_argv: list[str] = []
    recorded_extra: list[dict[str, Any]] = []

    class FakePopen:
        pid = 9999

        def __init__(self, argv: list[str], **_kwargs: Any) -> None:
            captured_argv.extend(argv)
            engine.socket("inst-reach-spec", "qmp").write_bytes(b"")

        def poll(self) -> None:
            return None

    class FakeQMP:
        def __init__(self, *_args: Any, **_kwargs: Any) -> None:
            pass

        def __enter__(self) -> FakeQMP:
            return self

        def __exit__(self, *_args: Any) -> None:
            pass

        def call(self, _cmd: str, _args: Any = None) -> dict[str, Any]:
            return {}

    monkeypatch.setattr(engine, "tools", lambda _spec, _dir=None: toolset)
    monkeypatch.setattr(qemu, "_hvf_accessible", lambda _bin: True)
    monkeypatch.setattr(qemu.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(qemu.platform, "machine", lambda: "arm64")
    monkeypatch.setattr(qemu.subprocess, "Popen", FakePopen)
    monkeypatch.setattr(qemu, "QMP", FakeQMP)
    monkeypatch.setattr(
        qemu.process,
        "record",
        lambda _dir, _name, _id, _pid, extra=None: recorded_extra.append(dict(extra or {})),
    )

    spec = _synthetic_boot_spec(reach_channel=True)
    try:
        engine.start("inst-reach-spec", directory, spec)
        assert any("virtserialport,chardev=reach,name=org.amplifier.reach" in item for item in captured_argv)
        assert recorded_extra[-1].get("reach_channel") is True
    finally:
        for child in engine.sockets.iterdir():
            child.unlink(missing_ok=True)
        engine.sockets.rmdir()


def test_chromium_provision_script_generation_validation_and_shell_syntax() -> None:
    script = ubuntu_reach.chromium_provision_script()
    assert script.startswith("#!/bin/sh\nset -eu\n")
    assert (
        "Acquire::http::Proxy=socks5h://127.0.0.1:1080" in script
        or "Acquire::http::Proxy='socks5h://127.0.0.1:1080'" in script
    )
    assert (
        "Acquire::https::Proxy=socks5h://127.0.0.1:1080" in script
        or "Acquire::https::Proxy='socks5h://127.0.0.1:1080'" in script
    )
    assert "HTTP_PROXY=http://127.0.0.1:1080" in script or "HTTP_PROXY='http://127.0.0.1:1080'" in script
    assert "HTTPS_PROXY=http://127.0.0.1:1080" in script or "HTTPS_PROXY='http://127.0.0.1:1080'" in script
    assert "DEBIAN_FRONTEND=noninteractive" in script
    assert (
        "PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright" in script
        or "PLAYWRIGHT_BROWSERS_PATH='/opt/ms-playwright'" in script
    )
    assert "_internal/playwright/driver" in script
    assert "libatomic1" in script
    assert script.index("libatomic1") < script.index("install-deps chromium")
    assert "install-deps chromium" in script
    assert "install chromium" in script
    assert "setup browser" in script
    assert "chmod -R a+rX" in script
    assert "apt-get clean" in script
    assert "rm -rf /var/lib/apt/lists/*" in script
    assert "systemctl restart amplifier-reach.service" in script
    assert "trap cleanup EXIT" in script

    # Syntax-check with real POSIX sh if available.
    sh_bin = shutil.which("sh")
    if sh_bin is not None:
        checked = subprocess.run([sh_bin, "-n"], input=script, text=True, capture_output=True, check=False)
        assert checked.returncode == 0, f"sh -n failed: {checked.stderr}"

    # Fail closed on unsafe proxy URLs (non-loopback, credentials, socks5h, https, bad port).
    for bad_proxy in (
        "socks5h://127.0.0.1:1080",
        "https://127.0.0.1:1080",
        "http://user:pass@127.0.0.1:1080",
        "http://10.0.0.1:1080",
        "http://localhost:1080",
        "http://127.0.0.1:0",
        "http://127.0.0.1:70000",
        "http://127.0.0.1:1080/path",
        "http://127.0.0.1:1080\nid",
        "",
        1080,
    ):
        with pytest.raises(ValueError, match="proxy"):
            ubuntu_reach.chromium_provision_script(proxy_url=bad_proxy)  # type: ignore[arg-type]

    # Fail closed on unsafe browsers_path or reach_bin.
    for bad_browsers in ("/tmp/pw", "/opt", "/opt/../etc", ubuntu_reach.DEFAULT_STAGE_DIR):
        with pytest.raises(ValueError, match="browsers_path"):
            ubuntu_reach.chromium_provision_script(browsers_path=bad_browsers)
    for bad_bin in ("relative/reach", "/usr/local/bin/reach;id", "/"):
        with pytest.raises(ValueError, match="reach_bin"):
            ubuntu_reach.chromium_provision_script(reach_bin=bad_bin)


def test_read_guest_reach_connection_parsing_validation_and_reexports(tmp_path: Path) -> None:
    # Verify clean re-exports on both reach_bridge and ubuntu_reach.
    assert ubuntu_reach.open_reach_bridge is reach_bridge.open_reach_bridge
    assert ubuntu_reach.wait_for_reach_health is reach_bridge.wait_for_reach_health
    assert ubuntu_reach.read_guest_reach_connection is reach_bridge.read_guest_reach_connection

    # Exercise the actual embedded Python reader against real local files via a pass-through engine.
    class LocalExecEngine:
        def __init__(self) -> None:
            self.calls: list[tuple[str, list[str], float]] = []

        def execute(self, identity: str, argv: list[str], timeout: float) -> ExecutionResult:
            self.calls.append((identity, list(argv), timeout))
            run_argv = [sys.executable, *argv[1:]]
            proc = subprocess.run(run_argv, capture_output=True, text=True, check=False, timeout=10)
            return ExecutionResult(
                instance_id=identity,
                exit_code=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
            )

        def open_reach_bridge(self, identity: str, *, connect_timeout: float = 5.0) -> str:
            return f"bridge:{identity}:{connect_timeout}"

    engine = LocalExecEngine()
    assert reach_bridge.open_reach_bridge(engine, "inst-1", connect_timeout=3.5) == "bridge:inst-1:3.5"

    state_dir = tmp_path / "reach-state"
    state_dir.mkdir()
    conn_file = state_dir / "local-connection.json"
    expected_payload = {
        "link_id": "abcd1234abcd1234",
        "token": "secret-token-value",
        "device_id": "0123456789abcdef0123456789abcdef",
        "access_mode": "full-computer",
        "url": "http://127.0.0.1:7331",
        "fingerprint": None,
    }
    conn_file.write_text(json.dumps(expected_payload), encoding="utf-8")

    parsed = reach_bridge.read_guest_reach_connection(engine, "inst-1", state_dir=str(state_dir))
    assert parsed == expected_payload
    assert engine.calls[-1][1][0] == "/usr/bin/python3"
    assert engine.calls[-1][1][-1] == f"{state_dir}/local-connection.json"

    # Symlink local-connection.json must fail closed via O_NOFOLLOW (POSIX).
    if sys.platform != "win32":
        sym_dir = tmp_path / "sym-state"
        sym_dir.mkdir()
        (sym_dir / "local-connection.json").symlink_to(conn_file)
        with pytest.raises(SandboxComputerError) as sym_err:
            reach_bridge.read_guest_reach_connection(engine, "inst-1", state_dir=str(sym_dir))
        assert sym_err.value.code == "reach-connection-unavailable"

    # Oversized file (> 64 KiB) fails closed.
    big_dir = tmp_path / "big-state"
    big_dir.mkdir()
    (big_dir / "local-connection.json").write_bytes(b"x" * (reach_bridge.MAX_CONNECTION_FILE_BYTES + 10))
    with pytest.raises(SandboxComputerError) as big_err:
        reach_bridge.read_guest_reach_connection(engine, "inst-1", state_dir=str(big_dir))
    assert big_err.value.code == "reach-connection-unavailable"

    # Missing file fails closed.
    with pytest.raises(SandboxComputerError) as missing_err:
        reach_bridge.read_guest_reach_connection(engine, "inst-1", state_dir=str(tmp_path / "absent"))
    assert missing_err.value.code == "reach-connection-unavailable"

    # Malformed JSON or missing/empty token/device_id fails closed.
    for bad_content in (
        "not-json",
        "[]",
        json.dumps({"token": "tok"}),
        json.dumps({"device_id": "dev"}),
        json.dumps({"token": "   ", "device_id": "dev"}),
        json.dumps({"token": "tok", "device_id": ""}),
        json.dumps({"token": 123, "device_id": "dev"}),
    ):
        conn_file.write_text(bad_content, encoding="utf-8")
        with pytest.raises(SandboxComputerError) as invalid_err:
            reach_bridge.read_guest_reach_connection(engine, "inst-1", state_dir=str(state_dir))
        assert invalid_err.value.code == "invalid-reach-connection"

    # Invalid arguments fail closed before executing anything in the guest.
    with pytest.raises(ValueError, match="identity"):
        reach_bridge.read_guest_reach_connection(engine, "")
    with pytest.raises(ValueError, match="state_dir"):
        reach_bridge.read_guest_reach_connection(engine, "inst-1", state_dir="/var/lib/../etc")
    with pytest.raises(ValueError, match="timeout"):
        reach_bridge.read_guest_reach_connection(engine, "inst-1", timeout=0)


@pytest.mark.skipif(sys.platform == "win32", reason="AF_UNIX guest-agent sync test")
def test_qmp_sync_guest_drains_stale_qga_replies_before_exec() -> None:
    # Keep Unix socket path short for macOS 104-byte sun_path limit.
    with tempfile.TemporaryDirectory(prefix="sc-qga-", dir="/tmp") as raw_dir:
        sock_path = Path(raw_dir) / "qga.sock"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(sock_path))
        server.listen(2)
        server.settimeout(5.0)
        errors: list[BaseException] = []

        def serve() -> None:
            try:
                # First connection: wait_agent / sync_guest sees stale buffered replies before matching sync_id.
                conn, _ = server.accept()
                with conn:
                    line = conn.makefile("rb").readline()
                    req = json.loads(line)
                    assert req["execute"] == "guest-sync"
                    sync_id = req["arguments"]["id"]
                    conn.sendall(
                        b'{"return": {}}\n{"return": 12345}\n' + json.dumps({"return": sync_id}).encode() + b"\n"
                    )
                # Second connection: subsequent guest-exec receives a clean, synchronized reply.
                conn2, _ = server.accept()
                with conn2:
                    line2 = conn2.makefile("rb").readline()
                    req2 = json.loads(line2)
                    assert req2["execute"] == "guest-exec"
                    conn2.sendall(b'{"return": {"pid": 42}}\n')
            except BaseException as exc:  # pragma: no cover - diagnostic sink
                errors.append(exc)
            finally:
                server.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            with qmp.QMP(sock_path, timeout=2.0, guest_agent=True) as agent:
                for bad_id in (0, -5, True, "123"):
                    with pytest.raises(ValueError, match="sync_id"):
                        agent.sync_guest(bad_id)  # type: ignore[arg-type]
                agent.sync_guest(987654)
            with qmp.QMP(sock_path, timeout=2.0, guest_agent=True) as agent:
                result = agent.call("guest-exec", {"path": "/bin/true"})
                assert result == {"pid": 42}
        finally:
            thread.join(timeout=5.0)
        assert not errors, f"Fake QGA server failed: {errors}"
