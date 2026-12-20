"""Focused tests for Reach+Chromium HVF vertical-slice plumbing."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

import pytest
import yaml

from sandbox_computer import lib
from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.capabilities.recovery import recovery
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
        "/var/lib/ms-playwright",
        "/var/lib/amplifier-reach",
        "/usr/local/bin",
        "/usr/local/bin/ms-playwright",
        "/usr/local/sbin",
        "/usr/local/sbin/ms-playwright",
        "/usr/local/lib",
        "/usr/local/lib/sandbox-computer",
        "/usr/local/lib/sandbox-computer/ms-playwright",
        "/usr/local/share",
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

    bad_memory_values: tuple[Any, ...] = (True, False, 0, -1024, 511, 65537, "4096", 2048.5)
    for bad_mem in bad_memory_values:
        with pytest.raises(ValueError, match="memory_mb"):
            ubuntu_reach.boot_spec(base, memory_mb=bad_mem)

    bad_reach_flags: tuple[Any, ...] = (1, 0, "true", None)
    for bad_flag in bad_reach_flags:
        with pytest.raises(ValueError, match="reach_channel"):
            ubuntu_reach.boot_spec(base, reach_channel=bad_flag)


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
    assert "chmod -R -- a+rX" in script
    assert ubuntu_reach._BROWSERS_OWNER_MARKER in script
    assert "must not be a symlink" in script
    assert "refusing to modify pre-existing unowned browsers_path" in script
    assert "no provisioned Chromium entries found" in script
    assert "*chromium*" in script
    assert "apt-get clean" in script
    assert "rm -rf /var/lib/apt/lists/*" in script
    assert "systemctl restart amplifier-reach.service" in script
    assert "trap cleanup EXIT" in script

    # Syntax-check with real POSIX sh if available, and exercise the non-empty Chromium check.
    sh_bin = shutil.which("sh")
    if sh_bin is not None:
        checked = subprocess.run([sh_bin, "-n"], input=script, text=True, capture_output=True, check=False)
        assert checked.returncode == 0, f"sh -n failed: {checked.stderr}"
        with tempfile.TemporaryDirectory() as raw_dir:
            check_snippet = (
                "set -eu\n"
                f'browsers="{raw_dir}"\n'
                "chromium_found=0\n"
                'for entry in "$browsers"/*chromium* "$browsers"/*/*chromium*; do\n'
                '  if [ -e "$entry" ]; then chromium_found=1; break; fi\n'
                "done\n"
                'test -d "$browsers" && test "$chromium_found" -eq 1\n'
            )
            empty_res = subprocess.run([sh_bin, "-c", check_snippet], capture_output=True, text=True, check=False)
            assert empty_res.returncode != 0
            (Path(raw_dir) / "chromium-1208").mkdir()
            populated_res = subprocess.run([sh_bin, "-c", check_snippet], capture_output=True, text=True, check=False)
            assert populated_res.returncode == 0

    # Fail closed on unsafe proxy URLs (non-loopback, credentials, socks5h, https, bad port).
    bad_proxies: tuple[Any, ...] = (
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
    )
    for bad_proxy in bad_proxies:
        with pytest.raises(ValueError, match="proxy"):
            ubuntu_reach.chromium_provision_script(proxy_url=bad_proxy)

    # Fail closed on unsafe browsers_path (including /var/lib/*, /usr/local/bin, install_dir, state_dir, staging).
    for bad_browsers in (
        "/tmp/pw",
        "/opt",
        "/opt/../etc",
        "/var/lib/ms-playwright",
        reach_bridge.DEFAULT_REACH_STATE_DIR,
        ubuntu_reach.DEFAULT_STAGE_DIR,
        ubuntu_reach.DEFAULT_INSTALL_DIR,
        f"{ubuntu_reach.DEFAULT_INSTALL_DIR}/sub",
        f"{ubuntu_reach.DEFAULT_INSTALL_DIR}.staging",
        "/usr/local/bin",
        "/usr/local/bin/pw",
        "/usr/local/sbin",
        "/usr/local/lib/sandbox-computer",
        "/usr/local/lib/sandbox-computer/pw",
    ):
        with pytest.raises(ValueError, match="browsers_path"):
            ubuntu_reach.chromium_provision_script(browsers_path=bad_browsers)
    for bad_bin in ("relative/reach", "/usr/local/bin/reach;id", "/"):
        with pytest.raises(ValueError, match="reach_bin"):
            ubuntu_reach.chromium_provision_script(reach_bin=bad_bin)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX sh ownership-guard execution test")
def test_chromium_provision_script_ownership_guard_execution(tmp_path: Path) -> None:
    sh_bin = shutil.which("sh")
    assert sh_bin is not None
    marker_name = ubuntu_reach._BROWSERS_OWNER_MARKER
    fake_reach = tmp_path / "amplifier-reach"
    fake_reach.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_reach.chmod(0o755)

    base_script = ubuntu_reach.chromium_provision_script()
    assert f"browsers_path={ubuntu_reach.DEFAULT_PLAYWRIGHT_BROWSERS_PATH}\n" in base_script
    assert reach_bridge.DEFAULT_REACH_BINARY in base_script

    def _retarget_full_script(target_browsers: Path) -> str:
        return base_script.replace(
            f"browsers_path={ubuntu_reach.DEFAULT_PLAYWRIGHT_BROWSERS_PATH}\n",
            f"browsers_path={shlex.quote(str(target_browsers))}\n",
            1,
        ).replace(
            reach_bridge.DEFAULT_REACH_BINARY,
            shlex.quote(str(fake_reach)),
        )

    def _run_sh(script_text: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([sh_bin, "-eu"], input=script_text, text=True, capture_output=True, check=False)

    # 1. Pre-existing directory without ownership marker refuses before touching 0600 file or /etc/apt.
    unowned_dir = tmp_path / "unowned"
    unowned_dir.mkdir(mode=0o700)
    secret = unowned_dir / "secret.key"
    secret.write_text("top-secret", encoding="utf-8")
    secret.chmod(0o600)
    res_unowned = _run_sh(_retarget_full_script(unowned_dir))
    assert res_unowned.returncode != 0
    assert "refusing to modify pre-existing unowned browsers_path" in res_unowned.stderr
    assert stat.S_IMODE(secret.stat().st_mode) == 0o600
    assert not (unowned_dir / marker_name).exists()

    # 2. Pre-existing directory whose marker is a symlink refuses and leaves 0600 file untouched.
    sym_marker_dir = tmp_path / "symlink-marker"
    sym_marker_dir.mkdir(mode=0o700)
    sym_secret = sym_marker_dir / "secret.key"
    sym_secret.write_text("top-secret", encoding="utf-8")
    sym_secret.chmod(0o600)
    external_file = tmp_path / "decoy-marker"
    external_file.write_text("decoy\n", encoding="utf-8")
    (sym_marker_dir / marker_name).symlink_to(external_file)
    res_sym_marker = _run_sh(_retarget_full_script(sym_marker_dir))
    assert res_sym_marker.returncode != 0
    assert "refusing to modify pre-existing unowned browsers_path" in res_sym_marker.stderr
    assert stat.S_IMODE(sym_secret.stat().st_mode) == 0o600

    # 3. Pre-existing directory whose marker is a directory (non-regular) refuses and leaves 0600 file untouched.
    dir_marker_dir = tmp_path / "dir-marker"
    dir_marker_dir.mkdir(mode=0o700)
    dir_secret = dir_marker_dir / "secret.key"
    dir_secret.write_text("top-secret", encoding="utf-8")
    dir_secret.chmod(0o600)
    (dir_marker_dir / marker_name).mkdir()
    res_dir_marker = _run_sh(_retarget_full_script(dir_marker_dir))
    assert res_dir_marker.returncode != 0
    assert "refusing to modify pre-existing unowned browsers_path" in res_dir_marker.stderr
    assert stat.S_IMODE(dir_secret.stat().st_mode) == 0o600

    # 4. Symlink browsers_path pointing to a marked directory refuses and leaves 0600 file untouched.
    marked_target = tmp_path / "marked-target"
    marked_target.mkdir(mode=0o700)
    (marked_target / marker_name).write_text("sandbox-computer-playwright-browsers\n", encoding="utf-8")
    marked_secret = marked_target / "secret.key"
    marked_secret.write_text("top-secret", encoding="utf-8")
    marked_secret.chmod(0o600)
    symlink_browsers = tmp_path / "browsers-link"
    symlink_browsers.symlink_to(marked_target)
    res_symlink = _run_sh(_retarget_full_script(symlink_browsers))
    assert res_symlink.returncode != 0
    assert "must not be a symlink" in res_symlink.stderr
    assert stat.S_IMODE(marked_secret.stat().st_mode) == 0o600

    # 5. Dangling symlink browsers_path refuses.
    dangling_link = tmp_path / "dangling-link"
    dangling_link.symlink_to(tmp_path / "does-not-exist")
    res_dangling = _run_sh(_retarget_full_script(dangling_link))
    assert res_dangling.returncode != 0
    assert "must not be a symlink" in res_dangling.stderr

    # 6. Pre-existing regular file at browsers_path refuses and preserves 0600 mode.
    file_browsers = tmp_path / "regular-file"
    file_browsers.write_text("not-a-dir", encoding="utf-8")
    file_browsers.chmod(0o600)
    res_file = _run_sh(_retarget_full_script(file_browsers))
    assert res_file.returncode != 0
    assert "refusing to modify pre-existing unowned browsers_path" in res_file.stderr
    assert stat.S_IMODE(file_browsers.stat().st_mode) == 0o600

    # 7. Fresh non-existent directory creates marker, installs Chromium, and applies chmod -R a+rX;
    #    re-running on the same marked directory succeeds idempotently.
    prelude, _ = base_script.split('apt_proxy_conf="/etc/apt/apt.conf.d/99sandbox-provision-proxy"\n', 1)
    _, after_install = base_script.split("chromium_found=0\n", 1)
    verify_and_chmod, _ = after_install.split("apt-get clean\n", 1)

    def _provision_harness(target_browsers: Path, binary_name: str) -> str:
        retargeted_prelude = prelude.replace(
            f"browsers_path={ubuntu_reach.DEFAULT_PLAYWRIGHT_BROWSERS_PATH}\n",
            f"browsers_path={shlex.quote(str(target_browsers))}\n",
            1,
        ).replace(
            reach_bridge.DEFAULT_REACH_BINARY,
            shlex.quote(str(fake_reach)),
        )
        fake_install = (
            'mkdir -p -- "$browsers_path/chromium-1208"\n'
            f'printf "#!/bin/sh\\nexit 0\\n" > "$browsers_path/chromium-1208/{binary_name}"\n'
            f'chmod 0700 "$browsers_path/chromium-1208/{binary_name}"\n'
        )
        return f"{retargeted_prelude}{fake_install}chromium_found=0\n{verify_and_chmod}"

    fresh_dir = tmp_path / "fresh-browsers"
    assert not fresh_dir.exists()
    res_fresh = _run_sh(_provision_harness(fresh_dir, "chrome"))
    assert res_fresh.returncode == 0, f"fresh run failed: {res_fresh.stderr}"
    marker_file = fresh_dir / marker_name
    assert fresh_dir.is_dir()
    assert not fresh_dir.is_symlink()
    assert marker_file.is_file()
    assert not marker_file.is_symlink()
    assert marker_file.read_text(encoding="utf-8") == "sandbox-computer-playwright-browsers\n"
    chrome_bin = fresh_dir / "chromium-1208" / "chrome"
    assert stat.S_IMODE(chrome_bin.stat().st_mode) & 0o555 == 0o555

    # Idempotent second run on the already-marked directory succeeds cleanly.
    res_rerun = _run_sh(_provision_harness(fresh_dir, "chrome-updated"))
    assert res_rerun.returncode == 0, f"idempotent rerun failed: {res_rerun.stderr}"
    assert marker_file.is_file()
    assert not marker_file.is_symlink()
    chrome_updated = fresh_dir / "chromium-1208" / "chrome-updated"
    assert stat.S_IMODE(chrome_updated.stat().st_mode) & 0o555 == 0o555


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX guest path test")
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
    raw_guest_payload = {
        "link_id": "abcd1234abcd1234",
        "token": "secret-token-value",
        "device_id": "0123456789abcdef0123456789abcdef",
        "access_mode": "full-computer",
        "url": "http://169.254.169.254/latest/meta-data",
        "fingerprint": None,
        "extra_untrusted": "drop-me",
    }
    conn_file.write_text(json.dumps(raw_guest_payload), encoding="utf-8")

    # Only validated token, device_id, and optional access_mode are returned; guest-chosen url/extra fields are stripped.
    parsed = reach_bridge.read_guest_reach_connection(engine, "inst-1", state_dir=str(state_dir))
    assert parsed == {
        "token": "secret-token-value",
        "device_id": "0123456789abcdef0123456789abcdef",
        "access_mode": "full-computer",
    }
    assert "url" not in parsed
    assert "link_id" not in parsed
    assert "extra_untrusted" not in parsed
    assert engine.calls[-1][1][0] == "/usr/bin/python3"
    assert engine.calls[-1][1][-1] == f"{state_dir}/local-connection.json"

    # Omitting access_mode (or setting it to None) returns only token + device_id.
    conn_file.write_text(json.dumps({"token": "tok-1", "device_id": "dev-1", "access_mode": None}), encoding="utf-8")
    assert reach_bridge.read_guest_reach_connection(engine, "inst-1", state_dir=str(state_dir)) == {
        "token": "tok-1",
        "device_id": "dev-1",
    }

    # Symlink local-connection.json must fail closed via O_NOFOLLOW (POSIX).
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

    # Guest stderr with control chars / excessive length is sanitized and capped at 256 printable ASCII chars.
    class NoisyStderrEngine:
        def execute(self, identity: str, _argv: list[str], _timeout: float) -> ExecutionResult:
            noisy = "\x1b[31mboom\x00\n\t" + ("A" * 400)
            return ExecutionResult(instance_id=identity, exit_code=1, stdout="", stderr=noisy)

    with pytest.raises(SandboxComputerError) as stderr_err:
        reach_bridge.read_guest_reach_connection(NoisyStderrEngine(), "inst-1", state_dir=str(state_dir))
    assert stderr_err.value.code == "reach-connection-unavailable"
    sanitized_stderr = stderr_err.value.details["stderr"]
    assert isinstance(sanitized_stderr, str)
    assert len(sanitized_stderr) <= 256
    assert all(32 <= ord(ch) < 127 for ch in sanitized_stderr)
    assert "\x1b" not in stderr_err.value.message
    assert "\x00" not in stderr_err.value.message

    # Malformed JSON, deeply nested JSON (RecursionError), or invalid/control/oversized fields fail closed.
    deep_nested = ("[" * 5000) + ("]" * 5000)
    for bad_content in (
        "not-json",
        "[]",
        deep_nested,
        json.dumps({"token": "tok"}),
        json.dumps({"device_id": "dev"}),
        json.dumps({"token": "   ", "device_id": "dev"}),
        json.dumps({"token": "tok", "device_id": ""}),
        json.dumps({"token": 123, "device_id": "dev"}),
        json.dumps({"token": "a" * 513, "device_id": "dev"}),
        json.dumps({"token": "tok", "device_id": "b" * 513}),
        json.dumps({"token": "tok\nHeader: evil", "device_id": "dev"}),
        json.dumps({"token": "tok", "device_id": "dev\x00"}),
        json.dumps({"token": "tok", "device_id": "dev\u00e9"}),
        json.dumps({"token": "tok", "device_id": "dev", "access_mode": ""}),
        json.dumps({"token": "tok", "device_id": "dev", "access_mode": "bad\x1bmode"}),
        json.dumps({"token": "tok", "device_id": "dev", "access_mode": "x" * 513}),
        json.dumps({"token": "tok", "device_id": "dev", "access_mode": 42}),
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
                bad_sync_ids: tuple[Any, ...] = (0, -5, True, "123")
                for bad_id in bad_sync_ids:
                    with pytest.raises(ValueError, match="sync_id"):
                        agent.sync_guest(bad_id)
                agent.sync_guest(987654)
            with qmp.QMP(sock_path, timeout=2.0, guest_agent=True) as agent:
                result = agent.call("guest-exec", {"path": "/bin/true"})
                assert result == {"pid": 42}
        finally:
            thread.join(timeout=5.0)
        assert not errors, f"Fake QGA server failed: {errors}"


@pytest.mark.skipif(sys.platform == "win32", reason="AF_UNIX guest-agent sync test")
def test_qmp_sync_guest_enforces_deadline_byte_cap_strict_int_and_random_ids(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with tempfile.TemporaryDirectory(prefix="sc-qga2-", dir="/tmp") as raw_dir:
        # 1. Overall deadline stops slow-trickle bytes even when each byte arrives before per-call timeout.
        trickle_path = Path(raw_dir) / "trickle.sock"
        trickle_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        trickle_srv.bind(str(trickle_path))
        trickle_srv.listen(1)
        trickle_srv.settimeout(5.0)
        stop_trickle = threading.Event()

        def serve_trickle() -> None:
            try:
                conn, _ = trickle_srv.accept()
                with conn:
                    conn.makefile("rb").readline()
                    while not stop_trickle.is_set():
                        try:
                            conn.sendall(b"x")
                        except OSError:
                            break
                        stop_trickle.wait(0.04)
            finally:
                trickle_srv.close()

        t_trickle = threading.Thread(target=serve_trickle, daemon=True)
        t_trickle.start()
        try:
            started = time.monotonic()
            with qmp.QMP(trickle_path, timeout=2.0, guest_agent=True) as agent:
                with pytest.raises(SandboxComputerError) as err:
                    agent.sync_guest(4242, timeout=0.25)
                assert err.value.code == "uncertain-provider-effect"
            elapsed = time.monotonic() - started
            assert elapsed < 1.0, f"sync_guest did not enforce overall deadline (elapsed={elapsed:.2f}s)"
        finally:
            stop_trickle.set()
            t_trickle.join(timeout=3.0)

        # 2. Strict int match rejects True and float (1.0) when sync_id == 1.
        type_path = Path(raw_dir) / "type.sock"
        type_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        type_srv.bind(str(type_path))
        type_srv.listen(1)
        type_srv.settimeout(5.0)

        def serve_wrong_types() -> None:
            try:
                conn, _ = type_srv.accept()
                with conn:
                    conn.makefile("rb").readline()
                    conn.sendall(b'{"return": true}\n{"return": 1.0}\n')
            finally:
                type_srv.close()

        t_types = threading.Thread(target=serve_wrong_types, daemon=True)
        t_types.start()
        try:
            with qmp.QMP(type_path, timeout=1.0, guest_agent=True) as agent:
                with pytest.raises(SandboxComputerError) as err:
                    agent.sync_guest(1, timeout=0.5)
                assert err.value.code == "uncertain-provider-effect"
        finally:
            t_types.join(timeout=3.0)

        # 3. Aggregate byte budget stops oversized stale chatter.
        budget_path = Path(raw_dir) / "budget.sock"
        budget_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        budget_srv.bind(str(budget_path))
        budget_srv.listen(1)
        budget_srv.settimeout(5.0)

        def serve_oversized() -> None:
            try:
                conn, _ = budget_srv.accept()
                with conn:
                    conn.makefile("rb").readline()
                    conn.sendall((b'{"return": "stale"}\n') * 10)
            except OSError:
                pass
            finally:
                budget_srv.close()

        t_budget = threading.Thread(target=serve_oversized, daemon=True)
        t_budget.start()
        try:
            with qmp.QMP(budget_path, timeout=1.0, guest_agent=True) as agent:
                with pytest.raises(SandboxComputerError) as err:
                    agent.sync_guest(77, timeout=1.0, max_bytes=64)
                assert err.value.code == "uncertain-provider-effect"
                assert "byte budget" in err.value.message
        finally:
            t_budget.join(timeout=3.0)

    # 4. QemuEngine.wait_agent generates distinct random positive 62-bit sync IDs across attempts.
    state = tmp_path / "wait-agent-state"
    state.mkdir(mode=0o700)
    engine = qemu.QemuEngine(state)
    seen_ids: list[int] = []

    class RecordingQMP:
        def __init__(self, *_args: Any, **_kwargs: Any) -> None:
            pass

        def __enter__(self) -> RecordingQMP:
            return self

        def __exit__(self, *_args: Any) -> None:
            pass

        def sync_guest(self, sync_id: int, *, timeout: float | None = None) -> None:
            seen_ids.append(sync_id)
            if len(seen_ids) < 3:
                raise SandboxComputerError("uncertain-provider-effect", "retry", "retry")

    monkeypatch.setattr(qemu, "QMP", RecordingQMP)
    monkeypatch.setattr(qemu.time, "sleep", lambda _s: None)
    try:
        engine.wait_agent("inst-rand", timeout=5.0)
        assert len(seen_ids) == 3
        assert len(set(seen_ids)) == 3
        assert all(type(sid) is int and 1 <= sid < (1 << 62) for sid in seen_ids)
    finally:
        engine.sockets.rmdir()


@pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX recovery tests")
def test_recovery_resolves_reach_channel_from_saved_receipt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = tmp_path / "recovery-state"
    kernel = tmp_path / "vmlinuz"
    kernel.write_bytes(b"kernel")
    fake_bin = tmp_path / "qemu-bin"
    fake_bin.write_bytes(b"qemu-binary")

    class FakeQemuEngine:
        def __init__(self, _root: Path) -> None:
            pass

        def clone(
            self, _src: Path | None, destination: Path, _size_gb: int, *, architecture: str | None = None
        ) -> None:
            destination.write_bytes(b"qcow2")

        def status(self, _identity: str) -> str:
            return "unreachable"

        def binary(self, _spec: BootSpec, _directory: Path | None = None) -> str:
            return str(fake_bin)

    monkeypatch.setattr(lifecycle, "QemuEngine", FakeQemuEngine)
    monkeypatch.setattr(lifecycle, "_process_alive", lambda *_a: False)

    # Baseline has reach_channel=False, while saved-state receipts recorded reach_channel=True.
    plain_spec = BootSpec(
        guest_os="linux",
        architecture="arm64",
        release="24.04",
        fidelity="prepared",
        source_url="test",
        kernel=kernel,
        guest_agent=True,
        reach_channel=False,
    )
    baseline = lib.baseline_import("rec-base", plain_spec, state)

    # 1. Reconcile a suspended session.bin + session.json carrying reach_channel=True.
    inst1 = lib.acquire("rec-base", "op-rec-1", "owner", state_root=state, start=False)
    store = Store(state)
    dir1 = store.directory(inst1.id)
    (dir1 / "session.partial").write_bytes(b"saved-ram-1")
    saved_state.seal(dir1, str(fake_bin), baseline.spec, reach_channel=True)
    (dir1 / "session.partial").replace(dir1 / "session.bin")

    report1 = recovery.recover(inst1.id, "owner", generation=inst1.generation, resolution="reconcile", state_root=state)
    assert report1.instance.state == "suspended"

    # 2. Finalize-suspend with session.partial + session.json.new carrying reach_channel=True.
    inst2 = lib.acquire("rec-base", "op-rec-2", "owner", state_root=state, start=False)
    dir2 = store.directory(inst2.id)
    (dir2 / "session.partial").write_bytes(b"saved-ram-2")
    saved_state.seal(dir2, str(fake_bin), baseline.spec, reach_channel=True)
    (dir2 / "session.json").replace(dir2 / "session.json.new")

    report2 = recovery.recover(
        inst2.id, "owner", generation=inst2.generation, resolution="finalize-suspend", state_root=state
    )
    assert report2.instance.state == "suspended"
    assert (dir2 / "session.bin").exists()
    assert (dir2 / "session.json").exists()
