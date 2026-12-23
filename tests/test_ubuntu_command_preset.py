"""Fixed offline input binding and existing import recovery; no live guest claims."""

import base64
import copy
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest
from typer.testing import CliRunner
import yaml

from sandbox_computer import lib
from sandbox_computer.capabilities.sources import onboarding, sources, ubuntu_command
from sandbox_computer.cli import app
from sandbox_computer.engines import qemu_tools
from sandbox_computer.runtime.models import ManagedBaseline
from sandbox_computer.runtime.store import Store, digest, now
from sandbox_computer.schemas import SandboxComputerError

pytestmark = pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX source onboarding owner")


@pytest.fixture
def preset(tmp_path, monkeypatch):
    lock = copy.deepcopy(ubuntu_command.locked_inputs()[0])
    disk = tmp_path / "synthetic.qcow2"
    disk.write_bytes(b"synthetic disk; never booted")
    packages = []
    for recipe in lock["architectures"].values():
        recipe["image"].update(sha256=digest(disk), bytes=disk.stat().st_size)
        for index, item in enumerate(recipe["packages"]):
            raw = f"synthetic offline package {index}".encode()
            item.update(sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw))
            if len(packages) < 2:
                packages.append(raw)
    monkeypatch.setattr(
        ubuntu_command, "locked_inputs", lambda: (lock, hashlib.sha256(json.dumps(lock).encode()).hexdigest())
    )
    monkeypatch.setattr(ubuntu_command.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(ubuntu_command.platform, "system", lambda: "Linux")
    monkeypatch.setattr(ubuntu_command.os, "access", lambda *args: True)
    system = tmp_path / "synthetic-system"
    image = tmp_path / "synthetic-image"
    seed = tmp_path / "synthetic-xorriso"
    for path in (system, image, seed):
        path.write_bytes(b"synthetic executable identity; never run")
        path.chmod(0o755)

    def select_tools(architecture, *, seed=False, firmware=False):
        if firmware:
            raise SandboxComputerError("missing-prerequisite", "Explicit UEFI firmware required", "Supply the pair.")
        return qemu_tools.ToolSet(architecture, system, image, "11.1.4", xorriso=seed_tool, xorriso_version="1.5.6")

    seed_tool = seed
    monkeypatch.setattr(qemu_tools, "resolve", select_tools)
    calls = []

    def fetch(record, state_root):
        calls.append("image")
        return {"path": str(disk), "sha256": digest(disk)}

    def materialize(store, spec, selection):
        calls.append("seed")
        spec.answer_iso.parent.mkdir(exist_ok=True)
        spec.answer_iso.write_bytes(b"synthetic fixed seed")
        return digest(spec.answer_iso)

    def import_baseline(identity, spec, state_root, source_provenance, *, engine_tools=None):
        calls.append("import")
        store = Store(state_root)
        directory = store.root / "baselines" / (identity + "-r1")
        directory.mkdir()
        target = directory / "disk.qcow2"
        shutil.copyfile(spec.disk, target)
        hashes = {"disk.qcow2": digest(target)}
        updates = {"disk": target}
        if spec.answer_iso is not None:
            seed = directory / "answer_iso"
            shutil.copyfile(spec.answer_iso, seed)
            hashes["answer_iso"] = digest(seed)
            updates["answer_iso"] = seed
        baseline = ManagedBaseline(
            id=identity,
            revision=1,
            spec=spec.model_copy(update=updates),
            sha256=hashes,
            created_at=now(),
            provenance=source_provenance,
        )
        store.save_baseline(baseline)
        return baseline

    monkeypatch.setattr(sources, "fetch_source", fetch)
    monkeypatch.setattr(onboarding.lifecycle, "import_baseline", import_baseline)
    return tmp_path / "state", lock, packages, calls, materialize


def run(preset, **changes):
    return lib.source_onboard(
        name="ubuntu-command", operation_id="prepare-one", preset="ubuntu-command", state_root=preset[0], **changes
    )


def test_plan_discloses_fixed_source_and_missing_tools_without_fetch_import_or_seed(preset, monkeypatch):
    def missing(*_args, **_kwargs):
        raise SandboxComputerError(
            "missing-prerequisite",
            "Tools absent",
            "Supply verified tools.",
            details={"missing": ["qemu-img", "qemu-system-x86_64", "xorriso"]},
        )

    monkeypatch.setattr(qemu_tools, "resolve", missing)
    result = run(preset)
    assert result["action"] == "plan"
    assert result["preset"]["missing_prerequisites"] == ["qemu-img", "qemu-system-x86_64", "xorriso"]
    assert result["preset"]["licensing"]["eligible"] is True
    assert result["spec"]["guest_agent"]
    assert result["spec"]["guest_python"]
    assert result["spec"]["desktop"] is False
    assert result["spec"]["network_proxy"] is False
    assert not Path(result["spec"]["answer_iso"]).exists()
    assert preset[3] == []
    assert Store(preset[0]).baselines() == []
    with pytest.raises(SandboxComputerError, match="needs") as failed:
        run(preset, action="apply")
    assert failed.value.code == "missing-prerequisite"
    assert preset[3] == []


def test_preset_import_uses_original_pin_qualify_and_no_replay_owner(preset, monkeypatch):
    monkeypatch.setattr(ubuntu_command, "materialize_seed", preset[4])
    result = run(preset, action="apply")
    assert result["stage"] == "imported-unobserved"
    assert result["preset"] == "ubuntu-command"
    assert result["input_hashes"]["answer_iso"]
    assert preset[3] == ["seed", "image", "import"]
    assert run(preset, action="apply") == result
    assert run(preset, action="reconcile") == result
    baseline = Store(preset[0]).baseline("ubuntu-command", 1)
    assert baseline.protected
    assert baseline.provenance["source_identity"] == "not-observed"
    assert baseline.spec.guest_python
    assert baseline.spec.guest_agent
    assert run(preset, action="unpin")["stage"] == "unlinked"
    assert preset[3] == ["seed", "image", "import"]


def test_preset_lost_import_ack_reconciles_without_build_fetch_or_import(preset, monkeypatch):
    monkeypatch.setattr(ubuntu_command, "materialize_seed", preset[4])
    finish = onboarding._finish
    monkeypatch.setattr(onboarding, "_finish", lambda *args: (_ for _ in ()).throw(RuntimeError("lost ack")))
    with pytest.raises(RuntimeError, match="lost ack"):
        run(preset, action="apply")
    monkeypatch.setattr(onboarding, "_finish", finish)
    assert run(preset, action="reconcile")["revision"] == 1
    assert preset[3] == ["seed", "image", "import"]


def test_changed_recipe_refused_before_new_downloads_or_seed(preset, monkeypatch):
    monkeypatch.setattr(ubuntu_command, "materialize_seed", preset[4])
    run(preset, action="apply")
    preset[1]["architectures"]["x86_64"]["packages"][0]["version"] = "different"
    with pytest.raises(SandboxComputerError) as failed:
        run(preset, action="apply")
    assert failed.value.code == "operation-conflict"
    assert preset[3] == ["seed", "image", "import"]


@pytest.mark.parametrize("change", ["recipe", "engine-removed"])
def test_completed_preset_unpins_after_sdk_or_engine_update(preset, monkeypatch, change):
    monkeypatch.setattr(ubuntu_command, "materialize_seed", preset[4])
    original = run(preset, action="apply")
    if change == "recipe":
        monkeypatch.setattr(ubuntu_command, "META_DATA", ubuntu_command.META_DATA + "# updated recipe\n")
    else:
        tools = qemu_tools.resolve("x86_64", seed=True)
        for path in (tools.system, tools.image, tools.xorriso):
            assert path is not None
            path.unlink()

    result = run(preset, action="unpin")

    assert result == {**original, "stage": "unlinked", "unlinked_at": result["unlinked_at"]}
    assert preset[3] == ["seed", "image", "import"]
    assert Store(preset[0]).baseline("ubuntu-command", 1).protected
    with pytest.raises((SandboxComputerError, OSError)):
        run(preset, action="apply")
    assert preset[3] == ["seed", "image", "import"]


def test_public_cli_unpins_by_recorded_identity_without_preparation(preset, monkeypatch):
    monkeypatch.setattr(ubuntu_command, "materialize_seed", preset[4])
    original = run(preset, action="apply")

    def no_selection(*_args, **_kwargs):
        raise AssertionError("Unpin must not select today's recipe or engines")

    monkeypatch.setattr(ubuntu_command, "select", no_selection)
    result = CliRunner().invoke(
        app,
        [
            "source-onboard",
            "--name",
            "ubuntu-command",
            "--operation-id",
            "prepare-one",
            "--action",
            "unpin",
            "--state-root",
            str(preset[0]),
        ],
    )

    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["token"] == original["token"]
    assert json.loads(result.output)["stage"] == "unlinked"
    assert preset[3] == ["seed", "image", "import"]


def test_preset_refuses_caller_media_and_never_falls_back_to_emulation(preset):
    with pytest.raises(SandboxComputerError) as failed:
        run(preset, record=ubuntu_command.source_record("x86_64"))
    assert failed.value.code == "invalid-onboarding-request"
    plan = run(preset, architecture="arm64")
    assert "same-architecture host" in plan["preset"]["missing_prerequisites"]
    assert any("UEFI" in item for item in plan["preset"]["missing_prerequisites"])
    with pytest.raises(SandboxComputerError) as failed:
        run(preset, action="apply", architecture="arm64")
    assert failed.value.code == "missing-prerequisite"
    assert preset[3] == []


def test_shipped_record_does_not_accept_changed_image_claim(preset):
    record = ubuntu_command.source_record("arm64").model_copy(
        update={"media_url": "https://cloud-images.ubuntu.com/other.img"}
    )
    with pytest.raises(SandboxComputerError) as failed:
        onboarding._record(Store(preset[0]), record)
    assert failed.value.code == "source-provenance-invalid"


def test_package_hash_failure_precedes_seed_image_or_import(preset, monkeypatch):
    class Response(io.BytesIO):
        url = preset[1]["architectures"]["x86_64"]["packages"][0]["url"]

    monkeypatch.setattr(sources, "_open", lambda *_args: Response(b"wrong package"))
    with pytest.raises(SandboxComputerError) as failed:
        run(preset, action="apply")
    assert failed.value.code == "source-hash-mismatch"
    assert preset[3] == []
    assert not list((preset[0] / "sources").glob("*.iso"))
    assert Store(preset[0]).baselines() == []


def test_changed_firmware_does_not_reuse_an_import(preset, tmp_path, monkeypatch):
    monkeypatch.setattr(ubuntu_command, "materialize_seed", preset[4])
    firmware = tmp_path / "firmware"
    firmware.write_bytes(b"original explicitly provided firmware")
    run(preset, action="apply", firmware=firmware)
    firmware.write_bytes(b"changed firmware")
    with pytest.raises(SandboxComputerError) as failed:
        run(preset, action="apply", firmware=firmware)
    assert failed.value.code == "operation-conflict"
    assert preset[3] == ["seed", "image", "import"]


def test_arm_included_pair_is_used_only_when_both_explicit_inputs_absent(preset, tmp_path, monkeypatch):
    from dataclasses import replace

    installed = qemu_tools.resolve("arm64", seed=True)
    assert installed.xorriso is not None
    prefix = tmp_path / "included"
    data = prefix / "share/qemu"
    data.mkdir(parents=True)
    for name in ("edk2-aarch64-code.fd", "edk2-arm-vars.fd"):
        (data / name).write_bytes(name.encode())
    (prefix / "bin").mkdir()
    for source in (installed.system, installed.image, installed.xorriso):
        shutil.copyfile(source, prefix / "bin" / source.name)
    included = replace(
        installed,
        prefix=prefix,
        system=prefix / "bin" / installed.system.name,
        image=prefix / "bin" / installed.image.name,
        xorriso=prefix / "bin" / installed.xorriso.name,
    )
    selections = []

    def selected(_architecture, *, seed, firmware):
        assert seed
        selections.append(firmware)
        return included if firmware else installed

    monkeypatch.setattr(qemu_tools, "resolve", selected)
    monkeypatch.setattr(ubuntu_command.platform, "machine", lambda: "aarch64")
    first = run(preset, architecture="arm64")
    assert first["preset"]["missing_prerequisites"] == []
    assert first["spec"]["firmware"] == str(data / "edk2-aarch64-code.fd")
    assert first["spec"]["firmware_vars"] == str(data / "edk2-arm-vars.fd")
    explicit = tmp_path / "explicit-code"
    variables = tmp_path / "explicit-vars"
    explicit.write_bytes(b"caller code")
    variables.write_bytes(b"caller variable template")
    second = run(preset, architecture="arm64", firmware=explicit, firmware_vars=variables)
    assert second["spec"]["firmware"] == str(explicit)
    assert second["spec"]["firmware_vars"] == str(variables)
    assert second["preset"]["missing_prerequisites"] == []
    partial = run(preset, architecture="arm64", firmware=explicit)
    assert partial["spec"]["firmware_vars"] is None
    assert any("UEFI" in item for item in partial["preset"]["missing_prerequisites"])
    assert selections == [True, False, False]
    assert preset[3] == []


def test_changed_seed_tool_has_new_seed_identity_and_cannot_replay_same_operation(preset, monkeypatch):
    tools = qemu_tools.resolve("x86_64", seed=True)
    assert tools.xorriso is not None
    first = run(preset)
    monkeypatch.setattr(ubuntu_command, "materialize_seed", preset[4])
    run(preset, action="apply")
    tools.xorriso.write_bytes(b"different selected seed executable")
    _, second_spec, second = ubuntu_command.select(Store(preset[0]), None, None, None)
    assert first["preset"]["seed_recipe_sha256"] != second["seed_recipe_sha256"]
    assert first["spec"]["answer_iso"] != str(second_spec.answer_iso)
    with pytest.raises(SandboxComputerError) as failed:
        run(preset, action="apply")
    assert failed.value.code == "operation-conflict"
    assert preset[3] == ["seed", "image", "import"]


@pytest.mark.parametrize("name", ["system", "xorriso"])
def test_selected_tool_change_refuses_before_package_fetch_or_seed_write(preset, monkeypatch, name):
    store = Store(preset[0])
    _, spec, selection = ubuntu_command.select(store, None, None, None)
    tool = qemu_tools.resolve("x86_64", seed=True)
    getattr(tool, name).write_bytes(b"changed since selection")
    monkeypatch.setattr(sources, "_fetch_verified", lambda *_a, **_k: pytest.fail("Must refuse before fetching"))
    with pytest.raises(SandboxComputerError) as failed:
        ubuntu_command.materialize_seed(store, spec, selection)
    assert failed.value.code == ("source-seed-tool-changed" if name == "xorriso" else "engine-runtime-changed")
    assert not spec.answer_iso.exists()
    assert preset[3] == []


def test_fixed_seed_is_offline_and_verifies_packages_before_agent_start(preset):
    recipe = preset[1]["architectures"]["x86_64"]
    files = ubuntu_command.seed_files(recipe, preset[2])
    assert set(files) == {"meta-data", "network-config", "user-data"}
    assert yaml.safe_load(files["meta-data"])["dsmode"] == "local"
    config = yaml.safe_load(files["user-data"])
    assert config["package_update"] is False
    assert config["package_upgrade"] is False
    assert config["users"][0]["lock_passwd"] is True
    assert not config["ssh_pwauth"]
    assert config["disable_root"]
    assert yaml.safe_load(files["network-config"]) == {"version": 2, "ethernets": {}}
    for item, expected in zip(config["write_files"], preset[2], strict=True):
        assert base64.b64decode(item["content"], validate=True) == expected
        assert item["permissions"] == "0600"
    command = config["runcmd"][0]
    assert command[:3] == ["sh", "-eu", "-c"]
    assert (
        command[3].index("dpkg --install")
        < command[3].index("dpkg --audit")
        < command[3].index("systemctl start qemu-guest-agent")
    )
    assert all(term not in command[3] for term in ("apt ", "pip ", "curl ", "wget "))
    subprocess.run(["sh", "-n"], input=command[3], text=True, check=True)
    with pytest.raises(SandboxComputerError):
        ubuntu_command.seed_files(recipe, [b"changed", preset[2][1]])


def test_changed_init_mode_cannot_reuse_the_original_source_operation(preset, monkeypatch):
    local_metadata = ubuntu_command.META_DATA
    monkeypatch.setattr(ubuntu_command, "META_DATA", local_metadata.replace("dsmode: local\n", ""))
    monkeypatch.setattr(ubuntu_command, "materialize_seed", preset[4])
    original = run(preset)
    run(preset, action="apply")
    monkeypatch.setattr(ubuntu_command, "META_DATA", local_metadata)
    corrected = ubuntu_command.select(Store(preset[0]), "x86_64", None, None)[2]
    assert corrected["seed_recipe_sha256"] != original["preset"]["seed_recipe_sha256"]
    with pytest.raises(SandboxComputerError) as failed:
        run(preset, action="apply")
    assert failed.value.code == "operation-conflict"
    assert preset[3] == ["seed", "image", "import"]


@pytest.mark.skipif(shutil.which("xorriso") is None, reason="Actual seed roundtrip needs existing xorriso")
def test_actual_seed_has_only_fixed_files_is_repeatable_and_refuses_edited_cache(preset, tmp_path, monkeypatch):
    from dataclasses import replace

    synthetic = qemu_tools.resolve("x86_64", seed=True)
    installed_seed = shutil.which("xorriso")
    assert installed_seed is not None
    real_seed = Path(installed_seed).resolve()
    monkeypatch.setattr(qemu_tools, "resolve", lambda *_args, **_kwargs: replace(synthetic, xorriso=real_seed))
    store = Store(preset[0])
    _, spec, selection = ubuntu_command.select(store, None, None, None)
    paths = {}
    for index, item in enumerate(selection["packages"]):
        path = tmp_path / (str(index) + ".deb")
        path.write_bytes(preset[2][index])
        paths[item["sha256"]] = path
    monkeypatch.setattr(sources, "_fetch_verified", lambda _url, sha, *_args, **_kwargs: {"path": str(paths[sha])})
    spec.answer_iso.parent.mkdir(exist_ok=True)
    first = ubuntu_command.materialize_seed(store, spec, selection)
    assert ubuntu_command.materialize_seed(store, spec, selection) == first
    extracted = tmp_path / "extracted"
    subprocess.run(
        ["xorriso", "-osirrox", "on", "-indev", str(spec.answer_iso), "-extract", "/", str(extracted)],
        check=True,
        capture_output=True,
    )
    expected = ubuntu_command.seed_files(selection, preset[2])
    assert {p.name: p.read_bytes() for p in extracted.iterdir()} == expected
    assert list((store.root / "staging").iterdir()) == []
    spec.answer_iso.write_bytes(b"edited")
    with pytest.raises(SandboxComputerError) as failed:
        ubuntu_command.materialize_seed(store, spec, selection)
    assert failed.value.code == "cached-seed-changed"
    assert spec.answer_iso.read_bytes() == b"edited"


def test_cli_preset_delegates_without_manual_spec_or_eligibility_checkboxes(preset):
    result = CliRunner().invoke(
        app,
        [
            "source-onboard",
            "--preset",
            "ubuntu-command",
            "--name",
            "ubuntu-command",
            "--operation-id",
            "prepare-one",
            "--state-root",
            str(preset[0]),
        ],
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["preset"]["licensing"]["no_charge"] is True
    assert preset[3] == []


def _fake_reach_archive(tmp_path: Path) -> tuple[Path, str, int]:
    import tarfile

    archive_path = tmp_path / "fake-reach.tar.gz"
    with tarfile.open(archive_path, "w:gz") as tar:
        payload = b"#!/bin/sh\necho reach\n"
        info = tarfile.TarInfo("amplifier-reach/amplifier-reach")
        info.size = len(payload)
        info.mode = 0o755
        tar.addfile(info, io.BytesIO(payload))
    raw = archive_path.read_bytes()
    return archive_path, hashlib.sha256(raw).hexdigest(), len(raw)


def _install_fake_bake_runtime(monkeypatch, tmp_path: Path, *, fail_step: str | None = None):
    from sandbox_computer.capabilities.sources import ubuntu_dtu, ubuntu_reach
    from sandbox_computer.runtime.models import ExecutionResult

    archive_path, archive_sha, archive_bytes = _fake_reach_archive(tmp_path)
    pinned = copy.deepcopy(ubuntu_reach.PINNED_REACH_ARCHIVES)
    for entry in pinned.values():
        entry["sha256"] = archive_sha
        entry["bytes"] = archive_bytes
    monkeypatch.setattr(ubuntu_reach, "PINNED_REACH_ARCHIVES", pinned)

    events: list[tuple] = []

    def fake_fetch_verified(
        url, expected_sha256, state_root, max_bytes, allowed, *, suffix=".img", expected_bytes=None
    ):
        events.append(("fetch_reach", url, expected_sha256, set(allowed), suffix, expected_bytes))
        return {"path": str(archive_path), "sha256": expected_sha256, "cached": True}

    monkeypatch.setattr(sources, "_fetch_verified", fake_fetch_verified)

    def fake_run(argv, timeout=120):
        events.append(("qemu_img", list(argv), timeout))
        if len(argv) >= 2 and argv[1] == "create":
            Path(argv[-1]).write_bytes(b"synthetic prep overlay")
        elif len(argv) >= 2 and argv[1] == "convert":
            Path(argv[-1]).write_bytes(b"synthetic flattened baked baseline")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(onboarding, "_run", fake_run)

    class FakeBridge:
        def __init__(self, sock: Path):
            self.local_socket = sock

        def __enter__(self):
            events.append(("bridge_enter", self.local_socket))
            return self

        def __exit__(self, *_args):
            events.append(("bridge_exit", self.local_socket))

    class FakeQemuEngine:
        def __init__(self, state_root: Path):
            self.state_root = state_root
            self._running = False

        def socket(self, identity: str, name: str) -> Path:
            return tmp_path / f"{identity}-{name}.sock"

        def start(self, identity, directory, spec, *, policy="none", reach_channel=None, preview_channel=None):
            self._running = True
            events.append(
                (
                    "start",
                    identity,
                    directory,
                    policy,
                    reach_channel,
                    preview_channel,
                    spec.answer_iso,
                    (directory / "firmware-vars").exists(),
                )
            )
            return 999999

        def wait_agent(self, identity, timeout=60):
            events.append(("wait_agent", identity, timeout))

        def execute(self, identity, argv, timeout=60, input_data=None):
            events.append(("execute", identity, argv[0], argv[1] if len(argv) > 1 else "", timeout, argv))
            if argv == ["cloud-init", "status", "--wait"]:
                return ExecutionResult(
                    instance_id=identity, exit_code=1 if fail_step == "cloud-init" else 0, stdout="done", stderr=""
                )
            if argv[:3] == ["/bin/sh", "-eu", "-c"] and "PLAYWRIGHT_BROWSERS_PATH" in argv[3]:
                return ExecutionResult(
                    instance_id=identity,
                    exit_code=1 if fail_step == "chromium" else 0,
                    stdout="ok",
                    stderr="chromium err" if fail_step == "chromium" else "",
                )
            if argv[:3] == ["/bin/sh", "-eu", "-c"] and "docker-compose-v2" in argv[3]:
                return ExecutionResult(
                    instance_id=identity,
                    exit_code=1 if fail_step == "dtu" else 0,
                    stdout="ok",
                    stderr="dtu err" if fail_step == "dtu" else "",
                )
            if argv == ["su", "-s", "/bin/sh", "sandbox", "-c", "digital-twin-universe check"]:
                return ExecutionResult(
                    instance_id=identity,
                    exit_code=1 if fail_step == "dtu-check" else 0,
                    stdout="ok",
                    stderr="check err" if fail_step == "dtu-check" else "",
                )
            raise AssertionError(f"Unexpected guest execute argv: {argv!r}")

        def open_reach_bridge(self, identity, *, connect_timeout=5.0):
            events.append(("open_reach_bridge", identity))
            return FakeBridge(self.socket(identity, "reach"))

        def status(self, identity):
            return "running" if self._running else "unreachable"

        def stop(self, identity, force=False, timeout=30):
            self._running = False
            events.append(("stop", identity, force))

    monkeypatch.setattr(onboarding, "QemuEngine", FakeQemuEngine)
    monkeypatch.setattr(onboarding.network, "supported", lambda: True)
    monkeypatch.setattr(
        onboarding.network,
        "prepare_guest",
        lambda engine, identity, *, extra_listen=(): (
            events.append(("prepare_guest", identity, tuple(extra_listen))) or {"guest_proxy_pid": "100"}
        ),
    )
    monkeypatch.setattr(
        onboarding.network,
        "stop",
        lambda directory, identity: events.append(("network_stop", directory, identity)),
    )
    monkeypatch.setattr(
        ubuntu_reach,
        "wait_for_reach_health",
        lambda sock, *, timeout=60: (
            events.append(("reach_health", sock, timeout))
            or {
                "name": "Amplifier Reach",
                "version": "0.0.0" if fail_step == "reach-version" else ubuntu_reach.REACH_RELEASE_VERSION,
                "protocol": {"name": "amplifier-reach", "version": 1},
                "device_id": "test-device",
            }
        ),
    )
    return events, archive_sha, archive_bytes, ubuntu_dtu, ubuntu_reach


def test_ubuntu_reach_dtu_preset_plan_apply_seed_and_fail_closed_boundaries(preset, tmp_path, monkeypatch):
    events, archive_sha, archive_bytes, ubuntu_dtu, ubuntu_reach = _install_fake_bake_runtime(monkeypatch, tmp_path)

    # 1. Plan returns pinned Reach+DTU metadata, 12 GiB minimum free space, truthful baking effects, and zero side effects.
    plan = lib.source_onboard(
        name="ubuntu-reach-dtu",
        operation_id="prepare-reach-dtu",
        preset="ubuntu-reach-dtu",
        action="plan",
        state_root=preset[0],
    )
    assert plan["action"] == "plan"
    assert plan["eligible_declarations"] is True
    assert plan["eligibility_source"] == "reviewed-preset"
    assert plan["preset"]["preset"] == "ubuntu-reach-dtu"
    assert plan["preset"]["policy"] == "internet-only"
    assert plan["preset"]["preview_port"] == 8080
    assert plan["preset"]["reach_channel"] is True
    assert plan["preset"]["preview_channel"] is True
    assert plan["preset"]["disk_size_gb"] == 16
    assert plan["preset"]["minimum_import_free_bytes"] >= 12 * 1024**3
    assert plan["preset"]["reach_archive"]["version"] == "0.6.10"
    assert plan["preset"]["reach_archive"]["sha256"] == archive_sha
    assert plan["preset"]["dtu_version"] == "0.8.6"
    assert plan["preset"]["dtu_commit"] == ubuntu_dtu.DEFAULT_DTU_COMMIT
    assert "63c1b17" in plan["effects"]
    assert "16G" in plan["effects"]
    assert "temporary" in plan["effects"]
    assert "internet-only" in plan["effects"]
    assert "self-contained" in plan["effects"]
    assert "ubuntu_dtu.dtu_install_script" in plan["preset"]["provisioning_helpers"]
    assert plan["spec"]["reach_channel"] is True
    assert plan["spec"]["preview_channel"] is True
    assert plan["spec"]["network_proxy"] is True
    assert plan["spec"]["memory_mb"] == 4096
    assert plan["spec"]["disk_size_gb"] == 16
    assert plan["spec"]["guest_agent"] is True
    assert plan["spec"]["guest_python"] is True
    assert preset[3] == []
    assert events == []

    # 2. ubuntu-command remains unchanged (network_proxy=False, channels omitted, 2048 MiB, no VM boot).
    cmd_plan = run(preset, action="plan")
    assert cmd_plan["preset"]["preset"] == "ubuntu-command"
    assert cmd_plan["spec"]["network_proxy"] is False
    assert cmd_plan["spec"]["memory_mb"] == 2048
    assert "reach_channel" not in cmd_plan["spec"]
    assert "preview_channel" not in cmd_plan["spec"]
    assert "does not boot a VM" in cmd_plan["effects"]
    assert cmd_plan["preset"]["seed_recipe_sha256"] != plan["preset"]["seed_recipe_sha256"]

    # 3. Composed seed embeds Reach units + DTU units cleanly before QGA start, without duplicating scripts.
    recipe = preset[1]["architectures"]["x86_64"]
    seed_files = onboarding._reach_dtu_seed_files(recipe, preset[2])
    assert set(seed_files) == {"meta-data", "network-config", "user-data"}
    config = yaml.safe_load(seed_files["user-data"])
    paths = [entry["path"] for entry in config["write_files"]]
    assert len(paths) == len(set(paths))
    for expected_path in (
        "/usr/local/lib/sandbox-computer/network_stream.py",
        "/usr/local/lib/sandbox-computer/reach_guest.py",
        "/etc/systemd/system/amplifier-reach.service",
        "/etc/systemd/system/amplifier-reach-bridge.service",
        "/etc/docker/daemon.json",
        "/etc/systemd/system/docker.service.d/sandbox-proxy.conf",
        "/etc/profile.d/sandbox-proxy.sh",
        "/etc/systemd/system/sandbox-preview-bridge.service",
    ):
        assert expected_path in paths
    runcmd_script = config["runcmd"][0][3]
    assert runcmd_script.index("amplifier-reach.service") < runcmd_script.index("systemctl start qemu-guest-agent")
    assert runcmd_script.index("sandbox-preview-bridge.service") < runcmd_script.index(
        "systemctl start qemu-guest-agent"
    )
    subprocess.run(["sh", "-n"], input=runcmd_script, text=True, check=True)

    # 4. Apply bakes Reach+Chromium+Docker+DTU in a temporary 16G prep VM, flattens, imports with answer_iso=None, and cleans staging.
    seen_seed_keys: list[set[str]] = []

    def materialize_checking_builder(store, spec, selection, *, build_files=ubuntu_command.seed_files):
        built = build_files(selection, preset[2])
        seen_seed_keys.append(set(built))
        return preset[4](store, spec, selection)

    monkeypatch.setattr(ubuntu_command, "materialize_seed", materialize_checking_builder)
    applied = lib.source_onboard(
        name="ubuntu-reach-dtu",
        operation_id="prepare-reach-dtu",
        preset="ubuntu-reach-dtu",
        action="apply",
        state_root=preset[0],
    )
    assert applied["stage"] == "imported-unobserved"
    assert applied["preset"] == "ubuntu-reach-dtu"
    assert seen_seed_keys == [{"meta-data", "network-config", "user-data", "reach/amplifier-reach-linux-x86_64.tar.gz"}]

    # Verify exact baking call sequence and parameters.
    fetch_ev = [ev for ev in events if ev[0] == "fetch_reach"]
    assert len(fetch_ev) == 1
    assert fetch_ev[0][3] == set(ubuntu_reach.REACH_ARCHIVE_HOSTS)
    assert fetch_ev[0][4] == ".tar.gz"
    assert fetch_ev[0][5] == archive_bytes

    qemu_img_cmds = [ev[1] for ev in events if ev[0] == "qemu_img"]
    assert [cmd[1] for cmd in qemu_img_cmds] == ["create", "resize", "convert"]
    assert qemu_img_cmds[1][-1] == "16G"
    assert qemu_img_cmds[2][1:4] == ["convert", "-O", "qcow2"]

    start_ev = next(ev for ev in events if ev[0] == "start")
    assert start_ev[3] == "internet-only"
    assert start_ev[4] is True
    assert start_ev[5] is True
    assert start_ev[6] is not None
    prep_dir = start_ev[2]
    assert not prep_dir.exists()

    prep_guest_ev = [ev for ev in events if ev[0] == "prepare_guest"]
    assert len(prep_guest_ev) == 1
    assert prep_guest_ev[0][2] == (ubuntu_dtu.DEFAULT_CONTAINER_PROXY_LISTEN,)

    exec_events = [ev for ev in events if ev[0] == "execute"]
    assert len(exec_events) == 4
    assert exec_events[0][5] == ["cloud-init", "status", "--wait"]
    assert "PLAYWRIGHT_BROWSERS_PATH" in exec_events[1][5][3]
    assert "docker-compose-v2" in exec_events[2][5][3]
    assert exec_events[3][5] == ["su", "-s", "/bin/sh", "sandbox", "-c", "digital-twin-universe check"]
    assert any(ev[0] == "reach_health" for ev in events)
    assert any(ev[0] == "bridge_exit" for ev in events)
    assert any(ev[0] == "stop" and ev[2] is False for ev in events)
    assert any(ev[0] == "network_stop" for ev in events)

    baseline = Store(preset[0]).baseline("ubuntu-reach-dtu", 1)
    assert baseline.protected
    assert baseline.spec.answer_iso is None
    assert baseline.spec.disk_size_gb == 16
    assert baseline.spec.reach_channel is True
    assert baseline.spec.preview_channel is True
    assert baseline.spec.network_proxy is True
    assert baseline.spec.memory_mb == 4096
    assert baseline.provenance["kind"] == "reviewed-ubuntu-reach-dtu-import"
    assert baseline.provenance["reach_version"] == "0.6.10"
    assert baseline.provenance["reach_archive_sha256"] == archive_sha
    assert baseline.provenance["dtu_version"] == "0.8.6"
    assert baseline.provenance["dtu_commit"] == ubuntu_dtu.DEFAULT_DTU_COMMIT
    assert baseline.provenance["provisioned_stack"] == "reach-chromium-docker-dtu"
    assert list((preset[0] / "staging").iterdir()) == []
    assert (
        lib.source_onboard(
            name="ubuntu-reach-dtu",
            operation_id="prepare-reach-dtu",
            action="unpin",
            state_root=preset[0],
        )["stage"]
        == "unlinked"
    )

    # 5. Unknown presets and mixing preset with record/spec still fail closed.
    with pytest.raises(SandboxComputerError) as unknown:
        lib.source_onboard(
            name="unknown-preset",
            operation_id="prepare-unknown",
            preset="ubuntu-unknown",
            state_root=preset[0],
        )
    assert unknown.value.code == "invalid-onboarding-request"

    with pytest.raises(SandboxComputerError) as mixed:
        lib.source_onboard(
            record=ubuntu_command.source_record("x86_64"),
            name="mixed-preset",
            operation_id="prepare-mixed",
            preset="ubuntu-reach-dtu",
            state_root=preset[0],
        )
    assert mixed.value.code == "invalid-onboarding-request"

    # 6. CLI accepts --preset ubuntu-reach-dtu directly.
    cli_result = CliRunner().invoke(
        app,
        [
            "source-onboard",
            "--preset",
            "ubuntu-reach-dtu",
            "--name",
            "ubuntu-reach-dtu-cli",
            "--operation-id",
            "prepare-reach-dtu-cli",
            "--state-root",
            str(preset[0]),
        ],
    )
    assert cli_result.exit_code == 0, cli_result.output
    cli_payload = json.loads(cli_result.stdout)
    assert cli_payload["preset"]["preset"] == "ubuntu-reach-dtu"
    assert cli_payload["spec"]["reach_channel"] is True
    assert cli_payload["spec"]["preview_channel"] is True
    assert cli_payload["spec"]["network_proxy"] is True
    assert cli_payload["spec"]["memory_mb"] == 4096


@pytest.mark.parametrize("fail_step", ["cloud-init", "chromium", "dtu", "reach-version", "dtu-check"])
def test_ubuntu_reach_dtu_bake_failure_cleans_up_vm_gateway_and_staging(preset, tmp_path, monkeypatch, fail_step):
    events, _sha, _size, _dtu, _reach = _install_fake_bake_runtime(monkeypatch, tmp_path, fail_step=fail_step)
    monkeypatch.setattr(
        ubuntu_command,
        "materialize_seed",
        lambda store, spec, selection, *, build_files=ubuntu_command.seed_files: preset[4](store, spec, selection),
    )

    with pytest.raises(SandboxComputerError) as failed:
        lib.source_onboard(
            name=f"bake-fail-{fail_step}",
            operation_id=f"op-fail-{fail_step}",
            preset="ubuntu-reach-dtu",
            action="apply",
            state_root=preset[0],
        )
    assert failed.value.code == "reach-dtu-bake-failed"
    assert Store(preset[0]).baselines() == []
    # Prep VM was force-stopped, gateway stopped, and staging cleaned up.
    assert any(ev[0] == "stop" and ev[2] is True for ev in events)
    assert any(ev[0] == "network_stop" for ev in events)
    staging = preset[0] / "staging"
    assert not staging.exists() or list(staging.iterdir()) == []


def test_ubuntu_reach_dtu_requires_network_support_and_12gib_free_space(preset, monkeypatch):
    monkeypatch.setattr(onboarding.network, "supported", lambda: False)
    plan_no_net = lib.source_onboard(
        name="ubuntu-reach-dtu",
        operation_id="op-no-net",
        preset="ubuntu-reach-dtu",
        action="plan",
        state_root=preset[0],
    )
    assert any("internet-only host networking" in item for item in plan_no_net["preset"]["missing_prerequisites"])
    with pytest.raises(SandboxComputerError) as no_net_err:
        lib.source_onboard(
            name="ubuntu-reach-dtu",
            operation_id="op-no-net",
            preset="ubuntu-reach-dtu",
            action="apply",
            state_root=preset[0],
        )
    assert no_net_err.value.code == "missing-prerequisite"
    assert preset[3] == []

    monkeypatch.setattr(onboarding.network, "supported", lambda: True)
    from collections import namedtuple

    Usage = namedtuple("Usage", ["total", "used", "free"])
    monkeypatch.setattr(onboarding.shutil, "disk_usage", lambda _p: Usage(20 * 1024**3, 15 * 1024**3, 5 * 1024**3))
    plan_low_disk = lib.source_onboard(
        name="ubuntu-reach-dtu",
        operation_id="op-low-disk",
        preset="ubuntu-reach-dtu",
        action="plan",
        state_root=preset[0],
    )
    assert plan_low_disk["preset"]["minimum_import_free_bytes"] == 12 * 1024**3
    assert any(str(12 * 1024**3) in item for item in plan_low_disk["preset"]["missing_prerequisites"])
    with pytest.raises(SandboxComputerError) as low_disk_err:
        lib.source_onboard(
            name="ubuntu-reach-dtu",
            operation_id="op-low-disk",
            preset="ubuntu-reach-dtu",
            action="apply",
            state_root=preset[0],
        )
    assert low_disk_err.value.code == "missing-prerequisite"
    assert preset[3] == []
