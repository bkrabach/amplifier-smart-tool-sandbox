"""Synthetic tools and existing receipt owners; no engine installation or VM boot."""

import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from sandbox_computer import lib
from sandbox_computer.capabilities.environments import environments
from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.engines import qemu, qemu_tools, saved_state
from sandbox_computer.runtime.models import BootSpec, ManagedBaseline, ManagedInstance
from sandbox_computer.runtime.store import Store, identity_for, now
from sandbox_computer.schemas import SandboxComputerError

pytestmark = pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX QEMU tool selection")


def tool_prefix(path: Path, version="11.1.4", architecture="x86_64", seed=True):
    (path / "bin").mkdir(parents=True)
    (path / "share/qemu").mkdir(parents=True)
    (path / "lib").mkdir()
    (path / "lib/runtime-library").write_bytes(b"selected synthetic loader input")
    names = {
        "qemu-system-aarch64" if architecture == "arm64" else "qemu-system-x86_64": "QEMU emulator version " + version,
        "qemu-img": "qemu-img version " + version,
        **({"xorriso": "xorriso version   : 1.5.6"} if seed else {}),
    }
    for name, output in names.items():
        file = path / "bin" / name
        file.write_text("#!/bin/sh\nprintf '%s\\n' '" + output + "'\n")
        file.chmod(0o755)
    for name in ("edk2-aarch64-code.fd", "edk2-arm-vars.fd", "bios-256k.bin"):
        (path / "share/qemu" / name).write_bytes(("synthetic " + name).encode())
    return path


@pytest.fixture
def included(tmp_path, monkeypatch):
    prefix = tool_prefix(tmp_path / "included")
    monkeypatch.setenv(qemu_tools.PREFIX_ENV, str(prefix))
    monkeypatch.setattr(qemu_tools.shutil, "which", lambda _name: None)
    monkeypatch.setattr(qemu.tempfile, "gettempdir", lambda: str(tmp_path))
    return prefix


def spec(architecture="x86_64"):
    return BootSpec(
        guest_os="linux",
        architecture=architecture,
        release="synthetic",
        fidelity="prepared",
        source_url="fixture",
        accelerator="tcg",
    )


def receipt(directory, tools, *, pending=False):
    value = {
        "instance_id": directory.name,
        "pid": 1073741824,
        "identity": "synthetic-ended",
        "engine_tools": tools.identity(),
    }
    path = directory / ("provider-process.json.new" if pending else "provider-process.json")
    path.write_text(json.dumps(value))
    return value


def test_complete_installed_set_precedes_included_without_path_mutation(included, tmp_path, monkeypatch):
    installed = tool_prefix(tmp_path / "installed", version="10.2.1")
    monkeypatch.setattr(qemu_tools.shutil, "which", lambda name: str(installed / "bin" / name))
    before = dict(os.environ)
    tools = qemu_tools.resolve("x86_64", seed=True)
    assert tools.prefix is None
    assert tools.system == installed / "bin/qemu-system-x86_64"
    assert tools.image == installed / "bin/qemu-img"
    assert tools.xorriso == installed / "bin/xorriso"
    assert tools.version == "10.2.1"
    assert dict(os.environ) == before


@pytest.mark.parametrize("partial", [True, False])
def test_partial_or_incompatible_installed_tools_do_not_mix_with_included(included, tmp_path, monkeypatch, partial):
    installed = tool_prefix(tmp_path / "installed")
    if not partial:
        (installed / "bin/qemu-img").write_text("#!/bin/sh\necho 'qemu-img version 9.2.0'\n")
    monkeypatch.setattr(
        qemu_tools.shutil,
        "which",
        lambda name: None if partial and name == "qemu-img" else str(installed / "bin" / name),
    )
    tools = qemu_tools.resolve("x86_64", seed=True)
    assert tools.prefix == included
    assert tools.xorriso is not None
    assert all(path.parent == included / "bin" for path in (tools.system, tools.image, tools.xorriso))


def test_generic_guest_does_not_need_seed_tool(included):
    (included / "bin/xorriso").unlink()
    assert qemu_tools.resolve("x86_64").xorriso is None
    with pytest.raises(SandboxComputerError) as failed:
        qemu_tools.resolve("x86_64", seed=True)
    assert failed.value.code == "missing-prerequisite"


@pytest.mark.parametrize("bad", ["relative", "system-link", "data-link", "version"])
def test_included_selection_refuses_wrong_location_or_tools(included, tmp_path, monkeypatch, bad):
    if bad == "relative":
        monkeypatch.setenv(qemu_tools.PREFIX_ENV, "relative/prefix")
    elif bad == "system-link":
        target = tmp_path / "outside-tool"
        target.write_bytes((included / "bin/qemu-system-x86_64").read_bytes())
        target.chmod(0o755)
        (included / "bin/qemu-system-x86_64").unlink()
        (included / "bin/qemu-system-x86_64").symlink_to(target)
    elif bad == "data-link":
        (included / "share/qemu").rename(tmp_path / "outside-data")
        (included / "share/qemu").symlink_to(tmp_path / "outside-data", target_is_directory=True)
    else:
        (included / "bin/qemu-img").write_text("#!/bin/sh\necho unrecognized\n")
    with pytest.raises(SandboxComputerError) as failed:
        qemu_tools.resolve("x86_64")
    assert failed.value.code == "missing-prerequisite"


def test_arm_defaults_come_only_from_selected_included_data(tmp_path, monkeypatch):
    prefix = tool_prefix(tmp_path / "arm", architecture="arm64")
    installed = tool_prefix(tmp_path / "installed", architecture="arm64")
    monkeypatch.setattr(qemu_tools.shutil, "which", lambda name: str(installed / "bin" / name))
    monkeypatch.setenv(qemu_tools.PREFIX_ENV, str(prefix))
    tools = qemu_tools.resolve("arm64", seed=True, firmware=True)
    assert tools.prefix == prefix
    assert tools.firmware() == (prefix / "share/qemu/edk2-aarch64-code.fd", prefix / "share/qemu/edk2-arm-vars.fd")
    (prefix / "share/qemu/edk2-arm-vars.fd").unlink()
    with pytest.raises(SandboxComputerError):
        qemu_tools.resolve("arm64", seed=True, firmware=True)


def test_recorded_guest_keeps_exact_tools_when_preference_changes(included, tmp_path, monkeypatch):
    tools = qemu_tools.resolve("x86_64")
    directory = tmp_path / "guest"
    directory.mkdir()
    receipt(directory, tools)
    replacement = tool_prefix(tmp_path / "replacement", version="12.0.0")
    monkeypatch.setenv(qemu_tools.PREFIX_ENV, str(replacement))
    engine = qemu.QemuEngine(tmp_path / "state")
    assert engine.tools(spec(), directory).identity() == tools.identity()
    assert engine.binary(spec(), directory) == str(tools.system)
    before = (directory / "provider-process.json").read_bytes()
    (included / "lib/runtime-library").write_bytes(b"changed")
    calls = []
    monkeypatch.setattr(qemu.subprocess, "Popen", lambda *_a, **_k: calls.append("spawn"))
    with pytest.raises(SandboxComputerError) as failed:
        engine.start(directory.name, directory, spec())
    assert failed.value.code == "engine-runtime-changed"
    assert calls == []
    assert (directory / "provider-process.json").read_bytes() == before


def test_start_records_selected_tools_and_passes_included_data_without_changing_path(included, tmp_path, monkeypatch):
    directory = tmp_path / "guest"
    directory.mkdir()
    engine = qemu.QemuEngine(tmp_path / "state")
    calls = []
    records = []
    before = os.environ.get("PATH")
    tools = qemu_tools.resolve("x86_64")
    monkeypatch.setattr(qemu_tools, "resolve", lambda *_args, **_kwargs: tools)

    def spawn(argv, **kwargs):
        calls.append((argv, kwargs))
        engine.socket(directory.name, "qmp").touch()
        return SimpleNamespace(pid=1073741824, poll=lambda: None)

    class Control:
        def __init__(self, *_args, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

        def call(self, *_args):
            return {}

    monkeypatch.setattr(qemu.subprocess, "Popen", spawn)
    monkeypatch.setattr(qemu, "QMP", Control)
    monkeypatch.setattr(qemu.process, "record", lambda *args: records.append(args))
    engine.start(directory.name, directory, spec())
    argv, kwargs = calls[0]
    assert argv[0] == str(included / "bin/qemu-system-x86_64")
    assert argv[argv.index("-L") + 1] == str(included / "share/qemu")
    assert kwargs["env"].get("PATH") == before
    assert os.environ.get("PATH") == before
    assert records[0][-1]["engine_tools"] == qemu_tools.resolve("x86_64").identity()
    assert records[0][-1]["runtime_signature"] == saved_state.signature(
        argv[0], spec(), engine_tools=records[0][-1]["engine_tools"]
    )


def test_saved_state_binds_included_libraries_and_uses_original_selection(included, tmp_path, monkeypatch):
    tools = qemu_tools.resolve("x86_64")
    directory = tmp_path / "guest"
    directory.mkdir()
    (directory / "session.partial").write_bytes(b"synthetic saved memory")
    saved_state.seal(directory, str(tools.system), spec(), engine_tools=tools.identity())
    (directory / "session.partial").rename(directory / "session.bin")
    monkeypatch.setenv(qemu_tools.PREFIX_ENV, str(tool_prefix(tmp_path / "other", version="12.0.0")))
    assert saved_state.validate(directory, "unselected-current-binary", spec())["complete"]
    recorded = qemu_tools.recorded(directory, directory.name, "x86_64")
    assert recorded is not None
    assert recorded.prefix == included
    original = (directory / "session.bin").read_bytes()
    (included / "lib/runtime-library").write_bytes(b"different loader input")
    with pytest.raises(SandboxComputerError) as failed:
        saved_state.validate(directory, str(tools.system), spec())
    assert failed.value.code == "engine-runtime-changed"
    assert (directory / "session.bin").read_bytes() == original


@pytest.mark.parametrize("state", ["stopped", "suspended"])
def test_existing_sdk_reports_reference_without_process_or_repeated_file_inventory(
    included, tmp_path, monkeypatch, state
):
    tools = qemu_tools.resolve("x86_64")
    store = Store(tmp_path / "state")
    baseline = ManagedBaseline(id="fixture", revision=1, spec=spec(), sha256={}, created_at=now())
    store.save_baseline(baseline)
    identity = identity_for("projection")
    directory = store.create_directory(identity)
    value = ManagedInstance(
        id=identity,
        operation_id="projection",
        baseline_id="fixture",
        baseline_revision=1,
        owner="test",
        state=state,
        created_at=now(),
        updated_at=now(),
    )
    store.save_instance(value, "fixture-fingerprint")
    receipt(directory, tools)
    if state == "suspended":
        (directory / "session.partial").write_bytes(b"saved")
        saved_state.seal(directory, str(tools.system), spec(), engine_tools=tools.identity())
        (directory / "session.partial").rename(directory / "session.bin")
    monkeypatch.setattr(
        qemu_tools, "_included_digest", lambda _path: pytest.fail("Inspection must not inventory runtime files")
    )
    assert lib.inspect(identity, store.root).connection["engine_prefix"] == str(included)
    assert lib.instances(store.root)[0].connection["engine_prefix"] == str(included)
    (included / "bin/qemu-img").unlink()
    assert lib.inspect(identity, store.root).connection["engine_prefix"] == str(included), (
        "A missing dependency stays retained"
    )
    store.save_instance(value.model_copy(update={"state": "destroyed", "connection": {"engine_prefix": str(included)}}))
    assert "engine_prefix" not in lib.inspect(identity, store.root).connection


def test_unknown_or_conflicting_receipts_do_not_erase_reference(included, tmp_path):
    tools = qemu_tools.resolve("x86_64")
    directory = tmp_path / "guest"
    directory.mkdir()
    receipt(directory, tools)
    bad = receipt(directory, tools, pending=True)
    bad["engine_tools"]["version"] = "12.0.0"
    (directory / "provider-process.json.new").write_text(json.dumps(bad))
    with pytest.raises(SandboxComputerError):
        qemu_tools.recorded(directory, directory.name, "x86_64", verify_files=False)
    (directory / "provider-process.json.new").unlink()
    (directory / "provider-process.json").write_text("{broken")
    with pytest.raises(SandboxComputerError):
        qemu_tools.recorded(directory, directory.name, "x86_64", verify_files=False)


@pytest.mark.parametrize("bad", ["engine-identity", "saved-receipt"])
def test_unknown_reference_blocks_inventory_but_not_explicit_owned_discard(included, tmp_path, bad):
    tools = qemu_tools.resolve("x86_64")
    store = Store(tmp_path / "state")
    store.save_baseline(ManagedBaseline(id="fixture", revision=1, spec=spec(), sha256={}, created_at=now()))
    identity = identity_for("discard")
    directory = store.create_directory(identity)
    value = ManagedInstance(
        id=identity,
        operation_id="discard",
        baseline_id="fixture",
        baseline_revision=1,
        owner="test",
        state="stopped",
        created_at=now(),
        updated_at=now(),
    )
    store.save_instance(value, "fixture-fingerprint")
    saved = receipt(directory, tools)
    if bad == "engine-identity":
        saved["engine_tools"] = {"unknown": True}
        (directory / "provider-process.json").write_text(json.dumps(saved))
    else:
        (directory / "session.json").write_text("{incomplete")
    with pytest.raises(SandboxComputerError):
        lib.instances(store.root)
    assert directory.exists()
    result = lib.lifecycle(identity, "destroy", "test", state_root=store.root)
    assert result.state == "destroyed"
    assert not directory.exists()
    assert "engine_prefix" not in lib.inspect(identity, store.root).connection


def test_clone_and_import_use_resolver_image_tool(included, tmp_path, monkeypatch):
    calls = []

    def command(argv, **_kwargs):
        calls.append(argv)
        if argv[1] == "convert":
            Path(argv[-1]).write_bytes(b"independent protected disk")
        return subprocess.CompletedProcess(argv, 0, stdout="{}")

    monkeypatch.setattr(qemu, "_run", command)
    qemu.QemuEngine(tmp_path / "state").clone(None, tmp_path / "clone", architecture="x86_64")
    monkeypatch.setattr(lifecycle, "_run", command)
    disk = tmp_path / "source.qcow2"
    disk.write_bytes(b"synthetic source disk")
    lib.baseline_import("image", spec().model_copy(update={"disk": disk}), tmp_path / "state")
    assert [row[1] for row in calls] == ["create", "info", "convert"]
    assert all(row[0] == str(included / "bin/qemu-img") for row in calls)


def test_included_only_inventory_uses_same_selection_once_per_architecture(included, tmp_path, monkeypatch):
    (included / "bin/xorriso").unlink()
    kernel = tmp_path / "kernel"
    kernel.write_bytes(b"synthetic explicit kernel")
    root = tmp_path / "state"
    boot = spec().model_copy(update={"kernel": kernel, "memory_mb": 512, "cpus": 1})
    for name in ("one", "two"):
        lib.baseline_import(name, boot, root)
        lib.baseline_approve(name, 1, True, True, "Synthetic fixture", root)
    monkeypatch.setattr(environments, "_available_memory_mb", lambda: 8192)
    monkeypatch.setattr(environments.os, "cpu_count", lambda: 4)
    resolve = qemu_tools.resolve
    calls = []

    def select(architecture):
        calls.append(architecture)
        return resolve(architecture)

    monkeypatch.setattr(qemu_tools, "resolve", select)
    inventory = lib.inventory(root)
    assert len(inventory.candidates) == 2
    assert all(item.missing_prerequisites == [] and item.engine_version == "11.1.4" for item in inventory.candidates)
    assert calls == ["x86_64"]


def test_included_firmware_is_copied_and_hashed_by_existing_baseline_owner(included, tmp_path):
    boot = spec("arm64")
    kernel = tmp_path / "kernel"
    kernel.write_bytes(b"synthetic boot kernel")
    code = included / "share/qemu/edk2-aarch64-code.fd"
    variables = included / "share/qemu/edk2-arm-vars.fd"
    value = lib.baseline_import(
        "arm",
        boot.model_copy(
            update={
                "kernel": kernel,
                "firmware": code,
                "firmware_vars": variables,
            }
        ),
        tmp_path / "state",
    )
    assert value.spec.firmware is not None
    assert value.spec.firmware_vars is not None
    assert value.spec.firmware != code
    assert value.spec.firmware_vars != variables
    assert value.spec.firmware.read_bytes() == code.read_bytes()
    assert value.spec.firmware_vars.read_bytes() == variables.read_bytes()
    assert value.sha256["firmware"] == qemu_tools.digest(code)
    assert value.sha256["firmware_vars"] == qemu_tools.digest(variables)
