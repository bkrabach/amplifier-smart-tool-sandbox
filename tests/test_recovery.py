"""Recovery must preserve uncertain effects and never create a replacement VM."""

from pathlib import Path
import shutil
import sys

import pytest

from sandbox_computer import lib
from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.capabilities.recovery import recovery
from sandbox_computer.engines import qemu_tools, saved_state
from sandbox_computer.runtime.models import BootSpec
from sandbox_computer.runtime.store import Store
from sandbox_computer.schemas import SandboxComputerError

pytestmark = pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="Managed recovery requires POSIX")


@pytest.fixture
def managed_recovery(tmp_path, monkeypatch):
    state = tmp_path / "state"
    statuses = {}
    calls = []
    flags = {}
    binary = tmp_path / "qemu-test"
    binary.write_bytes(b"fake binary signature")

    class Engine:
        def __init__(self, root):
            pass

        def clone(self, source, destination, size_gb, *, architecture=None):
            calls.append("clone")
            destination.write_bytes(b"clone")

        def start(self, identity, directory, spec, resume=False):
            calls.append("start")
            statuses[identity] = "running"
            if flags.get("interrupt_start"):
                raise KeyboardInterrupt
            return 2147483646

        def wait_agent(self, identity):
            pass

        def status(self, identity):
            return statuses.get(identity, "unreachable")

        def stop(self, identity, force=False):
            statuses[identity] = "unreachable"
            calls.append("stop")

        def binary(self, spec, directory=None):
            return str(binary)

    monkeypatch.setattr(lifecycle, "QemuEngine", Engine)
    monkeypatch.setattr(lifecycle, "_process_identity", lambda pid: "test-process")
    monkeypatch.setattr(lifecycle, "_process_alive", lambda *args: any(v == "running" for v in statuses.values()))
    monkeypatch.setattr(lifecycle, "_wait_released", lambda value: None)
    monkeypatch.setattr(recovery, "_control_identity", lambda *args: None)
    monkeypatch.setattr(
        recovery,
        "_process",
        lambda directory, value: (
            {"pid": 2147483646, "identity": "test-process"} if statuses.get(value.id) == "running" else None
        ),
    )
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
    lib.baseline_import("test", spec, state)
    return state, statuses, calls, flags, binary


def test_interrupted_start_is_observed_then_reconciled_without_second_start(managed_recovery):
    state, _, calls, flags, _ = managed_recovery
    flags["interrupt_start"] = True
    with pytest.raises(KeyboardInterrupt):
        lib.acquire("test", "start-interruption", "owner", state_root=state)
    v = Store(state).instances()[0]
    assert v.pending_action == "start"
    report = lib.recover(v.id, "owner", state_root=state)
    assert report.engine_state == "running"
    assert Store(state).instance(v.id) == v
    reconciled = lib.recover(v.id, "owner", v.generation, "reconcile", state).instance
    assert reconciled.pending_action is None
    assert reconciled.state == "running"
    assert reconciled.generation > v.generation
    assert calls == ["clone", "start"]


def test_recovery_requires_owner_and_generation(managed_recovery):
    state, *_ = managed_recovery
    v = lib.acquire("test", "fencing", "owner", state_root=state, start=False)
    for owner, generation, code in [
        ("other", v.generation, "ownership-conflict"),
        ("owner", None, "generation-required"),
        ("owner", v.generation + 1, "stale-generation"),
    ]:
        with pytest.raises(SandboxComputerError) as failed:
            lib.recover(v.id, owner, generation, "reconcile", state)
        assert failed.value.code == code
    assert Store(state).instance(v.id) == v


def test_missing_storage_is_not_inferred_destroyed_without_matching_phase(managed_recovery):
    state, *_ = managed_recovery
    v = lib.acquire("test", "missing", "owner", state_root=state, start=False)
    shutil.rmtree(Store(state).directory(v.id))
    with pytest.raises(SandboxComputerError) as failed:
        lib.recover(v.id, "owner", v.generation, "reconcile", state)
    assert failed.value.code == "recovery-unresolved"
    assert Store(state).instance(v.id).state == "stopped"


def test_lost_destroy_commit_can_be_reconciled_without_deleting_again(managed_recovery):
    state, _, calls, _, _ = managed_recovery
    v = lib.acquire("test", "lost-destroy", "owner", state_root=state, start=False)
    Store(state).save_instance(v.model_copy(update={"pending_action": "destroy"}))
    shutil.rmtree(Store(state).directory(v.id))
    result = lib.recover(v.id, "owner", v.generation, "reconcile", state)
    assert result.instance.state == "destroyed"
    assert calls == ["clone"]


def test_partial_storage_removal_has_named_failure_and_explicit_recovery(managed_recovery, monkeypatch):
    state, _, calls, _, _ = managed_recovery
    v = lib.acquire("test", "partial-destroy", "owner", state_root=state, start=False)
    directory = Store(state).directory(v.id)
    original = lifecycle._remove_storage

    def interrupted(path):
        for file in path.iterdir():
            file.unlink()
        raise OSError("storage backend delayed directory removal")

    monkeypatch.setattr(lifecycle, "_remove_storage", interrupted)
    with pytest.raises(SandboxComputerError) as failed:
        lib.lifecycle(v.id, "destroy", "owner", state_root=state)
    assert failed.value.code == "destroy-incomplete"
    pending = Store(state).instance(v.id)
    assert pending.pending_action == "destroy"
    assert pending.error is not None
    assert "storage removal did not complete" in pending.error
    assert directory.exists()
    with pytest.raises(SandboxComputerError) as failed:
        lib.lifecycle(v.id, "destroy", "owner", state_root=state)
    assert failed.value.code == "operation-recovery-required"
    monkeypatch.setattr(lifecycle, "_remove_storage", original)
    result = lib.recover(v.id, "owner", pending.generation, "discard-instance", state)
    assert result.instance.state == "destroyed"
    assert not directory.exists()
    assert calls == ["clone"]


def test_missing_marker_never_authorizes_populated_or_replaced_storage(managed_recovery):
    state, *_ = managed_recovery
    v = lib.acquire("test", "replacement-storage", "owner", state_root=state, start=False)
    store = Store(state)
    directory = store.directory(v.id)
    (directory / "ownership.json").unlink()
    info = directory.stat()
    context = {"storage_device": str(info.st_dev), "storage_inode": str(info.st_ino)}
    store.save_instance(v.model_copy(update={"pending_action": "destroy", "pending_context": context}))
    # A recorded inode never permits deleting remaining unmarked files.
    with pytest.raises(SandboxComputerError) as failed:
        lib.recover(v.id, "owner", v.generation, "discard-instance", state)
    assert failed.value.code == "ownership-mismatch"
    for file in directory.iterdir():
        file.unlink()
    for context in ({}, {"storage_device": "invalid", "storage_inode": "invalid"}):
        store.save_instance(v.model_copy(update={"pending_action": "destroy", "pending_context": context}))
        with pytest.raises(SandboxComputerError) as failed:
            lib.recover(v.id, "owner", v.generation, "discard-instance", state)
        assert failed.value.code == "ownership-mismatch"
    # A now-public directory is never adopted despite an exact identity match.
    directory.chmod(0o755)
    store.save_instance(
        v.model_copy(
            update={
                "pending_action": "destroy",
                "pending_context": {"storage_device": str(info.st_dev), "storage_inode": str(info.st_ino)},
            }
        )
    )
    with pytest.raises(SandboxComputerError) as failed:
        lib.recover(v.id, "owner", v.generation, "discard-instance", state)
    assert failed.value.code == "ownership-mismatch"


def test_complete_saved_transfer_after_lost_exit_ack_is_finalized(managed_recovery):
    state, _, calls, _, binary = managed_recovery
    v = lib.acquire("test", "lost-suspend", "owner", state_root=state, start=False)
    directory = Store(state).directory(v.id)
    spec = Store(state).baseline("test").spec
    (directory / "session.partial").write_bytes(b"complete saved memory")
    saved_state.seal(directory, str(binary), spec)
    Store(state).save_instance(v.model_copy(update={"pending_action": "suspend"}))
    with pytest.raises(SandboxComputerError) as failed:
        lib.recover(v.id, "owner", v.generation, "reconcile", state)
    assert failed.value.code == "recovery-resolution-required"
    result = lib.recover(v.id, "owner", v.generation, "finalize-suspend", state)
    assert result.instance.state == "suspended"
    assert (directory / "session.bin").read_bytes() == b"complete saved memory"
    assert calls == ["clone"]


def test_corrupt_or_incompatible_saved_state_never_becomes_a_cold_boot(managed_recovery):
    state, _, calls, _, binary = managed_recovery
    v = lib.acquire("test", "corrupt-save", "owner", state_root=state, start=False)
    directory = Store(state).directory(v.id)
    spec = Store(state).baseline("test").spec
    path = directory / "session.partial"
    path.write_bytes(b"correct")
    saved_state.seal(directory, str(binary), spec)
    with pytest.raises(SandboxComputerError) as failed:
        saved_state.validate(directory, str(binary), spec.model_copy(update={"cpus": 4}), partial=True)
    assert failed.value.code == "saved-state-incompatible"
    path.write_bytes(b"altered")
    with pytest.raises(SandboxComputerError) as failed:
        lib.recover(v.id, "owner", v.generation, "finalize-suspend", state)
    assert failed.value.code == "saved-state-unverified"
    assert path.read_bytes() == b"altered"
    assert calls == ["clone"]


def test_unsealed_partial_save_stays_retained(managed_recovery):
    state, *_ = managed_recovery
    v = lib.acquire("test", "partial", "owner", state_root=state, start=False)
    path = Store(state).directory(v.id) / "session.partial"
    path.write_bytes(b"unknown completeness")
    with pytest.raises(SandboxComputerError) as failed:
        lib.recover(v.id, "owner", v.generation, "finalize-suspend", state)
    assert failed.value.code == "saved-state-unverified"
    assert path.exists()


def test_explicit_discard_of_verified_owned_instance_preserves_baseline(managed_recovery):
    state, _, calls, _, _ = managed_recovery
    v = lib.acquire("test", "discard", "owner", state_root=state)
    result = lib.recover(v.id, "owner", v.generation, "discard-instance", state)
    assert result.instance.state == "destroyed"
    assert not Store(state).directory(v.id, verify=False).exists()
    kernel = Store(state).baseline("test").spec.kernel
    assert kernel is not None
    assert kernel.is_file()
    assert calls == ["clone", "start", "stop"]


@pytest.mark.parametrize("lose_recovery_commit", [False, True])
def test_lost_capture_ack_recovers_unique_committed_revision_without_recapture(
    managed_recovery, monkeypatch, lose_recovery_commit
):
    import json
    import subprocess

    state, _, calls, _, binary = managed_recovery
    v = lib.acquire("test", "capture-lost-ack", "owner", state_root=state, start=False)

    def image_command(argv, timeout=120):
        if argv[1] == "convert":
            Path(argv[-1]).write_bytes(b"flattened owned disk")
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps({"format": "qcow2"}), stderr="")

    monkeypatch.setattr(lifecycle, "_run", image_command)
    monkeypatch.setattr(
        qemu_tools, "resolve", lambda architecture: qemu_tools.ToolSet(architecture, binary, binary, "11.1.4")
    )
    save = Store.save_baseline

    def lost_commit(self, value):
        save(self, value)
        raise KeyboardInterrupt

    monkeypatch.setattr(Store, "save_baseline", lost_commit)
    with pytest.raises(KeyboardInterrupt):
        lib.capture(v.id, "captured", "owner", state)
    monkeypatch.setattr(Store, "save_baseline", save)
    before = Store(state).instance(v.id)
    assert before.pending_action == "capture"
    if lose_recovery_commit:
        from contextlib import contextmanager

        connection = Store.connection

        class InterruptedCommit:
            def __init__(self, db):
                self.db = db

            def execute(self, sql, *args):
                if sql.startswith("INSERT INTO recovery_history"):
                    raise KeyboardInterrupt
                return self.db.execute(sql, *args)

        @contextmanager
        def lose_event(self):
            with connection(self) as db:
                yield InterruptedCommit(db)

        monkeypatch.setattr(Store, "connection", lose_event)
        with pytest.raises(KeyboardInterrupt):
            lib.recover(v.id, "owner", before.generation, "reconcile", state)
        monkeypatch.setattr(Store, "connection", connection)
        assert Store(state).instance(v.id).pending_action == "capture"
    report = lib.recover(v.id, "owner", before.generation, "reconcile", state)
    assert len(report.history) == 1
    assert report.recovered_baseline is not None
    assert report.recovered_baseline.source_instance_id == v.id
    assert report.instance.pending_action is None
    assert len([b for b in Store(state).baselines() if b.id == "captured"]) == 1
    assert calls == ["clone"]


@pytest.mark.parametrize("version", [0, 3, 4, 5, 6, 7])
def test_registry_upgrade_preserves_consistent_private_backup(tmp_path, version):
    import sqlite3
    import stat

    root = tmp_path / "legacy"
    root.mkdir(mode=0o700)
    with sqlite3.connect(root / "registry.sqlite3") as db:
        db.execute("CREATE TABLE legacy_notes (note TEXT)")
        db.execute("INSERT INTO legacy_notes VALUES ('preserved record')")
        db.execute(f"PRAGMA user_version={version}")
    store = Store(root)
    backup = root / f"registry-v{version}-before-v8.sqlite3"
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    with sqlite3.connect(backup) as db:
        assert db.execute("SELECT note FROM legacy_notes").fetchone()[0] == "preserved record"
    with store.connection() as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 8


def test_new_offline_spec_default_preserves_pre_network_saved_signature(managed_recovery):
    import hashlib
    import json
    import platform

    state, _, _, _, binary = managed_recovery
    spec = Store(state).baseline("test").spec
    old_spec = spec.model_dump(mode="json", by_alias=True)
    del old_spec["network_proxy"]
    del old_spec["guest_python"]
    previous = {
        "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "host_architecture": platform.machine(),
        "host_kernel": platform.release(),
        "boot_spec": old_spec,
    }
    expected = hashlib.sha256(json.dumps(previous, sort_keys=True).encode()).hexdigest()
    assert saved_state.signature(str(binary), spec) == expected
    assert saved_state.signature(str(binary), spec.model_copy(update={"network_proxy": True})) != expected


def test_newer_registry_is_not_modified_by_older_code(tmp_path):
    import sqlite3

    root = tmp_path / "future"
    root.mkdir(mode=0o700)
    with sqlite3.connect(root / "registry.sqlite3") as db:
        db.execute("PRAGMA user_version=99")
    before = (root / "registry.sqlite3").read_bytes()
    with pytest.raises(SandboxComputerError) as failed:
        Store(root)
    assert failed.value.code == "registry-version-unsupported"
    assert (root / "registry.sqlite3").read_bytes() == before


def test_corrupt_registry_has_named_failure_and_preserves_bytes(tmp_path):
    root = tmp_path / "corrupt"
    root.mkdir(mode=0o700)
    path = root / "registry.sqlite3"
    path.write_bytes(b"retained unrecognized registry contents")
    with pytest.raises(SandboxComputerError) as failed:
        Store(root)
    assert failed.value.code == "registry-unavailable"
    assert path.read_bytes() == b"retained unrecognized registry contents"


def test_special_process_receipt_is_rejected_without_blocking(tmp_path):
    import os

    from sandbox_computer.runtime import process

    os.mkfifo(tmp_path / "provider-process.json", 0o600)
    with pytest.raises(SandboxComputerError) as failed:
        process.verified(tmp_path, "provider-process.json", "test")
    assert failed.value.code == "process-identity-unverified"


def test_engine_binary_replacement_invalidates_saved_session(managed_recovery):
    state, _, calls, _, binary = managed_recovery
    v = lib.acquire("test", "binary-upgrade", "owner", state_root=state, start=False)
    directory = Store(state).directory(v.id)
    spec = Store(state).baseline("test").spec
    (directory / "session.partial").write_bytes(b"complete memory for old engine")
    saved_state.seal(directory, str(binary), spec)
    binary.write_bytes(b"new incompatible engine executable")
    with pytest.raises(SandboxComputerError) as failed:
        lib.recover(v.id, "owner", v.generation, "finalize-suspend", state)
    assert failed.value.code == "saved-state-incompatible"
    assert calls == ["clone"]


def test_discard_capture_is_reachable_and_retains_incomplete_image(managed_recovery):
    state, _, calls, _, _ = managed_recovery
    v = lib.acquire("test", "discard-capture", "owner", state_root=state, start=False)
    directory = Store(state).directory(v.id)
    (directory / "capture.qcow2").write_bytes(b"retained incomplete capture")
    Store(state).save_instance(
        v.model_copy(
            update={"pending_action": "capture", "pending_context": {"capture_id": "incomplete", "target": "target"}}
        )
    )
    result = lib.recover(v.id, "owner", v.generation, "discard-capture", state)
    assert result.instance.pending_action is None
    retained = list(directory.glob("retained-*/capture.qcow2"))
    assert len(retained) == 1
    assert retained[0].read_bytes() == b"retained incomplete capture"
    assert calls == ["clone"]


def test_rejected_finalization_does_not_promote_manifest(managed_recovery):
    state, _, _, _, binary = managed_recovery
    v = lib.acquire("test", "unfinished-migration", "owner", state_root=state)
    directory = Store(state).directory(v.id)
    spec = Store(state).baseline("test").spec
    (directory / "session.partial").write_bytes(b"test complete saved bytes")
    saved_state.seal(directory, str(binary), spec)
    (directory / "session.json").rename(directory / "session.json.new")
    with pytest.raises(SandboxComputerError) as failed:
        lib.recover(v.id, "owner", v.generation, "finalize-suspend", state)
    assert failed.value.code == "recovery-not-settled"
    assert (directory / "session.json.new").exists()
    assert not (directory / "session.json").exists()


def test_stale_pid_does_not_authorize_destroy_of_reachable_engine(managed_recovery, monkeypatch):
    state, _, calls, _, _ = managed_recovery
    v = lib.acquire("test", "stale-pid", "owner", state_root=state)
    monkeypatch.setattr(lifecycle, "_process_alive", lambda *args: False)
    with pytest.raises(SandboxComputerError) as failed:
        lib.lifecycle(v.id, "destroy", "owner", state_root=state)
    assert failed.value.code == "operation-recovery-required"
    assert Store(state).directory(v.id).exists()
    assert calls == ["clone", "start"]


def test_process_receipt_from_another_host_boot_is_never_adopted(tmp_path, monkeypatch):
    import os

    from sandbox_computer.runtime import process

    process.record(tmp_path, "provider-process.json", "test", os.getpid())
    monkeypatch.setattr(process, "boot_identity", lambda: "different-host-boot")
    assert process.verified(tmp_path, "provider-process.json", "test") is None


def test_discard_incomplete_save_resumes_paused_guest_via_cont(managed_recovery, monkeypatch):
    state, statuses, calls, _, _ = managed_recovery
    v = lib.acquire("test", "paused-incomplete-save", "owner", state_root=state)
    directory = Store(state).directory(v.id)
    (directory / "session.partial").write_bytes(b"interrupted before migrate")
    Store(state).save_instance(v.model_copy(update={"pending_action": "suspend"}))
    statuses[v.id] = "paused"
    monkeypatch.setattr(
        recovery,
        "_process",
        lambda directory, value: (
            {"pid": 2147483646, "identity": "test-process"} if statuses.get(value.id) in ("running", "paused") else None
        ),
    )
    qmp_calls: list[str] = []

    class FakeQMP:
        def __init__(self, path, timeout=10, guest_agent=False):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def call(self, execute, arguments=None, fd=None):
            qmp_calls.append(execute)
            if execute == "query-migrate":
                return {"status": "none"}
            if execute == "cont":
                statuses[v.id] = "running"
            return {}

    monkeypatch.setattr(recovery, "QMP", FakeQMP)
    monkeypatch.setattr(
        lifecycle.QemuEngine, "socket", lambda self, identity, name: directory / f"{name}.sock", raising=False
    )

    report = lib.recover(v.id, "owner", v.generation, "discard-incomplete-save", state)
    assert qmp_calls == ["query-migrate", "cont"]
    assert report.instance.state == "running"
    assert report.instance.pending_action is None
    assert report.engine_state == "running"
    assert not (directory / "session.partial").exists()
    retained = list(directory.glob("retained-*/session.partial"))
    assert len(retained) == 1
    assert retained[0].read_bytes() == b"interrupted before migrate"
    assert calls == ["clone", "start"]


@pytest.mark.parametrize("migrate_status", ["active", "completed"])
def test_discard_incomplete_save_does_not_resume_paused_guest_when_migration_is_active_or_complete(
    managed_recovery, monkeypatch, migrate_status
):
    state, statuses, _, _, _ = managed_recovery
    v = lib.acquire("test", f"paused-{migrate_status}", "owner", state_root=state)
    directory = Store(state).directory(v.id)
    (directory / "session.partial").write_bytes(b"still-saving")
    Store(state).save_instance(v.model_copy(update={"pending_action": "suspend"}))
    statuses[v.id] = "paused"
    monkeypatch.setattr(
        recovery,
        "_process",
        lambda directory, value: (
            {"pid": 2147483646, "identity": "test-process"} if statuses.get(value.id) in ("running", "paused") else None
        ),
    )
    qmp_calls: list[str] = []

    class FakeQMP:
        def __init__(self, path, timeout=10, guest_agent=False):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def call(self, execute, arguments=None, fd=None):
            qmp_calls.append(execute)
            if execute == "query-migrate":
                return {"status": migrate_status}
            return {}

    monkeypatch.setattr(recovery, "QMP", FakeQMP)
    monkeypatch.setattr(
        lifecycle.QemuEngine, "socket", lambda self, identity, name: directory / f"{name}.sock", raising=False
    )

    with pytest.raises(SandboxComputerError) as failed:
        lib.recover(v.id, "owner", v.generation, "discard-incomplete-save", state)
    assert failed.value.code == "recovery-not-settled"
    assert qmp_calls == ["query-migrate"]
    assert (directory / "session.partial").exists()
