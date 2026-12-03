"""Durable admission, no replay, consistency labels and dispatch fencing."""

from datetime import UTC, datetime, timedelta
import hashlib
import sys

import pytest

from sandbox_computer import lib
from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.capabilities.maintenance import checkpoint, diagnose
from sandbox_computer.runtime.models import BootSpec, ExecutionResult, ManagedInstance
from sandbox_computer.runtime.store import Store, now
from sandbox_computer.schemas import SandboxComputerError

pytestmark = pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX private provider registry")


@pytest.fixture
def fixture(tmp_path, monkeypatch):
    root = tmp_path / "state"
    kernel = tmp_path / "kernel"
    kernel.write_bytes(b"synthetic-only")
    baseline = lib.baseline_import(
        "fixture",
        BootSpec(
            guest_os="linux",
            architecture="arm64",
            release="synthetic",
            fidelity="prepared",
            source_url="synthetic-only",
            kernel=kernel,
            guest_agent=True,
            guest_python=True,
        ),
        root,
    )
    store = Store(root)
    value = ManagedInstance(
        id="fixture-instance",
        operation_id="synthetic",
        baseline_id=baseline.id,
        baseline_revision=1,
        owner="me",
        state="stopped",
        created_at=now(),
        updated_at=now(),
    )
    store.create_directory(value.id)
    store.save_instance(value, "synthetic")
    monkeypatch.setattr(lifecycle, "_inspect", lambda store, value: value)
    effects = []

    def capture(identity, target, owner, state_root, fidelity, generation):
        effects.append(target)
        result = lifecycle.import_baseline(
            target, baseline.spec, state_root, source_instance_id=identity, capture_id="synthetic-capture"
        )
        current = store.instance(identity)
        store.save_instance(current.model_copy(update={"generation": current.generation + 1}))
        return result

    monkeypatch.setattr(lifecycle, "capture", capture)
    return root, store, value, effects


def test_checkpoint_plan_consistency_idempotence_and_owner(fixture):
    root, store, value, effects = fixture
    result = lib.checkpoint(value.id, "op", "me", 1, state_root=root)
    assert result["state"] == "planned"
    assert result["consistency"] == "stopped-disk"
    assert not effects
    done = lib.checkpoint(value.id, "op", "me", 1, "apply", root)
    assert done["baseline"]["protected"]
    assert lib.checkpoint(value.id, "op", "me", 1, "apply", root) == done
    assert len(effects) == 1
    with pytest.raises(SandboxComputerError, match="inputs changed"):
        lib.checkpoint(value.id, "op", "me", 2, "apply", root)
    with pytest.raises(SandboxComputerError, match="owner/schema"):
        lib.checkpoint(value.id, "op", "other", action="report", state_root=root)
    store.save_instance(store.instance(value.id).model_copy(update={"state": "running"}))
    with pytest.raises(SandboxComputerError) as failure:
        lib.checkpoint(value.id, "running", "me", 2, "apply", root)
    assert failure.value.code == "checkpoint-requires-stop"


def test_checkpoint_lost_ack_reconciles_one_without_capture_replay(fixture, monkeypatch):
    root, _store, value, effects = fixture
    real = lifecycle.capture

    def interrupted(*args):
        real(*args)
        raise SystemExit(75)

    monkeypatch.setattr(lifecycle, "capture", interrupted)
    with pytest.raises(SystemExit):
        lib.checkpoint(value.id, "lost", "me", 1, "apply", root)
    with pytest.raises(SandboxComputerError) as failure:
        lib.checkpoint(value.id, "lost", "me", 1, "apply", root)
    assert failure.value.code == "checkpoint-recovery-required"
    assert lib.checkpoint(value.id, "lost", "me", action="report", state_root=root)["state"] == "pending"
    result = lib.checkpoint(value.id, "lost", "me", 2, "reconcile", root)
    assert result["state"] == "complete"
    assert len(effects) == 1


def test_diagnosis_observe_does_not_execute_and_probe_bounds(fixture, monkeypatch):
    root, _store, value, _ = fixture
    monkeypatch.setattr(lifecycle, "execute", lambda *args: pytest.fail("observe executed"))
    assert lib.diagnose(value.id, "me", state_root=root)["action"] == "observe"
    with pytest.raises(SandboxComputerError) as failure:
        lib.diagnose(value.id, "me", "probe", state_root=root)
    assert failure.value.code == "generation-required"
    monkeypatch.setattr(
        lifecycle,
        "execute",
        lambda *args: ExecutionResult(instance_id=value.id, exit_code=0, stdout="x" * 16385, stderr=""),
    )
    with pytest.raises(SandboxComputerError) as failure:
        lib.diagnose(value.id, "me", "probe", 1, root)
    assert failure.value.code == "diagnosis-probe-failed"


def test_schedules_explicit_due_cancellation_conflict_and_single_dispatch(fixture, monkeypatch):
    root, _store, value, _ = fixture
    effects = []
    monkeypatch.setattr(diagnose, "diagnose", lambda *args: effects.append(args) or {"observed": True})
    future = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    lib.schedule("future", "me", "create", value.id, 1, due_at=future, state_root=root)
    assert not lib.schedule("future", "me", "run-due", state_root=root)["due"]
    assert not effects
    lib.schedule("future", "me", "cancel", state_root=root)
    assert lib.schedule("future", "me", "run-due", state_root=root)["state"] == "cancelled"
    past = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
    lib.schedule("once", "me", "create", value.id, 1, due_at=past, state_root=root)
    with pytest.raises(SandboxComputerError, match="inputs changed"):
        lib.schedule("once", "me", "create", value.id, 2, due_at=past, state_root=root)
    result = lib.schedule("once", "me", "run-due", state_root=root)
    assert result["state"] == "complete"
    assert lib.schedule("once", "me", "run-due", state_root=root) == result
    assert len(effects) == 1
    assert len(lib.schedule("", "me", "list", state_root=root)["schedules"]) == 2


def test_schedule_crash_no_replay_read_during_runner_and_review(fixture, monkeypatch):
    root, _store, value, _ = fixture
    past = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
    lib.schedule("crash", "me", "create", value.id, 1, due_at=past, state_root=root)
    observations = []

    def interrupted(*args):
        observations.append(lib.schedule("crash", "me", state_root=root)["state"])
        raise SystemExit(74)

    monkeypatch.setattr(diagnose, "diagnose", interrupted)
    with pytest.raises(SystemExit):
        lib.schedule("crash", "me", "run-due", state_root=root)
    with pytest.raises(SandboxComputerError) as failure:
        lib.schedule("crash", "me", "run-due", state_root=root)
    assert failure.value.code == "schedule-recovery-required"
    assert observations == ["running"]
    reviewed = lib.schedule(
        "crash", "me", "review", reason="Independently checked existing guest; no new probe.", state_root=root
    )
    assert reviewed["state"] == "reviewed-uncertain"
    assert lib.schedule("crash", "me", "run-due", state_root=root) == reviewed


def test_schedule_real_boundary_rechecks_expiry_and_stale_generation(fixture, monkeypatch):
    root, store, value, _ = fixture
    past = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
    monkeypatch.setattr(lifecycle, "execute", lambda *args: pytest.fail("fenced effect ran"))
    for identity, update, code in [
        ("stale", {"generation": 2}, "stale-generation"),
        ("expired", {"lease_issued_at": past, "lease_expires_at": past}, "lease-expired"),
    ]:
        store.save_instance(value)
        lib.schedule(identity, "me", "create", value.id, 1, due_at=past, state_root=root)
        store.save_instance(value.model_copy(update=update))
        with pytest.raises(SandboxComputerError) as failure:
            lib.schedule(identity, "me", "run-due", state_root=root)
        assert failure.value.code == code
        assert lib.schedule(identity, "me", state_root=root)["state"] == "failed"
    assert lib.diagnose(value.id, "me", state_root=root)["action"] == "observe"


def test_schedule_checkpoint_lost_ack_reconciles_saved_result(fixture, monkeypatch):
    root, store, value, effects = fixture
    past = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
    data = lib.schedule("checkpoint", "me", "create", value.id, 1, job="checkpoint", due_at=past, state_root=root)
    real = checkpoint.checkpoint

    def interrupted(*args, **kwargs):
        result = real(*args, **kwargs)
        if kwargs.get("action") != "report":
            raise SystemExit(73)
        return result

    monkeypatch.setattr(checkpoint, "checkpoint", interrupted)
    with pytest.raises(SystemExit):
        lib.schedule("checkpoint", "me", "run-due", state_root=root)
    result = lib.schedule("checkpoint", "me", "reconcile", state_root=root)
    assert result["state"] == "complete"
    assert len(effects) == 1
    assert result["result"]["operation_id"] == data["checkpoint_operation"]
    lock = "schedule-" + hashlib.sha256(b"checkpoint").hexdigest()[:40]
    with store.lock(lock), pytest.raises(SandboxComputerError) as failure:
        lib.schedule("checkpoint", "me", "run-due", state_root=root)
    assert failure.value.code == "operation-busy"
