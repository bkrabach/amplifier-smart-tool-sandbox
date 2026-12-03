"""Trusted-caller coordination, stale fences and retained uncertainty; fake guest."""

from datetime import UTC, datetime, timedelta
import sys

import pytest

from sandbox_computer import lib
from sandbox_computer.capabilities.lease import lease
from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.capabilities.tasks import tasks
from sandbox_computer.runtime.models import BootSpec, ExecutionResult, ManagedBaseline, ManagedInstance
from sandbox_computer.runtime.store import Store, now
from sandbox_computer.schemas import SandboxComputerError

pytestmark = pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX managed ownership registry")


@pytest.fixture
def owned(tmp_path, monkeypatch):
    root = tmp_path / "state"
    store = Store(root)
    calls = []
    current = [datetime(2026, 12, 2, 12, tzinfo=UTC)]
    monkeypatch.setattr(lease, "clock", lambda: current[0])
    spec = BootSpec(
        guest_os="linux",
        architecture="arm64",
        release="test",
        fidelity="prepared",
        source_url="test-only",
        guest_agent=True,
        guest_python=True,
    )
    store.save_baseline(ManagedBaseline(id="prepared", revision=1, spec=spec, sha256={}, created_at=now()))
    value = ManagedInstance(
        id="guest",
        operation_id="op",
        baseline_id="prepared",
        baseline_revision=1,
        owner="alice",
        generation=7,
        state="running",
        profile="automation",
        created_at=now(),
        updated_at=now(),
    )
    store.save_instance(value, "fixture")
    store.create_directory(value.id)

    class Provider:
        def status(self, identity):
            return "running"

        def execute(self, identity, argv, timeout):
            calls.append(argv)
            return ExecutionResult(instance_id=identity, exit_code=0, stdout="observed", stderr="")

    monkeypatch.setattr(lifecycle, "_provider", lambda *args: Provider())
    return root, store, current, calls


def change(root, owner="alice", action="renew", generation=7, **kwargs):
    return lib.lease("guest", owner, action, generation, state_root=root, **kwargs)


def offer(root):
    return change(root, action="offer", new_owner="bob")["instance"]["handoff"]["nonce"]


def test_expiry_and_missing_fence_refuse_new_effects_renewal_preserves_identity(owned):
    root, store, current, calls = owned
    value = change(root, ttl=60)["instance"]
    assert value["generation"] == 7
    with pytest.raises(SandboxComputerError) as missing:
        lib.execute("guest", ["/must-not-run"], "alice", state_root=root)
    assert missing.value.code == "generation-required"
    lib.execute("guest", ["/known"], "alice", generation=7, state_root=root)
    current[0] += timedelta(seconds=50)
    renewed = change(root, ttl=60)["instance"]
    assert renewed["lease_expires_at"] > value["lease_expires_at"]
    current[0] += timedelta(seconds=61)
    with pytest.raises(SandboxComputerError) as expired:
        lib.execute("guest", ["/must-not-run"], "alice", generation=7, state_root=root)
    assert expired.value.code == "lease-expired"
    assert calls == [["/known"]]
    assert store.instance("guest").state == "running"
    assert lib.lease("guest", "alice", state_root=root)["expired"]
    with pytest.raises(SandboxComputerError) as late_renew:
        change(root, ttl=60)
    assert late_renew.value.code == "lease-expired"


def test_receiver_must_accept_correct_nonce_and_generation(owned):
    root, store, _current, calls = owned
    change(root, ttl=300)
    token = offer(root)
    assert offer(root) == token
    assert store.instance("guest").owner == "alice"
    for owner, generation, nonce, code in [
        ("eve", 7, token, "handoff-rejected"),
        ("bob", 6, token, "stale-generation"),
        ("bob", 7, "wrong", "handoff-rejected"),
    ]:
        with pytest.raises(SandboxComputerError) as refused:
            change(root, owner, "accept", generation, token=nonce)
        assert refused.value.code == code
    accepted = change(root, "bob", "accept", token=token)["instance"]
    assert accepted["owner"] == "bob"
    assert accepted["generation"] == 8
    assert accepted["handoff"] == {}
    for owner, generation, code in [("alice", 7, "ownership-conflict"), ("bob", 7, "stale-generation")]:
        with pytest.raises(SandboxComputerError) as old:
            lib.execute("guest", ["/must-not-run"], owner, generation=generation, state_root=root)
        assert old.value.code == code
    lib.execute("guest", ["/receiver"], "bob", generation=8, state_root=root)
    assert calls == [["/receiver"]]
    with pytest.raises(SandboxComputerError):
        change(root, "bob", "accept", 8, token=token)


def test_expired_offer_and_withdrawal_cannot_transfer(owned):
    root, store, current, _ = owned
    token = change(root, action="offer", new_owner="bob", ttl=60)["instance"]["handoff"]["nonce"]
    current[0] += timedelta(seconds=61)
    with pytest.raises(SandboxComputerError) as late:
        change(root, "bob", "accept", token=token)
    assert late.value.code == "handoff-rejected"
    token = offer(root)
    change(root, action="withdraw")
    with pytest.raises(SandboxComputerError):
        change(root, "bob", "accept", token=token)
    assert store.instance("guest").owner == "alice"


def test_abandoned_expired_owner_recovery_is_explicit_and_preserves_work(owned):
    root, store, current, calls = owned
    change(root, ttl=60)
    with pytest.raises(SandboxComputerError) as live:
        change(root, "bob", "recover", reason="not yet expired")
    assert live.value.code == "lease-not-expired"
    current[0] += timedelta(seconds=61)
    with pytest.raises(SandboxComputerError) as missing:
        change(root, "bob", "recover")
    assert missing.value.code == "recovery-reason-required"
    recovered = change(root, "bob", "recover", reason="Owner process ended; guest and retained state inspected")[
        "instance"
    ]
    assert recovered["generation"] == 8
    assert recovered["operation_id"] == "op"
    assert recovered["state"] == "running"
    assert len(store.instances()) == 1
    assert not calls


def test_active_runner_blocks_handoff_and_pending_effects_need_explicit_acceptance(owned):
    root, store, _current, calls = owned
    task = lib.task_create("task", "guest", "alice", "test", state_root=root)
    token = offer(root)
    with store.lock(tasks._lock_name("task")):
        with pytest.raises(SandboxComputerError) as active:
            change(root, "bob", "accept", token=token)
        assert active.value.code == "owner-still-active"
    pending = {"turn": 1, "argv": ["/effect"], "verification": False, "effect": "uncertain-until-acknowledged"}
    with store.connection() as db:
        db.execute(
            "UPDATE agent_tasks SET data=? WHERE id=?",
            (task.model_copy(update={"pending": pending, "state": "uncertain"}).model_dump_json(), "task"),
        )
    with pytest.raises(SandboxComputerError) as unresolved:
        change(root, "bob", "accept", token=token)
    assert unresolved.value.code == "handoff-recovery-required"
    change(root, "bob", "accept", token=token, accept_uncertain=True)
    record = lib.task_control("task", "bob", state_root=root)
    assert record["task"]["generation"] == 8
    assert record["task"]["pending"] == pending
    assert record["events"][-1]["kind"] == "ownership-transferred"
    assert record["generation_applicable"]
    assert not calls


def test_stale_provider_task_is_not_promoted_by_ownership_transfer(owned):
    root, store, _, _ = owned
    lib.task_create("task", "guest", "alice", "old provider run", state_root=root)
    value = store.instance("guest")
    store.save_instance(value.model_copy(update={"generation": 8}))
    token = change(root, action="offer", generation=8, new_owner="bob")["instance"]["handoff"]["nonce"]
    change(root, "bob", "accept", 8, token=token)
    record = lib.task_control("task", "bob", state_root=root)
    assert record["task"]["generation"] == 7
    assert not record["generation_applicable"]


def test_expired_owner_can_read_and_request_cooperative_task_cancellation(owned):
    root, _store, current, _ = owned
    lib.task_create("task", "guest", "alice", "test", state_root=root)
    change(root, ttl=60)
    current[0] += timedelta(seconds=61)
    assert lib.task_control("task", "alice", state_root=root)["task"]["state"] == "ready"
    result = lib.task_control("task", "alice", "cancel", state_root=root)
    assert result["task"]["cancel_requested"]
    assert result["task"]["state"] == "cancelled"


def test_clock_regression_refuses_effects_and_legacy_claim_cannot_skip_acceptance(owned):
    root, store, current, calls = owned
    with pytest.raises(SandboxComputerError) as retired:
        lib.claim("guest", "alice", "bob", 7, root)
    assert retired.value.code == "handoff-acceptance-required"
    assert store.instance("guest").owner == "alice"
    change(root, ttl=60)
    current[0] -= timedelta(seconds=10)
    with pytest.raises(SandboxComputerError) as backwards:
        lib.execute("guest", ["/must-not-run"], "alice", generation=7, state_root=root)
    assert backwards.value.code == "host-clock-regressed"
    assert not calls
