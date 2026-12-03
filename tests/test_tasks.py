"""Durable command/effect journal under interruption; fake guests are not qualification."""

import asyncio
import json
import sys
import threading

import pytest

from sandbox_computer import lib
from sandbox_computer.capabilities.agent.agent import Verification
from sandbox_computer.capabilities.tasks import tasks
from sandbox_computer.intelligence.interface import ModelResult
from sandbox_computer.runtime.models import ExecutionResult
from sandbox_computer.schemas import SandboxComputerError

pytestmark = pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX managed task registry")


@pytest.fixture
def environment(tmp_path, monkeypatch):
    from sandbox_computer.runtime.models import BootSpec, ManagedBaseline, ManagedInstance
    from sandbox_computer.runtime.store import Store, now

    root = tmp_path / "state"
    store = Store(root)
    spec = BootSpec(
        guest_os="linux",
        architecture="arm64",
        release="test",
        fidelity="prepared",
        source_url="test-only",
        guest_agent=True,
    )
    store.save_baseline(ManagedBaseline(id="prepared", revision=1, spec=spec, sha256={}, created_at=now()))
    instance = ManagedInstance(
        id="guest",
        operation_id="op",
        baseline_id="prepared",
        baseline_revision=1,
        owner="alice",
        generation=3,
        state="running",
        profile="automation",
        created_at=now(),
        updated_at=now(),
    )
    store.save_instance(instance, "fixture")
    monkeypatch.setattr(tasks, "inspect", lambda *args: store.instance("guest"))
    effects = []

    def execute(identity, argv, owner, timeout, generation, state_root):
        assert owner == "alice"
        assert generation == 3
        effects.append(argv)
        return ExecutionResult(instance_id=identity, exit_code=0, stdout="known-" + str(len(effects)), stderr="")

    monkeypatch.setattr(tasks, "execute", execute)
    return root, store, effects


class Answer:
    session_id = "test-only"

    def __init__(self, step):
        self.step = step
        self.cancelled = False

    async def result(self):
        return ModelResult(output=self.step, session_id=self.session_id)

    async def cancel(self):
        self.cancelled = True


class Engine:
    implementation = "test-only"
    steering = "next-request"

    def __init__(self, *steps):
        self.steps = list(steps)
        self.prompts = []

    def preflight(self):
        pass

    async def start(self, prompt, schema, timeout=90):
        self.prompts.append(json.loads(prompt))
        return Answer(self.steps.pop(0))


def step(commands=None, done=False):
    return {"done": done, "summary": "test", "commands": commands or []}


def make(root, **kwargs):
    return lib.task_create("task", "guest", "alice", "bounded objective", state_root=root, **kwargs)


async def test_completed_retry_is_saved_and_verification_is_independent(environment):
    root, _, effects = environment
    make(root, verification=Verification(argv=["/check"]))
    engine = Engine(step([["/effect"]]), step(done=True))
    result = await lib.task_run("task", "alice", root, engine)
    assert result.outcome == "verified"
    assert result.state == "completed"
    assert effects == [["/effect"], ["/check"]]
    assert (await lib.task_run("task", "alice", root, Engine())).state == "completed"
    assert effects == [["/effect"], ["/check"]]
    assert (
        lib.task_create(
            "task", "guest", "alice", "bounded objective", verification=Verification(argv=["/check"]), state_root=root
        ).state
        == "completed"
    )
    report = lib.task_control("task", "alice", state_root=root)
    assert not report["runner_active"]
    kinds = [e["kind"] for e in report["events"]]
    assert kinds.index("command-starting") < kinds.index("command-finished")
    assert report["next_cursor"] == report["latest_cursor"]
    assert lib.task_control("task", "alice", state_root=root, after=report["next_cursor"])["events"] == []


async def test_budget_continuation_preserves_results_and_steering_without_replay(environment):
    root, _, effects = environment
    make(root, max_turns=1)
    assert (await lib.task_run("task", "alice", root, Engine(step([["/effect"]])))).state == "budget-exhausted"
    lib.task_control("task", "alice", "steer", "Inspect existing result; no new writes", root)
    engine = Engine(step(done=True))
    result = await lib.task_run("task", "alice", root, engine, additional_turns=1)
    assert result.outcome == "model-assessed"
    assert effects == [["/effect"]]
    assert engine.prompts[0]["history"][0]["stdout_excerpt"] == "known-1"
    assert engine.prompts[0]["steering"] == ["Inspect existing result; no new writes"]
    with pytest.raises(SandboxComputerError) as changed:
        make(root, max_turns=2)
    assert changed.value.code == "task-conflict"


async def test_lost_command_ack_requires_review_and_never_replays(environment, monkeypatch):
    root, _, effects = environment
    make(root)
    execute = tasks.execute

    def lost(*args):
        execute(*args)
        raise SandboxComputerError("uncertain-provider-effect", "Injected lost acknowledgement", "Inspect once")

    monkeypatch.setattr(tasks, "execute", lost)
    with pytest.raises(SandboxComputerError):
        await lib.task_run("task", "alice", root, Engine(step([["/one-effect"]])))
    report = lib.task_control("task", "alice", state_root=root)
    assert report["task"]["state"] == "uncertain"
    assert report["task"]["pending"]["argv"] == ["/one-effect"]
    with pytest.raises(SandboxComputerError) as blocked:
        await lib.task_run("task", "alice", root, Engine())
    assert blocked.value.code == "task-effect-uncertain"
    assert effects == [["/one-effect"]]
    lib.task_control("task", "alice", "review", "Independent inspection found effect; inspect next", root)
    monkeypatch.setattr(tasks, "execute", execute)
    result = await lib.task_run("task", "alice", root, Engine(step([["/independent-check"]]), step(done=True)))
    assert result.state == "completed"
    assert effects == [["/one-effect"], ["/independent-check"]]
    assert result.history[0]["effect"] == "operator-reviewed-uncertain"


async def test_cancel_during_model_is_durable_and_schedules_no_guest_command(environment):
    root, _, effects = environment
    make(root)
    gate = asyncio.Event()

    class Gated(Answer):
        async def result(self):
            gate.set()
            await asyncio.Event().wait()

    answer = Gated(step([["/must-not-run"]]))

    class GatedEngine(Engine):
        async def start(self, prompt, schema, timeout=90):
            return answer

    runner = asyncio.create_task(lib.task_run("task", "alice", root, GatedEngine()))
    await gate.wait()
    lib.task_control("task", "alice", "cancel", state_root=root)
    assert (await runner).state == "cancelled"
    assert not effects
    assert answer.cancelled
    assert not lib.task_control("task", "alice", state_root=root)["runner_active"]


async def test_cancel_during_guest_command_keeps_effect_uncertain(environment, monkeypatch):
    root, _, effects = environment
    make(root)
    started = threading.Event()
    release = threading.Event()

    def waiting(*args):
        effects.append(args[1])
        started.set()
        assert release.wait(5)
        return ExecutionResult(instance_id="guest", exit_code=0, stdout="late acknowledgement", stderr="")

    monkeypatch.setattr(tasks, "execute", waiting)
    runner = asyncio.create_task(lib.task_run("task", "alice", root, Engine(step([["/slow-effect"]]))))
    try:
        for _ in range(100):
            if started.is_set():
                break
            await asyncio.sleep(0.01)
        assert started.is_set()
        lib.task_control("task", "alice", "cancel", state_root=root)
        result = await asyncio.wait_for(runner, 2)
        assert result.state == "uncertain"
        assert result.pending["argv"] == ["/slow-effect"]
        assert effects == [["/slow-effect"]]
        with pytest.raises(SandboxComputerError) as blocked:
            await lib.task_run("task", "alice", root, Engine())
        assert blocked.value.code == "task-effect-uncertain"
    finally:
        release.set()


async def test_task_owner_generation_and_profile_are_checked_before_model(environment):
    root, store, effects = environment
    make(root)
    with pytest.raises(SandboxComputerError) as wrong:
        lib.task_control("task", "other", state_root=root)
    assert wrong.value.code == "ownership-conflict"
    value = store.instance("guest")
    store.save_instance(value.model_copy(update={"generation": 4}))
    engine = Engine()
    with pytest.raises(SandboxComputerError) as stale:
        await lib.task_run("task", "alice", root, engine)
    assert stale.value.code == "stale-generation"
    assert not engine.prompts
    assert not effects
    historical = lib.task_control("task", "alice", state_root=root)
    assert historical["task"]["generation"] == 3
    assert not historical["generation_applicable"]
    store.save_instance(value.model_copy(update={"profile": "installer"}))
    with pytest.raises(SandboxComputerError) as profile:
        lib.task_create("another", "guest", "alice", "no", state_root=root)
    assert profile.value.code == "task-profile-ineligible"


async def test_caller_verification_failure_cannot_be_overridden(environment, monkeypatch):
    root, _, _ = environment
    make(root, verification=Verification(argv=["/check"]))
    original = tasks.execute

    def execute(*args):
        result = original(*args)
        return result.model_copy(update={"exit_code": 2}) if args[1] == ["/check"] else result

    monkeypatch.setattr(tasks, "execute", execute)
    with pytest.raises(SandboxComputerError) as failed:
        await lib.task_run("task", "alice", root, Engine(step([["/effect"]]), step(done=True)))
    assert failed.value.code == "agent-verification-failed"
    saved = lib.task_control("task", "alice", state_root=root)["task"]
    assert saved["state"] == "failed"
    assert saved["history"][-1]["result"]["exit_code"] == 2
    assert saved["pending"] is None


async def test_truncated_outputs_are_explicit_with_full_text_hash(environment, monkeypatch):
    import hashlib

    root, _, _ = environment
    make(root)
    text = "x" * (tasks.OUTPUT_LIMIT + 100)
    monkeypatch.setattr(
        tasks, "execute", lambda *args: ExecutionResult(instance_id="guest", exit_code=0, stdout=text, stderr="")
    )
    result = await lib.task_run("task", "alice", root, Engine(step([["/output"]]), step(done=True)))
    output = result.history[0]["result"]
    assert output["stdout_truncated"]
    assert len(output["stdout"]) == tasks.OUTPUT_LIMIT
    assert output["stdout_characters"] == len(text)
    assert output["stdout_sha256"] == hashlib.sha256(text.encode()).hexdigest()


async def test_second_runner_is_refused_while_control_remains_available(environment):
    root, _, effects = environment
    make(root)
    gate = asyncio.Event()

    class Waiting(Answer):
        async def result(self):
            gate.set()
            await asyncio.Event().wait()

    answer = Waiting(step())

    class WaitingEngine(Engine):
        async def start(self, prompt, schema, timeout=90):
            return answer

    runner = asyncio.create_task(lib.task_run("task", "alice", root, WaitingEngine()))
    try:
        await gate.wait()
        assert lib.task_control("task", "alice", state_root=root)["runner_active"]
        with pytest.raises(SandboxComputerError) as busy:
            await lib.task_run("task", "alice", root, Engine())
        assert busy.value.code == "operation-busy"
        with pytest.raises(SandboxComputerError) as review:
            lib.task_control("task", "alice", "review", "Must not review a running effect", root)
        assert review.value.code == "operation-busy"
        lib.task_control("task", "alice", "cancel", state_root=root)
        assert (await runner).state == "cancelled"
        assert effects == []
    finally:
        if not runner.done():
            runner.cancel()
            with pytest.raises(asyncio.CancelledError):
                await runner


def test_future_task_journal_schema_is_not_rewritten(environment):
    root, store, _ = environment
    make(root)
    with store.connection() as db:
        db.execute("UPDATE task_metadata SET value=99 WHERE key='schema'")
    with pytest.raises(SandboxComputerError) as future:
        lib.task_control("task", "alice", state_root=root)
    assert future.value.code == "task-version-unsupported"
    with store.connection() as db:
        assert db.execute("SELECT value FROM task_metadata WHERE key='schema'").fetchone()[0] == 99


def test_task_schema_upgrade_preserves_prior_history_with_private_backup(environment):
    import json
    import sqlite3

    root, store, _ = environment
    make(root)
    with store.connection() as db:
        row = json.loads(db.execute("SELECT data FROM agent_tasks WHERE id='task'").fetchone()[0])
        for key in ("executor", "guest_session", "guest_sequence", "guest_worker_sha256"):
            row.pop(key)
        old = json.dumps(row)
        db.execute("UPDATE agent_tasks SET data=? WHERE id='task'", (old,))
        db.execute("UPDATE task_metadata SET value=1 WHERE key='schema'")
    current = lib.task_control("task", "alice", state_root=root)
    assert current["task"]["executor"] == "host"
    assert current["task"]["objective"] == "bounded objective"
    backup = root / "tasks-v1-before-v2.sqlite3"
    assert backup.stat().st_mode & 0o777 == 0o600
    with sqlite3.connect(backup) as db:
        assert db.execute("SELECT value FROM task_metadata WHERE key='schema'").fetchone()[0] == 1
        assert db.execute("SELECT data FROM agent_tasks WHERE id='task'").fetchone()[0] == old
    with store.connection() as db:
        assert db.execute("SELECT value FROM task_metadata WHERE key='schema'").fetchone()[0] == 2
        assert db.execute("SELECT data FROM agent_tasks WHERE id='task'").fetchone()[0] == old


def test_guest_worker_requires_explicit_python_preparation_before_creation(environment):
    root, store, effects = environment
    with pytest.raises(SandboxComputerError) as unavailable:
        lib.task_create("guest-task", "guest", "alice", "test", state_root=root, executor="guest")
    assert unavailable.value.code == "guest-worker-unavailable"
    with store.connection() as db:
        assert db.execute("SELECT COUNT(*) FROM agent_tasks").fetchone()[0] == 0
    assert effects == []


@pytest.mark.parametrize(
    "proposal",
    [
        step([["/must-not-run"]], done=True),
        step(done=True),
        {"done": False, "summary": "x" * 4097, "commands": [["/must-not-run"]]},
    ],
)
async def test_guest_invalid_completion_is_rejected_before_dispatch(environment, monkeypatch, proposal):
    from sandbox_computer.capabilities.tasks import guest_bridge

    root, store, effects = environment
    record = make(root).model_copy(
        update={"executor": "guest", "guest_session": "a" * 32, "guest_worker_sha256": "b" * 64}
    )
    with store.connection() as db:
        db.execute("UPDATE agent_tasks SET data=? WHERE id=?", (record.model_dump_json(), record.id))
    calls = []

    def exchange(store, task, operation, **extra):
        calls.append(operation)
        return guest_bridge.Reply(
            protocol=guest_bridge.PROTOCOL,
            session="a" * 32,
            sequence=0,
            phase="model-request",
            history=[],
            earlier_history=0,
        )

    monkeypatch.setattr(tasks, "_ready", lambda *args, **kwargs: None)
    monkeypatch.setattr(guest_bridge, "exchange", exchange)
    with pytest.raises(SandboxComputerError) as rejected:
        await lib.task_run("task", "alice", root, Engine(proposal))
    assert rejected.value.code == "agent-step-rejected"
    assert calls == ["init"]
    assert not effects
    saved = lib.task_control("task", "alice", state_root=root)["task"]
    assert saved["state"] == "failed"
    assert saved["pending"] is None
