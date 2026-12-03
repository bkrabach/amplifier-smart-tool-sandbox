"""Guest journal replay guards and host protocol validation; no VM qualification."""

import hashlib
import json
import os
from pathlib import Path
import sys

import pytest

from sandbox_computer.capabilities.tasks import guest_bridge, guest_worker, tasks
from sandbox_computer.runtime.models import ExecutionResult
from sandbox_computer.schemas import SandboxComputerError

pytestmark = pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX guest journal semantics")


@pytest.fixture
def journal(tmp_path, monkeypatch):
    directory = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    effects = []

    def observed(argv):
        effects.append(argv)
        return {
            "argv": argv,
            "exit_code": 0,
            "stdout": "observed",
            "stderr": "",
            "stdout_bytes": 8,
            "stderr_bytes": 0,
            "stdout_sha256": hashlib.sha256(b"observed").hexdigest(),
            "stderr_sha256": hashlib.sha256(b"").hexdigest(),
            "stdout_truncated": False,
            "stderr_truncated": False,
        }

    monkeypatch.setattr(guest_worker, "observed", observed)
    message = {
        "protocol": guest_worker.PROTOCOL,
        "session": "a" * 32,
        "objective_sha256": "b" * 64,
        "operation": "init",
    }
    guest_worker.dispatch(directory, message)
    yield directory, message, effects
    os.close(directory)


def proposal(message, commands, sequence=1, done=False):
    return {
        **message,
        "operation": "step",
        "sequence": sequence,
        "step": {"done": done, "summary": "test", "commands": commands},
    }


def test_identical_completed_step_returns_saved_ack_without_executing_again(journal):
    directory, message, effects = journal
    request = proposal(message, [["/one-effect"]])
    first = guest_worker.dispatch(directory, request)
    assert guest_worker.dispatch(directory, request) == first
    assert effects == [["/one-effect"]]
    different = proposal(message, [["/changed-effect"]])
    with pytest.raises(guest_worker.WorkerError, match="Stale"):
        guest_worker.dispatch(directory, different)
    assert effects == [["/one-effect"]]


def test_interruption_between_batch_commands_cannot_replay_known_prefix(journal, monkeypatch):
    directory, message, effects = journal
    original = guest_worker.saved

    def lost(directory, value):
        original(directory, value)
        if value["phase"] == "batch-pending" and value["history"]:
            raise SystemExit("Injected process loss after first known result")

    monkeypatch.setattr(guest_worker, "saved", lost)
    request = proposal(message, [["/one"], ["/two"]])
    with pytest.raises(SystemExit):
        guest_worker.dispatch(directory, request)
    assert effects == [["/one"]]
    monkeypatch.setattr(guest_worker, "saved", original)
    with pytest.raises(guest_worker.WorkerError, match="unresolved"):
        guest_worker.dispatch(directory, request)
    assert effects == [["/one"]]
    result = guest_worker.dispatch(
        directory, {**message, "operation": "review", "review": "Independent inspection found first effect only"}
    )
    assert result["sequence"] == 1
    guest_worker.dispatch(directory, proposal(message, [["/inspect-only"]], sequence=2))
    assert effects == [["/one"], ["/inspect-only"]]


def test_worker_does_not_accept_completion_without_prior_effect(journal):
    directory, message, effects = journal
    with pytest.raises(guest_worker.WorkerError, match="prior results"):
        guest_worker.dispatch(directory, proposal(message, [], done=True))
    assert effects == []


def test_guest_history_stays_bounded_and_reports_earlier_count(journal):
    directory, message, effects = journal
    for sequence in range(1, 41):
        result = guest_worker.dispatch(directory, proposal(message, [[f"/check-{sequence}"]], sequence=sequence))
    assert result["earlier_history"] == 32
    assert len(result["history"]) == 8
    assert len(effects) == 40
    fd = os.open("state.json", os.O_RDONLY, dir_fd=directory)
    with os.fdopen(fd) as stream:
        value = json.load(stream)
    assert len(value["history"]) == 32
    assert value["history_count"] == 40


@pytest.mark.parametrize("mutation", ["session", "unknown-field", "oversize-history", "command-type"])
def test_host_refuses_untrusted_guest_protocol_before_use(journal, monkeypatch, mutation):
    directory, message, _ = journal
    reply = guest_worker.dispatch(directory, proposal(message, [["/known"]]))
    if mutation == "session":
        reply["session"] = "c" * 32
    elif mutation == "unknown-field":
        reply["host_command"] = "must-not-run"
    elif mutation == "oversize-history":
        reply["history"] = reply["history"] * 9
    else:
        reply["history"][0]["argv"] = [True]

    class Provider:
        def __init__(self, root):
            pass

        def execute(self, *args, **kwargs):
            return ExecutionResult(instance_id="guest", exit_code=0, stdout=json.dumps(reply), stderr="")

    class Store:
        root = None

        def lock(self, identity):
            from contextlib import nullcontext

            return nullcontext()

    task = tasks.TaskRecord(
        id="task",
        instance_id="guest",
        owner="alice",
        generation=1,
        objective="test",
        executor="guest",
        guest_session="a" * 32,
        guest_worker_sha256=hashlib.sha256(Path(guest_worker.__file__).read_bytes()).hexdigest(),
        turn_limit=3,
        initial_turn_limit=3,
        created_at="test",
        updated_at="test",
    )
    monkeypatch.setattr(guest_bridge, "QemuProvider", Provider)
    monkeypatch.setattr(tasks, "_ready", lambda *args, **kwargs: None)
    with pytest.raises(SandboxComputerError) as rejected:
        guest_bridge.exchange(Store(), task, "init")
    assert rejected.value.code == "guest-worker-untrusted-response"
