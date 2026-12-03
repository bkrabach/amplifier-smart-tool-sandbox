"""Durable measurements retain uncertain work and never replay failed phases."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from sandbox_computer import lib
from sandbox_computer.capabilities.measure import measure
from sandbox_computer.runtime.models import BootSpec, ManagedInstance
from sandbox_computer.runtime.store import Store, identity_for, now
from sandbox_computer.schemas import SandboxComputerError

pytestmark = pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX private measurements")


@pytest.fixture
def measured(tmp_path, monkeypatch):
    root = tmp_path / "state"
    kernel = tmp_path / "kernel"
    kernel.write_bytes(b"synthetic-kernel")
    lib.baseline_import(
        "image",
        BootSpec(
            guest_os="linux",
            architecture="arm64",
            release="fixture",
            fidelity="prepared",
            source_url="synthetic-only",
            kernel=kernel,
            guest_agent=True,
            desktop=True,
        ),
        root,
    )
    calls = []
    monkeypatch.setattr(
        measure.environments,
        "select",
        lambda *args: SimpleNamespace(candidate=SimpleNamespace(provider_version="synthetic")),
    )

    def launch(request, operation, owner, state_root, retention, candidate):
        calls.append(("create", operation))
        store = Store(state_root)
        value = ManagedInstance(
            id=identity_for(operation),
            operation_id=operation,
            baseline_id="image",
            baseline_revision=1,
            owner=owner,
            state="running",
            pid=12345,
            created_at=now(),
            updated_at=now(),
        )
        store.create_directory(value.id)
        store.save_instance(value, "fixture")
        return SimpleNamespace(instance=value)

    def mutate(identity, action, owner, generation, state_root, force=False):
        calls.append((action, generation))
        store = Store(state_root)
        value = store.instance(identity)
        assert value.generation == generation
        assert value.owner == owner
        state = {
            "suspend": "suspended",
            "resume": "running",
            "stop": "stopped",
            "start": "running",
            "destroy": "destroyed",
        }[action]
        value = value.model_copy(
            update={"state": state, "pid": 12345 if state == "running" else None, "generation": generation + 1}
        )
        store.save_instance(value)
        return value

    def readiness(identity, owner, checks, state_root, generation):
        value = Store(state_root).instance(identity)
        assert value.generation == generation
        return {
            "id": "ready-fixture",
            "stages": {
                name: {"status": "passed" if name == "display" else "not-checked"}
                for name in ["display", "boot", "login", "application"]
            },
            "desktop_ready": False,
            "matches_current_run": True,
        }

    monkeypatch.setattr(measure.environments, "launch", launch)
    monkeypatch.setattr(measure.lifecycle, "mutate", mutate)
    monkeypatch.setattr(measure.readiness, "readiness", readiness)
    monkeypatch.setattr(measure, "_resources", lambda store, value: {"provider_process_absent": value.pid is None})
    return root, calls


def run(measured, **kwargs):
    root, _calls = measured
    return lib.measure("image", "measure-op", "alice", state_root=root, action="run", **kwargs)


def test_sequential_trials_fence_generations_and_do_not_invent_desktop_time(measured):
    root, calls = measured
    plan = lib.measure("image", "measure-op", "alice", state_root=root)
    assert plan["action"] == "plan"
    assert not calls
    result = run(measured)
    assert result["state"] == "complete"
    assert len({row["instance_id"] for row in result["rows"]}) == 3
    assert result["summary"]["creation_to_channel_seconds"]["samples"] == 3
    assert "creation_to_desktop_checks_seconds" not in result["summary"]
    assert all(row["cleanup"] == "destroyed" for row in result["rows"])
    assert not result["operator_intervention_required"]
    count = len(calls)
    assert run(measured) == result
    assert len(calls) == count
    assert lib.measure("image", "measure-op", "alice", action="report", state_root=root) == result
    with pytest.raises(SandboxComputerError) as changed:
        run(measured, runs=2)
    assert changed.value.code == "operation-conflict"


def test_lost_create_ack_retains_planned_identity_and_blocks_workflow_replay(measured, monkeypatch):
    root, calls = measured
    original = measure.environments.launch

    def lost(*args):
        original(*args)
        raise RuntimeError("Injected acknowledgement loss after instance commit")

    monkeypatch.setattr(measure.environments, "launch", lost)
    with pytest.raises(SandboxComputerError) as interrupted:
        run(measured)
    assert interrupted.value.code == "measurement-incomplete"
    report = lib.measure("image", "measure-op", "alice", action="report", state_root=root)
    assert report["state"] == "needs-review"
    assert Store(root).instance(report["active_instance_id"]).state == "running"
    with pytest.raises(SandboxComputerError) as retry:
        run(measured)
    assert retry.value.code == "measurement-recovery-required"
    assert [name for name, _value in calls] == ["create"]


def test_readiness_failure_retains_history_without_cleanup_or_another_trial(measured, monkeypatch):
    root, calls = measured
    checks = lib.parse_readiness_checks('{"boot":{"argv":["/bin/true"]}}')

    def failure(*args, **kwargs):
        return {
            "id": "retained-actual-report",
            "stages": {name: {"status": "failed"} for name in ["display", "boot", "login", "application"]},
            "desktop_ready": False,
            "matches_current_run": True,
        }

    monkeypatch.setattr(measure.readiness, "readiness", failure)
    with pytest.raises(SandboxComputerError) as failed:
        run(measured, checks=checks)
    assert failed.value.details["cause"] == "measurement-readiness-failed"
    assert [name for name, _value in calls] == ["create"]
    report = lib.measure("image", "measure-op", "alice", action="report", state_root=root)
    assert report["pending_phase"] == "initial-readiness"
    assert report["operator_intervention_required"]


def test_cleanup_failure_does_not_start_another_trial(measured, monkeypatch):
    root, calls = measured
    original = measure.lifecycle.mutate

    def incomplete(identity, action, *args, **kwargs):
        if action == "destroy":
            raise SandboxComputerError(
                "destroy-incomplete", "Injected final storage delay", "Inspect exact retained storage"
            )
        return original(identity, action, *args, **kwargs)

    monkeypatch.setattr(measure.lifecycle, "mutate", incomplete)
    with pytest.raises(SandboxComputerError) as failed:
        run(measured)
    assert failed.value.details["pending_phase"] == "cleanup"
    assert len([name for name, _value in calls if name == "create"]) == 1
    assert len(Store(root).instances()) == 1


def test_force_capture_and_truthy_flags_are_refused_before_effects(measured):
    _root, calls = measured
    for options in [{"capture": True, "force_stop": True}, {"force_stop": "false"}, {"runs": True}]:
        with pytest.raises(SandboxComputerError) as invalid:
            run(measured, **options)
        assert invalid.value.code == "invalid-measurement"
    assert not calls


def test_storage_snapshot_never_follows_links_to_foreign_data(tmp_path):
    directory = tmp_path / "owned"
    directory.mkdir()
    (directory / "own").write_bytes(b"abc")
    other = tmp_path / "preserve"
    other.write_bytes(b"do-not-count-or-follow")
    (directory / "link").symlink_to(other)
    report = measure._files(directory)
    assert report["logical_bytes"] == 3
    assert report["regular_files"] == 1
    assert other.read_bytes() == b"do-not-count-or-follow"


def test_real_runner_death_after_durable_journal_is_not_a_new_measurement(measured, tmp_path):
    root, calls = measured
    script = tmp_path / "measurement-death.py"
    script.write_text(
        """import os,sys\nfrom pathlib import Path\nfrom types import SimpleNamespace\nfrom sandbox_computer import lib\nfrom sandbox_computer.capabilities.measure import measure\nmeasure.environments.select=lambda *args: SimpleNamespace(candidate=SimpleNamespace(provider_version="synthetic"))\ndef interrupted(*args): os._exit(75)\nmeasure.environments.launch=interrupted\nlib.measure("image","dead-runner","alice",action="run",state_root=Path(sys.argv[1]))\n"""
    )
    environment = {**os.environ, "PYTHONPATH": str(Path(lib.__file__).parents[1])}
    result = subprocess.run(
        [sys.executable, str(script), str(root)], env=environment, capture_output=True, text=True, timeout=15
    )
    assert result.returncode == 75, result.stderr
    report = lib.measure("image", "dead-runner", "alice", action="report", state_root=root)
    assert report["state"] == "running"
    assert report["pending_phase"] == "create"
    assert report["active_instance_id"].startswith("sb-")
    with pytest.raises(SandboxComputerError) as pending:
        lib.measure("image", "dead-runner", "alice", action="run", state_root=root)
    assert pending.value.code == "measurement-recovery-required"
    assert not calls
    with Store(root).connection() as db:
        report["schema"] = "sandbox-measurement/v2"
        db.execute("UPDATE measurements SET data=? WHERE operation_id=?", (json.dumps(report), "dead-runner"))
    with pytest.raises(SandboxComputerError) as newer:
        lib.measure("image", "dead-runner", "alice", action="report", state_root=root)
    assert newer.value.code == "measurement-record-incompatible"


def test_capture_refreshes_generation_and_keeps_the_new_protected_revision(measured, monkeypatch):
    _root, calls = measured

    def capture(identity, name, owner, state_root, generation):
        store = Store(state_root)
        value = store.instance(identity)
        assert value.generation == generation
        store.save_instance(value.model_copy(update={"generation": generation + 1}))
        (store.root / "baselines" / (name + "-r1")).mkdir(mode=0o700)
        return SimpleNamespace(id=name, revision=1, protected=True)

    monkeypatch.setattr(measure.lifecycle, "capture", capture)
    result = run(measured, runs=1, capture=True)
    assert result["state"] == "complete"
    assert result["captured_baselines"][0]["protected_private"]
    assert result["summary"]["capture_seconds"]["samples"] == 1
    assert [name for name, _value in calls] == ["create", "suspend", "resume", "stop", "start", "destroy"]


def test_readiness_run_change_cannot_count_as_a_successful_trial(measured, monkeypatch):
    root, calls = measured
    original = measure.readiness.readiness

    def changed(*args, **kwargs):
        result = original(*args, **kwargs)
        result["matches_current_run"] = False
        return result

    monkeypatch.setattr(measure.readiness, "readiness", changed)
    with pytest.raises(SandboxComputerError) as failed:
        run(measured)
    assert failed.value.details["cause"] == "measurement-readiness-failed"
    assert [name for name, _value in calls] == ["create"]
    report = lib.measure("image", "measure-op", "alice", action="report", state_root=root)
    assert report["state"] == "needs-review"


def test_progress_report_does_not_take_the_live_runner_lock(measured):
    root, _calls = measured
    run(measured, runs=1)
    store = Store(root)
    with store.connection() as db:
        data = json.loads(
            db.execute("SELECT data FROM measurements WHERE operation_id=?", ("measure-op",)).fetchone()[0]
        )
        data.update(state="running", pending_phase="resume")
        db.execute("UPDATE measurements SET data=? WHERE operation_id=?", (json.dumps(data), "measure-op"))
    label = hashlib.sha256(b"measure-op").hexdigest()[:40]
    with store.lock("measure-" + label):
        report = lib.measure("image", "measure-op", "alice", action="report", state_root=root)
    assert report["state"] == "running"
    assert report["pending_phase"] == "resume"
