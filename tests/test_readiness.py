"""A display or historical check must never be promoted to current desktop readiness."""

import sys

import pytest

from sandbox_computer import lib
from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.capabilities.readiness.readiness import ReadinessCheck, ReadinessChecks
from sandbox_computer.runtime.models import BootSpec, ExecutionResult, ManagedBaseline, ManagedInstance
from sandbox_computer.runtime.store import Store, now
from sandbox_computer.schemas import SandboxComputerError

pytestmark = pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="Managed registry requires POSIX")


@pytest.fixture
def desktop(tmp_path, monkeypatch):
    store = Store(tmp_path / "state")
    spec = BootSpec(
        guest_os="linux",
        architecture="x86_64",
        release="fake",
        fidelity="prepared",
        source_url="test-only",
        desktop=True,
        guest_agent=True,
    )
    store.save_baseline(ManagedBaseline(id="test", revision=1, spec=spec, sha256={}, created_at=now()))
    value = ManagedInstance(
        id="test-instance",
        operation_id="test",
        baseline_id="test",
        baseline_revision=1,
        owner="alice",
        state="running",
        created_at=now(),
        updated_at=now(),
    )
    store.save_instance(value, "test")
    store.create_directory(value.id)
    calls = []

    class Provider:
        def status(self, identity):
            return "running"

        def desktop(self, identity):
            return {"private": "must-not-be-recorded"}

        def execute(self, identity, argv, timeout):
            calls.append(argv)
            return ExecutionResult(
                instance_id=identity,
                exit_code=1 if argv[0] == "fail" else 0,
                stdout="x" * 32769 if argv[0] == "large" else "observed",
                stderr="",
            )

    monkeypatch.setattr(lifecycle, "_provider", lambda *args: Provider())
    return store, value, calls


def test_display_alone_is_not_boot_login_or_application_readiness(desktop):
    store, value, calls = desktop
    report = lib.readiness(value.id, "alice", state_root=store.root)
    assert report["stages"]["display"]["status"] == "passed"
    assert not report["desktop_ready"]
    assert all(report["stages"][stage]["status"] == "not-checked" for stage in ("boot", "login", "application"))
    assert "must-not-be-recorded" not in str(report)
    assert calls == []


def test_oversize_guest_output_cannot_fill_the_readiness_journal(desktop):
    store, value, _ = desktop
    report = lib.readiness(value.id, "alice", ReadinessChecks(boot=ReadinessCheck(argv=["large"])), store.root)
    assert report["stages"]["boot"]["error"] == "readiness-output-too-large"
    assert report["stages"]["boot"]["bytes"] == 32769
    assert "x" * 1024 not in str(lib.readiness(value.id, "alice", state_root=store.root, history=True))


def test_explicit_probe_failures_remain_independent_and_durable(desktop):
    store, value, _ = desktop
    checks = ReadinessChecks(
        boot=ReadinessCheck(argv=["ok"], stdout_contains="observed"),
        login=ReadinessCheck(argv=["fail"]),
        application=ReadinessCheck(argv=["ok"], stdout_contains="missing"),
    )
    report = lib.readiness(value.id, "alice", checks, store.root)
    assert report["stages"]["boot"]["status"] == "passed"
    assert report["stages"]["login"]["status"] == "failed"
    assert report["stages"]["application"]["status"] == "failed"
    assert not report["desktop_ready"]
    history = lib.readiness(value.id, "alice", state_root=store.root, history=True)
    assert history["observations"][0]["id"] == report["id"]


def test_previous_success_is_stale_after_new_run_or_handoff(desktop):
    store, value, calls = desktop
    check = ReadinessCheck(argv=["ok"])
    report = lib.readiness(value.id, "alice", ReadinessChecks(boot=check, login=check, application=check), store.root)
    assert report["desktop_ready"]
    store.save_instance(value.model_copy(update={"generation": 2, "owner": "bob"}))
    with pytest.raises(SandboxComputerError) as error:
        lib.readiness(value.id, "alice", state_root=store.root)
    assert error.value.code == "ownership-conflict"
    history = lib.readiness(value.id, "bob", state_root=store.root, history=True)
    assert not history["observations"][0]["matches_current_run"]
    assert len(calls) == 3


def test_uninstrumented_desktop_never_installs_or_runs_a_probe(desktop):
    store, value, calls = desktop
    baseline = store.baseline("test")
    with store.connection() as db:
        db.execute(
            "UPDATE baselines SET data=?",
            (
                baseline.model_copy(
                    update={"spec": baseline.spec.model_copy(update={"guest_agent": False})}
                ).model_dump_json(),
            ),
        )
    check = ReadinessCheck(argv=["ok"])
    report = lib.readiness(value.id, "alice", ReadinessChecks(boot=check), store.root)
    assert report["stages"]["boot"]["status"] == "unavailable"
    assert not report["desktop_ready"]
    assert calls == []
