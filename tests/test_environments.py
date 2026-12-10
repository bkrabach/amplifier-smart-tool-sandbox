"""Contract tests for the request-to-instance boundary; fakes are not live evidence."""

from pathlib import Path
import sys

import pytest

from sandbox_computer import lib
from sandbox_computer.capabilities.environments import environments as env
from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.engines import qemu_tools
from sandbox_computer.runtime.models import BootSpec
from sandbox_computer.runtime.store import Store
from sandbox_computer.schemas import EnvironmentRequest, SandboxComputerError

pytestmark = pytest.mark.skipif(
    sys.platform not in ("linux", "darwin"), reason="Local managed inventory requires POSIX"
)


@pytest.fixture
def local(tmp_path, monkeypatch):
    state = tmp_path / "state"
    monkeypatch.setattr(env.platform, "system", lambda: "Linux")
    monkeypatch.setattr(env.platform, "machine", lambda: "aarch64")
    monkeypatch.setattr(env, "_available_memory_mb", lambda: 8192)
    monkeypatch.setattr(env, "_kvm_accessible", lambda: True)
    monkeypatch.setattr(env.os, "cpu_count", lambda: 8)
    monkeypatch.setattr(env.shutil, "which", lambda command: sys.executable)
    monkeypatch.setattr(
        qemu_tools,
        "resolve",
        lambda architecture: qemu_tools.ToolSet(architecture, Path(sys.executable), Path(sys.executable), "11.1.4"),
    )
    monkeypatch.setattr(lifecycle, "_process_identity", lambda pid: "fake")
    monkeypatch.setattr(lifecycle, "_wait_released", lambda value: None)
    statuses = {}
    calls = []

    class Engine:
        def __init__(self, root):
            pass

        def clone(self, source, destination, size_gb, *, architecture=None):
            calls.append("clone")
            destination.write_bytes(b"clone")

        def start(self, identity, directory, spec, resume=False):
            calls.append("start")
            statuses[identity] = "running"
            return 2147483646

        def status(self, identity):
            return statuses.get(identity, "unreachable")

        def wait_agent(self, identity):
            pass

    monkeypatch.setattr(lifecycle, "QemuEngine", Engine)
    kernel = tmp_path / "kernel"
    kernel.write_bytes(b"qualification only")
    spec = BootSpec(
        guest_os="linux",
        architecture="arm64",
        release="test",
        fidelity="prepared",
        source_url="test-only",
        kernel=kernel,
        memory_mb=512,
        cpus=1,
        disk_size_gb=2,
        guest_agent=True,
    )
    b = lib.baseline_import("probe", spec, state)
    request = EnvironmentRequest(
        guest_os="linux", guest_architecture="arm64", required_operations=["exec", "start"], memory_mb=512
    )
    return state, b, spec, request, calls


def approve(state, revision=1):
    return lib.baseline_approve(
        "probe", revision, True, True, "Synthetic fixture, no external license or charge", state
    )


def test_unapproved_baseline_is_visible_but_never_launched(local):
    state, _, _, request, calls = local
    assert lib.inventory(state).kind == "local"
    with pytest.raises(SandboxComputerError) as failure:
        lib.launch(request, "unapproved", "owner", state)
    assert failure.value.code == "no-eligible-environment"
    assert not calls
    assert not Store(state).instances()


def test_approved_request_launches_once_and_pins_revision_across_new_imports(local):
    state, _, spec, request, calls = local
    approve(state)
    first = lib.launch(request, "stable", "owner", state)
    assert first.instance.state == "running"
    assert not first.selection_reused
    lib.baseline_import("probe", spec, state)
    approve(state, 2)
    again = lib.launch(request, "stable", "owner", state)
    assert again.selection_reused
    assert again.instance.id == first.instance.id
    assert again.instance.baseline_revision == 1
    assert calls == ["clone", "start"]
    assert lib.select(request, state).candidate.baseline.revision == 2


def test_legacy_default_request_fingerprints_and_approval_remain_usable(local):
    import hashlib
    import json

    state, _, _spec, request, calls = local
    approval = approve(state)
    # Simulate the exact spec JSON approved by0.6 before guest_python existed.
    approval["spec_sha256"] = hashlib.sha256(
        Store(state).baseline("probe").spec.model_dump_json(exclude={"guest_python"}, by_alias=True).encode()
    ).hexdigest()
    with Store(state).connection() as db:
        db.execute("UPDATE baseline_approvals SET data=?", (json.dumps(approval),))
    first = lib.launch(request, "legacy-compatible", "owner", state)
    old_request = request.model_dump(mode="json", by_alias=True)
    del old_request["profile"]
    del old_request["clone_identity"]
    del old_request["source_identity"]
    old_fingerprint = hashlib.sha256(
        json.dumps([old_request, "owner", "destroy", None], sort_keys=True).encode()
    ).hexdigest()
    with Store(state).connection() as db:
        stored = db.execute(
            "SELECT fingerprint FROM launch_requests WHERE operation_id='legacy-compatible'"
        ).fetchone()[0]
    assert stored == old_fingerprint
    assert lib.launch(request, "legacy-compatible", "owner", state).instance.id == first.instance.id
    assert calls == ["clone", "start"]


@pytest.mark.parametrize(
    "change",
    [{"memory_mb": 1024}, {"cpus": 2}, {"disk_size_gb": 3}, {"host_ids": ["other"]}, {"distribution": "different"}],
)
def test_hard_requirements_fail_before_effects(local, change):
    state, _, _, request, calls = local
    approve(state)
    with pytest.raises(SandboxComputerError) as failure:
        lib.launch(request.model_copy(update=change), "requirements", "owner", state)
    assert failure.value.code == "no-eligible-environment"
    assert not calls


def test_low_host_capacity_is_not_hidden_by_sufficient_baseline_configuration(local, monkeypatch):
    state, _, _, request, calls = local
    approve(state)
    monkeypatch.setattr(env, "_available_memory_mb", lambda: 512)
    with pytest.raises(SandboxComputerError):
        lib.launch(request, "capacity", "owner", state)
    assert not calls


def test_approval_is_per_revision_and_can_be_revoked(local):
    state, _, spec, request, calls = local
    approve(state)
    lib.baseline_import("probe", spec, state)
    assert lib.select(request, state).candidate.baseline.revision == 1
    lib.baseline_approve("probe", 1, False, False, "Revoked fixture approval", state)
    with pytest.raises(SandboxComputerError):
        lib.select(request, state)
    assert not calls


def test_invented_candidate_and_changed_operation_inputs_cannot_bypass_selection(local):
    state, _, _, request, calls = local
    approve(state)
    with pytest.raises(SandboxComputerError) as failure:
        lib.launch(request, "invented", "owner", state, candidate_id="invented")
    assert failure.value.code == "candidate-ineligible"
    assert not calls
    lib.launch(request, "fixed", "owner", state)
    with pytest.raises(SandboxComputerError) as failure:
        lib.launch(request, "fixed", "other", state)
    assert failure.value.code == "operation-conflict"
    assert calls == ["clone", "start"]


def test_interruption_after_selection_keeps_exact_choice_and_creates_no_second_vm(local, monkeypatch):
    state, _, spec, request, calls = local
    approve(state)
    acquire = lifecycle.acquire

    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(lifecycle, "acquire", interrupted)
    with pytest.raises(KeyboardInterrupt):
        lib.launch(request, "reserved", "owner", state)
    monkeypatch.setattr(lifecycle, "acquire", acquire)
    lib.baseline_import("probe", spec, state)
    approve(state, 2)
    value = lib.launch(request, "reserved", "owner", state)
    assert value.instance.baseline_revision == 1
    assert calls == ["clone", "start"]


def test_legacy_operation_collision_never_becomes_adoption_on_retry(local):
    state, _, _, request, calls = local
    approve(state)
    lib.acquire("probe", "collision", "owner", retention="persistent", state_root=state)
    for _ in range(2):
        with pytest.raises(SandboxComputerError) as failure:
            lib.launch(request, "collision", "owner", state)
        assert failure.value.code == "operation-conflict"
    assert calls == ["clone", "start"]


def test_old_owner_cannot_resume_launch_after_handoff(local):
    state, _, _, request, calls = local
    approve(state)
    v = lib.launch(request, "handoff", "owner", state).instance
    offer = lib.lease(v.id, "owner", "offer", v.generation, new_owner="new-owner", state_root=state)
    lib.lease(v.id, "new-owner", "accept", v.generation, token=offer["instance"]["handoff"]["nonce"], state_root=state)
    with pytest.raises(SandboxComputerError) as failure:
        lib.launch(request, "handoff", "owner", state)
    assert failure.value.code == "ownership-conflict"
    assert calls == ["clone", "start"]
