"""Registry/lifecycle failure tests. Fakes do not establish live VM support."""

import sys

import pytest

from sandbox_computer import lib
from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.runtime.models import BootSpec
from sandbox_computer.runtime.store import Store, identity_for
from sandbox_computer.schemas import SandboxComputerError

pytestmark = pytest.mark.skipif(
    sys.platform not in ("linux", "darwin"), reason="QEMU/Tart store requires POSIX; native Windows has separate tests"
)


@pytest.fixture
def managed(tmp_path, monkeypatch):
    root = tmp_path / "state"
    statuses = {}
    calls = []

    class Engine:
        def __init__(self, root):
            pass

        def clone(self, source, destination, size_gb=16, *, architecture=None):
            calls.append(("clone", destination))
            destination.write_bytes(b"private clone")

        def start(self, identity, directory, spec, resume=False):
            calls.append(("resume" if resume else "start", identity))
            statuses[identity] = "running"
            return 123456789

        def status(self, identity):
            return statuses.get(identity, "unreachable")

        def stop(self, identity, force=False):
            calls.append(("stop", force))
            statuses[identity] = "stopped"

        def suspend(self, identity, directory, spec):
            statuses[identity] = "suspended"
            (directory / "session.bin").write_bytes(b"memory")

        def wait_agent(self, identity):
            pass

        def execute(self, identity, argv, timeout):
            from sandbox_computer.runtime.models import ExecutionResult

            return ExecutionResult(instance_id=identity, exit_code=0, stdout="guest", stderr="")

    monkeypatch.setattr(lifecycle, "QemuEngine", Engine)
    monkeypatch.setattr(lifecycle, "_process_identity", lambda pid: "fake-process")
    monkeypatch.setattr(lifecycle, "_wait_released", lambda value: None)
    monkeypatch.setattr(
        lifecycle, "_process_alive", lambda pid, identity: any(v == "running" for v in statuses.values())
    )
    kernel = tmp_path / "kernel"
    kernel.write_bytes(b"explicit test kernel")
    spec = BootSpec(
        guest_os="linux",
        architecture="arm64",
        release="test",
        fidelity="prepared",
        source_url="test-only",
        kernel=kernel,
        guest_agent=True,
    )
    baseline = lib.baseline_import("probe", spec, root)
    return root, spec, baseline, statuses, calls


def test_acquire_starts_and_retries_without_replaying_even_after_new_revision(managed):
    root, spec, _baseline, _statuses, calls = managed
    first = lib.acquire("probe", "stable-operation", "alice", state_root=root)
    assert first.state == "running"
    assert first.connection["readiness"] == "guest-agent-ready"
    lib.baseline_import("probe", spec, root)
    again = lib.acquire("probe", "stable-operation", "alice", state_root=root)
    assert again.id == first.id
    assert again.baseline_revision == 1
    assert len([call for call in calls if call[0] == "clone"]) == 1
    assert len([call for call in calls if call[0] == "start"]) == 1
    with pytest.raises(SandboxComputerError, match="different inputs"):
        lib.acquire("probe", "stable-operation", "bob", state_root=root)


def test_stopped_clone_and_fenced_handoff(managed):
    root, *_ = managed
    value = lib.acquire("probe", "handoff", "alice", state_root=root, start=False)
    assert value.state == "stopped"
    offer = lib.lease(value.id, "alice", "offer", value.generation, new_owner="bob", state_root=root)
    lib.lease(value.id, "bob", "accept", value.generation, token=offer["instance"]["handoff"]["nonce"], state_root=root)
    claimed = lib.inspect(value.id, root)
    with pytest.raises(SandboxComputerError) as old:
        lib.lifecycle(value.id, "start", "alice", state_root=root)
    assert old.value.code == "ownership-conflict"
    with pytest.raises(SandboxComputerError) as stale:
        lib.lifecycle(value.id, "start", "bob", generation=value.generation, state_root=root)
    assert stale.value.code == "stale-generation"
    assert lib.lifecycle(value.id, "start", "bob", generation=claimed.generation, state_root=root).state == "running"


def test_stop_and_suspend_are_distinct_and_destroy_preserves_baseline(managed):
    root, *_ = managed
    value = lib.acquire("probe", "continuity", "alice", state_root=root)
    with pytest.raises(SandboxComputerError) as wrong:
        lib.lifecycle(value.id, "resume", "alice", state_root=root)
    assert wrong.value.code == "invalid-state"
    assert lib.lifecycle(value.id, "suspend", "alice", state_root=root).state == "suspended"
    assert lib.lifecycle(value.id, "resume", "alice", state_root=root).state == "running"
    assert not (Store(root).directory(value.id) / "session.bin").exists()
    assert lib.lifecycle(value.id, "stop", "alice", state_root=root).state == "stopped"
    assert lib.lifecycle(value.id, "destroy", "alice", state_root=root).state == "destroyed"
    assert lib.lifecycle(value.id, "destroy", "alice", state_root=root).state == "destroyed"
    assert len(lib.baselines(root)) == 1


@pytest.mark.parametrize(
    ("retention", "failed", "expected"),
    [
        ("destroy", False, "destroyed"),
        ("retain-on-failure", False, "destroyed"),
        ("retain-on-failure", True, "running"),
        ("persistent", False, "running"),
        ("park", False, "suspended"),
    ],
)
def test_retention_policies(managed, retention, failed, expected):
    root, *_ = managed
    value = lib.acquire("probe", "retention", "alice", retention=retention, state_root=root)
    assert lib.lifecycle(value.id, "release", "alice", failed=failed, state_root=root).state == expected


def test_baseline_tamper_fails_before_clone(managed):
    root, _, baseline, _, calls = managed
    baseline.spec.kernel.chmod(0o600)
    baseline.spec.kernel.write_bytes(b"changed")
    with pytest.raises(SandboxComputerError) as failed:
        lib.acquire("probe", "tampered", "alice", state_root=root)
    assert failed.value.code == "baseline-changed"
    assert calls == []
    assert lib.instances(root) == []


def test_interrupted_acquire_keeps_reserved_identity(managed, monkeypatch):
    root, *_ = managed

    def interrupted(self, identity):
        raise KeyboardInterrupt

    monkeypatch.setattr(Store, "create_directory", interrupted)
    with pytest.raises(KeyboardInterrupt):
        lib.acquire("probe", "interrupted", "alice", state_root=root)
    identity = identity_for("interrupted")
    assert lib.inspect(identity, root).state == "unknown"
    with pytest.raises(SandboxComputerError) as repeated:
        lib.acquire("probe", "interrupted", "alice", state_root=root)
    assert repeated.value.code == "operation-recovery-required"
    assert len(Store(root).instances()) == 1


def test_two_callers_cannot_hold_mutation_lock(managed):
    root, *_ = managed
    one, two = Store(root), Store(root)
    with one.lock("exclusive"), pytest.raises(SandboxComputerError) as busy, two.lock("exclusive"):
        pytest.fail("second caller entered")
    assert busy.value.code == "operation-busy"
    with two.lock("exclusive"):
        pass


def test_ownership_marker_and_instance_symlinks_block_mutation(managed, tmp_path):
    root, *_ = managed
    value = lib.acquire("probe", "marker", "alice", start=False, state_root=root)
    marker = Store(root).directory(value.id) / "ownership.json"
    marker.unlink()
    marker.symlink_to(tmp_path / "unrelated")
    with pytest.raises(SandboxComputerError) as blocked:
        lib.lifecycle(value.id, "destroy", "alice", state_root=root)
    assert blocked.value.code == "ownership-mismatch"
    assert marker.parent.exists()


def test_network_request_is_rejected_before_managed_effects(managed):
    root, *_, calls = managed
    with pytest.raises(SandboxComputerError) as blocked:
        lib.acquire("probe", "network", "alice", network="internet", state_root=root)
    assert blocked.value.code == "unsupported-policy"
    assert not calls


def test_internet_requires_disclosed_runtime_and_does_not_change_default_policy(managed, monkeypatch):
    root, spec, _, _, calls = managed
    monkeypatch.setattr(lifecycle.network_policy, "supported", lambda: True)
    with pytest.raises(SandboxComputerError) as failed:
        lib.acquire("probe", "unprepared-network", "alice", network="internet-only", state_root=root)
    assert failed.value.code == "unsupported-policy"
    assert not calls
    lib.baseline_import("prepared-proxy", spec.model_copy(update={"network_proxy": True}), root)
    online = lib.acquire(
        "prepared-proxy", "declared-online", "alice", network="internet-only", start=False, state_root=root
    )
    assert online.network == "internet-only"
    assert (
        lib.acquire(
            "prepared-proxy", "declared-online", "alice", network="internet-only", start=False, state_root=root
        ).id
        == online.id
    )
    offline = lib.acquire("prepared-proxy", "explicit-offline-default", "alice", start=False, state_root=root)
    assert offline.network == "none"


async def test_offline_agent_contract_rejects_web_instance_before_any_model_call(managed, monkeypatch):
    from sandbox_computer.capabilities.agent import agent

    root, *_ = managed
    value = lib.acquire("probe", "offline-agent-policy", "alice", state_root=root)
    Store(root).save_instance(value.model_copy(update={"network": "internet-only"}))
    monkeypatch.setattr(agent, "OpenAIIntelligence", lambda *args: pytest.fail("Model must not be constructed"))
    with pytest.raises(SandboxComputerError) as rejected:
        await lib.agent(value.id, "alice", "test objective", state_root=root)
    assert rejected.value.code == "agent-network-ineligible"


def test_explicit_automation_profile_and_unsupported_profiles_never_promote_existing_work(managed):
    root, _, _, _, calls = managed
    with pytest.raises(SandboxComputerError) as rejected:
        lib.acquire("probe", "hostile-refused", "alice", profile="hostile-guest", state_root=root)
    assert rejected.value.code == "unsupported-threat-profile"
    assert not calls
    value = lib.acquire("probe", "explicit-profile", "alice", start=False, profile="automation", state_root=root)
    assert value.profile == "automation"
    with pytest.raises(SandboxComputerError) as rejected:
        lib.acquire("probe", "explicit-profile", "alice", start=False, state_root=root)
    assert rejected.value.code == "operation-conflict"
    assert Store(root).instance(value.id).profile == "automation"


async def test_installer_instance_is_not_implicitly_promoted_to_a_model_agent(managed, monkeypatch):
    from sandbox_computer.capabilities.agent import agent

    root, *_ = managed
    value = lib.acquire("probe", "installer-agent-refused", "alice", state_root=root)
    monkeypatch.setattr(agent, "OpenAIIntelligence", lambda *args: pytest.fail("Model must not be constructed"))
    with pytest.raises(SandboxComputerError) as rejected:
        await lib.agent(value.id, "alice", "test objective", state_root=root)
    assert rejected.value.code == "agent-profile-ineligible"


def test_staging_rejects_owner_generation_and_pending_effects_before_guest_access(managed):
    root, *_ = managed
    value = lib.acquire("probe", "staging-fences", "alice", state_root=root)
    for owner, generation, expected in (
        ("other", value.generation, "ownership-conflict"),
        ("alice", value.generation - 1, "stale-generation"),
    ):
        with pytest.raises(SandboxComputerError) as failed:
            lib.transfer(value.id, "export", "/workspace/file", owner, state_root=root, generation=generation)
        assert failed.value.code == expected
    Store(root).save_instance(value.model_copy(update={"pending_action": "capture"}))
    with pytest.raises(SandboxComputerError) as failed:
        lib.transfer(value.id, "export", "/workspace/file", "alice", state_root=root)
    assert failed.value.code == "operation-recovery-required"
    assert not list((Store(root).root / "staging").iterdir())


@pytest.mark.parametrize("name", ["../escape", "UPPER", "a/b", "a" * 81])
def test_invalid_managed_ids_are_named_failures(tmp_path, name):
    with pytest.raises(SandboxComputerError) as bad:
        Store(tmp_path / "private").instance(name)
    assert bad.value.code == "invalid-identity"


def test_state_root_must_be_private_and_real(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir(mode=0o755)
    with pytest.raises(SandboxComputerError) as bad:
        Store(shared)
    assert bad.value.code == "unsafe-state-root"
    link = tmp_path / "link"
    link.symlink_to(shared)
    with pytest.raises(SandboxComputerError):
        Store(link)


def test_partial_suspension_never_silently_becomes_cold_start(managed):
    root, _, _, statuses, _ = managed
    value = lib.acquire("probe", "partial-suspend", "alice", state_root=root)
    (Store(root).directory(value.id) / "session.partial").write_bytes(b"incomplete memory")
    statuses[value.id] = "unreachable"
    assert lib.inspect(value.id, root).state == "unknown"
    with pytest.raises(SandboxComputerError) as failed:
        lib.lifecycle(value.id, "start", "alice", state_root=root)
    assert failed.value.code == "invalid-state"


def test_completed_save_is_discovered_after_registry_commit_interruption(managed):
    root, _, _, statuses, _ = managed
    value = lib.acquire("probe", "saved-uncommitted", "alice", state_root=root)
    (Store(root).directory(value.id) / "session.bin").write_bytes(b"completed memory")
    statuses[value.id] = "unreachable"
    assert lib.inspect(value.id, root).state == "suspended"
    with pytest.raises(SandboxComputerError):
        lib.lifecycle(value.id, "start", "alice", state_root=root)
    assert lib.lifecycle(value.id, "resume", "alice", state_root=root).state == "running"


def test_uncommitted_engine_identity_blocks_deletion(managed):
    root, _, _, statuses, calls = managed
    value = lib.acquire("probe", "unknown-process", "alice", state_root=root, start=False)
    statuses[value.id] = "running"
    with pytest.raises(SandboxComputerError) as failed:
        lib.lifecycle(value.id, "destroy", "alice", state_root=root)
    assert failed.value.code == "operation-recovery-required"
    assert Store(root).directory(value.id).exists()
    assert not any(call[0] == "stop" for call in calls)


@pytest.mark.parametrize(
    ("action", "preview_channel"),
    [("suspend", False), ("suspend", True), ("release", True)],
)
def test_suspend_failure_restores_internet_only_proxy_when_guest_remains_running(
    managed, monkeypatch, action, preview_channel
):
    from sandbox_computer.capabilities.sources import ubuntu_dtu
    from sandbox_computer.engines import network

    root, spec, _, statuses, _ = managed
    tag = "preview" if preview_channel else "plain"
    lib.baseline_import(
        f"online-suspend-{action}-{tag}",
        spec.model_copy(update={"network_proxy": True, "preview_channel": preview_channel}),
        root,
    )
    monkeypatch.setattr(lifecycle.network_policy, "supported", lambda: True)
    monkeypatch.setattr(
        lifecycle.QemuEngine,
        "start",
        lambda self, identity, directory, spec, resume=False, **kwargs: (
            statuses.__setitem__(identity, "running") or 123456789
        ),
    )
    prepare_calls: list[tuple[str, tuple[str, ...]]] = []
    quiesce_calls: list[str] = []
    counter = [0]

    def fake_prepare(engine, identity, *, extra_listen=()):
        counter[0] += 1
        prepare_calls.append((identity, tuple(extra_listen)))
        return {
            "network_proxy_url": network.PROXY_URL,
            "network_http_proxy_url": network.HTTP_PROXY_URL,
            "network_transport": "disclosed-guest-helper-over-virtio-serial",
            "guest_proxy_pid": str(100 + counter[0]),
            "guest_proxy_start": str(200 + counter[0]),
        }

    def fake_quiesce(engine, identity, connection):
        quiesce_calls.append(identity)

    def failing_suspend(self, identity, directory, spec):
        statuses[identity] = "running"
        raise SandboxComputerError("suspend-failed", "migration aborted", "inspect")

    monkeypatch.setattr(lifecycle.network_policy, "prepare_guest", fake_prepare)
    monkeypatch.setattr(lifecycle.network_policy, "quiesce_guest", fake_quiesce)
    monkeypatch.setattr(lifecycle.QemuEngine, "suspend", failing_suspend)

    retention = "park" if action == "release" else "retain-on-failure"
    value = lib.acquire(
        f"online-suspend-{action}-{tag}",
        f"rollback-{action}-{tag}",
        "alice",
        network="internet-only",
        retention=retention,
        state_root=root,
    )
    assert value.connection["guest_proxy_pid"] == "101"
    prepare_calls.clear()

    with pytest.raises(SandboxComputerError) as failed:
        lib.lifecycle(value.id, action, "alice", state_root=root)
    assert failed.value.code == "suspend-failed"
    assert quiesce_calls == [value.id]
    expected_extra = (ubuntu_dtu.DEFAULT_CONTAINER_PROXY_LISTEN,) if preview_channel else ()
    assert prepare_calls == [(value.id, expected_extra)]
    saved = Store(root).instance(value.id)
    assert saved.connection["guest_proxy_pid"] == "102"
    assert saved.connection["guest_proxy_start"] == "202"
    assert saved.pending_action == "suspend"


def test_suspend_failure_surfaces_degraded_error_when_proxy_restore_fails_and_skips_when_paused(managed, monkeypatch):
    from sandbox_computer.engines import network

    root, spec, _, statuses, _ = managed
    lib.baseline_import("online-degraded", spec.model_copy(update={"network_proxy": True}), root)
    monkeypatch.setattr(lifecycle.network_policy, "supported", lambda: True)
    monkeypatch.setattr(
        lifecycle.QemuEngine,
        "start",
        lambda self, identity, directory, spec, resume=False, **kwargs: (
            statuses.__setitem__(identity, "running") or 123456789
        ),
    )
    monkeypatch.setattr(lifecycle.network_policy, "quiesce_guest", lambda engine, identity, connection: None)
    monkeypatch.setattr(
        lifecycle.network_policy,
        "prepare_guest",
        lambda engine, identity, *, extra_listen=(): {
            "network_proxy_url": network.PROXY_URL,
            "network_http_proxy_url": network.HTTP_PROXY_URL,
            "network_transport": "disclosed-guest-helper-over-virtio-serial",
            "guest_proxy_pid": "101",
            "guest_proxy_start": "201",
        },
    )

    # 1. Guest remains running after failed suspend, and proxy restore fails -> explicit degraded error & cleared proxy keys.
    v1 = lib.acquire("online-degraded", "degraded-case", "alice", network="internet-only", state_root=root)
    monkeypatch.setattr(
        lifecycle.QemuEngine,
        "suspend",
        lambda self, identity, directory, spec: (
            statuses.__setitem__(identity, "running")
            or (_ for _ in ()).throw(SandboxComputerError("suspend-failed", "aborted", "inspect"))
        ),
    )
    monkeypatch.setattr(
        lifecycle.network_policy,
        "prepare_guest",
        lambda engine, identity, *, extra_listen=(): (_ for _ in ()).throw(
            SandboxComputerError("guest-proxy-unavailable", "proxy bind failed", "inspect")
        ),
    )
    with pytest.raises(SandboxComputerError) as degraded:
        lib.lifecycle(v1.id, "suspend", "alice", state_root=root)
    assert degraded.value.code == "suspend-rollback-degraded"
    assert degraded.value.details["suspend_error_code"] == "suspend-failed"
    assert degraded.value.details["proxy_restore_error_code"] == "guest-proxy-unavailable"
    saved1 = Store(root).instance(v1.id)
    assert "guest_proxy_pid" not in saved1.connection
    assert "network_proxy_url" not in saved1.connection
    assert saved1.error is not None
    assert "restoring the internet-only guest proxy failed" in saved1.error

    # 2. Guest remains paused after failed suspend (e.g. continuity-timeout) -> do NOT call prepare_guest.
    monkeypatch.setattr(
        lifecycle.network_policy,
        "prepare_guest",
        lambda engine, identity, *, extra_listen=(): {
            "network_proxy_url": network.PROXY_URL,
            "network_http_proxy_url": network.HTTP_PROXY_URL,
            "network_transport": "disclosed-guest-helper-over-virtio-serial",
            "guest_proxy_pid": "301",
            "guest_proxy_start": "401",
        },
    )
    v2 = lib.acquire("online-degraded", "paused-case", "alice", network="internet-only", state_root=root)
    monkeypatch.setattr(
        lifecycle.QemuEngine,
        "suspend",
        lambda self, identity, directory, spec: (
            statuses.__setitem__(identity, "paused")
            or (_ for _ in ()).throw(SandboxComputerError("continuity-timeout", "still migrating", "inspect"))
        ),
    )
    monkeypatch.setattr(
        lifecycle.network_policy,
        "prepare_guest",
        lambda *args, **kwargs: pytest.fail("prepare_guest must not run on a paused guest"),
    )
    with pytest.raises(SandboxComputerError) as paused_err:
        lib.lifecycle(v2.id, "suspend", "alice", state_root=root)
    assert paused_err.value.code == "continuity-timeout"
    saved2 = Store(root).instance(v2.id)
    assert "guest_proxy_pid" not in saved2.connection
    assert saved2.pending_action == "suspend"
