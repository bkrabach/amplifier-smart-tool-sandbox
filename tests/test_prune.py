"""Lock-safe storage pruning: retention, leases, sleep protection, Tart orphans and scratch artifacts."""

from datetime import UTC, datetime, timedelta
import json
import os
from pathlib import Path
import shutil
import sys
from typing import Any, Literal

from mcp.client import Client
from mcp.client.stdio import StdioServerParameters
import pytest
from typer.testing import CliRunner

from sandbox_computer import lib
from sandbox_computer.capabilities.lease import lease
from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.capabilities.maintenance import prune as prune_mod
from sandbox_computer.capabilities.recovery import recovery
from sandbox_computer.cli import app
from sandbox_computer.engines.tart import TartEngine
from sandbox_computer.runtime.models import BootSpec, ManagedInstance
from sandbox_computer.runtime.store import Store
from sandbox_computer.schemas import SandboxComputerError

pytestmark = pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="Managed registry requires POSIX")


@pytest.fixture
def prune_env(tmp_path, monkeypatch):
    root = tmp_path / "state"
    current = [datetime(2026, 12, 10, 12, 0, tzinfo=UTC)]
    monkeypatch.setattr(lease, "clock", lambda: current[0])

    statuses: dict[str, str] = {}
    destroyed_tart: list[str] = []
    live_pids: set[int] = set()
    start_error: list[SandboxComputerError | None] = [None]
    start_leaves_running: list[bool] = [False]

    source_tart = tmp_path / "tart-source"
    source_tart.mkdir()
    for name, body in (("config.json", b'{"os":"macos"}'), ("disk.img", b"D" * 4096), ("nvram.bin", b"N" * 256)):
        (source_tart / name).write_bytes(body)

    class FakeTartEngine:
        def __init__(self, state_root: Path) -> None:
            self.home = state_root / "tart"
            self.home.mkdir(exist_ok=True, mode=0o700)

        def clone_image(self, source: str, destination: str) -> None:
            vms = self.home / "vms"
            vms.mkdir(exist_ok=True, mode=0o700)
            src = source_tart if source == "source-image" else vms / source
            shutil.copytree(src, vms / destination)

        def artifacts(self, identity: str) -> dict[str, Path]:
            vm_dir = self.home / "vms" / identity
            return {name: vm_dir / name for name in ("config.json", "disk.img", "nvram.bin")}

        def start(self, identity: str, directory: Path, spec: BootSpec, resume: bool = False, provision: bool = False):
            if start_error[0] is not None:
                if start_leaves_running[0]:
                    statuses[identity] = "running"
                raise start_error[0]
            statuses[identity] = "running"
            live_pids.add(424242)
            return 424242

        def desktop(self, identity: str, directory: Path) -> dict[str, str]:
            return {"protocol": "vnc", "url": "vnc://127.0.0.1:5900", "readiness": "display-channel-only"}

        def status(self, identity: str) -> str:
            return statuses.get(identity, "stopped")

        def stop(self, identity: str, force: bool = False, timeout: float = 30) -> None:
            statuses[identity] = "stopped"
            live_pids.discard(424242)

        def suspend(self, identity: str, directory: Path, spec: BootSpec) -> None:
            statuses[identity] = "suspended"
            live_pids.discard(424242)

        def destroy(self, identity: str) -> None:
            destroyed_tart.append(identity)
            vm_dir = self.home / "vms" / identity
            if vm_dir.exists():
                shutil.rmtree(vm_dir)
            statuses.pop(identity, None)

    monkeypatch.setattr(lifecycle, "TartEngine", FakeTartEngine)
    monkeypatch.setattr(lifecycle, "_process_identity", lambda pid: "fake-proc")
    monkeypatch.setattr(lifecycle, "_process_alive", lambda pid, identity: pid in live_pids and identity == "fake-proc")
    monkeypatch.setattr(lifecycle, "_wait_released", lambda value: None)
    monkeypatch.setattr(
        recovery,
        "_process",
        lambda directory, value: (
            {"pid": value.pid, "identity": value.process_identity}
            if value.pid is not None and value.pid in live_pids
            else None
        ),
    )

    spec = BootSpec(
        guest_os="macos",
        architecture="arm64",
        release="26.0",
        fidelity="minimally-onboarded",
        source_url="test-only",
        engine="tart",
        engine_image="source-image",
        desktop=True,
        accelerator="hvf",
    )
    baseline = lib.baseline_import("mac-base", spec, root)
    store = Store(root)
    return {
        "root": root,
        "store": store,
        "baseline": baseline,
        "clock": current,
        "statuses": statuses,
        "destroyed_tart": destroyed_tart,
        "live_pids": live_pids,
        "start_error": start_error,
        "start_leaves_running": start_leaves_running,
    }


def _make_instance(
    store: Store,
    baseline_id: str,
    identity: str,
    *,
    owner: str = "alice",
    retention: Literal["destroy", "retain-on-failure", "persistent", "park"] = "destroy",
    state: Literal[
        "creating", "stopped", "starting", "running", "suspended", "failed", "unknown", "destroyed"
    ] = "stopped",
    updated_at: datetime,
    lease_issued_at: datetime | None = None,
    lease_expires_at: datetime | None = None,
    pid: int | None = None,
    process_identity: str | None = None,
    error: str | None = None,
    pending_action: str | None = None,
    tart_disk_bytes: int = 8192,
) -> ManagedInstance:
    value = ManagedInstance(
        id=identity,
        operation_id="op-" + identity,
        baseline_id=baseline_id,
        baseline_revision=1,
        owner=owner,
        state=state,
        retention=retention,
        created_at=updated_at.isoformat(),
        updated_at=updated_at.isoformat(),
        lease_issued_at=lease_issued_at.isoformat() if lease_issued_at else None,
        lease_expires_at=lease_expires_at.isoformat() if lease_expires_at else None,
        pid=pid,
        process_identity=process_identity,
        error=error,
        pending_action=pending_action,
    )
    store.save_instance(value, "fp-" + identity)
    directory = store.create_directory(identity)
    (directory / "provider.log").write_bytes(b"L" * 128)
    vm_dir = store.root / "tart" / "vms" / identity
    vm_dir.mkdir(parents=True, exist_ok=True)
    (vm_dir / "config.json").write_bytes(b'{"os":"macos"}')
    (vm_dir / "disk.img").write_bytes(b"X" * tart_disk_bytes)
    (vm_dir / "nvram.bin").write_bytes(b"N" * 64)
    return value


def test_tart_no_auto_prune_remains_enforced(tmp_path, monkeypatch):
    """TART_NO_AUTO_PRUNE=1 must stay set in TartEngine commands."""
    seen_env: list[dict[str, str]] = []

    class FakeResult:
        returncode = 0
        stdout = "2.0.0\n"
        stderr = ""

    monkeypatch.setattr("platform.system", lambda: "Darwin")
    monkeypatch.setattr("platform.machine", lambda: "arm64")
    monkeypatch.setattr(
        "subprocess.run",
        lambda cmd, **kwargs: seen_env.append(kwargs["env"]) or FakeResult(),
    )
    root = tmp_path / "state"
    root.mkdir(mode=0o700)
    engine = TartEngine(root)
    engine.binary = "/opt/homebrew/bin/tart"
    assert engine.command(["--version"]).strip() == "2.0.0"
    assert seen_env[0]["TART_NO_AUTO_PRUNE"] == "1"
    assert seen_env[0]["TART_HOME"] == str(root / "tart")
    report = lib.prune(dry_run=True, state_root=root)
    assert report["policy"]["tart_no_auto_prune"] is True


def test_persistent_and_park_instances_are_never_pruned(prune_env):
    root, store, current = prune_env["root"], prune_env["store"], prune_env["clock"]
    ancient = current[0] - timedelta(days=30)
    expired = current[0] - timedelta(days=10)

    _make_instance(
        store,
        "mac-base",
        "sb-persistent-old",
        retention="persistent",
        state="stopped",
        updated_at=ancient,
        lease_issued_at=ancient,
        lease_expires_at=expired,
    )
    _make_instance(
        store,
        "mac-base",
        "sb-persistent-failed",
        retention="persistent",
        state="failed",
        updated_at=ancient,
        error="boom",
    )
    _make_instance(
        store,
        "mac-base",
        "sb-park-old",
        retention="park",
        state="suspended",
        updated_at=ancient,
        lease_issued_at=ancient,
        lease_expires_at=expired,
    )

    report = lib.prune(state_root=root)
    assert report["pruned"] == []
    assert report["reclaimed_bytes"] == 0
    skipped = {item["id"]: item["reason"] for item in report["skipped"] if item["category"] == "instances"}
    assert skipped == {
        "sb-persistent-old": "retention-protected",
        "sb-persistent-failed": "retention-protected",
        "sb-park-old": "retention-protected",
    }
    for identity in ("sb-persistent-old", "sb-persistent-failed", "sb-park-old"):
        assert store.instance(identity).state != "destroyed"
        assert (root / "tart" / "vms" / identity / "disk.img").exists()


def test_retain_on_failure_ttl_protects_recent_and_prunes_expired(prune_env):
    root, store, current = prune_env["root"], prune_env["store"], prune_env["clock"]
    recent = current[0] - timedelta(hours=12)
    expired_failed = current[0] - timedelta(hours=25)

    _make_instance(store, "mac-base", "sb-rof-recent", retention="retain-on-failure", state="failed", updated_at=recent)
    _make_instance(
        store,
        "mac-base",
        "sb-rof-expired",
        retention="retain-on-failure",
        state="failed",
        updated_at=expired_failed,
        tart_disk_bytes=16384,
    )
    # A running retain-on-failure VM must NEVER be pruned even past TTL.
    _make_instance(
        store,
        "mac-base",
        "sb-rof-running",
        retention="retain-on-failure",
        state="running",
        updated_at=expired_failed,
    )
    prune_env["statuses"]["sb-rof-running"] = "running"

    report = lib.prune(state_root=root)
    pruned_ids = {item["id"]: item for item in report["pruned"]}
    assert set(pruned_ids) == {"sb-rof-expired"}
    assert pruned_ids["sb-rof-expired"]["reason"] == "retain-on-failure-ttl-expired"
    assert pruned_ids["sb-rof-expired"]["bytes"] >= 16384
    assert report["reclaimed_bytes"] == pruned_ids["sb-rof-expired"]["bytes"]
    assert store.instance("sb-rof-expired").state == "destroyed"
    assert not (root / "tart" / "vms" / "sb-rof-expired").exists()

    skipped = {item["id"]: item["reason"] for item in report["skipped"] if item["category"] == "instances"}
    assert skipped["sb-rof-recent"] == "within-retain-on-failure-ttl"
    assert skipped["sb-rof-running"] == "vm-running"
    assert (root / "tart" / "vms" / "sb-rof-recent").exists()
    assert (root / "tart" / "vms" / "sb-rof-running").exists()

    # With a shorter explicit TTL (e.g. 6 hours), the 12h-old failed instance is now pruned.
    report2 = lib.prune(retain_on_failure_ttl=6 * 3600, state_root=root)
    assert [item["id"] for item in report2["pruned"]] == ["sb-rof-recent"]
    assert store.instance("sb-rof-recent").state == "destroyed"


def test_running_vm_sleep_protection_never_destroys_on_wall_clock_expiry(prune_env):
    root, store, current = prune_env["root"], prune_env["store"], prune_env["clock"]
    issued = current[0] - timedelta(hours=8)
    expired = current[0] - timedelta(hours=6)

    # Case A: engine reports running, even though lease expired 6h ago (laptop slept).
    _make_instance(
        store,
        "mac-base",
        "sb-running-expired",
        retention="destroy",
        state="running",
        updated_at=issued,
        lease_issued_at=issued,
        lease_expires_at=expired,
    )
    prune_env["statuses"]["sb-running-expired"] = "running"

    # Case B: engine status temporarily unreachable, but verified live PID is still alive.
    _make_instance(
        store,
        "mac-base",
        "sb-pid-alive-expired",
        retention="destroy",
        state="running",
        updated_at=issued,
        lease_issued_at=issued,
        lease_expires_at=expired,
        pid=424242,
        process_identity="fake-proc",
    )
    prune_env["statuses"]["sb-pid-alive-expired"] = "unreachable"
    prune_env["live_pids"].add(424242)

    # Case C: actually stopped + expired lease -> safe to prune.
    _make_instance(
        store,
        "mac-base",
        "sb-stopped-expired",
        retention="destroy",
        state="stopped",
        updated_at=issued,
        lease_issued_at=issued,
        lease_expires_at=expired,
        tart_disk_bytes=10000,
    )
    prune_env["statuses"]["sb-stopped-expired"] = "stopped"

    report = lib.prune(state_root=root)
    assert [item["id"] for item in report["pruned"]] == ["sb-stopped-expired"]
    assert report["pruned"][0]["reason"] == "expired-lease-stopped"
    assert report["reclaimed_bytes"] >= 10000

    skipped = {item["id"]: item["reason"] for item in report["skipped"] if item["category"] == "instances"}
    assert skipped["sb-running-expired"] == "vm-running"
    assert skipped["sb-pid-alive-expired"] == "vm-process-alive"
    assert store.instance("sb-running-expired").state == "running"
    assert store.instance("sb-pid-alive-expired").state == "running"
    assert (root / "tart" / "vms" / "sb-running-expired").exists()
    assert (root / "tart" / "vms" / "sb-pid-alive-expired").exists()


def test_lease_renewal_race_under_lock_prevents_destruction(prune_env, monkeypatch):
    """If another caller renews the lease before prune acquires the lock, re-reading under lock saves it."""
    root, store, current = prune_env["root"], prune_env["store"], prune_env["clock"]
    issued = current[0] - timedelta(hours=2)
    expired = current[0] - timedelta(seconds=10)

    _make_instance(
        store,
        "mac-base",
        "sb-raced-lease",
        retention="destroy",
        state="stopped",
        updated_at=issued,
        lease_issued_at=issued,
        lease_expires_at=expired,
    )

    real_lock = Store.lock
    renewed = []

    def racing_lock(self: Store, identity: str):
        if identity == "sb-raced-lease" and not renewed:
            # Simulate a concurrent caller renewing the lease right before prune enters the lock.
            renewed.append(True)
            fresh = self.instance(identity).model_copy(
                update={
                    "lease_issued_at": current[0].isoformat(),
                    "lease_expires_at": (current[0] + timedelta(hours=1)).isoformat(),
                    "updated_at": current[0].isoformat(),
                }
            )
            self.save_instance(fresh)
        return real_lock(self, identity)

    monkeypatch.setattr(Store, "lock", racing_lock)

    report = lib.prune(state_root=root)
    assert renewed == [True]
    assert report["pruned"] == []
    assert store.instance("sb-raced-lease").state == "stopped"
    assert (root / "tart" / "vms" / "sb-raced-lease").exists()
    skipped = {item["id"]: item["reason"] for item in report["skipped"] if item["category"] == "instances"}
    assert skipped["sb-raced-lease"] == "lease-active"


def test_busy_instance_lock_is_skipped_cleanly(prune_env):
    root, store, current = prune_env["root"], prune_env["store"], prune_env["clock"]
    old = current[0] - timedelta(hours=2)
    _make_instance(store, "mac-base", "sb-busy", retention="destroy", state="failed", updated_at=old)
    _make_instance(store, "mac-base", "sb-free", retention="destroy", state="failed", updated_at=old)

    with store.lock("sb-busy"):
        report = lib.prune(state_root=root)

    assert [item["id"] for item in report["pruned"]] == ["sb-free"]
    skipped = {item["id"]: item["reason"] for item in report["skipped"] if item["category"] == "instances"}
    assert skipped["sb-busy"] == "operation-busy"
    assert store.instance("sb-busy").state == "failed"
    assert store.instance("sb-free").state == "destroyed"


def test_failed_start_destroys_ephemeral_but_retains_retain_on_failure_and_live_timeout(prune_env):
    root, store = prune_env["root"], prune_env["store"]
    prune_env["start_error"][0] = SandboxComputerError("provider-start-failed", "tart exited", "inspect")

    # 1. destroy-mode failed start -> automatically destroyed & disk reclaimed.
    with pytest.raises(SandboxComputerError) as err:
        lib.acquire("mac-base", "fail-ephemeral", "alice", retention="destroy", state_root=root)
    assert err.value.code == "provider-start-failed"
    ephemeral = next(inst for inst in store.instances() if inst.operation_id == "fail-ephemeral")
    assert ephemeral.state == "destroyed"
    assert not (root / "tart" / "vms" / ephemeral.id).exists()
    assert not store.directory(ephemeral.id, verify=False).exists()

    # 2. retain-on-failure failed start -> retained for post-failure debugging.
    with pytest.raises(SandboxComputerError) as err2:
        lib.acquire("mac-base", "fail-retained", "alice", retention="retain-on-failure", state_root=root)
    assert err2.value.code == "provider-start-failed"
    retained = next(inst for inst in store.instances() if inst.operation_id == "fail-retained")
    assert retained.state != "destroyed"
    assert (root / "tart" / "vms" / retained.id).exists()

    # 3. destroy-mode readiness-timeout where VM is STILL running -> NOT destroyed!
    prune_env["start_error"][0] = SandboxComputerError("readiness-timeout", "slow boot", "inspect")
    prune_env["start_leaves_running"][0] = True
    with pytest.raises(SandboxComputerError) as err3:
        lib.acquire("mac-base", "slow-ephemeral", "alice", retention="destroy", state_root=root)
    assert err3.value.code == "readiness-timeout"
    slow = next(inst for inst in store.instances() if inst.operation_id == "slow-ephemeral")
    assert slow.state != "destroyed"
    assert (root / "tart" / "vms" / slow.id).exists()


def test_orphaned_tart_vm_dirs_pruned_while_protecting_baselines_sources_live_and_symlinks(prune_env, tmp_path):
    root, store, current = prune_env["root"], prune_env["store"], prune_env["clock"]
    vms_dir = root / "tart" / "vms"

    # Active registered instance -> protected.
    _make_instance(store, "mac-base", "sb-live", retention="persistent", state="stopped", updated_at=current[0])

    # Destroyed instance in registry with leftover Tart VM dir -> orphan, should be pruned.
    destroyed_inst = _make_instance(
        store, "mac-base", "sb-destroyed-leftover", retention="destroy", state="destroyed", updated_at=current[0]
    )
    shutil.rmtree(store.directory(destroyed_inst.id))

    # Operator macOS restore source image -> protected.
    source_vm = vms_dir / "source-macos-26"
    source_vm.mkdir(parents=True)
    (source_vm / "disk.img").write_bytes(b"S" * 1024)

    # Unregistered stopped orphan (the 47 GB leak pattern) -> pruned.
    orphan = vms_dir / "sb-abandoned-orphan"
    orphan.mkdir(parents=True)
    (orphan / "config.json").write_bytes(b"{}")
    (orphan / "disk.img").write_bytes(b"O" * 50000)

    # Unregistered RUNNING orphan -> NEVER pruned!
    running_orphan = vms_dir / "sb-running-orphan"
    running_orphan.mkdir(parents=True)
    (running_orphan / "config.json").write_bytes(b"{}")
    (running_orphan / "disk.img").write_bytes(b"R" * 4096)
    prune_env["statuses"]["sb-running-orphan"] = "running"

    # Symlink inside vms/ -> NEVER followed or deleted!
    external = tmp_path / "external-vm"
    external.mkdir()
    (external / "keep.txt").write_text("precious")
    (vms_dir / "sb-symlink").symlink_to(external)

    # Dry run first: exact reclaimable bytes, zero deletions.
    preview = lib.prune(dry_run=True, state_root=root)
    assert preview["reclaimed_bytes"] == 0
    assert preview["reclaimable_bytes"] >= 50000
    preview_orphans = {item["id"]: item for item in preview["pruned"] if item["category"] == "orphaned_tart_vms"}
    assert set(preview_orphans) == {"sb-abandoned-orphan", "sb-destroyed-leftover"}
    assert all(item["action"] == "would-prune" for item in preview_orphans.values())
    assert orphan.exists()

    # Live prune: removes orphans, protects baseline, source, live instance, running orphan, and symlink target.
    live = lib.prune(dry_run=False, state_root=root)
    assert live["reclaimed_bytes"] == preview["reclaimable_bytes"]
    assert not orphan.exists()
    assert not (vms_dir / "sb-destroyed-leftover").exists()
    assert (vms_dir / "base-mac-base-r1").exists()
    assert source_vm.exists()
    assert (vms_dir / "sb-live").exists()
    assert running_orphan.exists()
    assert (external / "keep.txt").read_text() == "precious"

    skipped = {item["id"]: item["reason"] for item in live["skipped"] if item["category"] == "orphaned_tart_vms"}
    assert skipped["sb-running-orphan"] == "vm-running"
    assert skipped["sb-symlink"] == "symlink-skipped"


def test_auxiliary_artifacts_media_staging_and_registry_backups(prune_env, tmp_path):
    root, store, current = prune_env["root"], prune_env["store"], prune_env["clock"]
    now_ts = current[0].timestamp()
    old_ts = now_ts - (25 * 3600)
    recent_ts = now_ts - (2 * 3600)

    # --- 1. Orphaned .cdr/.iso (aged >24h vs fresh <24h vs referenced) ---
    sources_dir = root / "sources"
    sources_dir.mkdir(exist_ok=True, mode=0o700)
    referenced_iso = sources_dir / "referenced-seed.iso"
    referenced_iso.write_bytes(b"R" * 1024)
    os.utime(referenced_iso, (old_ts, old_ts))
    # Import a baseline referencing referenced_iso via QEMU-style BootSpec with kernel + answer_iso.
    kernel = tmp_path / "kernel"
    kernel.write_bytes(b"K" * 64)
    lib.baseline_import(
        "ref-base",
        BootSpec(
            guest_os="linux",
            architecture="arm64",
            release="test",
            fidelity="prepared",
            source_url="test-only",
            kernel=kernel,
            answer_iso=referenced_iso,
        ),
        root,
    )
    # Note: import_baseline copies answer_iso into baselines/ref-base-r1/answer_iso; also test an active
    # source_onboarding row referencing a cached seed in sources/.
    onboarding_iso = sources_dir / "active-onboarding.iso"
    onboarding_iso.write_bytes(b"A" * 512)
    os.utime(onboarding_iso, (old_ts, old_ts))
    with store.connection() as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS source_onboarding (operation_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, data TEXT NOT NULL)"
        )
        db.execute(
            "INSERT INTO source_onboarding VALUES (?,?,?)",
            (
                "onboard-1",
                "fp",
                json.dumps({"stage": "importing", "spec": {"answer_iso": str(onboarding_iso)}}),
            ),
        )

    orphan_cdr = root / "scratch.cdr"
    orphan_cdr.write_bytes(b"C" * 2048)
    os.utime(orphan_cdr, (old_ts, old_ts))
    orphan_iso = sources_dir / "orphan-seed.iso"
    orphan_iso.write_bytes(b"I" * 3072)
    os.utime(orphan_iso, (old_ts, old_ts))
    # Fresh unreferenced media (<24h) MUST be preserved!
    fresh_iso = sources_dir / "fresh-seed.iso"
    fresh_iso.write_bytes(b"F" * 1500)
    os.utime(fresh_iso, (recent_ts, recent_ts))
    fresh_cdr = root / "fresh.cdr"
    fresh_cdr.write_bytes(b"G" * 700)
    os.utime(fresh_cdr, (recent_ts, recent_ts))
    external_iso = tmp_path / "outside.iso"
    external_iso.write_bytes(b"E" * 256)
    (root / "linked.iso").symlink_to(external_iso)

    # --- 2. staging/ dirs older than 24h vs recent ---
    old_stage = root / "staging" / "export-old"
    old_stage.mkdir(mode=0o700)
    old_file = old_stage / "artifact"
    old_file.write_bytes(b"S" * 4096)
    os.utime(old_file, (old_ts, old_ts))
    os.utime(old_stage, (old_ts, old_ts))

    recent_stage = root / "staging" / "export-recent"
    recent_stage.mkdir(mode=0o700)
    recent_file = recent_stage / "artifact"
    recent_file.write_bytes(b"N" * 512)
    os.utime(recent_file, (recent_ts, recent_ts))
    os.utime(recent_stage, (recent_ts, recent_ts))

    # Directory mtime is old, but inner file is fresh -> must be preserved!
    active_stage = root / "staging" / "export-active"
    active_stage.mkdir(mode=0o700)
    active_file = active_stage / "artifact"
    active_file.write_bytes(b"W" * 512)
    os.utime(active_file, (recent_ts, recent_ts))
    os.utime(active_stage, (old_ts, old_ts))

    # --- 3. registry-v*-before-v*.sqlite3 migration backups ---
    b_newest = root / "registry-v7-before-v8.sqlite3"
    b_mid = root / "registry-v6-before-v8.sqlite3"
    b_oldest = root / "registry-v5-before-v8-abcdef01.sqlite3"
    for path, days_ago, size in ((b_newest, 20, 1000), (b_mid, 25, 2000), (b_oldest, 30, 3000)):
        path.write_bytes(b"B" * size)
        ts = now_ts - days_ago * 86400
        os.utime(path, (ts, ts))

    # Dry run check first.
    dry = lib.prune(dry_run=True, state_root=root)
    assert dry["reclaimed_bytes"] == 0
    assert dry["policy"]["media_ttl_seconds"] == 86400
    expected_media = (
        2048 + 3072 + 1024
    )  # referenced_iso was copied into baselines/, so aged sources/ copy is unreferenced
    assert dry["bytes_by_category"]["orphaned_media"] == expected_media
    assert dry["bytes_by_category"]["staging"] == 4096
    assert dry["bytes_by_category"]["registry_backups"] == 2000 + 3000
    assert dry["reclaimable_bytes"] == expected_media + 4096 + 5000
    assert orphan_cdr.exists()
    assert fresh_iso.exists()
    assert fresh_cdr.exists()
    assert old_stage.exists()
    assert b_oldest.exists()

    # Live prune.
    live = lib.prune(dry_run=False, state_root=root)
    assert live["reclaimed_bytes"] == dry["reclaimable_bytes"]
    assert not orphan_cdr.exists()
    assert not orphan_iso.exists()
    assert fresh_iso.exists()
    assert fresh_cdr.exists()
    skipped_media = {item["id"]: item["reason"] for item in live["skipped"] if item["category"] == "orphaned_media"}
    assert skipped_media["fresh-seed.iso"] == "within-media-ttl"
    assert skipped_media["fresh.cdr"] == "within-media-ttl"
    assert onboarding_iso.exists()
    assert external_iso.exists()
    assert not old_stage.exists()
    assert recent_stage.exists()
    assert active_stage.exists()
    assert b_newest.exists()  # Newest 1 ALWAYS kept even though >14 days old!
    assert not b_mid.exists()
    assert not b_oldest.exists()
    assert (root / "registry.sqlite3").exists()

    # Explicit shorter media_ttl cleans the 2h-old unreferenced media.
    short_ttl = lib.prune(media_ttl=3600, state_root=root)
    assert short_ttl["bytes_by_category"]["orphaned_media"] == 1500 + 700
    assert not fresh_iso.exists()
    assert not fresh_cdr.exists()


def test_owner_filter_and_validation_errors(prune_env, monkeypatch):
    root, store, current = prune_env["root"], prune_env["store"], prune_env["clock"]
    old = current[0] - timedelta(hours=2)
    old_ts = (current[0] - timedelta(hours=25)).timestamp()
    _make_instance(store, "mac-base", "sb-alice", owner="alice", retention="destroy", state="failed", updated_at=old)
    _make_instance(store, "mac-base", "sb-bob", owner="bob", retention="destroy", state="failed", updated_at=old)

    # Global artifacts that an owner-bound prune MUST NEVER touch!
    orphan_vm = root / "tart" / "vms" / "sb-global-orphan"
    orphan_vm.mkdir(parents=True)
    (orphan_vm / "config.json").write_bytes(b"{}")
    (orphan_vm / "disk.img").write_bytes(b"O" * 4096)

    orphan_media = root / "global-old.iso"
    orphan_media.write_bytes(b"M" * 2048)
    os.utime(orphan_media, (old_ts, old_ts))

    old_stage = root / "staging" / "global-old-stage"
    old_stage.mkdir(parents=True, mode=0o700)
    old_stage_file = old_stage / "data"
    old_stage_file.write_bytes(b"S" * 1024)
    os.utime(old_stage_file, (old_ts, old_ts))
    os.utime(old_stage, (old_ts, old_ts))

    b_new = root / "registry-v7-before-v8.sqlite3"
    b_old = root / "registry-v6-before-v8.sqlite3"
    for path, days_ago in ((b_new, 20), (b_old, 30)):
        path.write_bytes(b"B" * 512)
        ts = (current[0] - timedelta(days=days_ago)).timestamp()
        os.utime(path, (ts, ts))

    locked_names: list[str] = []
    real_lock = Store.lock

    def spy_lock(self: Store, identity: str):
        locked_names.append(identity)
        return real_lock(self, identity)

    monkeypatch.setattr(Store, "lock", spy_lock)

    report = lib.prune(owner="alice", state_root=root)
    assert [item["id"] for item in report["pruned"] if item["category"] == "instances"] == ["sb-alice"]
    assert "sb-bob" not in locked_names
    assert all(item["id"] != "sb-bob" and item["reason"] != "other-owner" for item in report["skipped"])
    assert report["bytes_by_category"]["orphaned_tart_vms"] == 0
    assert report["bytes_by_category"]["orphaned_media"] == 0
    assert report["bytes_by_category"]["staging"] == 0
    assert report["bytes_by_category"]["registry_backups"] == 0
    # Bob's instance AND all global artifacts must be completely untouched!
    assert store.instance("sb-bob").state == "failed"
    assert (root / "tart" / "vms" / "sb-bob").exists()
    assert orphan_vm.exists()
    assert orphan_media.exists()
    assert old_stage.exists()
    assert b_old.exists()

    # Owner-bound adapter_call (PruneCall) must also leave global artifacts untouched and reject global options.
    _make_instance(store, "mac-base", "sb-alice-2", owner="alice", retention="destroy", state="failed", updated_at=old)
    adapter_res = lib.adapter_call({"operation": "prune", "dry_run": False}, "alice", root)["result"]
    assert [item["id"] for item in adapter_res["pruned"]] == ["sb-alice-2"]
    assert orphan_vm.exists()
    assert orphan_media.exists()
    assert old_stage.exists()
    assert b_old.exists()

    for forbidden_opt in ({"staging_ttl": 0}, {"backup_ttl": 0}, {"keep_backups": 1}):
        with pytest.raises(SandboxComputerError) as bad_call:
            lib.adapter_call({"operation": "prune", **forbidden_opt}, "alice", root)
        assert bad_call.value.code == "adapter-input-invalid"

    invalid_cases: tuple[dict[str, Any], ...] = (
        {"dry_run": "yes"},
        {"owner": "  "},
        {"retain_on_failure_ttl": -1},
        {"retain_on_failure_ttl": True},
        {"staging_ttl": -5},
        {"media_ttl": -1},
        {"media_ttl": True},
        {"backup_ttl": -1},
        {"keep_backups": 0},
    )
    for bad_kwargs in invalid_cases:
        with pytest.raises(SandboxComputerError) as err:
            lib.prune(state_root=root, **bad_kwargs)
        assert err.value.code == "invalid-prune"


def test_cli_prune_and_adapter_call(prune_env):
    root, store, current = prune_env["root"], prune_env["store"], prune_env["clock"]
    old = current[0] - timedelta(hours=2)
    _make_instance(store, "mac-base", "sb-cli-dead", owner="alice", retention="destroy", state="failed", updated_at=old)

    runner = CliRunner()
    dry_res = runner.invoke(app, ["prune", "--dry-run", "--media-ttl", "3600", "--state-root", str(root)])
    assert dry_res.exit_code == 0, dry_res.output
    dry_data = json.loads(dry_res.output)
    assert dry_data["dry_run"] is True
    assert dry_data["policy"]["media_ttl_seconds"] == 3600
    assert dry_data["reclaimed_bytes"] == 0
    assert dry_data["reclaimable_bytes"] > 0

    adapter_dry = lib.adapter_call({"operation": "prune", "dry_run": True}, "alice", root)["result"]
    assert adapter_dry["owner_filter"] == "alice"
    assert adapter_dry["reclaimable_bytes"] == dry_data["reclaimable_bytes"]

    live_res = runner.invoke(app, ["prune", "--state-root", str(root)])
    assert live_res.exit_code == 0, live_res.output
    live_data = json.loads(live_res.output)
    assert live_data["reclaimed_bytes"] == dry_data["reclaimable_bytes"]
    assert store.instance("sb-cli-dead").state == "destroyed"


@pytest.mark.asyncio
async def test_mcp_stdio_prune_tool_roundtrip(tmp_path):
    state_root = tmp_path / "state"
    store = Store(state_root)
    kernel = tmp_path / "vmlinuz"
    kernel.write_bytes(b"K" * 64)
    lib.baseline_import(
        "linux-base",
        BootSpec(
            guest_os="linux",
            architecture="arm64",
            release="test",
            fidelity="prepared",
            source_url="test-only",
            kernel=kernel,
        ),
        state_root,
    )
    old = datetime(2025, 1, 1, 12, 0, tzinfo=UTC)
    old_ts = old.timestamp()

    # One failed instance owned by "me", one owned by "other", plus global artifacts.
    for identity, owner in (("sb-mcp-mine", "me"), ("sb-mcp-other", "other")):
        inst = ManagedInstance(
            id=identity,
            operation_id="op-" + identity,
            baseline_id="linux-base",
            baseline_revision=1,
            owner=owner,
            state="failed",
            retention="destroy",
            created_at=old.isoformat(),
            updated_at=old.isoformat(),
        )
        store.save_instance(inst, "fp-" + identity)
        d = store.create_directory(identity)
        (d / "disk.qcow2").write_bytes(b"Q" * 2048)

    orphan_media = store.root / "scratch.cdr"
    orphan_media.write_bytes(b"M" * 1234)
    os.utime(orphan_media, (old_ts, old_ts))
    old_stage = store.root / "staging" / "old-export"
    old_stage.mkdir(parents=True, mode=0o700)
    (old_stage / "f").write_bytes(b"S" * 512)
    os.utime(old_stage / "f", (old_ts, old_ts))
    os.utime(old_stage, (old_ts, old_ts))

    environment = {
        key: value
        for key, value in os.environ.items()
        if not any(part in key.upper() for part in ["API_KEY", "TOKEN", "SECRET", "OPENAI", "ANTHROPIC", "MODEL"])
    }
    async with Client(
        StdioServerParameters(
            command=sys.executable,
            args=["-m", "sandbox_computer.cli", "serve-mcp", "--owner", "me", "--state-root", str(state_root)],
            env=environment,
        ),
        read_timeout_seconds=15,
    ) as client:
        dry = await client.call_tool("sandbox_call", {"request": {"operation": "prune", "dry_run": True}})
        assert not dry.is_error
        dry_result = dry.structured_content["result"]
        assert dry_result["owner_filter"] == "me"
        assert dry_result["reclaimed_bytes"] == 0
        assert dry_result["reclaimable_bytes"] == 0
        assert dry_result["pruned"] == []
        # QEMU without a QMP socket reports "unreachable" and must be retained as unconfirmed;
        # other owners' instances are never evaluated or listed.
        assert dry_result["skipped"] == [
            {"category": "instances", "id": "sb-mcp-mine", "reason": "engine-state-unconfirmed"}
        ]
        assert dry_result["bytes_by_category"]["orphaned_media"] == 0
        assert dry_result["bytes_by_category"]["staging"] == 0
        assert orphan_media.exists()
        assert old_stage.exists()

        live = await client.call_tool("sandbox_call", {"request": {"operation": "prune", "dry_run": False}})
        assert not live.is_error
        live_result = live.structured_content["result"]
        assert live_result["owner_filter"] == "me"
        assert live_result["reclaimed_bytes"] == 0
        assert live_result["pruned"] == []
        assert live_result["skipped"] == [
            {"category": "instances", "id": "sb-mcp-mine", "reason": "engine-state-unconfirmed"}
        ]
        assert store.instance("sb-mcp-mine").state == "failed"
        assert store.instance("sb-mcp-other").state == "failed"
        assert orphan_media.exists()
        assert old_stage.exists()


def test_maybe_auto_prune_cooldown_opt_out_and_release_hook(prune_env, monkeypatch):
    root, store, current = prune_env["root"], prune_env["store"], prune_env["clock"]
    recent = current[0] - timedelta(hours=2)
    old_ts = (current[0] - timedelta(hours=25)).timestamp()
    stage1 = root / "staging" / "export-old-1"
    stage1.mkdir(parents=True, mode=0o700)
    (stage1 / "data").write_bytes(b"1" * 100)
    os.utime(stage1 / "data", (old_ts, old_ts))
    os.utime(stage1, (old_ts, old_ts))

    _make_instance(
        store, "mac-base", "sb-auto-1", owner="alice", retention="destroy", state="failed", updated_at=recent
    )

    # Respects opt-out env var.
    monkeypatch.setenv("SANDBOX_COMPUTER_AUTO_PRUNE", "0")
    assert prune_mod.maybe_auto_prune(store) is None
    assert store.instance("sb-auto-1").state == "failed"
    assert stage1.exists()
    monkeypatch.delenv("SANDBOX_COMPUTER_AUTO_PRUNE", raising=False)

    # First run cleans eligible failed-ephemeral instance and writes cooldown timestamp,
    # while NEVER pruning staging/ exports.
    first = prune_mod.maybe_auto_prune(store)
    assert first is not None
    assert [item["id"] for item in first["pruned"]] == ["sb-auto-1"]
    assert store.instance("sb-auto-1").state == "destroyed"
    assert stage1.exists()

    # Within cooldown interval, does not run again.
    _make_instance(
        store, "mac-base", "sb-auto-2", owner="alice", retention="destroy", state="failed", updated_at=recent
    )
    assert prune_mod.maybe_auto_prune(store) is None
    assert store.instance("sb-auto-2").state == "failed"

    # Advance past cooldown -> lifecycle acquire/release triggers owner-scoped auto-prune safely.
    current[0] += timedelta(hours=2)
    inst = lib.acquire("mac-base", "auto-hook-test", "alice", retention="destroy", state_root=root)
    assert store.instance("sb-auto-2").state == "destroyed"
    assert stage1.exists()

    current[0] += timedelta(hours=2)
    _make_instance(
        store, "mac-base", "sb-auto-3", owner="alice", retention="destroy", state="failed", updated_at=current[0]
    )
    lib.lifecycle(inst.id, "release", "alice", state_root=root)
    assert store.instance("sb-auto-3").state == "destroyed"
    assert stage1.exists()


def test_unconfirmed_and_suspended_engine_states_are_retained(prune_env):
    """Unreachable, unknown, suspended or erroring engine status must NEVER permit destruction."""
    root, store, current = prune_env["root"], prune_env["store"], prune_env["clock"]
    old = current[0] - timedelta(hours=48)
    vms_dir = root / "tart" / "vms"

    for suffix, engine_state in (
        ("unreachable", "unreachable"),
        ("unknown", "unknown"),
        ("suspended", "suspended"),
    ):
        inst_id = f"sb-inst-{suffix}"
        _make_instance(store, "mac-base", inst_id, retention="destroy", state="failed", updated_at=old)
        prune_env["statuses"][inst_id] = engine_state

        orphan_id = f"sb-orphan-{suffix}"
        orphan_dir = vms_dir / orphan_id
        orphan_dir.mkdir(parents=True)
        (orphan_dir / "config.json").write_bytes(b"{}")
        (orphan_dir / "disk.img").write_bytes(b"O" * 4096)
        prune_env["statuses"][orphan_id] = engine_state

    # Confirmed absent/not-found instance with leftover dir IS eligible.
    _make_instance(store, "mac-base", "sb-inst-absent", retention="destroy", state="failed", updated_at=old)
    prune_env["statuses"]["sb-inst-absent"] = "absent"

    report = lib.prune(state_root=root)
    assert [item["id"] for item in report["pruned"]] == ["sb-inst-absent"]
    assert store.instance("sb-inst-absent").state == "destroyed"
    assert not (vms_dir / "sb-inst-absent").exists()

    inst_skips = {item["id"]: item["reason"] for item in report["skipped"] if item["category"] == "instances"}
    assert inst_skips["sb-inst-unreachable"] == "engine-state-unconfirmed"
    assert inst_skips["sb-inst-unknown"] == "engine-state-unconfirmed"
    assert inst_skips["sb-inst-suspended"] == "vm-suspended"

    orphan_skips = {item["id"]: item["reason"] for item in report["skipped"] if item["category"] == "orphaned_tart_vms"}
    assert orphan_skips["sb-orphan-unreachable"] == "engine-state-unconfirmed"
    assert orphan_skips["sb-orphan-unknown"] == "engine-state-unconfirmed"
    assert orphan_skips["sb-orphan-suspended"] == "vm-suspended"

    for suffix in ("unreachable", "unknown", "suspended"):
        assert store.instance(f"sb-inst-{suffix}").state == "failed"
        assert (vms_dir / f"sb-inst-{suffix}").exists()
        assert (vms_dir / f"sb-orphan-{suffix}").exists()


def test_failed_start_and_clone_retain_on_unconfirmed_or_suspended_state(prune_env, monkeypatch):
    """Lifecycle auto-cleanup on failed start/clone must retain on unreachable/unknown/suspended."""
    from sandbox_computer.runtime.store import identity_for

    root, store = prune_env["root"], prune_env["store"]

    for bad_state in ("unreachable", "unknown", "suspended"):
        op_id = f"fail-start-{bad_state}"
        inst_id = identity_for(op_id)

        def failing_start(
            self,
            identity: str,
            directory: Path,
            spec: BootSpec,
            resume: bool = False,
            provision: bool = False,
            _state: str = bad_state,
        ):
            prune_env["statuses"][identity] = _state
            raise SandboxComputerError("provider-start-failed", "tart failed", "inspect")

        monkeypatch.setattr(lifecycle.TartEngine, "start", failing_start)
        with pytest.raises(SandboxComputerError) as err:
            lib.acquire("mac-base", op_id, "alice", retention="destroy", state_root=root)
        assert err.value.code == "provider-start-failed"
        inst = store.instance(inst_id)
        assert inst.state != "destroyed"
        assert (root / "tart" / "vms" / inst_id).exists()

    # Failed clone with unreachable status must also retain VM dir and NOT call shutil.rmtree.
    clone_op = "fail-clone-unreachable"
    clone_id = identity_for(clone_op)
    prune_env["statuses"][clone_id] = "unreachable"
    orig_clone = lifecycle.TartEngine.clone_image

    def partial_failing_clone(self, source: str, destination: str) -> None:
        orig_clone(self, source, destination)
        raise SandboxComputerError("provider-operation-failed", "clone interrupted", "inspect")

    monkeypatch.setattr(lifecycle.TartEngine, "clone_image", partial_failing_clone)
    with pytest.raises(SandboxComputerError) as clone_err:
        lib.acquire("mac-base", clone_op, "alice", retention="destroy", state_root=root)
    assert clone_err.value.code == "provider-operation-failed"
    assert store.instance(clone_id).state == "failed"
    assert (root / "tart" / "vms" / clone_id).exists()


def test_missing_or_failing_tart_never_falls_back_to_rmtree(prune_env, monkeypatch):
    """Missing/unsupported/failing Tart binary must NEVER trigger blind recursive deletion."""
    root, store, current = prune_env["root"], prune_env["store"], prune_env["clock"]
    old = current[0] - timedelta(hours=48)
    vms_dir = root / "tart" / "vms"

    # Case 1: Real TartEngine with missing tart binary -> status() returns "unreachable" -> retained!
    _make_instance(store, "mac-base", "sb-missing-tart", retention="destroy", state="failed", updated_at=old)
    orphan_dir = vms_dir / "sb-orphan-missing-tart"
    orphan_dir.mkdir(parents=True)
    (orphan_dir / "config.json").write_bytes(b"{}")
    (orphan_dir / "disk.img").write_bytes(b"D" * 4096)

    monkeypatch.setattr(lifecycle, "TartEngine", TartEngine)
    monkeypatch.setenv("SANDBOX_COMPUTER_TART", "")
    monkeypatch.setattr("shutil.which", lambda name: None)

    report = lib.prune(state_root=root)
    assert report["pruned"] == []
    assert store.instance("sb-missing-tart").state == "failed"
    assert (vms_dir / "sb-missing-tart" / "disk.img").exists()
    assert (orphan_dir / "disk.img").exists()

    # Case 2: status() returns "stopped", but tart delete fails with missing-prerequisite / unsupported-host / error ->
    # MUST NOT fall back to rmtree, must record explicit error and preserve the VM directory!
    class FailingDeleteTartEngine:
        def __init__(self, state_root: Path) -> None:
            self.home = state_root / "tart"

        def status(self, identity: str) -> str:
            return "stopped"

        def destroy(self, identity: str) -> None:
            raise SandboxComputerError("missing-prerequisite", "Tart binary vanished.", "Install Tart.")

    monkeypatch.setattr(lifecycle, "TartEngine", FailingDeleteTartEngine)
    report2 = lib.prune(state_root=root)
    assert report2["pruned"] == []
    err_ids = {item["id"]: item["code"] for item in report2["errors"]}
    assert err_ids["sb-missing-tart"] == "missing-prerequisite"
    assert err_ids["sb-orphan-missing-tart"] == "missing-prerequisite"
    assert (vms_dir / "sb-missing-tart" / "disk.img").exists()
    assert (orphan_dir / "disk.img").exists()


def test_maybe_auto_prune_only_cleans_unambiguous_garbage(prune_env):
    """auto=True preserves crashed/abandoned/expired-lease/retain-on-failure VMs and global Tart/media."""
    root, store, current = prune_env["root"], prune_env["store"], prune_env["clock"]
    old_48h = current[0] - timedelta(hours=48)
    recent_2h = current[0] - timedelta(hours=2)
    expired = current[0] - timedelta(hours=6)
    old_ts = (current[0] - timedelta(hours=25)).timestamp()

    # --- Preserved by maybe_auto_prune (explicit prune only!) ---
    _make_instance(store, "mac-base", "sb-crashed", retention="destroy", state="running", updated_at=old_48h)
    _make_instance(store, "mac-base", "sb-abandoned-ephem", retention="destroy", state="stopped", updated_at=old_48h)
    _make_instance(
        store,
        "mac-base",
        "sb-expired-stopped",
        retention="destroy",
        state="stopped",
        updated_at=old_48h,
        lease_issued_at=old_48h,
        lease_expires_at=expired,
    )
    _make_instance(store, "mac-base", "sb-rof-old", retention="retain-on-failure", state="failed", updated_at=old_48h)
    _make_instance(store, "mac-base", "sb-creating-fresh", retention="destroy", state="creating", updated_at=recent_2h)

    orphan_vm = root / "tart" / "vms" / "sb-orphan-auto"
    orphan_vm.mkdir(parents=True)
    (orphan_vm / "config.json").write_bytes(b"{}")
    (orphan_vm / "disk.img").write_bytes(b"O" * 4096)

    orphan_media = root / "old-scratch.iso"
    orphan_media.write_bytes(b"I" * 2048)
    os.utime(orphan_media, (old_ts, old_ts))

    # --- Cleaned by maybe_auto_prune (unambiguous garbage!) ---
    _make_instance(store, "mac-base", "sb-failed-ephem", retention="destroy", state="failed", updated_at=recent_2h)
    _make_instance(
        store,
        "mac-base",
        "sb-incomplete-destroy",
        retention="destroy",
        state="stopped",
        pending_action="destroy",
        updated_at=recent_2h,
    )
    _make_instance(store, "mac-base", "sb-creating-aged", retention="destroy", state="creating", updated_at=old_48h)

    old_stage = root / "staging" / "export-aged"
    old_stage.mkdir(parents=True, mode=0o700)
    (old_stage / "f").write_bytes(b"S" * 512)
    os.utime(old_stage / "f", (old_ts, old_ts))
    os.utime(old_stage, (old_ts, old_ts))

    b_new = root / "registry-v7-before-v8.sqlite3"
    b_old = root / "registry-v6-before-v8.sqlite3"
    for path, days_ago in ((b_new, 20), (b_old, 30)):
        path.write_bytes(b"B" * 256)
        ts = (current[0] - timedelta(days=days_ago)).timestamp()
        os.utime(path, (ts, ts))

    auto_report = prune_mod.maybe_auto_prune(store)
    assert auto_report is not None
    auto_pruned_ids = {item["id"] for item in auto_report["pruned"]}
    assert auto_pruned_ids == {
        "sb-failed-ephem",
        "sb-incomplete-destroy",
        "sb-creating-aged",
        "registry-v6-before-v8.sqlite3",
    }

    # Verify all protected items (including staging/ exports) survived auto-prune.
    for kept in ("sb-crashed", "sb-abandoned-ephem", "sb-expired-stopped", "sb-rof-old", "sb-creating-fresh"):
        assert store.instance(kept).state != "destroyed"
        assert (root / "tart" / "vms" / kept).exists()
    assert orphan_vm.exists()
    assert orphan_media.exists()
    assert old_stage.exists()
    assert b_new.exists()

    # Explicit prune DOES clean crashed/abandoned/expired-lease/retain-on-failure/orphans/staging.
    explicit = lib.prune(state_root=root)
    explicit_ids = {item["id"] for item in explicit["pruned"]}
    assert {
        "sb-crashed",
        "sb-abandoned-ephem",
        "sb-expired-stopped",
        "sb-rof-old",
        "sb-creating-fresh",
        "sb-orphan-auto",
        "old-scratch.iso",
        "export-aged",
    }.issubset(explicit_ids)
    assert not old_stage.exists()


def test_destruction_intent_persisted_before_engine_delete(prune_env, monkeypatch):
    """_destroy_pruned_instance must persist pending_action='destroy' BEFORE calling engine.destroy()."""
    root, store, current = prune_env["root"], prune_env["store"], prune_env["clock"]
    old = current[0] - timedelta(hours=2)
    _make_instance(store, "mac-base", "sb-crash-safe", retention="destroy", state="failed", updated_at=old)
    _make_instance(store, "mac-base", "sb-crash-mid", retention="destroy", state="failed", updated_at=old)

    observed_during_destroy: dict[str, tuple[str | None, dict[str, str]]] = {}
    orig_destroy = lifecycle.TartEngine.destroy

    def spy_destroy(self, identity: str) -> None:
        recorded = Store(root).instance(identity)
        observed_during_destroy[identity] = (recorded.pending_action, dict(recorded.pending_context))
        if identity == "sb-crash-mid":
            raise SandboxComputerError("uncertain-provider-effect", "tart crashed mid-delete", "inspect")
        orig_destroy(self, identity)

    monkeypatch.setattr(lifecycle.TartEngine, "destroy", spy_destroy)

    report = lib.prune(state_root=root)
    assert [item["id"] for item in report["pruned"]] == ["sb-crash-safe"]
    assert [item["id"] for item in report["errors"]] == ["sb-crash-mid"]

    # Both saw pending_action='destroy' + storage inode/device committed BEFORE engine.destroy() ran.
    for identity in ("sb-crash-safe", "sb-crash-mid"):
        pending_action, pending_context = observed_during_destroy[identity]
        assert pending_action == "destroy"
        assert "storage_device" in pending_context
        assert "storage_inode" in pending_context

    # After successful prune, pending_action is cleared and state is destroyed.
    assert store.instance("sb-crash-safe").state == "destroyed"
    assert store.instance("sb-crash-safe").pending_action is None

    # After mid-delete crash, pending_action='destroy' remains persisted for crash recovery!
    assert store.instance("sb-crash-mid").pending_action == "destroy"
    assert store.instance("sb-crash-mid").state == "failed"


def test_lifecycle_auto_prune_two_owner_isolation(prune_env, monkeypatch):
    """Owner A's acquire/release/destroy auto-prune never touches owner B's instances or global sweeps."""
    root, store, current = prune_env["root"], prune_env["store"], prune_env["clock"]
    old = current[0] - timedelta(hours=2)
    old_ts = (current[0] - timedelta(hours=25)).timestamp()

    # Owner B's eligible failed instance (must NEVER be pruned or locked by owner A's lifecycle calls).
    _make_instance(store, "mac-base", "sb-bob-failed", owner="bob", retention="destroy", state="failed", updated_at=old)

    # Global aged staging export and global aged registry backups (must NEVER be touched by owner A).
    old_stage = root / "staging" / "export-bob-old"
    old_stage.mkdir(parents=True, mode=0o700)
    (old_stage / "artifact").write_bytes(b"S" * 512)
    os.utime(old_stage / "artifact", (old_ts, old_ts))
    os.utime(old_stage, (old_ts, old_ts))

    b_new = root / "registry-v7-before-v8.sqlite3"
    b_old = root / "registry-v6-before-v8.sqlite3"
    for path, days_ago in ((b_new, 20), (b_old, 30)):
        path.write_bytes(b"B" * 256)
        ts = (current[0] - timedelta(days=days_ago)).timestamp()
        os.utime(path, (ts, ts))

    locked_names: list[str] = []
    real_lock = Store.lock

    def spy_lock(self: Store, identity: str):
        locked_names.append(identity)
        return real_lock(self, identity)

    monkeypatch.setattr(Store, "lock", spy_lock)

    # 1. Owner A acquire -> cleans Alice's own failed instance, leaves Bob + global artifacts untouched.
    _make_instance(
        store, "mac-base", "sb-alice-fail-acq", owner="alice", retention="destroy", state="failed", updated_at=old
    )
    inst1 = lib.acquire("mac-base", "alice-op-1", "alice", retention="destroy", state_root=root)
    assert store.instance("sb-alice-fail-acq").state == "destroyed"
    assert store.instance("sb-bob-failed").state == "failed"
    assert (root / "tart" / "vms" / "sb-bob-failed").exists()
    assert old_stage.exists()
    assert b_old.exists()

    # 2. Owner A release (after cooldown) -> cleans Alice's failed instance, leaves Bob + globals untouched.
    current[0] += timedelta(hours=2)
    _make_instance(
        store,
        "mac-base",
        "sb-alice-fail-rel",
        owner="alice",
        retention="destroy",
        state="failed",
        updated_at=current[0] - timedelta(minutes=30),
    )
    lib.lifecycle(inst1.id, "release", "alice", state_root=root)
    assert store.instance("sb-alice-fail-rel").state == "destroyed"
    assert store.instance("sb-bob-failed").state == "failed"
    assert (root / "tart" / "vms" / "sb-bob-failed").exists()
    assert old_stage.exists()
    assert b_old.exists()

    # 3. Owner A destroy (after cooldown) -> cleans Alice's failed instance, leaves Bob + globals untouched.
    current[0] += timedelta(hours=2)
    inst2 = lib.acquire("mac-base", "alice-op-2", "alice", retention="persistent", state_root=root)
    current[0] += timedelta(hours=2)
    _make_instance(
        store,
        "mac-base",
        "sb-alice-fail-des",
        owner="alice",
        retention="destroy",
        state="failed",
        updated_at=current[0] - timedelta(minutes=30),
    )
    lib.lifecycle(inst2.id, "destroy", "alice", state_root=root)
    assert store.instance("sb-alice-fail-des").state == "destroyed"
    assert store.instance("sb-bob-failed").state == "failed"
    assert (root / "tart" / "vms" / "sb-bob-failed").exists()
    assert old_stage.exists()
    assert b_old.exists()
    assert "sb-bob-failed" not in locked_names


def test_failed_clone_persists_destruction_intent_before_engine_delete(prune_env, monkeypatch):
    """_cleanup_failed_ephemeral_clone must persist pending_action='destroy' + storage identity before engine.destroy()."""
    from sandbox_computer.runtime.store import identity_for

    root, store = prune_env["root"], prune_env["store"]
    orig_clone = lifecycle.TartEngine.clone_image
    orig_destroy = lifecycle.TartEngine.destroy

    observed_during_destroy: dict[str, tuple[str | None, dict[str, str]]] = {}
    crash_target: list[str | None] = [None]

    def partial_failing_clone(self, source: str, destination: str) -> None:
        orig_clone(self, source, destination)
        raise SandboxComputerError("provider-operation-failed", "clone failed after vm creation", "inspect")

    def spy_destroy(self, identity: str) -> None:
        recorded = Store(root).instance(identity)
        observed_during_destroy[identity] = (recorded.pending_action, dict(recorded.pending_context))
        if identity == crash_target[0]:
            raise SandboxComputerError("uncertain-provider-effect", "tart crashed mid-delete", "inspect")
        orig_destroy(self, identity)

    monkeypatch.setattr(lifecycle.TartEngine, "clone_image", partial_failing_clone)
    monkeypatch.setattr(lifecycle.TartEngine, "destroy", spy_destroy)

    # Case 1: clean delete on failed clone.
    op_clean = "fail-clone-intent-clean"
    id_clean = identity_for(op_clean)
    with pytest.raises(SandboxComputerError) as err1:
        lib.acquire("mac-base", op_clean, "alice", retention="destroy", state_root=root)
    assert err1.value.code == "provider-operation-failed"
    pending_action, pending_context = observed_during_destroy[id_clean]
    assert pending_action == "destroy"
    assert "storage_device" in pending_context
    assert "storage_inode" in pending_context
    assert store.instance(id_clean).state == "destroyed"
    assert store.instance(id_clean).pending_action is None
    assert not (root / "tart" / "vms" / id_clean).exists()
    assert not store.directory(id_clean, verify=False).exists()

    # Case 2: engine.destroy() crashes mid-delete -> pending_action='destroy' stays persisted for recovery!
    op_crash = "fail-clone-intent-crash"
    id_crash = identity_for(op_crash)
    crash_target[0] = id_crash
    with pytest.raises(SandboxComputerError) as err2:
        lib.acquire("mac-base", op_crash, "alice", retention="destroy", state_root=root)
    assert err2.value.code == "provider-operation-failed"
    pending_action2, pending_context2 = observed_during_destroy[id_crash]
    assert pending_action2 == "destroy"
    assert "storage_device" in pending_context2
    assert "storage_inode" in pending_context2
    retained = store.instance(id_crash)
    assert retained.state == "failed"
    assert retained.pending_action == "destroy"
    assert "storage_device" in retained.pending_context
    assert "storage_inode" in retained.pending_context


def test_qemu_unreachable_state_is_retained_in_prune_and_failed_start(tmp_path, monkeypatch):
    """QEMU instances reporting 'unreachable' (even without a QMP socket) must be retained by prune and failed-start cleanup."""
    from sandbox_computer.runtime.store import identity_for

    root = tmp_path / "state"
    current = [datetime(2026, 12, 10, 12, 0, tzinfo=UTC)]
    monkeypatch.setattr(lease, "clock", lambda: current[0])

    kernel = tmp_path / "vmlinuz"
    kernel.write_bytes(b"K" * 64)
    lib.baseline_import(
        "linux-base",
        BootSpec(
            guest_os="linux",
            architecture="arm64",
            release="test",
            fidelity="prepared",
            source_url="test-only",
            kernel=kernel,
        ),
        root,
    )
    store = Store(root)
    old = current[0] - timedelta(hours=48)

    # 1. Explicit prune retains QEMU instance whose status() returns "unreachable" (no QMP socket).
    inst = ManagedInstance(
        id="sb-qemu-unreachable",
        operation_id="op-qemu-unreachable",
        baseline_id="linux-base",
        baseline_revision=1,
        owner="alice",
        state="failed",
        retention="destroy",
        created_at=old.isoformat(),
        updated_at=old.isoformat(),
    )
    store.save_instance(inst, "fp-qemu-unreachable")
    inst_dir = store.create_directory(inst.id)
    (inst_dir / "disk.qcow2").write_bytes(b"Q" * 2048)

    report = lib.prune(state_root=root)
    assert report["pruned"] == []
    assert report["reclaimed_bytes"] == 0
    assert report["skipped"] == [
        {"category": "instances", "id": "sb-qemu-unreachable", "reason": "engine-state-unconfirmed"}
    ]
    assert store.instance("sb-qemu-unreachable").state == "failed"
    assert (inst_dir / "disk.qcow2").exists()

    # 2. Failed-start cleanup also retains QEMU destroy-mode instance when status() returns "unreachable".
    def fake_clone(self, source, destination: Path, size_gb: int = 16, *, architecture: str | None = None) -> None:
        destination.write_bytes(b"Q" * 1024)

    def failing_start(self, identity: str, directory: Path, spec: BootSpec, resume: bool = False, policy: str = "none"):
        raise SandboxComputerError("provider-start-failed", "qemu exited before qmp", "inspect")

    monkeypatch.setattr(lifecycle.QemuEngine, "clone", fake_clone)
    monkeypatch.setattr(lifecycle.QemuEngine, "start", failing_start)

    op_id = "qemu-fail-start-unreachable"
    failed_id = identity_for(op_id)
    with pytest.raises(SandboxComputerError) as err:
        lib.acquire("linux-base", op_id, "alice", retention="destroy", state_root=root)
    assert err.value.code == "provider-start-failed"
    failed_inst = store.instance(failed_id)
    assert failed_inst.state != "destroyed"
    assert store.directory(failed_id, verify=False).exists()
