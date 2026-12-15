"""Explicit, lock-safe storage pruning for managed instances, Tart VMs and scratch artifacts."""

from contextlib import ExitStack, suppress
from datetime import timedelta
import json
import os
from pathlib import Path
import re
import stat
import time

from sandbox_computer.capabilities.lease import lease
from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.capabilities.recovery import recovery
from sandbox_computer.runtime.models import ManagedBaseline, ManagedInstance
from sandbox_computer.runtime.store import ID, Store, now
from sandbox_computer.schemas import SandboxComputerError

DEFAULT_RETAIN_ON_FAILURE_TTL_SECONDS = 86400
DEFAULT_STAGING_TTL_SECONDS = 86400
DEFAULT_MEDIA_TTL_SECONDS = 86400
DEFAULT_REGISTRY_BACKUP_TTL_SECONDS = 14 * 86400
DEFAULT_REGISTRY_BACKUP_KEEP = 1

AUTO_PRUNE_INTERVAL_SECONDS = 3600
AUTO_PRUNE_TIME_BUDGET_SECONDS = 2.0
AUTO_PRUNE_ABANDONED_CREATE_TTL_SECONDS = 86400

ACTIVE_ENGINE_STATES = lifecycle.ACTIVE_ENGINE_STATES
CONFIRMED_INACTIVE_ENGINE_STATES = lifecycle.CONFIRMED_INACTIVE_ENGINE_STATES
PROTECTED_RETENTIONS = frozenset({"persistent", "park"})
REGISTRY_BACKUP_RE = re.compile(r"^registry-v\d+-before-v\d+(?:-[0-9a-f]+)?\.sqlite3$")
BASELINE_TART_VM_RE = re.compile(r"^base-([a-z0-9][a-z0-9-]{0,79})-r\d+$")
SCRATCH_MEDIA_SUFFIXES = frozenset({".cdr", ".iso"})
SCRATCH_MEDIA_DIRS = ("", "sources", "media", "scratch")


def _validate_options(
    dry_run: bool,
    owner: str | None,
    retain_on_failure_ttl: int,
    staging_ttl: int,
    backup_ttl: int,
    keep_backups: int,
    media_ttl: int,
) -> None:
    if type(dry_run) is not bool:
        raise SandboxComputerError("invalid-prune", "dry_run must be a boolean.", "Pass true or false for dry_run.")
    if owner is not None and (not isinstance(owner, str) or not owner.strip() or len(owner) > 256 or "\x00" in owner):
        raise SandboxComputerError(
            "invalid-prune",
            "Owner filter must be a non-empty bounded string.",
            "Omit owner or pass a valid owner label.",
        )
    max_ttl = 365 * 86400
    for name, value, minimum, upper in (
        ("retain_on_failure_ttl", retain_on_failure_ttl, 0, max_ttl),
        ("staging_ttl", staging_ttl, 0, max_ttl),
        ("backup_ttl", backup_ttl, 0, max_ttl),
        ("keep_backups", keep_backups, 1, 100),
        ("media_ttl", media_ttl, 0, max_ttl),
    ):
        if type(value) is not int or not minimum <= value <= upper:
            raise SandboxComputerError(
                "invalid-prune",
                f"Invalid prune option {name}.",
                f"Supply an integer between {minimum} and {upper}.",
            )


def _walk_non_symlinks(path: Path) -> tuple[int, float | None]:
    """Return (regular_file_bytes, newest_mtime) without following symlinks."""
    try:
        info = path.lstat()
    except OSError:
        return 0, None
    if stat.S_ISLNK(info.st_mode):
        return 0, None
    if stat.S_ISREG(info.st_mode):
        return info.st_size, info.st_mtime
    if not stat.S_ISDIR(info.st_mode):
        return 0, None
    total = 0
    newest = info.st_mtime
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        entry_info = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISLNK(entry_info.st_mode):
                        continue
                    if entry_info.st_mtime > newest:
                        newest = entry_info.st_mtime
                    if stat.S_ISREG(entry_info.st_mode):
                        total += entry_info.st_size
                    elif stat.S_ISDIR(entry_info.st_mode):
                        stack.append(Path(entry.path))
        except OSError:
            continue
    return total, newest


def _entry_bytes(path: Path) -> int:
    return _walk_non_symlinks(path)[0]


def _remove_regular_file(path: Path) -> None:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise SandboxComputerError(
            "unsafe-prune-target",
            f"Refusing to remove non-regular path {path.name}.",
            "Inspect the private state directory; symlinks and special files are never followed.",
        )
    if info.st_uid != os.getuid():
        raise SandboxComputerError(
            "ownership-mismatch",
            f"Refusing to remove unowned file {path.name}.",
            "Inspect file ownership before cleaning manually.",
        )
    path.unlink()


def _verify_tree_no_symlinks(root: Path) -> None:
    """Confirm root and all descendants are owned regular files/directories, with no symlinks."""
    uid = os.getuid()
    info = root.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise SandboxComputerError(
            "unsafe-prune-target",
            f"Refusing to remove non-directory path {root.name}.",
            "Inspect the private state directory; symlinks are never followed.",
        )
    if info.st_uid != uid:
        raise SandboxComputerError(
            "ownership-mismatch",
            f"Refusing to remove unowned directory {root.name}.",
            "Inspect directory ownership before cleaning manually.",
        )
    stack = [root]
    while stack:
        current = stack.pop()
        with os.scandir(current) as entries:
            for entry in entries:
                entry_info = entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(entry_info.st_mode) or entry_info.st_uid != uid:
                    raise SandboxComputerError(
                        "unsafe-prune-target",
                        f"Refusing to prune directory {root.name} containing a link or unowned entry.",
                        "Inspect retained files manually; links are never followed.",
                    )
                if stat.S_ISDIR(entry_info.st_mode):
                    stack.append(Path(entry.path))
                elif not stat.S_ISREG(entry_info.st_mode):
                    raise SandboxComputerError(
                        "unsafe-prune-target",
                        f"Refusing to prune directory {root.name} containing a special file.",
                        "Inspect retained files manually.",
                    )


def _remove_tree_no_symlinks(root: Path) -> None:
    """Remove an owned private directory tree after verifying it contains no symlinks."""
    _verify_tree_no_symlinks(root)
    directories: list[Path] = []
    stack = [root]
    while stack:
        current = stack.pop()
        directories.append(current)
        with os.scandir(current) as entries:
            for entry in entries:
                entry_path = Path(entry.path)
                entry_info = entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(entry_info.st_mode):
                    raise SandboxComputerError(
                        "unsafe-prune-target",
                        f"Symlink appeared while pruning {root.name}.",
                        "Inspect retained state manually.",
                    )
                if stat.S_ISDIR(entry_info.st_mode):
                    stack.append(entry_path)
                else:
                    entry_path.unlink()
    for directory in reversed(directories):
        directory.rmdir()


def _instance_process_live(directory: Path, value: ManagedInstance) -> tuple[bool, str | None]:
    """Check verified process receipts and recorded PID using existing lifecycle/recovery logic."""
    if directory.exists():
        try:
            receipt = recovery._process(directory, value)
        except SandboxComputerError:
            return True, "process-identity-unverified"
        if receipt is not None:
            return True, "vm-process-alive"
    elif value.pid is not None and lifecycle._process_alive(value.pid, value.process_identity):
        return True, "vm-process-alive"
    return False, None


def _remove_tart_vm_dir(store: Store, name: str, vm_dir: Path) -> None:
    """Delete an owned private Tart VM directory only when Tart confirms inactivity and deletes cleanly."""
    if vm_dir.is_symlink():
        raise SandboxComputerError(
            "unsafe-prune-target",
            f"Refusing to remove symlinked Tart VM path {name}.",
            "Inspect the private state directory; symlinks are never followed.",
        )
    engine = lifecycle.TartEngine(store.root)
    try:
        raw_state = engine.status(name)
    except SandboxComputerError:
        raise
    except Exception as error:
        raise SandboxComputerError(
            "engine-state-unconfirmed",
            f"Could not confirm Tart VM {name} state before pruning: {error}",
            "Ensure Tart is available and reports a stopped or absent VM before pruning.",
        ) from error
    state = raw_state.lower() if isinstance(raw_state, str) else ""
    if state in ACTIVE_ENGINE_STATES:
        raise SandboxComputerError("vm-running", f"Tart VM {name} is currently running.", "Stop the VM before pruning.")
    if state == "suspended":
        raise SandboxComputerError(
            "vm-suspended", f"Tart VM {name} is suspended.", "Resume or explicitly destroy the VM instead of pruning."
        )
    if state not in CONFIRMED_INACTIVE_ENGINE_STATES:
        raise SandboxComputerError(
            "engine-state-unconfirmed",
            f"Tart VM {name} reported unconfirmed state {raw_state!r}; refusing blind removal.",
            "Ensure Tart is available and reports a stopped or absent VM before pruning.",
        )
    if state == "stopped":
        engine.destroy(name)
        if vm_dir.exists():
            raise SandboxComputerError(
                "destroy-incomplete",
                f"Tart VM directory {name} still exists after tart delete.",
                "Inspect the retained VM directory manually; blind recursive deletion is not performed.",
            )
        return
    # Positively confirmed absent/not-found by Tart.
    if vm_dir.exists():
        _remove_tree_no_symlinks(vm_dir)


def _destroy_pruned_instance(
    store: Store, value: ManagedInstance, baseline: ManagedBaseline, directory: Path
) -> ManagedInstance:
    """Persist destruction intent before deleting a confirmed-inactive instance."""
    tart_vm_dir = store.root / "tart" / "vms" / value.id
    if baseline.spec.engine == "tart" and tart_vm_dir.is_symlink():
        raise SandboxComputerError(
            "unsafe-prune-target",
            f"Refusing to remove symlinked Tart VM path {value.id}.",
            "Inspect the private state directory; symlinks are never followed.",
        )
    if directory.exists():
        store.directory(value.id)
        if baseline.spec.engine == "tart":
            info = directory.stat()
            pending = lifecycle._begin(store, value, "destroy", value.state)
            pending = pending.model_copy(
                update={
                    "pending_context": {
                        **pending.pending_context,
                        "storage_device": str(info.st_dev),
                        "storage_inode": str(info.st_ino),
                    }
                }
            )
            store.save_instance(pending)
            if tart_vm_dir.exists():
                _remove_tart_vm_dir(store, value.id, tart_vm_dir)
            lifecycle._remove_storage(directory)
            destroyed = pending.model_copy(update={"state": "destroyed", "pid": None, "process_identity": None})
        else:
            destroyed = lifecycle._destroy(store, value, baseline)
    else:
        pending = lifecycle._begin(store, value, "destroy", value.state)
        if baseline.spec.engine == "tart" and tart_vm_dir.exists():
            _remove_tart_vm_dir(store, value.id, tart_vm_dir)
        destroyed = pending.model_copy(update={"state": "destroyed", "pid": None, "process_identity": None})
    updated = destroyed.model_copy(
        update={
            "generation": value.generation + 1,
            "pending_action": None,
            "pending_context": {},
            "updated_at": now(),
        }
    )
    store.save_instance(updated)
    return updated


def _referenced_media_paths(store: Store) -> set[Path]:
    """Collect all cdrom/answer_iso paths referenced by non-purged baselines, live instances or onboarding."""
    referenced: set[Path] = set()

    def add(raw: object) -> None:
        if not raw:
            return
        try:
            candidate = Path(str(raw))
        except (TypeError, ValueError):
            return
        referenced.add(candidate.absolute())
        with suppress(OSError):
            referenced.add(candidate.resolve())

    baselines_by_key: dict[tuple[str, int], ManagedBaseline] = {}
    for baseline in store.baselines():
        baselines_by_key[(baseline.id, baseline.revision)] = baseline
        if not baseline.purged:
            add(baseline.spec.cdrom)
            add(baseline.spec.answer_iso)

    for instance in store.instances():
        if instance.state == "destroyed":
            continue
        baseline = baselines_by_key.get((instance.baseline_id, instance.baseline_revision))
        if baseline is not None:
            add(baseline.spec.cdrom)
            add(baseline.spec.answer_iso)
        for val in instance.pending_context.values():
            if isinstance(val, str) and Path(val).suffix.lower() in SCRATCH_MEDIA_SUFFIXES:
                add(val)

    with store.connection() as db:
        present = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='source_onboarding'").fetchone()
        if present:
            for (encoded,) in db.execute("SELECT data FROM source_onboarding"):
                try:
                    record = json.loads(encoded)
                except ValueError:
                    continue
                if record.get("stage") == "failed":
                    continue
                spec = record.get("spec")
                if isinstance(spec, dict):
                    add(spec.get("cdrom"))
                    add(spec.get("answer_iso"))
                add(record.get("seed_path"))
    return referenced


def _evaluate_instance(
    store: Store,
    value: ManagedInstance,
    *,
    owner: str | None,
    retain_on_failure_ttl: int,
    auto: bool,
) -> tuple[str | None, str | None, ManagedBaseline | None, int]:
    """Decide under lock whether an instance should be pruned."""
    if value.state == "destroyed":
        return None, None, None, 0
    if owner is not None and value.owner != owner:
        return None, "other-owner", None, 0
    if value.retention in PROTECTED_RETENTIONS:
        return None, "retention-protected", None, 0

    current = lease.clock()
    if value.lease_issued_at is not None and current < lease.stamp(value.lease_issued_at) - timedelta(seconds=5):
        return None, "host-clock-regressed", None, 0
    if value.lease_expires_at is not None and current < lease.stamp(value.lease_expires_at):
        return None, "lease-active", None, 0

    age = current - lease.stamp(value.updated_at)
    if age < timedelta(seconds=-5):
        return None, "host-clock-regressed", None, 0

    directory = store.directory(value.id, verify=False)
    if directory.is_symlink():
        return None, "symlink-skipped", None, 0
    if directory.exists():
        if (directory / "session.partial").exists():
            return None, "recovery-artifact-retained", None, 0
        if value.pending_action in ("capture", "suspend"):
            return None, f"pending-{value.pending_action}", None, 0

    baseline = store.baseline(value.baseline_id, value.baseline_revision)
    if baseline.spec.engine == "tart" and (store.root / "tart" / "vms" / value.id).is_symlink():
        return None, "symlink-skipped", baseline, 0
    try:
        engine = lifecycle._engine(store, baseline.spec)
        raw_actual = engine.status(value.id)
    except Exception:
        return None, "engine-state-unconfirmed", baseline, 0
    actual = raw_actual.lower() if isinstance(raw_actual, str) else ""
    if actual in ACTIVE_ENGINE_STATES:
        return None, "vm-running", baseline, 0

    live, live_reason = _instance_process_live(directory, value)
    if live:
        return None, live_reason or "vm-process-alive", baseline, 0

    if (
        actual == "suspended"
        or value.state == "suspended"
        or (directory.exists() and (directory / "session.bin").exists())
    ):
        return None, "vm-suspended", baseline, 0

    qemu_confirmed_stopped = (
        baseline.spec.engine == "qemu"
        and actual == "unreachable"
        and isinstance(engine, lifecycle.QemuEngine)
        and not engine.socket(value.id, "qmp").exists()
        and (
            value.state in ("stopped", "failed", "creating")
            or (value.state == "starting" and value.error is not None)
            or value.pending_action == "destroy"
            or (value.state == "running" and value.pid is not None)
        )
    )
    if actual not in CONFIRMED_INACTIVE_ENGINE_STATES and not qemu_confirmed_stopped:
        return None, "engine-state-unconfirmed", baseline, 0

    reclaimable = _entry_bytes(directory) if directory.exists() else 0
    if baseline.spec.engine == "tart":
        tart_vm_dir = store.root / "tart" / "vms" / value.id
        if tart_vm_dir.exists() and not tart_vm_dir.is_symlink():
            reclaimable += _entry_bytes(tart_vm_dir)

    lease_expired = value.lease_expires_at is not None and current >= lease.stamp(value.lease_expires_at)

    if value.retention == "retain-on-failure":
        if auto:
            return None, "explicit-prune-only", baseline, 0
        if age < timedelta(seconds=retain_on_failure_ttl):
            return None, "within-retain-on-failure-ttl", baseline, 0
        return "retain-on-failure-ttl-expired", None, baseline, reclaimable

    # retention == "destroy"
    if value.state == "failed" or (value.state == "starting" and value.error is not None):
        return "failed-ephemeral", None, baseline, reclaimable
    if value.pending_action == "destroy":
        return "incomplete-destroy", None, baseline, reclaimable
    if value.state == "creating":
        if auto and age < timedelta(seconds=AUTO_PRUNE_ABANDONED_CREATE_TTL_SECONDS):
            return None, "recent-pending-operation", baseline, 0
        return "abandoned-create", None, baseline, reclaimable
    if auto:
        return None, "explicit-prune-only", baseline, 0
    if lease_expired:
        return "expired-lease-stopped", None, baseline, reclaimable
    if value.state == "running":
        return "crashed-ephemeral", None, baseline, reclaimable
    if age >= timedelta(seconds=retain_on_failure_ttl):
        return "abandoned-ephemeral", None, baseline, reclaimable
    return None, "recent-stopped-ephemeral", baseline, 0


def _deadline_exceeded(deadline: float | None) -> bool:
    return deadline is not None and time.monotonic() >= deadline


def _prune_instances(
    store: Store,
    *,
    dry_run: bool,
    owner: str | None,
    retain_on_failure_ttl: int,
    auto: bool,
    excluded: set[str],
    deadline: float | None,
    pruned: list[dict],
    skipped: list[dict],
    errors: list[dict],
) -> tuple[int, set[str]]:
    action_label = "would-prune" if dry_run else "pruned"
    reclaimed = 0
    pruned_ids: set[str] = set()
    candidate_ids = [item.id for item in store.instances() if item.state != "destroyed" and item.id not in excluded]
    for identity in candidate_ids:
        if _deadline_exceeded(deadline):
            break
        try:
            with store.lock(identity):
                # Re-read under lock so concurrent lease renewals or state transitions are observed.
                value = store.instance(identity)
                prune_reason, skip_reason, baseline, item_bytes = _evaluate_instance(
                    store, value, owner=owner, retain_on_failure_ttl=retain_on_failure_ttl, auto=auto
                )
                if skip_reason is not None:
                    skipped.append({"category": "instances", "id": identity, "reason": skip_reason})
                    continue
                if prune_reason is None or baseline is None:
                    continue
                if not dry_run:
                    _destroy_pruned_instance(store, value, baseline, store.directory(identity, verify=False))
                pruned_ids.add(identity)
                reclaimed += item_bytes
                pruned.append(
                    {
                        "category": "instances",
                        "id": identity,
                        "engine": baseline.spec.engine,
                        "retention": value.retention,
                        "bytes": item_bytes,
                        "reason": prune_reason,
                        "action": action_label,
                    }
                )
        except SandboxComputerError as error:
            if error.code == "operation-busy":
                skipped.append({"category": "instances", "id": identity, "reason": "operation-busy"})
            else:
                errors.append({"category": "instances", "id": identity, "code": error.code, "message": error.message})
    return reclaimed, pruned_ids


def _prune_orphaned_tart_vms(
    store: Store,
    *,
    dry_run: bool,
    pruned_instance_ids: set[str],
    deadline: float | None,
    pruned: list[dict],
    skipped: list[dict],
    errors: list[dict],
) -> int:
    vms_dir = store.root / "tart" / "vms"
    if not vms_dir.exists() or vms_dir.is_symlink() or not vms_dir.is_dir() or _deadline_exceeded(deadline):
        return 0
    action_label = "would-prune" if dry_run else "pruned"
    reclaimed = 0
    protected_vms = {
        b.spec.engine_image
        for b in store.baselines()
        if not b.purged and b.spec.engine == "tart" and b.spec.engine_image
    }
    protected_vms |= {inst.id for inst in store.instances() if inst.state != "destroyed"}
    protected_vms |= pruned_instance_ids

    tart_engine = lifecycle.TartEngine(store.root)
    for entry in sorted(vms_dir.iterdir(), key=lambda p: p.name):
        if _deadline_exceeded(deadline):
            break
        name = entry.name
        if entry.is_symlink() or not entry.is_dir():
            skipped.append({"category": "orphaned_tart_vms", "id": name, "reason": "symlink-skipped"})
            continue
        if name in protected_vms or name.startswith("source-"):
            continue
        lock_names: list[str] = []
        if ID.fullmatch(name):
            lock_names.append(name)
        base_match = BASELINE_TART_VM_RE.fullmatch(name)
        if base_match:
            lock_names.append("baseline-" + base_match.group(1))
        try:
            with ExitStack() as locks:
                for lock_name in lock_names:
                    locks.enter_context(store.lock(lock_name))
                live_baselines = {
                    b.spec.engine_image
                    for b in store.baselines()
                    if not b.purged and b.spec.engine == "tart" and b.spec.engine_image
                }
                live_instances = {i.id for i in store.instances() if i.state != "destroyed"}
                if name in live_baselines or name in live_instances:
                    continue
                try:
                    raw_tart_state = tart_engine.status(name)
                except Exception:
                    skipped.append({"category": "orphaned_tart_vms", "id": name, "reason": "engine-state-unconfirmed"})
                    continue
                tart_state = raw_tart_state.lower() if isinstance(raw_tart_state, str) else ""
                if tart_state in ACTIVE_ENGINE_STATES:
                    skipped.append({"category": "orphaned_tart_vms", "id": name, "reason": "vm-running"})
                    continue
                if tart_state == "suspended":
                    skipped.append({"category": "orphaned_tart_vms", "id": name, "reason": "vm-suspended"})
                    continue
                if tart_state not in CONFIRMED_INACTIVE_ENGINE_STATES:
                    skipped.append({"category": "orphaned_tart_vms", "id": name, "reason": "engine-state-unconfirmed"})
                    continue
                item_bytes = _entry_bytes(entry)
                if not dry_run:
                    _remove_tart_vm_dir(store, name, entry)
                reclaimed += item_bytes
                pruned.append(
                    {
                        "category": "orphaned_tart_vms",
                        "id": name,
                        "path": str(entry),
                        "bytes": item_bytes,
                        "reason": "unregistered-tart-vm",
                        "action": action_label,
                    }
                )
        except SandboxComputerError as error:
            if error.code == "operation-busy":
                skipped.append({"category": "orphaned_tart_vms", "id": name, "reason": "operation-busy"})
            else:
                errors.append(
                    {"category": "orphaned_tart_vms", "id": name, "code": error.code, "message": error.message}
                )
    return reclaimed


def _prune_orphaned_media(
    store: Store,
    *,
    dry_run: bool,
    media_ttl: int,
    now_ts: float,
    deadline: float | None,
    pruned: list[dict],
    skipped: list[dict],
    errors: list[dict],
) -> int:
    if _deadline_exceeded(deadline):
        return 0
    action_label = "would-prune" if dry_run else "pruned"
    reclaimed = 0
    referenced_media = _referenced_media_paths(store)
    seen: set[Path] = set()
    for rel in SCRATCH_MEDIA_DIRS:
        if _deadline_exceeded(deadline):
            break
        directory = store.root / rel if rel else store.root
        if not directory.exists() or directory.is_symlink() or not directory.is_dir():
            continue
        for entry in sorted(directory.iterdir(), key=lambda p: p.name):
            if entry.suffix.lower() not in SCRATCH_MEDIA_SUFFIXES:
                continue
            if entry.is_symlink():
                skipped.append({"category": "orphaned_media", "id": entry.name, "reason": "symlink-skipped"})
                continue
            if not entry.is_file():
                continue
            abs_path = entry.absolute()
            if abs_path in seen:
                continue
            seen.add(abs_path)
            resolved = abs_path
            with suppress(OSError):
                resolved = entry.resolve()
            if abs_path in referenced_media or resolved in referenced_media:
                skipped.append({"category": "orphaned_media", "id": entry.name, "reason": "referenced-media"})
                continue
            item_bytes, mtime = _walk_non_symlinks(entry)
            if mtime is None:
                continue
            if now_ts - mtime < media_ttl:
                skipped.append({"category": "orphaned_media", "id": entry.name, "reason": "within-media-ttl"})
                continue
            try:
                if not dry_run:
                    _remove_regular_file(entry)
                reclaimed += item_bytes
                pruned.append(
                    {
                        "category": "orphaned_media",
                        "id": entry.name,
                        "path": str(entry),
                        "bytes": item_bytes,
                        "reason": "orphaned-scratch-media",
                        "action": action_label,
                    }
                )
            except (OSError, SandboxComputerError) as error:
                code = error.code if isinstance(error, SandboxComputerError) else "prune-io-error"
                message = error.message if isinstance(error, SandboxComputerError) else str(error)
                errors.append({"category": "orphaned_media", "id": entry.name, "code": code, "message": message})
    return reclaimed


def _prune_staging(
    store: Store,
    *,
    dry_run: bool,
    staging_ttl: int,
    now_ts: float,
    deadline: float | None,
    pruned: list[dict],
    skipped: list[dict],
    errors: list[dict],
) -> int:
    staging_dir = store.root / "staging"
    if not staging_dir.exists() or staging_dir.is_symlink() or not staging_dir.is_dir() or _deadline_exceeded(deadline):
        return 0
    action_label = "would-prune" if dry_run else "pruned"
    reclaimed = 0
    for entry in sorted(staging_dir.iterdir(), key=lambda p: p.name):
        if _deadline_exceeded(deadline):
            break
        if entry.is_symlink():
            skipped.append({"category": "staging", "id": entry.name, "reason": "symlink-skipped"})
            continue
        item_bytes, newest = _walk_non_symlinks(entry)
        if newest is None:
            continue
        if now_ts - newest < staging_ttl:
            skipped.append({"category": "staging", "id": entry.name, "reason": "within-staging-ttl"})
            continue
        try:
            if not dry_run:
                if entry.is_dir():
                    _remove_tree_no_symlinks(entry)
                else:
                    _remove_regular_file(entry)
            reclaimed += item_bytes
            pruned.append(
                {
                    "category": "staging",
                    "id": entry.name,
                    "path": str(entry),
                    "bytes": item_bytes,
                    "reason": "staging-ttl-expired",
                    "action": action_label,
                }
            )
        except (OSError, SandboxComputerError) as error:
            code = error.code if isinstance(error, SandboxComputerError) else "prune-io-error"
            message = error.message if isinstance(error, SandboxComputerError) else str(error)
            errors.append({"category": "staging", "id": entry.name, "code": code, "message": message})
    return reclaimed


def _prune_registry_backups(
    store: Store,
    *,
    dry_run: bool,
    backup_ttl: int,
    keep_backups: int,
    now_ts: float,
    deadline: float | None,
    pruned: list[dict],
    skipped: list[dict],
    errors: list[dict],
) -> int:
    if _deadline_exceeded(deadline):
        return 0
    action_label = "would-prune" if dry_run else "pruned"
    reclaimed = 0
    backups: list[tuple[float, Path]] = []
    for entry in store.root.iterdir():
        if not REGISTRY_BACKUP_RE.fullmatch(entry.name):
            continue
        if entry.is_symlink():
            skipped.append({"category": "registry_backups", "id": entry.name, "reason": "symlink-skipped"})
            continue
        try:
            info = entry.lstat()
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode):
            backups.append((info.st_mtime, entry))
    backups.sort(key=lambda pair: (pair[0], pair[1].name), reverse=True)
    for index, (mtime, entry) in enumerate(backups):
        if _deadline_exceeded(deadline):
            break
        if index < keep_backups:
            skipped.append({"category": "registry_backups", "id": entry.name, "reason": "newest-backup-retained"})
            continue
        if now_ts - mtime < backup_ttl:
            skipped.append({"category": "registry_backups", "id": entry.name, "reason": "within-backup-ttl"})
            continue
        item_bytes = _entry_bytes(entry)
        try:
            if not dry_run:
                _remove_regular_file(entry)
            reclaimed += item_bytes
            pruned.append(
                {
                    "category": "registry_backups",
                    "id": entry.name,
                    "path": str(entry),
                    "bytes": item_bytes,
                    "reason": "registry-backup-ttl-expired",
                    "action": action_label,
                }
            )
        except (OSError, SandboxComputerError) as error:
            code = error.code if isinstance(error, SandboxComputerError) else "prune-io-error"
            message = error.message if isinstance(error, SandboxComputerError) else str(error)
            errors.append({"category": "registry_backups", "id": entry.name, "code": code, "message": message})
    return reclaimed


def prune(
    dry_run: bool = False,
    owner: str | None = None,
    retain_on_failure_ttl: int = DEFAULT_RETAIN_ON_FAILURE_TTL_SECONDS,
    staging_ttl: int = DEFAULT_STAGING_TTL_SECONDS,
    backup_ttl: int = DEFAULT_REGISTRY_BACKUP_TTL_SECONDS,
    keep_backups: int = DEFAULT_REGISTRY_BACKUP_KEEP,
    state_root: Path | None = None,
    media_ttl: int = DEFAULT_MEDIA_TTL_SECONDS,
    *,
    time_budget_seconds: float | None = None,
    exclude_instances: set[str] | None = None,
    auto: bool = False,
) -> dict:
    """Explicitly prune eligible instances, orphaned Tart VM dirs and scratch artifacts."""
    _validate_options(dry_run, owner, retain_on_failure_ttl, staging_ttl, backup_ttl, keep_backups, media_ttl)
    store = Store(state_root)
    deadline = time.monotonic() + time_budget_seconds if time_budget_seconds is not None else None
    excluded = exclude_instances or set()

    pruned: list[dict] = []
    skipped: list[dict] = []
    errors: list[dict] = []

    instance_bytes, pruned_instance_ids = _prune_instances(
        store,
        dry_run=dry_run,
        owner=owner,
        retain_on_failure_ttl=retain_on_failure_ttl,
        auto=auto,
        excluded=excluded,
        deadline=deadline,
        pruned=pruned,
        skipped=skipped,
        errors=errors,
    )
    tart_bytes = 0
    media_bytes = 0
    staging_bytes = 0
    backup_bytes = 0
    # Global sweeps are strictly for administrative (owner is None) calls; owner-bound
    # calls only prune instances owned by that owner. Automatic pruning only sweeps aged
    # staging and registry backups, never orphaned Tart VM dirs or scratch media.
    if owner is None:
        now_ts = lease.clock().timestamp()
        if not auto:
            tart_bytes = _prune_orphaned_tart_vms(
                store,
                dry_run=dry_run,
                pruned_instance_ids=pruned_instance_ids,
                deadline=deadline,
                pruned=pruned,
                skipped=skipped,
                errors=errors,
            )
            media_bytes = _prune_orphaned_media(
                store,
                dry_run=dry_run,
                media_ttl=media_ttl,
                now_ts=now_ts,
                deadline=deadline,
                pruned=pruned,
                skipped=skipped,
                errors=errors,
            )
        staging_bytes = _prune_staging(
            store,
            dry_run=dry_run,
            staging_ttl=staging_ttl,
            now_ts=now_ts,
            deadline=deadline,
            pruned=pruned,
            skipped=skipped,
            errors=errors,
        )
        backup_bytes = _prune_registry_backups(
            store,
            dry_run=dry_run,
            backup_ttl=backup_ttl,
            keep_backups=keep_backups,
            now_ts=now_ts,
            deadline=deadline,
            pruned=pruned,
            skipped=skipped,
            errors=errors,
        )
    bytes_by_category = {
        "instances": instance_bytes,
        "orphaned_tart_vms": tart_bytes,
        "orphaned_media": media_bytes,
        "staging": staging_bytes,
        "registry_backups": backup_bytes,
    }
    reclaimable_bytes = sum(bytes_by_category.values())
    notes = [
        "Persistent and park instances are never pruned.",
        "Running, suspended or unconfirmed-state VMs are never destroyed.",
        "Tart auto-prune stays disabled (TART_NO_AUTO_PRUNE=1); pruning is explicit and lock-safe.",
    ]
    if owner is not None:
        notes.append("Owner-scoped prune only evaluates instances owned by that owner; global sweeps are skipped.")
    return {
        "schema": "sandbox-prune/v1",
        "pruned_at": now(),
        "dry_run": dry_run,
        "state_root": str(store.root),
        "owner_filter": owner,
        "policy": {
            "retain_on_failure_ttl_seconds": retain_on_failure_ttl,
            "staging_ttl_seconds": staging_ttl,
            "media_ttl_seconds": media_ttl,
            "backup_ttl_seconds": backup_ttl,
            "keep_backups": keep_backups,
            "tart_no_auto_prune": True,
        },
        "reclaimed_bytes": 0 if dry_run else reclaimable_bytes,
        "reclaimable_bytes": reclaimable_bytes,
        "bytes_by_category": bytes_by_category,
        "pruned": pruned,
        "skipped": skipped,
        "errors": errors,
        "notes": notes,
    }


def maybe_auto_prune(
    store: Store,
    *,
    exclude_instances: set[str] | None = None,
    interval_seconds: int = AUTO_PRUNE_INTERVAL_SECONDS,
    time_budget_seconds: float = AUTO_PRUNE_TIME_BUDGET_SECONDS,
) -> dict | None:
    """Best-effort, cooldown-gated, non-blocking bounded safe prune hook."""
    if os.environ.get("SANDBOX_COMPUTER_AUTO_PRUNE") == "0":
        return None
    stamp_path = store.root / "locks" / "auto-prune.timestamp"
    current_ts = lease.clock().timestamp()
    with suppress(OSError, ValueError):
        if (
            stamp_path.exists()
            and not stamp_path.is_symlink()
            and current_ts - float(stamp_path.read_text(encoding="utf-8").strip()) < interval_seconds
        ):
            return None
    try:
        with store.lock("auto-prune"):
            with suppress(OSError, ValueError):
                if (
                    stamp_path.exists()
                    and not stamp_path.is_symlink()
                    and current_ts - float(stamp_path.read_text(encoding="utf-8").strip()) < interval_seconds
                ):
                    return None
            with suppress(OSError):
                if not stamp_path.is_symlink():
                    stamp_path.write_text(str(current_ts), encoding="utf-8")
            return prune(
                dry_run=False,
                state_root=store.root,
                time_budget_seconds=time_budget_seconds,
                exclude_instances=exclude_instances,
                auto=True,
            )
    except Exception:
        return None
