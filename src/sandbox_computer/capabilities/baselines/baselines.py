"""Field-scoped baseline evidence and recovery-aware maintenance."""

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import stat
import uuid

from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.runtime.models import ManagedBaseline
from sandbox_computer.runtime.store import Store, checked_id, now
from sandbox_computer.schemas import SandboxComputerError

ARTIFACTS = {"disk.qcow2", "kernel", "initrd", "firmware", "firmware_vars", "cdrom", "answer_iso"}


def token(value: ManagedBaseline) -> str:
    return hashlib.sha256(value.model_dump_json().encode()).hexdigest()


def _tables(store):
    with store.connection() as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS baseline_events (baseline_id TEXT, revision INTEGER, seq INTEGER, data TEXT NOT NULL, PRIMARY KEY(baseline_id,revision,seq))"
        )


def update(store, value, kind, changes, details=None):
    updated = value.model_copy(update=changes)
    _tables(store)
    with store.connection() as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            "UPDATE baselines SET data=? WHERE id=? AND revision=?",
            (updated.model_dump_json(), value.id, value.revision),
        )
        seq = db.execute(
            "SELECT COALESCE(MAX(seq),0)+1 FROM baseline_events WHERE baseline_id=? AND revision=?",
            (value.id, value.revision),
        ).fetchone()[0]
        event = {"seq": seq, "at": now(), "kind": kind, "details": details or {}}
        db.execute("INSERT INTO baseline_events VALUES (?,?,?,?)", (value.id, value.revision, seq, json.dumps(event)))
    return updated


def references(store, value):
    found = [
        {"kind": "instance", "id": v.id, "state": v.state}
        for v in store.instances()
        if v.baseline_id == value.id and v.baseline_revision == value.revision and v.state != "destroyed"
    ]
    with store.connection() as db:
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "launch_requests" in tables:
            for operation, selection in db.execute("SELECT operation_id,selection FROM launch_requests"):
                selected = json.loads(selection)["candidate"]["baseline"]
                if selected["id"] == value.id and selected["revision"] == value.revision:
                    row = db.execute("SELECT data FROM instances WHERE operation_id=?", (operation,)).fetchone()
                    if row is None:
                        found.append({"kind": "reserved-launch", "id": operation})
        if "baseline_pins" in tables:
            for key in db.execute(
                "SELECT id FROM baseline_pins WHERE baseline_id=? AND revision=?", (value.id, value.revision)
            ):
                found.append({"kind": "explicit-pin", "id": key[0]})
        if "source_onboarding" in tables:
            for operation, encoded in db.execute("SELECT operation_id,data FROM source_onboarding"):
                record = json.loads(encoded)
                if record.get("stage") == "importing" and record.get("token") == value.provenance.get(
                    "onboarding_token"
                ):
                    found.append({"kind": "pending-source-import", "id": operation})
    return found


def report(store, value):
    _tables(store)
    with store.connection() as db:
        history = [
            json.loads(row[0])
            for row in db.execute(
                "SELECT data FROM baseline_events WHERE baseline_id=? AND revision=? ORDER BY seq DESC LIMIT 20",
                (value.id, value.revision),
            )
        ]
        present = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='baseline_observations'"
        ).fetchone()
        observations = (
            [
                json.loads(row[0])
                for row in db.execute(
                    "SELECT data FROM baseline_observations WHERE baseline_id=? AND revision=? ORDER BY rowid DESC LIMIT 5",
                    (value.id, value.revision),
                )
            ]
            if present
            else []
        )
    return {
        "baseline": value.model_dump(mode="json"),
        "state_token": token(value),
        "references": references(store, value),
        "history": list(reversed(history)),
        "observations": observations,
        "scope": "Immutable image/spec; mutable evidence/protection/retirement. Guest observations are instance-scoped, not kernel attestation or proof of secret-free cloning.",
        "next_step": "Retire and explicitly unprotect an unreferenced revision before token-fenced purge. Physical cleanup supports simple QEMU artifacts only; provenance remains as a tombstone.",
    }


@contextmanager
def _directory(store, value):
    root_fd = os.open(store.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    parent = None
    directory = None
    name = f"{value.id}-r{value.revision}"
    try:
        parent = os.open("baselines", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
        try:
            directory = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        except FileNotFoundError:
            if not value.purge_pending:
                raise
        if directory is not None:
            info = os.fstat(directory)
            if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
                raise SandboxComputerError(
                    "baseline-ownership-mismatch",
                    "Baseline directory is not owned/private.",
                    "Inspect retained state; no files were removed.",
                )
            if value.purge_pending and (
                value.purge_pending.get("device") != str(info.st_dev)
                or value.purge_pending.get("inode") != str(info.st_ino)
            ):
                raise SandboxComputerError(
                    "baseline-ownership-mismatch",
                    "The pending cleanup directory was replaced.",
                    "Retain it for independent inspection; no replacement is removed.",
                )
        yield parent, directory, name
    finally:
        if directory is not None:
            os.close(directory)
        if parent is not None:
            os.close(parent)
        os.close(root_fd)


def _checked_files(directory, value):
    extra = set(os.listdir(directory)) - set(value.sha256)  # noqa: PTH208 -- enumerate the held directory descriptor
    if extra:
        raise SandboxComputerError(
            "baseline-cleanup-unrecorded-data",
            "Baseline contains unrecorded files/directories.",
            "Inspect retained data; cleanup never recursively removes unknown content.",
        )
    identities = {}
    for name, expected in value.sha256.items():
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        except FileNotFoundError:
            if value.purge_pending:
                continue
            raise SandboxComputerError(
                "baseline-changed",
                "A protected artifact is missing before cleanup started.",
                "Inspect the retained revision; missing data is not treated as prior authorized deletion.",
            ) from None
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise SandboxComputerError(
                    "baseline-changed",
                    "Cleanup artifact is not a regular file.",
                    "Links and special files are never followed or deleted.",
                )
            observed = hashlib.file_digest(stream, "sha256").hexdigest()
        if observed != expected:
            raise SandboxComputerError(
                "baseline-changed",
                "An artifact differs from its protected hash.",
                "Inspect the retained revision; cleanup does not erase changed data.",
            )
        identities[name] = (info.st_dev, info.st_ino)
    return identities


def _purge(store, value):
    if value.protected or not value.retired:
        raise SandboxComputerError(
            "baseline-protected",
            "Purge requires an explicitly retired and unprotected revision.",
            "Review its state and references, retire/unprotect it, then supply its fresh state token.",
        )
    if references(store, value):
        raise SandboxComputerError(
            "baseline-in-use",
            "A retained instance or reserved operation references this revision.",
            "Preserve the revision until explicit dependent work is released; there is no force-delete option.",
        )
    if value.spec.provider != "qemu" or not set(value.sha256) <= ARTIFACTS:
        raise SandboxComputerError(
            "baseline-purge-unavailable",
            "Physical purge currently supports simple QEMU artifact sets.",
            "Retire/protect this revision; TPM/Tart or nested artifact cleanup has no unverified fallback.",
        )
    try:
        with _directory(store, value) as (parent, directory, name):
            if directory is not None:
                identities = _checked_files(directory, value)
                if not value.purge_pending:
                    info = os.fstat(directory)
                    value = update(
                        store,
                        value,
                        "purge-started",
                        {
                            "purge_pending": {
                                "nonce": uuid.uuid4().hex,
                                "device": str(info.st_dev),
                                "inode": str(info.st_ino),
                                "started_at": now(),
                            }
                        },
                    )
                for artifact, identity in identities.items():
                    current = os.stat(artifact, dir_fd=directory, follow_symlinks=False)
                    if (current.st_dev, current.st_ino) != identity:
                        raise SandboxComputerError(
                            "baseline-changed",
                            "An artifact changed identity during cleanup.",
                            "Retain the pending cleanup; no substituted file is removed.",
                        )
                    os.unlink(artifact, dir_fd=directory)
                os.fsync(directory)
                current = os.stat(name, dir_fd=parent, follow_symlinks=False)
                opened = os.fstat(directory)
                if (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino):
                    raise SandboxComputerError(
                        "baseline-ownership-mismatch",
                        "Cleanup directory changed before final removal.",
                        "Retain the replacement; no recursive deletion occurs.",
                    )
                os.rmdir(name, dir_fd=parent)
                os.fsync(parent)
        return update(
            store,
            value,
            "purged",
            {"purged": True, "purge_pending": {}},
            {"physical_files_removed": True, "provenance_retained": True},
        )
    except OSError as error:
        raise SandboxComputerError(
            "baseline-cleanup-uncertain",
            "Physical baseline cleanup did not finish reliably.",
            "Read its pending receipt and references, then explicitly retry with a fresh token. Nothing outside the registered directory is removed.",
        ) from error


def manage(
    identity: str,
    revision: int,
    action: str = "show",
    reason: str | None = None,
    expected_token: str | None = None,
    state_root: Path | None = None,
) -> dict:
    checked_id(identity)
    if (
        type(revision) is not int
        or revision < 1
        or action
        not in (
            "show",
            "check-files",
            "protect",
            "unprotect",
            "retire",
            "restore",
            "quarantine",
            "unquarantine",
            "retained-private",
            "purge",
        )
    ):
        raise SandboxComputerError(
            "invalid-baseline-action",
            "Invalid revision or baseline maintenance action.",
            "Use show/check-files or explicit protection, retirement, quarantine, private-identity or purge actions.",
        )
    store = Store(state_root)
    with store.lock("baseline-" + identity):
        value = store.baseline(identity, revision)
        if action == "show":
            return report(store, value)
        if action == "check-files":
            lifecycle._verify_baseline(store, value)
            return {
                **report(store, value),
                "artifact_integrity": "matched-protected-hashes",
                "guest_identity": "not-established-by-file-hashes",
            }
        if not reason or not reason.strip() or len(reason) > 4096:
            raise SandboxComputerError(
                "baseline-reason-required",
                "Maintenance needs explicit bounded findings.",
                "Supply the reason for this metadata or physical change.",
            )
        if action == "purge":
            if expected_token != token(value):
                raise SandboxComputerError(
                    "stale-baseline-state",
                    "The baseline state token is missing or stale.",
                    "Read current status/references and explicitly supply its fresh token.",
                )
            if not value.purged:
                value = _purge(store, value)
        else:
            if value.purged:
                raise SandboxComputerError(
                    "baseline-unavailable",
                    "A purged revision remains only as provenance.",
                    "Import a new immutable revision; metadata does not resurrect deleted bytes.",
                )
            changes = {
                "protect": {"protected": True},
                "unprotect": {"protected": False},
                "retire": {"retired": True},
                "restore": {"retired": False},
                "quarantine": {"quarantine": reason},
                "unquarantine": {"quarantine": None},
                "retained-private": {"identity_policy": "retained-private"},
            }[action]
            if action in ("restore", "unquarantine"):
                lifecycle._verify_baseline(store, value)
            value = update(store, value, action, changes, {"reason": reason})
        return report(store, value)
