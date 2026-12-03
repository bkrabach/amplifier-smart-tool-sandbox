"""Explicit one-shot invocation, durable admission and no automatic replay."""

from datetime import timedelta
import hashlib
import json
from pathlib import Path

from sandbox_computer.capabilities.lease import lease
from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.capabilities.maintenance import checkpoint, diagnose
from sandbox_computer.runtime.store import Store, now
from sandbox_computer.schemas import SandboxComputerError


def _tables(store):
    with store.connection() as db:
        db.execute("CREATE TABLE IF NOT EXISTS schedules (id TEXT PRIMARY KEY, data TEXT NOT NULL)")


def _read(store, identity, owner) -> dict | None:
    with store.connection() as db:
        row = db.execute("SELECT data FROM schedules WHERE id=?", (identity,)).fetchone()
    data = json.loads(row[0]) if row else None
    if data is not None and (data.get("schema") != "sandbox-schedule/v1" or data.get("owner") != owner):
        raise SandboxComputerError(
            "schedule-record-incompatible",
            "The schedule owner/schema differs.",
            "Use its original owner and compatible tool.",
        )
    return data


def _save(store, identity, data):
    with store.connection() as db:
        db.execute(
            "INSERT INTO schedules VALUES (?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
            (identity, json.dumps(data)),
        )


def schedule(
    identity: str,
    owner: str,
    action: str = "show",
    instance_id: str | None = None,
    generation: int | None = None,
    job: str = "diagnose",
    due_at: str | None = None,
    reason: str | None = None,
    state_root: Path | None = None,
) -> dict:
    if (
        action not in ("create", "show", "list", "cancel", "run-due", "reconcile", "review")
        or not isinstance(owner, str)
        or not owner.strip()
        or len(owner) > 256
        or not isinstance(identity, str)
        or (action != "list" and not identity)
        or len(identity) > 256
    ):
        raise SandboxComputerError(
            "invalid-schedule",
            "Use an explicit owner/id and documented action.",
            "Read schedule help; no daemon or automatic guest creation is available.",
        )
    store = Store(state_root)
    _tables(store)
    if action == "list":
        with store.connection() as db:
            rows = [
                json.loads(row[0]) for row in db.execute("SELECT data FROM schedules ORDER BY rowid DESC LIMIT 1000")
            ]
        return {"schedules": [x for x in rows if x.get("owner") == owner], "limit": 1000}
    if action == "show":
        data = _read(store, identity, owner)
        if data is None:
            raise SandboxComputerError("schedule-not-found", "Schedule not found.", "Explicitly create it first.")
        return data
    label = hashlib.sha256(identity.encode()).hexdigest()[:40]
    with store.lock("schedule-" + label):
        data: dict | None = _read(store, identity, owner)
        if action == "create":
            if (
                not instance_id
                or type(generation) is not int
                or job not in ("diagnose", "checkpoint")
                or due_at is None
            ):
                raise SandboxComputerError(
                    "invalid-schedule",
                    "Creation needs an instance, generation, job and due time.",
                    "Use diagnose/checkpoint and a timezone-aware ISO8601 due_at.",
                )
            due = lease.stamp(due_at).isoformat()
            inputs = {"instance_id": instance_id, "generation": generation, "job": job, "due_at": due}
            if data:
                if any(data[key] != value for key, value in inputs.items()):
                    raise SandboxComputerError(
                        "operation-conflict", "Schedule inputs changed.", "Use a new explicit id."
                    )
                return data
            with store.lock(instance_id):
                value = lifecycle._owned(store, instance_id, owner, generation)
                if value.pending_action:
                    raise SandboxComputerError(
                        "operation-recovery-required",
                        "The guest has pending effects.",
                        "Inspect/recover first; no schedule was queued.",
                    )
                if job == "checkpoint" and lifecycle._inspect(store, value).state != "stopped":
                    raise SandboxComputerError(
                        "checkpoint-requires-stop",
                        "Queue checkpoints only on a stopped guest.",
                        "Explicitly stop it, then queue using its new generation.",
                    )
            data = {
                "schema": "sandbox-schedule/v1",
                "id": identity,
                "owner": owner,
                **inputs,
                "state": "queued",
                "created_at": now(),
                "checkpoint_operation": "scheduled-" + label,
                "notes": [
                    "One-shot, opt-in; nothing runs without explicit run-due invocation.",
                    "No daemon, implicit shutdown, model calls, VM creation or paid provider.",
                    "Generation/owner/lease are checked again at dispatch. Unacknowledged jobs never replay.",
                ],
            }
            _save(store, identity, data)
            return data
        if data is None:
            raise SandboxComputerError("schedule-not-found", "Schedule not found.", "Create it first.")
        if action == "cancel":
            if data["state"] != "queued":
                raise SandboxComputerError(
                    "schedule-not-queued",
                    "Only a queued schedule can be cancelled.",
                    "Inspect pending/completed work; cancellation cannot undo effects.",
                )
            data = {**data, "state": "cancelled", "updated_at": now()}
        elif action == "review":
            if data["state"] not in ("running", "failed") or not reason or len(reason) > 4096:
                raise SandboxComputerError(
                    "schedule-review-required",
                    "Review needs uncertain work and bounded findings.",
                    "Independently inspect the instance, then record a reason; review never retries.",
                )
            data = {**data, "state": "reviewed-uncertain", "review": reason, "updated_at": now()}
        elif action == "reconcile":
            if data["state"] == "complete":
                return data
            if data["job"] != "checkpoint" or data["state"] not in ("running", "failed"):
                raise SandboxComputerError(
                    "schedule-unresolved",
                    "Only a committed checkpoint can be reconciled.",
                    "Inspect the exact guest/checkpoint; diagnosis without an ack needs explicit review.",
                )
            result = checkpoint.checkpoint(
                data["instance_id"], data["checkpoint_operation"], owner, action="report", state_root=state_root
            )
            if result["state"] != "complete":
                raise SandboxComputerError(
                    "schedule-unresolved",
                    "The checkpoint is not acknowledged complete.",
                    "Explicitly recover/reconcile that checkpoint before reconciling this schedule.",
                )
            data = {**data, "state": "complete", "result": result, "reconciled_at": now()}
        elif action == "run-due":
            if data["state"] in ("complete", "cancelled", "reviewed-uncertain"):
                return data
            if data["state"] != "queued":
                raise SandboxComputerError(
                    "schedule-recovery-required",
                    "Unacknowledged schedule cannot replay.",
                    "Inspect retained work, then explicitly reconcile or review.",
                    data,
                )
            current = lease.clock()
            if current < lease.stamp(data["created_at"]) - timedelta(seconds=5):
                raise SandboxComputerError(
                    "host-clock-regressed",
                    "Clock predates schedule creation.",
                    "Restore the trusted host clock before dispatch.",
                )
            if current < lease.stamp(data["due_at"]):
                return {**data, "due": False}
            # Durable admission precedes either guest observation or capture. Failures never requeue.
            data = {**data, "state": "running", "started_at": now(), "pending": True}
            _save(store, identity, data)
            try:
                if data["job"] == "diagnose":
                    result = diagnose.diagnose(data["instance_id"], owner, "probe", data["generation"], state_root)
                else:
                    result = checkpoint.checkpoint(
                        data["instance_id"],
                        data["checkpoint_operation"],
                        owner,
                        data["generation"],
                        "apply",
                        state_root,
                    )
            except SandboxComputerError as error:
                data = {
                    **data,
                    "state": "failed",
                    "error": {"code": error.code, "message": error.message, "remedy": error.remedy},
                    "failed_at": now(),
                }
                _save(store, identity, data)
                raise
            data = {**data, "state": "complete", "pending": False, "result": result, "completed_at": now()}
        _save(store, identity, data)
        return data
