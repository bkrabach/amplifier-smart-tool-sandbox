"""One stopped disk capture per durable identity; uncertain captures never replay."""

import hashlib
import json
from pathlib import Path

from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.runtime.store import Store, now
from sandbox_computer.schemas import SandboxComputerError


def tables(store):
    with store.connection() as db:
        db.execute("CREATE TABLE IF NOT EXISTS checkpoints (id TEXT PRIMARY KEY, data TEXT NOT NULL)")


def read(store, operation, owner):
    with store.connection() as db:
        row = db.execute("SELECT data FROM checkpoints WHERE id=?", (operation,)).fetchone()
    data = json.loads(row[0]) if row else None
    if data and (data.get("schema") != "sandbox-checkpoint/v1" or data.get("owner") != owner):
        raise SandboxComputerError(
            "checkpoint-record-incompatible",
            "Checkpoint owner/schema differs.",
            "Use its original owner and compatible tool; retain the record.",
        )
    return data


def save(store, operation, data):
    with store.connection() as db:
        db.execute(
            "INSERT INTO checkpoints VALUES (?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
            (operation, json.dumps(data)),
        )


def checkpoint(
    identity: str,
    operation: str,
    owner: str,
    generation: int | None = None,
    action: str = "plan",
    state_root: Path | None = None,
) -> dict:
    if (
        action not in ("plan", "apply", "report", "reconcile")
        or not isinstance(operation, str)
        or not operation
        or len(operation) > 256
    ):
        raise SandboxComputerError(
            "invalid-checkpoint",
            "Use a bounded identity and plan/apply/report/reconcile.",
            "Use a new explicit operation identity only after reviewing retained work.",
        )
    if action != "report" and (type(generation) is not int or generation < 1):
        raise SandboxComputerError(
            "generation-required",
            "Checkpoint needs an explicit positive integer generation.",
            "Observe first, then pass the current generation.",
        )
    store = Store(state_root)
    tables(store)
    target = "checkpoint-" + hashlib.sha256(operation.encode()).hexdigest()[:40]
    if action == "report":
        data = read(store, operation, owner)
        if data is None or data["instance_id"] != identity:
            raise SandboxComputerError("checkpoint-not-found", "No matching checkpoint record.", "Plan/apply it first.")
        return data
    with store.lock(target):
        data = read(store, operation, owner)
        if data:
            if data["instance_id"] != identity or (action != "reconcile" and data["generation"] != generation):
                raise SandboxComputerError(
                    "operation-conflict", "Checkpoint inputs changed.", "Read its original record."
                )
            if data["state"] == "complete":
                return data
            if action != "reconcile":
                raise SandboxComputerError(
                    "checkpoint-recovery-required",
                    "An unfinished checkpoint cannot replay.",
                    "Inspect its exact instance/capture and explicitly reconcile.",
                    data,
                )
        elif action == "reconcile":
            raise SandboxComputerError("checkpoint-not-found", "No checkpoint to reconcile.", "Plan/apply first.")
        with store.lock(identity):
            value = lifecycle._owned(store, identity, owner, generation, allow_expired=action == "plan")
            observed = lifecycle._inspect(store, value)
            if action == "reconcile":
                if value.pending_action:
                    raise SandboxComputerError(
                        "checkpoint-recovery-required",
                        "Capture still has a pending effect.",
                        "Use ordinary explicit lifecycle recovery, then reconcile the checkpoint.",
                    )
            elif observed.state != "stopped" or value.pending_action:
                raise SandboxComputerError(
                    "checkpoint-requires-stop",
                    "A checkpoint needs a stopped nonpending guest.",
                    "Explicitly shut down and inspect it; checkpoints never stop a guest.",
                )
        if generation is None:
            raise SandboxComputerError(
                "generation-required",
                "Checkpoint requires an explicit generation.",
                "Observe the current owner/generation first.",
            )
        if action == "reconcile":
            matches = [b for b in store.baselines() if b.id == target and b.source_instance_id == identity]
            if len(matches) != 1 or matches[0].purged:
                raise SandboxComputerError(
                    "checkpoint-unresolved",
                    "No single retained committed checkpoint was found.",
                    "Keep the record; inspect capture artifacts. No new capture was made.",
                )
            baseline = matches[0]
            lifecycle._verify_baseline(store, baseline)
        else:
            if any(b.id == target for b in store.baselines()):
                raise SandboxComputerError(
                    "checkpoint-target-conflict",
                    "Checkpoint target already exists.",
                    "Retain it and use a different explicit operation identity.",
                )
            data = {
                "schema": "sandbox-checkpoint/v1",
                "operation_id": operation,
                "owner": owner,
                "instance_id": identity,
                "generation": generation,
                "target": target,
                "state": "planned",
                "created_at": now(),
                "consistency": "stopped-disk",
                "notes": [
                    "Prior graceful shutdown is not attested; this may be crash-consistent.",
                    "No live RAM, secret scrubbing, in-place rollback or redistribution permission.",
                    "The protected private prepared baseline can launch an independent fresh instance.",
                ],
            }
            if action == "plan":
                return data
            data["state"] = "pending"
            save(store, operation, data)
            baseline = lifecycle.capture(identity, target, owner, state_root, "prepared", generation)
        assert data is not None
        data = {**data, "state": "complete", "completed_at": now(), "baseline": baseline.model_dump(mode="json")}
        save(store, operation, data)
        return data
