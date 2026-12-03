"""Coordinate trusted callers; expiry fences new effects, never destroys work."""

from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
import hmac
import json
from pathlib import Path
import uuid

from sandbox_computer.runtime.models import ManagedInstance
from sandbox_computer.runtime.store import Store
from sandbox_computer.schemas import SandboxComputerError


def clock() -> datetime:
    return datetime.now(UTC)


def stamp(value: str) -> datetime:
    try:
        result = datetime.fromisoformat(value)
        if result.tzinfo is None:
            raise ValueError("Naive lease timestamp")
        return result
    except (ValueError, TypeError) as error:
        raise SandboxComputerError(
            "lease-record-invalid",
            "A lease timestamp is invalid.",
            "Retain and inspect the private registry; no guest operation was authorized.",
        ) from error


def require_live(value: ManagedInstance, generation: int | None, allow_expired: bool = False) -> None:
    if allow_expired or value.lease_expires_at is None:
        return
    if type(generation) is not int:
        raise SandboxComputerError(
            "generation-required",
            "Leased mutations require an explicit current generation.",
            "Inspect ownership and pass its generation; a missing fence cannot authorize guest effects.",
        )
    current = clock()
    if value.lease_issued_at is None or current < stamp(value.lease_issued_at) - timedelta(seconds=5):
        raise SandboxComputerError(
            "host-clock-regressed",
            "The host clock predates lease issuance.",
            "Restore the trusted host clock before new effects; reads and retained state remain available.",
        )
    if current >= stamp(value.lease_expires_at):
        raise SandboxComputerError(
            "lease-expired",
            "This coordination lease expired.",
            "Inspect retained work and explicitly recover ownership; expiry does not stop or destroy the guest.",
        )


def _owner(value, owner, generation):
    if value.owner != owner:
        raise SandboxComputerError(
            "ownership-conflict",
            "This caller does not own the instance.",
            "Use the recorded owner or an explicit accepted handoff/recovery.",
        )
    if value.generation != generation:
        raise SandboxComputerError(
            "stale-generation",
            "This ownership generation is stale.",
            "Inspect the current generation before another mutation.",
        )
    require_live(value, generation)


def _tasks(store, identity):
    from sandbox_computer.capabilities.tasks import tasks

    with store.connection() as db:
        present = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_tasks'").fetchone()
        if not present:
            return []
    tasks._tables(store)
    with store.connection() as db:
        rows = [(row[0], json.loads(row[1])) for row in db.execute("SELECT id,data FROM agent_tasks ORDER BY id")]
    return [(key, data) for key, data in rows if data["instance_id"] == identity]


def _commit(store, value, action, details, transfer=()):
    with store.connection() as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("UPDATE instances SET data=? WHERE id=?", (value.model_dump_json(), value.id))
        for identity, data in transfer:
            task_generation = (
                value.generation if data["generation"] == details["previous_generation"] else data["generation"]
            )
            data = {**data, "owner": value.owner, "generation": task_generation, "updated_at": value.updated_at}
            db.execute("UPDATE agent_tasks SET data=? WHERE id=?", (json.dumps(data), identity))
            task_seq = db.execute(
                "SELECT COALESCE(MAX(seq),0)+1 FROM task_events WHERE task_id=?", (identity,)
            ).fetchone()[0]
            task_event = {
                "seq": task_seq,
                "at": value.updated_at,
                "kind": "ownership-transferred",
                "details": {
                    "owner": value.owner,
                    "instance_generation": value.generation,
                    "task_generation": task_generation,
                    "pending_effect_preserved": data.get("pending") is not None,
                },
            }
            db.execute("INSERT INTO task_events VALUES (?,?,?)", (identity, task_seq, json.dumps(task_event)))
        db.execute(
            "CREATE TABLE IF NOT EXISTS ownership_events (instance_id TEXT, seq INTEGER, data TEXT NOT NULL, PRIMARY KEY(instance_id,seq))"
        )
        seq = db.execute(
            "SELECT COALESCE(MAX(seq),0)+1 FROM ownership_events WHERE instance_id=?", (value.id,)
        ).fetchone()[0]
        event = {
            "seq": seq,
            "at": clock().isoformat(),
            "action": action,
            "generation": value.generation,
            "owner": value.owner,
            "details": details,
        }
        db.execute("INSERT INTO ownership_events VALUES (?,?,?)", (value.id, seq, json.dumps(event)))


def _report(store, value):
    with store.connection() as db:
        present = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ownership_events'").fetchone()
        history = (
            [
                json.loads(row[0])
                for row in db.execute(
                    "SELECT data FROM ownership_events WHERE instance_id=? ORDER BY seq DESC LIMIT 20", (value.id,)
                )
            ]
            if present
            else []
        )
    return {
        "instance": value.model_dump(mode="json"),
        "leased": value.lease_expires_at is not None,
        "expired": value.lease_expires_at is not None and clock() >= stamp(value.lease_expires_at),
        "pending_tasks": [key for key, data in _tasks(store, value.id) if data.get("pending")],
        "history": list(reversed(history)),
        "authority": "Trusted host/registry and caller labels; coordination is not authentication or revocation of existing desktop/control access.",
        "next_step": "Use exact generations for leased effects; receiver separately accepts the current offer. Expiry preserves resources and uncertain effects.",
    }


def apply(
    identity: str,
    owner: str,
    action: str = "show",
    generation: int | None = None,
    ttl: int = 3600,
    new_owner: str | None = None,
    token: str | None = None,
    reason: str | None = None,
    accept_uncertain: bool = False,
    state_root: Path | None = None,
) -> dict:
    if (
        action not in ("show", "renew", "offer", "accept", "withdraw", "recover")
        or not isinstance(owner, str)
        or not owner
        or len(owner) > 128
        or "\x00" in owner
    ):
        raise SandboxComputerError(
            "invalid-lease-request",
            "Lease action or caller label is invalid.",
            "Use show, renew, offer, accept, withdraw or recover with a bounded owner label.",
        )
    if type(ttl) is not int or not 60 <= ttl <= 86400 or (action != "show" and type(generation) is not int):
        raise SandboxComputerError(
            "invalid-lease-request",
            "Lease changes require a generation and a60-86400 second duration.",
            "Read current ownership and choose an explicit bounded duration.",
        )
    store = Store(state_root)
    if action == "show":
        return _report(store, store.instance(identity))
    with store.lock(identity):
        value = store.instance(identity)
        if value.state == "destroyed":
            raise SandboxComputerError(
                "invalid-state",
                "Destroyed work cannot receive a coordination lease.",
                "Read its retained history or create a new explicit operation.",
            )
        current = clock()
        expiration = (current + timedelta(seconds=ttl)).isoformat()
        if action in ("renew", "offer", "withdraw"):
            _owner(value, owner, generation)
            if action == "renew":
                updated = value.model_copy(
                    update={
                        "lease_issued_at": current.isoformat(),
                        "lease_expires_at": expiration,
                        "updated_at": current.isoformat(),
                    }
                )
            elif action == "withdraw":
                updated = value.model_copy(update={"handoff": {}, "updated_at": current.isoformat()})
            else:
                if (
                    not isinstance(new_owner, str)
                    or not new_owner
                    or new_owner == owner
                    or len(new_owner) > 128
                    or "\x00" in new_owner
                ):
                    raise SandboxComputerError(
                        "invalid-owner",
                        "Name a distinct bounded receiving owner.",
                        "The receiving caller must separately accept the returned nonce.",
                    )
                existing = value.handoff
                if (
                    existing.get("receiver") == new_owner
                    and existing.get("generation") == str(value.generation)
                    and existing.get("expires_at") is not None
                    and current < stamp(existing["expires_at"])
                ):
                    return _report(store, value)
                until = (
                    min(current + timedelta(seconds=ttl), stamp(value.lease_expires_at))
                    if value.lease_expires_at
                    else current + timedelta(seconds=ttl)
                )
                offer = {
                    "receiver": new_owner,
                    "nonce": uuid.uuid4().hex,
                    "expires_at": until.isoformat(),
                    "generation": str(value.generation),
                    "offered_by": owner,
                }
                updated = value.model_copy(update={"handoff": offer, "updated_at": current.isoformat()})
            _commit(store, updated, action, {"previous_owner": value.owner})
            return _report(store, updated)
        if value.generation != generation:
            raise SandboxComputerError(
                "stale-generation",
                "This ownership generation is stale.",
                "Read current ownership before acceptance or recovery.",
            )
        if action == "accept":
            require_live(value, generation)
            offer = value.handoff
            if (
                offer.get("receiver") != owner
                or offer.get("generation") != str(generation)
                or offer.get("offered_by") != value.owner
                or not isinstance(token, str)
                or len(token) != 32
                or any(c not in "0123456789abcdef" for c in token)
                or "expires_at" not in offer
                or not hmac.compare_digest(offer.get("nonce", ""), token)
                or current >= stamp(offer["expires_at"])
            ):
                raise SandboxComputerError(
                    "handoff-rejected",
                    "Receiver, nonce, offer expiry or generation does not match.",
                    "Use a fresh explicit offer from the current owner; ownership is unchanged.",
                )
        else:
            if value.lease_expires_at is None or current < stamp(value.lease_expires_at):
                raise SandboxComputerError(
                    "lease-not-expired",
                    "Recovery needs an explicitly expired coordination lease.",
                    "Renew or arrange an accepted handoff for live/unbounded work.",
                )
            if not reason or not reason.strip() or len(reason) > 4096:
                raise SandboxComputerError(
                    "recovery-reason-required",
                    "Abandoned-owner recovery needs explicit findings.",
                    "Inspect retained work and describe why recovery is appropriate.",
                )
            if value.lease_issued_at is None or current < stamp(value.lease_issued_at) - timedelta(seconds=5):
                raise SandboxComputerError(
                    "host-clock-regressed",
                    "Host clock is not reliable for recovery.",
                    "Restore the trusted clock before ownership changes.",
                )
        associated = _tasks(store, identity)
        from sandbox_computer.capabilities.tasks import tasks

        with ExitStack() as held:
            for task_id, _ in associated:
                try:
                    held.enter_context(store.lock(tasks._lock_name(task_id)))
                except SandboxComputerError as error:
                    if error.code == "operation-busy":
                        raise SandboxComputerError(
                            "owner-still-active",
                            "An associated task runner still holds its lock.",
                            "Request cooperative cancellation or wait for its bounded work. No active process is killed or ownership reassigned.",
                        ) from error
                    raise
            if (value.pending_action or any(data.get("pending") for _, data in associated)) and not accept_uncertain:
                raise SandboxComputerError(
                    "handoff-recovery-required",
                    "This work includes unresolved effects.",
                    "Inspect them and explicitly acknowledge their transfer with accept-uncertain; task/lifecycle recovery remains required.",
                )
            current = clock()
            if action == "accept":
                require_live(value, generation)
                if current >= stamp(value.handoff["expires_at"]):
                    raise SandboxComputerError(
                        "handoff-rejected",
                        "The offer expired before commit.",
                        "Request a fresh offer; ownership is unchanged.",
                    )
            elif value.lease_expires_at is None or current < stamp(value.lease_expires_at):
                raise SandboxComputerError(
                    "lease-not-expired",
                    "The lease is no longer observed expired.",
                    "Inspect the trusted host clock before recovery.",
                )
            expiration = (current + timedelta(seconds=ttl)).isoformat()
            updated = value.model_copy(
                update={
                    "owner": owner,
                    "generation": value.generation + 1,
                    "lease_issued_at": current.isoformat(),
                    "lease_expires_at": expiration,
                    "handoff": {},
                    "updated_at": current.isoformat(),
                }
            )
            _commit(
                store,
                updated,
                action,
                {
                    "previous_owner": value.owner,
                    "previous_generation": value.generation,
                    "reason": reason,
                    "uncertainty_accepted": accept_uncertain,
                    "task_history_transferred": len(associated),
                },
                associated,
            )
        return _report(store, updated)
