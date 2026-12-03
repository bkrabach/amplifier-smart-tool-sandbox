"""Keep a display connection separate from boot, login and application checks."""

import hashlib
import json
from pathlib import Path
import time
import uuid

from pydantic import Field, field_validator

from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.runtime.store import Store, now
from sandbox_computer.schemas import DataModel, SandboxComputerError


class ReadinessCheck(DataModel):
    argv: list[str] = Field(min_length=1, max_length=64)
    timeout: float = Field(default=15, gt=0, le=60)
    stdout_contains: str | None = Field(default=None, min_length=1, max_length=4096)

    @field_validator("argv")
    @classmethod
    def valid_argv(cls, value: list[str]) -> list[str]:
        if not value[0] or any("\x00" in item or len(item) > 16384 for item in value):
            raise ValueError("Use a nonempty executable and bounded arguments without NUL bytes")
        return value


class ReadinessChecks(DataModel):
    boot: ReadinessCheck | None = None
    login: ReadinessCheck | None = None
    application: ReadinessCheck | None = None


def _signature(value) -> dict:
    return {key: getattr(value, key) for key in ("generation", "pid", "process_identity", "state")}


def readiness(
    identity: str,
    owner: str,
    checks: ReadinessChecks | None = None,
    state_root: Path | None = None,
    history: bool = False,
    generation: int | None = None,
) -> dict:
    store = Store(state_root)
    with store.lock(identity):
        value = lifecycle._owned(store, identity, owner, generation, allow_expired=history)
        observed = lifecycle._inspect(store, value)
        with store.connection() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS readiness (id TEXT PRIMARY KEY, instance_id TEXT, data TEXT NOT NULL)"
            )
            if history:
                rows = db.execute(
                    "SELECT data FROM readiness WHERE instance_id=? ORDER BY rowid DESC LIMIT 20", (identity,)
                ).fetchall()
                return {
                    "instance_id": identity,
                    "observations": [
                        {**json.loads(row[0]), "matches_current_run": json.loads(row[0])["run"] == _signature(observed)}
                        for row in rows
                    ],
                    "limit": 20,
                    "freshness": "Historical observations only. Matching provider identity does not detect a guest-initiated reboot or later application changes; run fresh checks before relying on readiness.",
                }
        if value.pending_action:
            raise SandboxComputerError(
                "operation-recovery-required",
                "Readiness has an unresolved lifecycle effect.",
                "Reconcile the retained operation before making new readiness observations.",
            )
        baseline = store.baseline(value.baseline_id, value.baseline_revision)
        provider = lifecycle._provider(store, baseline.spec)
        stages: dict[str, dict] = {
            key: {"status": "not-checked", "evidence": "No explicit check supplied"}
            for key in ("display", "boot", "login", "application")
        }
        if observed.state == "running" and baseline.spec.desktop:
            try:
                lifecycle.desktop(identity, state_root)
                stages["display"] = {
                    "status": "passed",
                    "evidence": "Provider display channel responded; no OS or login inference",
                }
            except SandboxComputerError as error:
                stages["display"] = {"status": "failed", "error": error.code}
        else:
            stages["display"] = {"status": "unavailable", "evidence": "No running declared desktop"}
        for name in ("boot", "login", "application"):
            check = getattr(checks, name) if checks else None
            if check is None:
                continue
            if not baseline.spec.guest_agent or observed.state != "running":
                stages[name] = {
                    "status": "unavailable",
                    "evidence": "Requires a running disclosed guest agent; no helper installed",
                }
                continue
            began = time.monotonic()
            try:
                lifecycle._owned(store, identity, owner, value.generation)
                result = provider.execute(identity, check.argv, check.timeout)
                output = (result.stdout + result.stderr).encode()
                if len(output) > 32768:
                    stages[name] = {
                        "status": "failed",
                        "error": "readiness-output-too-large",
                        "bytes": len(output),
                        "sha256": hashlib.sha256(output).hexdigest(),
                        "elapsed_seconds": time.monotonic() - began,
                    }
                    continue
                passed = result.exit_code == 0 and not result.timed_out
                if check.stdout_contains is not None:
                    passed = passed and check.stdout_contains in result.stdout
                stages[name] = {
                    "status": "passed" if passed else "failed",
                    "method": "caller-supplied-guest-command",
                    "check": check.model_dump(mode="json"),
                    "result": result.model_dump(mode="json"),
                    "elapsed_seconds": time.monotonic() - began,
                }
            except SandboxComputerError as error:
                stages[name] = {"status": "failed", "error": error.code, "elapsed_seconds": time.monotonic() - began}
        latest = lifecycle._inspect(store, store.instance(identity))
        same_run = _signature(observed) == _signature(latest) and latest.state == "running"
        report = {
            "id": "ready-" + uuid.uuid4().hex,
            "instance_id": identity,
            "observed_at": now(),
            "baseline_id": value.baseline_id,
            "baseline_revision": value.baseline_revision,
            "run": _signature(observed),
            "stages": stages,
            "desktop_ready": same_run and all(stage["status"] == "passed" for stage in stages.values()),
            "matches_current_run": same_run,
            "limitations": "Guest output is untrusted data. Explicit checks establish only their stated conditions at this time; no universal OS readiness or isolation certification.",
        }
        with store.connection() as db:
            db.execute("INSERT INTO readiness VALUES (?,?,?)", (report["id"], identity, json.dumps(report)))
        return report
