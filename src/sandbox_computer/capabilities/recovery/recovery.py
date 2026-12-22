"""Explicit owned reconciliation; observation never repeats uncertain effects."""

import json
from pathlib import Path
import uuid

from pydantic import Field

from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.engines import network, saved_state
from sandbox_computer.engines.qmp import QMP
from sandbox_computer.runtime import process
from sandbox_computer.runtime.models import ManagedBaseline, ManagedInstance
from sandbox_computer.runtime.store import Store, now
from sandbox_computer.schemas import DataModel, SandboxComputerError


class RecoveryReport(DataModel):
    recovered_baseline: ManagedBaseline | None = None
    history: list[dict] = Field(default_factory=list)
    instance: ManagedInstance
    engine_state: str
    engine_process_verified: bool
    retained_artifacts: dict[str, int]
    resolutions: list[str]
    notes: list[str]


def _process(directory: Path, value: ManagedInstance) -> dict | None:
    receipt = process.verified(directory, "provider-process.json", value.id)
    if receipt is None:
        receipt = process.verified(directory, "provider-process.json.new", value.id)
    if receipt is not None:
        return receipt
    if value.pid is not None and lifecycle._process_alive(value.pid, value.process_identity):
        return {"pid": value.pid, "identity": value.process_identity}
    return None


def _control_identity(engine, baseline, identity: str) -> None:
    if baseline.spec.engine == "qemu":
        with QMP(engine.socket(identity, "qmp")) as qmp:
            result = qmp.call("query-name")
            if not isinstance(result, dict) or result.get("name") != identity:
                raise SandboxComputerError(
                    "provider-identity-mismatch",
                    "Control channel does not identify this owned VM.",
                    "Leave it untouched and inspect the private registry.",
                )


def _quarantine(directory: Path, names: list[str]) -> None:
    target = directory / ("retained-" + uuid.uuid4().hex)
    target.mkdir(mode=0o700)
    for name in names:
        path = directory / name
        if path.is_symlink():
            raise SandboxComputerError(
                "unsafe-recovery-artifact",
                "Recovery artifact is linked.",
                "Inspect the private state; linked files are not followed or removed.",
            )
        if path.exists():
            path.rename(target / name)


def _artifacts(directory: Path) -> dict[str, int]:
    result = {}
    for name in (
        "session.partial",
        "session.bin",
        "session.json",
        "capture.qcow2",
        "provider-process.json",
        "tpm-process.json",
        "network-process.json",
        "provider-process.json.new",
        "tpm-process.json.new",
        "network-process.json.new",
        "session.json.new",
    ):
        path = directory / name
        if path.is_symlink():
            raise SandboxComputerError(
                "unsafe-recovery-artifact", "Recovery artifact is linked.", "Inspect private ownership before recovery."
            )
        if path.exists():
            if not path.is_file():
                raise SandboxComputerError(
                    "unsafe-recovery-artifact",
                    "Recovery artifact is not a regular file.",
                    "Retain state and inspect the unexpected file type before recovery.",
                )
            result[name] = path.stat().st_size
    return result


def _history(store: Store, identity: str) -> list[dict]:
    with store.connection() as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS recovery_history (id INTEGER PRIMARY KEY, instance_id TEXT NOT NULL, data TEXT NOT NULL)"
        )
        rows = db.execute(
            "SELECT data FROM recovery_history WHERE instance_id=? ORDER BY id DESC LIMIT 20", (identity,)
        ).fetchall()
    return [json.loads(row[0]) for row in rows]


def recover(
    identity: str,
    owner: str,
    generation: int | None = None,
    resolution: str = "observe",
    state_root: Path | None = None,
) -> RecoveryReport:
    if resolution not in (
        "observe",
        "reconcile",
        "discard-instance",
        "finalize-suspend",
        "discard-incomplete-save",
        "discard-capture",
    ):
        raise SandboxComputerError(
            "invalid-recovery",
            "Unknown recovery resolution.",
            "Use observe, reconcile, finalize-suspend, discard-incomplete-save, discard-capture or discard-instance.",
        )
    if resolution != "observe" and generation is None:
        raise SandboxComputerError(
            "generation-required",
            "Recovery changes need the current generation.",
            "Observe first, then pass its generation to fence stale callers.",
        )
    store = Store(state_root)
    with store.lock(identity):
        value = lifecycle._owned(store, identity, owner, generation, allow_expired=resolution == "observe")
        before = value
        history = _history(store, identity)
        if resolution == "discard-capture" and value.pending_action != "capture":
            raise SandboxComputerError(
                "invalid-recovery",
                "No interrupted capture is recorded for this instance.",
                "Observe its actual pending operation and choose a matching resolution.",
            )
        directory = store.directory(identity, verify=False)
        present = directory.exists()
        if present:
            store.directory(identity)
        baseline = store.baseline(value.baseline_id, value.baseline_revision)
        engine = lifecycle._engine(store, baseline.spec)
        actual = engine.status(identity)
        receipt = _process(directory, value) if present else None
        if not present and value.pid is not None and lifecycle._process_alive(value.pid, value.process_identity):
            raise SandboxComputerError(
                "process-identity-unverified",
                "Owned storage is absent while the recorded engine is alive.",
                "Do not infer deletion; reconcile the actual process and storage manually.",
            )
        artifacts = _artifacts(directory) if present else {}
        recovered_baseline = None
        notes = [
            "Observation does not replay an operation, terminate a process, discard saved state or attest guest OS readiness."
        ]
        resolutions = ["observe"]
        if present or value.pending_action == "destroy" or value.state in ("creating", "destroyed"):
            resolutions += ["reconcile", "discard-instance"]
        if value.pending_action == "capture":
            resolutions.append("discard-capture")
        if "session.partial" in artifacts:
            resolutions += ["finalize-suspend", "discard-incomplete-save"]
        if resolution == "observe":
            return RecoveryReport(
                history=history,
                instance=value,
                engine_state=actual,
                engine_process_verified=receipt is not None,
                retained_artifacts=artifacts,
                resolutions=resolutions,
                notes=notes,
            )
        if value.state == "destroyed":
            return RecoveryReport(
                history=history,
                instance=value,
                engine_state=actual,
                engine_process_verified=False,
                retained_artifacts=artifacts,
                resolutions=["observe"],
                notes=notes,
            )
        if not present:
            if actual != "unreachable" or not (value.pending_action == "destroy" or value.state == "creating"):
                raise SandboxComputerError(
                    "recovery-unresolved",
                    "Missing storage does not establish this operation completed.",
                    "Keep the registry record and inspect actual storage/process ownership.",
                )
            value = value.model_copy(update={"state": "destroyed", "pid": None, "process_identity": None})
            notes.append(
                "No owned directory exists and the recorded create/destroy phase cannot leave an untracked started engine here; no effect was replayed."
            )
        elif resolution == "discard-instance":
            if receipt is not None:
                value = value.model_copy(update={"pid": receipt["pid"], "process_identity": receipt["identity"]})
            if actual in ("running", "paused", "postmigrate", "inmigrate", "prelaunch"):
                _control_identity(engine, baseline, identity)
            value = lifecycle._destroy(store, value, baseline)
            notes.append("Explicitly discarded the owned instance, including any saved execution state.")
        elif resolution == "finalize-suspend":
            if baseline.spec.engine != "qemu":
                raise SandboxComputerError(
                    "unsupported-recovery",
                    "This finalization requires a sealed QEMU saved state.",
                    "Observe engine-specific state instead.",
                )
            validated = saved_state.validate(
                directory,
                engine.binary(baseline.spec, directory),
                baseline.spec,
                partial=True,
                reach_channel=lifecycle._resolve_saved_reach_channel(baseline.spec, directory, partial=True),
                preview_channel=lifecycle._resolve_saved_preview_channel(baseline.spec, directory, partial=True),
            )
            if actual == "postmigrate":
                if receipt is None:
                    raise SandboxComputerError(
                        "process-identity-unverified",
                        "Cannot verify the engine process for saved-state finalization.",
                        "Keep the complete saved artifacts; do not kill an unverified PID.",
                    )
                _control_identity(engine, baseline, identity)
                with QMP(engine.socket(identity, "qmp")) as qmp:
                    migration = qmp.call("query-migrate")
                    if migration.get("status") != "completed":
                        raise SandboxComputerError(
                            "recovery-not-settled",
                            "Migration is not complete.",
                            "Preserve partial state and observe the existing operation.",
                        )
                    qmp.call("quit")
                lifecycle._wait_released(
                    value.model_copy(update={"pid": receipt["pid"], "process_identity": receipt["identity"]})
                )
            elif actual != "unreachable" or receipt is not None:
                raise SandboxComputerError(
                    "recovery-not-settled",
                    "Engine has not completed saved-state transfer and exited.",
                    "A running guest is not terminated to pretend suspension succeeded.",
                )
            if validated.get("receipt_file") == "session.json.new":
                (directory / "session.json.new").replace(directory / "session.json")
                process.sync_directory(directory)
            (directory / "session.partial").replace(directory / "session.bin")
            process.sync_directory(directory)
            value = value.model_copy(update={"state": "suspended", "pid": None, "process_identity": None})
            notes.append(
                "Validated complete saved state and finalized suspension; no guest command or cold boot was replayed."
            )
        elif resolution == "discard-incomplete-save":
            if "session.partial" not in artifacts or value.pending_action not in (None, "suspend"):
                raise SandboxComputerError(
                    "invalid-recovery",
                    "No matching incomplete suspension is recorded.",
                    "Do not clear another pending operation by discarding unrelated files.",
                )
            if baseline.spec.engine != "qemu" or actual not in ("running", "paused") or receipt is None:
                raise SandboxComputerError(
                    "recovery-not-settled",
                    "Incomplete save can be set aside only for a verified running or paused QEMU guest.",
                    "Preserve partial state until the engine outcome is known.",
                )
            if (
                value.network == "internet-only"
                and process.verified(directory, "network-process.json", identity) is None
            ):
                raise SandboxComputerError(
                    "network-gateway-unavailable",
                    "The existing guest has no verified running restricted gateway.",
                    "Retain or explicitly discard the instance; no ordinary NAT or replacement helper is started.",
                )
            _control_identity(engine, baseline, identity)
            with QMP(engine.socket(identity, "qmp")) as qmp:
                status = qmp.call("query-migrate").get("status")
                if status not in (None, "none", "failed", "cancelled"):
                    raise SandboxComputerError(
                        "recovery-not-settled",
                        "Saved-state transfer remains active or complete.",
                        "Do not discard its execution state; observe or finalize it.",
                    )
                if actual == "paused":
                    qmp.call("cont")
                    actual = "running"
            connection = dict(value.connection)
            if value.network == "internet-only":
                if baseline.spec.guest_agent:
                    engine.wait_agent(identity)
                try:
                    proxy_conn = network.check_guest(engine, identity)
                except SandboxComputerError as error:
                    if error.code != "guest-proxy-unavailable":
                        raise
                    extra_listen = lifecycle._guest_proxy_extra_listen(
                        lifecycle._active_preview_channel(baseline.spec, directory, identity, receipt)
                    )
                    if extra_listen:
                        proxy_conn = network.prepare_guest(engine, identity, extra_listen=extra_listen)
                    else:
                        proxy_conn = network.prepare_guest(engine, identity)
                connection.update(proxy_conn)
            _quarantine(directory, ["session.partial", "session.json", "session.json.new"])
            value = value.model_copy(
                update={
                    "state": "running",
                    "pid": receipt["pid"],
                    "process_identity": receipt["identity"],
                    "connection": connection,
                }
            )
            notes.append("Incomplete saved files retained in a private subdirectory; the existing guest continues.")
        elif value.pending_action == "capture":
            if receipt is not None or actual not in ("stopped", "unreachable"):
                raise SandboxComputerError(
                    "recovery-not-settled",
                    "Capture recovery requires an absent engine process and stopped guest.",
                    "Preserve the existing work; no live capture is assumed consistent.",
                )
            captures = [
                b
                for b in store.baselines()
                if b.capture_id is not None
                and b.capture_id == value.pending_context.get("capture_id")
                and b.source_instance_id == identity
            ]
            if resolution == "discard-capture":
                _quarantine(directory, ["capture.qcow2"])
                notes.append(
                    "Retained temporary capture data privately; any failed import directory remains retained for baseline inspection."
                )
            elif len(captures) == 1:
                lifecycle._verify_baseline(store, captures[0])
                recovered_baseline = captures[0]
                (directory / "capture.qcow2").unlink(missing_ok=True)
                notes.append(
                    "Recovered the exact committed capture by its unique lineage token; no second baseline was created."
                )
            else:
                raise SandboxComputerError(
                    "recovery-resolution-required",
                    "No uniquely committed baseline matches this interrupted capture.",
                    "Preserve the temporary data or explicitly discard-capture; failed imports are not automatically retried.",
                )
            value = value.model_copy(update={"state": "stopped", "pid": None, "process_identity": None})
        elif "session.partial" in artifacts:
            raise SandboxComputerError(
                "recovery-resolution-required",
                "A partial saved-state artifact requires an explicit resolution.",
                "Use finalize-suspend only for a validated complete save, or discard-incomplete-save only for the confirmed still-running guest.",
            )
        elif actual == "running":
            if receipt is None:
                raise SandboxComputerError(
                    "process-identity-unverified",
                    "Engine is reachable but its process identity is unverified.",
                    "No process is adopted or deleted; inspect private engine receipts.",
                )
            if value.pending_action in ("stop", "destroy"):
                raise SandboxComputerError(
                    "recovery-not-settled",
                    "Requested shutdown/deletion has not settled.",
                    "Observe until stopped or explicitly discard the owned instance.",
                )
            _control_identity(engine, baseline, identity)
            if baseline.spec.guest_agent and baseline.spec.engine == "qemu":
                engine.wait_agent(identity)
                connection = {"readiness": "guest-agent-ready"}
            elif baseline.spec.desktop:
                connection = (
                    engine.desktop(identity, directory) if baseline.spec.engine == "tart" else engine.desktop(identity)
                )
            else:
                connection = {}
            if value.network == "internet-only":
                if process.verified(directory, "network-process.json", identity) is None:
                    raise SandboxComputerError(
                        "network-gateway-unavailable",
                        "The existing guest has no verified running restricted gateway.",
                        "Retain or explicitly discard the instance; no ordinary NAT or replacement helper is started.",
                    )
                connection.update(network.check_guest(engine, identity))
            value = value.model_copy(
                update={
                    "state": "running",
                    "pid": receipt["pid"],
                    "process_identity": receipt["identity"],
                    "connection": connection,
                }
            )
            if value.pending_action == "resume" and baseline.spec.engine == "qemu":
                (directory / "session.bin").unlink(missing_ok=True)
                (directory / "session.json").unlink(missing_ok=True)
            notes.append("Reconciled the verified existing process and connection; no second engine was started.")
        elif receipt is not None or actual not in ("stopped", "suspended", "unreachable"):
            raise SandboxComputerError(
                "recovery-not-settled",
                "Engine outcome is not settled.",
                "Preserve the existing operation and artifacts; no effect was replayed.",
            )
        elif "session.bin" in artifacts:
            if baseline.spec.engine == "qemu":
                saved_state.validate(
                    directory,
                    engine.binary(baseline.spec, directory),
                    baseline.spec,
                    reach_channel=lifecycle._resolve_saved_reach_channel(baseline.spec, directory),
                    preview_channel=lifecycle._resolve_saved_preview_channel(baseline.spec, directory),
                )
            value = value.model_copy(update={"state": "suspended", "pid": None, "process_identity": None})
        elif value.pending_action == "resume":
            raise SandboxComputerError(
                "saved-state-unverified",
                "Interrupted resume has neither a verified live engine nor saved execution state.",
                "Preserve the instance; explicitly discard it only if the lost running state is acceptable.",
            )
        elif value.state == "creating":
            value = value.model_copy(update={"state": "failed", "pid": None, "process_identity": None})
            notes.append(
                "Interrupted clone completeness is unverified; retained as failed. Explicit discard is available, not automatic boot."
            )
        else:
            value = value.model_copy(
                update={
                    "state": "suspended" if actual == "suspended" else "stopped",
                    "pid": None,
                    "process_identity": None,
                }
            )
            notes.append("Engine absence establishes stopped state only; guest disk consistency is not certified.")
        if value.state in ("stopped", "suspended", "destroyed") and directory.exists():
            network.stop(directory, identity)
        value = value.model_copy(
            update={
                "generation": value.generation + 1,
                "pending_action": None,
                "pending_context": {},
                "updated_at": now(),
                "error": None,
            }
        )
        if value.state == "running" and (directory / "provider-process.json.new").exists():
            receipt_new = process.verified(directory, "provider-process.json.new", identity)
            if receipt_new is not None and value.pid == receipt_new["pid"]:
                (directory / "provider-process.json.new").replace(directory / "provider-process.json")
                process.sync_directory(directory)
        event = {
            "resolution": resolution,
            "at": now(),
            "owner": owner,
            "generation_before": before.generation,
            "generation_after": value.generation,
            "state_before": before.state,
            "state_after": value.state,
            "pending_action": before.pending_action,
            "pending_context": before.pending_context,
        }
        with store.connection() as db:
            db.execute("UPDATE instances SET data=? WHERE id=?", (value.model_dump_json(), identity))
            db.execute("INSERT INTO recovery_history(instance_id,data) VALUES (?,?)", (identity, json.dumps(event)))
        history = _history(store, identity)
        artifacts = _artifacts(directory) if directory.exists() else {}
        return RecoveryReport(
            recovered_baseline=recovered_baseline,
            history=history,
            instance=value,
            engine_state=actual,
            engine_process_verified=receipt is not None,
            retained_artifacts=artifacts,
            resolutions=["observe"],
            notes=notes,
        )
