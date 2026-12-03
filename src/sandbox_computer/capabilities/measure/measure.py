"""Sequential owned measurements with durable no-replay failure boundaries."""

import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import platform
import stat
import statistics
import subprocess
import time

from sandbox_computer.capabilities.environments import environments
from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.capabilities.readiness import readiness
from sandbox_computer.runtime.store import Store, identity_for, now
from sandbox_computer.schemas import EnvironmentRequest, Operation, SandboxComputerError


def _tables(store):
    with store.connection() as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS measurements (operation_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, data TEXT NOT NULL)"
        )


def _save(store, operation, fingerprint, data):
    with store.connection() as db:
        db.execute(
            "INSERT INTO measurements VALUES (?,?,?) ON CONFLICT(operation_id) DO UPDATE SET data=excluded.data",
            (operation, fingerprint, json.dumps(data)),
        )


def _read(store, operation, owner):
    with store.connection() as db:
        row = db.execute("SELECT fingerprint,data FROM measurements WHERE operation_id=?", (operation,)).fetchone()
    saved = json.loads(row[1]) if row else None
    if saved and (saved.get("schema") != "sandbox-measurement/v1" or saved.get("owner") != owner):
        raise SandboxComputerError(
            "measurement-record-incompatible",
            "The saved measurement has a different owner or unsupported schema.",
            "Keep its private record and use its corresponding owner/tool; no effects were replayed.",
        )
    return row, saved


def _files(directory):
    logical = allocated = count = 0
    if directory is not None:
        for path in directory.rglob("*"):
            info = path.lstat()
            if stat.S_ISREG(info.st_mode):
                count += 1
                logical += info.st_size
                allocated += info.st_blocks * 512
    return {"regular_files": count, "logical_bytes": logical, "allocated_bytes": allocated}


def _resources(store, value):
    result = {"storage": _files(store.directory(value.id)), "provider_process_absent": value.pid is None}
    if value.pid is not None and lifecycle._process_alive(value.pid, value.process_identity):
        try:
            sample = subprocess.run(
                ["ps", "-p", str(value.pid), "-o", "rss=", "-o", "time="],
                capture_output=True,
                text=True,
                timeout=3,
                check=True,
            ).stdout.split()
            if lifecycle._process_alive(value.pid, value.process_identity):
                result["provider_sample"] = {
                    "rss_bytes": int(sample[0]) * 1024,
                    "cumulative_cpu_time": sample[1],
                    "scope": "One owned-process snapshot; not peak usage or a CPU allocation guarantee",
                }
        except (OSError, ValueError, IndexError, subprocess.SubprocessError):
            result["provider_sample"] = {"status": "unavailable"}
    return result


def _checks(store, value, checks):
    report = readiness.readiness(value.id, value.owner, checks, store.root, generation=value.generation)
    stages = {name: stage["status"] for name, stage in report["stages"].items()}
    requested = [name for name in ("boot", "login", "application") if checks and getattr(checks, name)]
    if not report["matches_current_run"] or any(stages[name] != "passed" for name in requested):
        raise SandboxComputerError(
            "measurement-readiness-failed",
            "A requested readiness condition did not pass.",
            "Inspect the retained instance and readiness history. Failed probes and guest effects are never replayed by retrying this measurement.",
            details={"readiness_id": report["id"], "stages": stages},
        )
    return {"readiness_id": report["id"], "stages": stages, "desktop_ready": report["desktop_ready"]}


def _summary(rows):
    keys = (
        "creation_to_channel_seconds",
        "creation_to_desktop_checks_seconds",
        "suspend_seconds",
        "resume_to_channel_seconds",
        "stop_seconds",
        "capture_seconds",
        "cold_start_to_channel_seconds",
        "cleanup_seconds",
    )
    result = {}
    for key in keys:
        samples = [row[key] for row in rows if key in row]
        if samples:
            result[key] = {
                "samples": len(samples),
                "minimum": min(samples),
                "median": statistics.median(samples),
                "maximum": max(samples),
            }
    return result


def measure(
    baseline_id: str,
    operation_id: str,
    owner: str,
    runs: int = 3,
    checks: readiness.ReadinessChecks | None = None,
    continuity: bool = True,
    capture: bool = False,
    force_stop: bool = False,
    action: str = "plan",
    state_root: Path | None = None,
) -> dict:
    if (
        type(runs) is not int
        or not 1 <= runs <= 5
        or not isinstance(operation_id, str)
        or not operation_id
        or len(operation_id) > 1024
        or not isinstance(owner, str)
        or not owner
        or len(owner) > 256
        or any(type(flag) is not bool for flag in (continuity, capture, force_stop))
        or action not in ("plan", "run", "report")
        or (capture and force_stop)
    ):
        raise SandboxComputerError(
            "invalid-measurement",
            "Use1-5 trials, bounded operation/owner and plan/run/report; capture cannot use forced shutdown.",
            "Capture measurements require graceful guest shutdown. Keep destructive/policy exceptions explicit.",
        )
    store = Store(state_root)
    _tables(store)
    label = hashlib.sha256(operation_id.encode()).hexdigest()[:40]
    if action == "report":
        _previous, saved = _read(store, operation_id, owner)
        if saved is None:
            raise SandboxComputerError(
                "measurement-not-found",
                "No saved measurement has this identity.",
                "Plan and explicitly run the measurement first.",
            )
        return saved
    with store.lock("measure-" + label):
        previous, saved = _read(store, operation_id, owner)
        baseline = store.baseline(baseline_id, saved["baseline_revision"] if saved else None)
        spec = baseline.spec
        required: list[Operation] = ["clone", "start", "destroy"]
        if continuity:
            required.extend(["stop", "suspend", "resume"])
        elif capture:
            required.append("stop")
        if checks:
            required.append("exec")
        request = EnvironmentRequest(
            guest_os=spec.guest_os,
            guest_architecture=spec.architecture,
            guest_release=spec.release,
            fidelity=spec.fidelity,
            execution_mode="emulated" if spec.provider == "qemu" and spec.accelerator == "tcg" else "native",
            required_operations=required,
        )
        inputs = {
            "baseline_id": baseline.id,
            "baseline_revision": baseline.revision,
            "spec": spec.model_dump(mode="json"),
            "sha256": baseline.sha256,
            "owner": owner,
            "runs": runs,
            "checks": checks.model_dump(mode="json") if checks else None,
            "continuity": continuity,
            "capture": capture,
            "force_stop": force_stop,
        }
        fingerprint = hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()
        if previous:
            assert saved is not None
            if previous[0] != fingerprint:
                raise SandboxComputerError(
                    "operation-conflict",
                    "This measurement identity has different inputs.",
                    "Read the original report; new trials require a new explicit operation identity.",
                )
            if saved["state"] == "complete":
                return saved
            raise SandboxComputerError(
                "measurement-recovery-required",
                "An unfinished measurement may have guest or lifecycle effects.",
                "Read measure report, inspect its planned/current instance and use explicit lifecycle recovery. Do not replay this workflow; retain its partial timings.",
                details={
                    "operation_id": operation_id,
                    "pending_phase": saved.get("pending_phase"),
                    "instance_id": saved.get("active_instance_id"),
                },
            )
        selection = environments.select(request, store.root, f"{baseline.id}-r{baseline.revision}")
        plan = {
            "action": "plan",
            "baseline_id": baseline.id,
            "baseline_revision": baseline.revision,
            "trials": runs,
            "network": "none",
            "continuity": continuity,
            "capture": capture,
            "force_stop": force_stop,
            "effects": "Sequential approved private offline clones; explicit readiness checks, optional saved-state/cold-start/capture phases, then destroy successful owned clones. Failures retain the instance/job. Captured baselines remain protected/private.",
            "readiness_scope": "Desktop-check time is recorded only when display plus supplied boot/login/application checks all pass; independent visual qualification remains separate. Channel timing includes integrity checks, clone and boot; no implicit preparation.",
            "interactive_prompts": 0,
            "preparation_effort": "Outside this measurement; not a zero-human-effort claim",
        }
        if action == "plan":
            return plan
        data = {
            "schema": "sandbox-measurement/v1",
            "operation_id": operation_id,
            "owner": owner,
            "baseline_id": baseline.id,
            "baseline_revision": baseline.revision,
            "tool_version": version("sandbox-computer"),
            "host_os": platform.system(),
            "host_architecture": platform.machine(),
            "provider": spec.provider,
            "provider_version": selection.candidate.provider_version,
            "accelerator": spec.accelerator if spec.provider == "qemu" else "apple-virtualization",
            "guest_os": spec.guest_os,
            "guest_release_declared": spec.release,
            "guest_architecture": spec.architecture,
            "fidelity_declared": spec.fidelity,
            "guest_agent_declared": spec.guest_agent,
            "desktop_declared": spec.desktop,
            "checks": checks.model_dump(mode="json") if checks else None,
            "memory_mb_declared": spec.memory_mb,
            "vcpus_declared": spec.cpus,
            "created_at": now(),
            "state": "running",
            "pending_phase": None,
            "rows": [],
            "captured_baselines": [],
            "interactive_prompts": 0,
            "operator_intervention_required": False,
            "limits": plan["readiness_scope"]
            + " RSS/CPU are snapshots; baseline preparation excluded; small sample summaries are not general performance claims.",
        }

        def pending(phase):
            data["pending_phase"] = phase
            _save(store, operation_id, fingerprint, data)
            return time.monotonic()

        _save(store, operation_id, fingerprint, data)
        try:
            for index in range(runs):
                row = {"trial": index + 1}
                data["rows"].append(row)
                instance_operation = "measure-" + label + "-" + str(index + 1)
                data["active_instance_id"] = identity_for(instance_operation)
                began = pending("create")
                value = environments.launch(
                    request,
                    instance_operation,
                    owner,
                    store.root,
                    "retain-on-failure",
                    f"{baseline.id}-r{baseline.revision}",
                ).instance
                row["creation_to_channel_seconds"] = time.monotonic() - began
                row["instance_id"] = value.id
                pending("initial-readiness")
                row["initial_readiness"] = _checks(store, value, checks)
                if row["initial_readiness"]["desktop_ready"]:
                    row["creation_to_desktop_checks_seconds"] = time.monotonic() - began
                row["at_readiness"] = _resources(store, value)
                if continuity:
                    began = pending("suspend")
                    value = lifecycle.mutate(
                        value.id, "suspend", owner, generation=value.generation, state_root=store.root
                    )
                    row["suspend_seconds"] = time.monotonic() - began
                    row["suspended"] = _resources(store, value)
                    if value.state != "suspended" or value.pid is not None:
                        raise SandboxComputerError(
                            "measurement-resource-release-unverified",
                            "Suspension did not establish an absent provider process.",
                            "Inspect the retained instance; no cold-start substitute is used.",
                        )
                    began = pending("resume")
                    value = lifecycle.mutate(
                        value.id, "resume", owner, generation=value.generation, state_root=store.root
                    )
                    row["resume_to_channel_seconds"] = time.monotonic() - began
                    pending("resume-readiness")
                    row["resumed_readiness"] = _checks(store, value, checks)
                    began = pending("stop")
                    value = lifecycle.mutate(
                        value.id, "stop", owner, generation=value.generation, force=force_stop, state_root=store.root
                    )
                    row["stop_seconds"] = time.monotonic() - began
                    row["stopped"] = _resources(store, value)
                elif capture:
                    began = pending("stop")
                    value = lifecycle.mutate(
                        value.id, "stop", owner, generation=value.generation, state_root=store.root
                    )
                    row["stop_seconds"] = time.monotonic() - began
                if capture:
                    began = pending("capture")
                    captured = lifecycle.capture(
                        value.id,
                        "measured-" + label + "-" + str(index + 1),
                        owner,
                        store.root,
                        generation=value.generation,
                    )
                    if not captured.protected:
                        raise SandboxComputerError(
                            "measurement-capture-unprotected",
                            "The captured measurement revision was not protected.",
                            "Retain it for review; no cleanup or further trial is attempted.",
                        )
                    row["capture_seconds"] = time.monotonic() - began
                    data["captured_baselines"].append(
                        {
                            "id": captured.id,
                            "revision": captured.revision,
                            "protected_private": True,
                            "storage": _files(store.root / "baselines" / f"{captured.id}-r{captured.revision}"),
                        }
                    )
                    value = store.instance(value.id)
                if continuity:
                    began = pending("cold-start")
                    value = lifecycle.mutate(
                        value.id, "start", owner, generation=value.generation, state_root=store.root
                    )
                    row["cold_start_to_channel_seconds"] = time.monotonic() - began
                    pending("cold-readiness")
                    row["cold_readiness"] = _checks(store, value, checks)
                began = pending("cleanup")
                value = lifecycle.mutate(value.id, "destroy", owner, generation=value.generation, state_root=store.root)
                row["cleanup_seconds"] = time.monotonic() - began
                if value.state != "destroyed":
                    raise SandboxComputerError(
                        "measurement-cleanup-unverified",
                        "The owned trial was not verified destroyed.",
                        "Inspect the retained instance before another trial.",
                    )
                row["cleanup"] = "destroyed"
                data.pop("active_instance_id", None)
                pending("between-trials")
            data.update(state="complete", pending_phase=None, completed_at=now(), summary=_summary(data["rows"]))
            _save(store, operation_id, fingerprint, data)
            return data
        except Exception as error:
            data.update(
                state="needs-review",
                operator_intervention_required=True,
                error_code=error.code if isinstance(error, SandboxComputerError) else type(error).__name__,
            )
            _save(store, operation_id, fingerprint, data)
            raise SandboxComputerError(
                "measurement-incomplete",
                "Measurement stopped with retained work and partial timings.",
                "Read measure report and inspect/recover the exact instance. No failed phase, guest check or cleanup is automatically replayed.",
                details={
                    "operation_id": operation_id,
                    "pending_phase": data["pending_phase"],
                    "cause": data["error_code"],
                    "instance_id": data.get("active_instance_id"),
                },
            ) from error
