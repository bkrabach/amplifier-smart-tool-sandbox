"""Connect observed local prerequisites and explicit approvals to owned creation."""

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import uuid

from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.capabilities.sources.sources import SourceRecord, resolve_source
from sandbox_computer.capabilities.validate.validate import RELEASE_SELECTORS, validate_request
from sandbox_computer.engines import network, qemu_tools
from sandbox_computer.runtime.models import ManagedBaseline, ManagedInstance
from sandbox_computer.runtime.store import Store, now
from sandbox_computer.schemas import (
    Baseline,
    Candidate,
    DataModel,
    EnvironmentRequest,
    Inventory,
    Operation,
    Restriction,
    SandboxComputerError,
    ThreatProfile,
    ValidationReport,
)


class Selection(DataModel):
    requested: EnvironmentRequest
    resolved: EnvironmentRequest
    candidate: Candidate
    validation: ValidationReport
    source: SourceRecord | None = None
    selected_at: str
    authority: str = "selection only; no instance created"


class LaunchResult(DataModel):
    selection: Selection
    instance: ManagedInstance
    selection_reused: bool


def _spec_approval_hashes(spec) -> set[str]:
    excluded = {"guest_python"} if not spec.guest_python else set()
    variants = [excluded]
    if not spec.network_proxy:
        variants.append(excluded | {"network_proxy"})
    return {
        hashlib.sha256(spec.model_dump_json(exclude=fields, by_alias=True).encode()).hexdigest()
        for fields in [set(), *variants]
    }


def _request_data(request: EnvironmentRequest) -> dict:
    value = request.model_dump(mode="json", by_alias=True)
    if request.profile == "installer":
        value.pop("profile")
    if request.clone_identity == "retained-private":
        value.pop("clone_identity")
    if request.source_identity == "declared":
        value.pop("source_identity")
    return value


def _tables(store: Store) -> str:
    with store.connection() as db:
        db.execute("CREATE TABLE IF NOT EXISTS environment_metadata (key TEXT PRIMARY KEY, data TEXT NOT NULL)")
        db.execute(
            "CREATE TABLE IF NOT EXISTS baseline_approvals (id TEXT, revision INTEGER, data TEXT NOT NULL, PRIMARY KEY(id,revision))"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS launch_requests (operation_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, selection TEXT NOT NULL)"
        )
        db.execute("INSERT OR IGNORE INTO environment_metadata VALUES ('host-id', ?)", ("local-" + uuid.uuid4().hex,))
        return db.execute("SELECT data FROM environment_metadata WHERE key='host-id'").fetchone()[0]


def approve_baseline(
    identity: str,
    revision: int,
    license_eligible: bool,
    no_charge: bool,
    rationale: str,
    state_root: Path | None = None,
) -> dict:
    if (
        not rationale.strip()
        or len(rationale) > 4096
        or type(license_eligible) is not bool
        or type(no_charge) is not bool
    ):
        raise SandboxComputerError(
            "invalid-approval",
            "Approval requires explicit booleans and a bounded rationale.",
            "Record the intended-use licensing and cost determination; this tool cannot grant media rights.",
        )
    store = Store(state_root)
    _tables(store)
    baseline = store.baseline(identity, revision)
    key = hashlib.sha256(f"{identity}:{revision}".encode()).hexdigest()[:32]
    value = {
        "baseline_id": identity,
        "revision": revision,
        "license_eligible": license_eligible,
        "no_charge": no_charge,
        "rationale": rationale,
        "recorded_at": now(),
        "spec_sha256": hashlib.sha256(baseline.spec.model_dump_json(by_alias=True).encode()).hexdigest(),
    }
    with store.lock("approval-" + key), store.connection() as db:
        db.execute("INSERT OR REPLACE INTO baseline_approvals VALUES (?,?,?)", (identity, revision, json.dumps(value)))
    return value


def _approval(store: Store, baseline: ManagedBaseline) -> dict:
    with store.connection() as db:
        row = db.execute(
            "SELECT data FROM baseline_approvals WHERE id=? AND revision=?", (baseline.id, baseline.revision)
        ).fetchone()
    if row is None:
        return {}
    value = json.loads(row[0])
    if value.get("spec_sha256") not in _spec_approval_hashes(baseline.spec):
        return {}
    return value


def _available_memory_mb() -> int | None:
    try:
        if platform.system() == "Linux":
            text = Path("/proc/meminfo").read_text()
            found = re.search(r"^MemAvailable:\s+(\d+) kB$", text, re.M)
            return int(found[1]) // 1024 if found else None
        if platform.system() == "Darwin":
            result = subprocess.run(["/usr/bin/vm_stat"], capture_output=True, text=True, timeout=5, check=False)
            page = re.search(r"page size of (\d+) bytes", result.stdout)
            counts = [
                int(n) for n in re.findall(r"^Pages (?:free|inactive|speculative):\s+(\d+)\.", result.stdout, re.M)
            ]
            if result.returncode == 0 and page and counts:
                return sum(counts) * int(page[1]) // (1024 * 1024)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        pass
    return None


def _kvm_accessible() -> bool:
    if platform.system() != "Linux":
        return False
    try:
        import fcntl

        fd = os.open("/dev/kvm", os.O_RDWR | os.O_CLOEXEC)
        try:
            return fcntl.ioctl(fd, 0xAE00, 0) == 12
        finally:
            os.close(fd)
    except OSError:
        return False


def inventory(state_root: Path | None = None) -> Inventory:
    store = Store(state_root)
    host_id = _tables(store)
    host_os = {"Darwin": "macos", "Linux": "linux"}[platform.system()]
    architecture = {"aarch64": "arm64", "amd64": "x86_64"}.get(platform.machine().lower(), platform.machine().lower())
    if architecture not in ("arm64", "x86_64", "x86_32"):
        raise SandboxComputerError(
            "unsupported-architecture",
            "Local managed discovery has no adapter for this host architecture.",
            "Use a supported host or reported inventory for proposal-only selection.",
        )
    memory = _available_memory_mb()
    cpus = os.cpu_count()
    free = shutil.disk_usage(store.root).free // (1024 * 1024)
    candidates = []
    unavailable = []
    versions = {}
    qemu_sets: dict[str, qemu_tools.ToolSet | SandboxComputerError] = {}
    for baseline in store.baselines():
        spec = baseline.spec
        if baseline.retired or baseline.purged or baseline.quarantine:
            unavailable.append(
                {
                    "baseline": f"{baseline.id}-r{baseline.revision}",
                    "reason": "Revision is retired, purged or quarantined",
                }
            )
            continue
        if spec.engine == "tart" and (
            host_os != "macos" or architecture != "arm64" or spec.architecture != "arm64" or spec.guest_os != "macos"
        ):
            unavailable.append(
                {
                    "baseline": f"{baseline.id}-r{baseline.revision}",
                    "reason": "Tart requires an Apple Silicon macOS host/guest",
                }
            )
            continue
        if spec.engine == "qemu" and spec.accelerator != "tcg" and spec.architecture != architecture:
            unavailable.append(
                {
                    "baseline": f"{baseline.id}-r{baseline.revision}",
                    "reason": "Configured native accelerator does not match the guest architecture; no emulation fallback",
                }
            )
            continue
        missing = []
        binary = None
        operations: list[Operation] = ["clone", "start", "suspend", "resume", "destroy"]
        if spec.desktop:
            operations.append("desktop")
        if spec.engine == "qemu":
            if spec.architecture not in qemu_sets:
                try:
                    qemu_sets[spec.architecture] = qemu_tools.resolve(spec.architecture)
                except SandboxComputerError as error:
                    qemu_sets[spec.architecture] = error
            selected = qemu_sets[spec.architecture]
            if isinstance(selected, SandboxComputerError):
                missing.append(selected.message)
            else:
                binary = str(selected.system)
                versions[binary] = selected.version
            if spec.accelerator == "kvm" and (
                host_os != "linux" or spec.architecture != architecture or not _kvm_accessible()
            ):
                missing.append("native KVM is unavailable for this host/guest pair")
            if spec.accelerator == "hvf" and (host_os != "macos" or spec.architecture != architecture):
                missing.append("HVF is unavailable for this host/guest pair")
            if spec.tpm and (spec.architecture != "x86_64" or not spec.firmware_vars or not shutil.which("swtpm")):
                missing.append("private x86-64 UEFI/software TPM prerequisites are missing")
            operations.append("stop")
            if spec.guest_agent:
                operations.append("exec")
            for field in ["disk", "kernel", "initrd", "firmware", "firmware_vars", "cdrom", "answer_iso"]:
                path = getattr(spec, field)
                if path is not None and (path.is_symlink() or not path.is_file()):
                    missing.append(field + " artifact is missing or linked")
        else:
            if (
                host_os != "macos"
                or architecture != "arm64"
                or spec.architecture != "arm64"
                or spec.guest_os != "macos"
            ):
                missing.append("Tart requires an Apple Silicon macOS host/guest")
            binary = os.environ.get("SANDBOX_COMPUTER_TART") or shutil.which("tart")
            if not binary or not Path(binary).is_file() or not os.access(binary, os.X_OK):
                missing.append("Tart executable is unavailable")
            if not baseline.sha256:
                missing.append("Tart baseline has no protected artifact hashes")
        if memory is None or memory < spec.memory_mb + 256:
            missing.append("observed available memory cannot cover the configured guest plus 256 MiB headroom")
        if cpus is None or cpus < spec.cpus:
            missing.append("host CPU count cannot cover the configured guest")
        if free < 1024:
            missing.append("less than 1 GiB free state storage; guest disk growth needs additional capacity")
        if binary and binary not in versions:
            try:
                result = subprocess.run(
                    [binary, "--version"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                    env={k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "TMPDIR")},
                )
                versions[binary] = (
                    result.stdout.splitlines()[0][:1024] if result.returncode == 0 and result.stdout.strip() else None
                )
            except (OSError, subprocess.TimeoutExpired):
                versions[binary] = None
        if binary and versions.get(binary) is None:
            missing.append("engine version could not be observed")
        approval = _approval(store, baseline)
        restrictions: list[Restriction] = [
            "no-host-mounts",
            "no-host-credentials",
            "no-host-privileged-interfaces",
            "deny-host-lan",
            "deny-network",
        ]
        if (
            spec.engine == "qemu"
            and spec.guest_os == "linux"
            and spec.guest_agent
            and spec.network_proxy
            and network.supported()
        ):
            restrictions.append("internet-only")
        profiles: list[ThreatProfile] = ["installer"]
        if spec.engine == "qemu" and spec.guest_os == "linux" and spec.guest_agent and spec.fidelity == "prepared":
            profiles.append("automation")
        candidates.append(
            Candidate(
                id=f"{baseline.id}-r{baseline.revision}",
                host_id=host_id,
                host_os=host_os,
                host_architecture=architecture,
                engine=spec.engine,
                guest_os=spec.guest_os,
                guest_architecture=spec.architecture,
                guest_release=spec.release,
                execution_mode="emulated" if spec.accelerator == "tcg" and spec.engine == "qemu" else "native",
                baseline=Baseline(id=baseline.id, revision=baseline.revision, fidelity=spec.fidelity),
                isolation="vm",
                desktop=spec.desktop,
                no_charge=approval.get("no_charge") is True,
                license_eligible=approval.get("license_eligible") is True,
                operations=operations,
                restrictions=restrictions,
                profiles=profiles,
                source_identity_observed=baseline.provenance.get("source_identity") == "matched-instance",
                missing_prerequisites=missing,
                distribution=spec.distribution,
                memory_mb=spec.memory_mb,
                cpus=spec.cpus,
                disk_size_gb=spec.disk_size_gb,
                engine_version=versions.get(binary),
                hourly_cost=0.0 if approval.get("no_charge") is True else None,
                evidence=[
                    "Host prerequisites and capacity observed now; capacity is not reserved.",
                    "OS/release/fidelity/resources are imported declarations, not guest attestation.",
                    "Offline restrictions are adapter behavior, not an independent hostile-guest certification.",
                    "Licensing/cost are explicit operator declarations.",
                    "Protected hashes are checked on acquisition; inventory does not rehash every image.",
                ],
            )
        )
    return Inventory(
        kind="local",
        candidates=candidates,
        observed_at=now(),
        host_id=host_id,
        available_memory_mb=memory,
        free_storage_mb=free,
        logical_cpus=cpus,
        unavailable_baselines=unavailable,
    )


def select(request: EnvironmentRequest, state_root: Path | None = None, candidate_id: str | None = None) -> Selection:
    resolved = request
    source = None
    if request.guest_release and request.guest_release.lower() in RELEASE_SELECTORS:
        os_name = request.distribution if request.guest_os == "linux" else request.guest_os
        if not os_name or not request.guest_architecture:
            raise SandboxComputerError(
                "release-context-required",
                "Release resolution needs an explicit architecture and Linux distribution.",
                "Supply guest_architecture and distribution (ubuntu for the current Linux catalog adapter).",
            )
        selector = "latest-stable" if request.guest_release in ("latest", "stable") else request.guest_release
        source = resolve_source(os_name, request.guest_architecture, selector, state_root)
        resolved = request.model_copy(update={"guest_release": source.release})
    observed = inventory(state_root)
    report = validate_request(resolved, observed)
    chosen = [c for c in report.eligible if candidate_id is None or c.id == candidate_id]
    if not chosen:
        raise SandboxComputerError(
            "candidate-ineligible",
            "The selected candidate is absent or no longer eligible.",
            "Refresh local selection; supplied candidate ids cannot bypass hard requirements.",
        )
    preference = request.preferred_engines
    chosen.sort(
        key=lambda c: (
            preference.index(c.engine) if c.engine in preference else len(preference),
            c.baseline.id,
            -c.baseline.revision,
        )
    )
    return Selection(
        requested=request, resolved=resolved, candidate=chosen[0], validation=report, source=source, selected_at=now()
    )


def launch(
    request: EnvironmentRequest,
    operation_id: str,
    owner: str,
    state_root: Path | None = None,
    retention: str = "destroy",
    candidate_id: str | None = None,
) -> LaunchResult:
    if (
        not owner.strip()
        or not operation_id.strip()
        or len(operation_id) > 1024
        or retention not in ("destroy", "retain-on-failure", "persistent", "park")
    ):
        raise SandboxComputerError(
            "invalid-launch",
            "An owner, stable bounded operation id and retention policy are required.",
            "Persist one operation id per requested environment; change inputs only with a new id.",
        )
    store = Store(state_root)
    _tables(store)
    fingerprint = hashlib.sha256(
        json.dumps([_request_data(request), owner, retention, candidate_id], sort_keys=True).encode()
    ).hexdigest()
    lock = "launch-" + hashlib.sha256(operation_id.encode()).hexdigest()[:32]
    with store.lock(lock):
        with store.connection() as db:
            row = db.execute(
                "SELECT fingerprint,selection FROM launch_requests WHERE operation_id=?", (operation_id,)
            ).fetchone()
        if row is not None:
            if row[0] != fingerprint:
                raise SandboxComputerError(
                    "operation-conflict",
                    "Launch operation id has different inputs.",
                    "Inspect the original operation; do not replay it with changed requirements.",
                )
            selection = Selection.model_validate_json(row[1])
            try:
                pinned = selection.candidate.baseline
                expected = lifecycle.acquire_fingerprint(
                    pinned.id,
                    pinned.revision,
                    owner,
                    retention,
                    selection.resolved.network,
                    True,
                    selection.resolved.profile,
                )
                existing = store.operation(operation_id, expected)
                if existing is None:
                    raise SandboxComputerError(
                        "instance-not-found",
                        "Reserved selection has not yet created an instance.",
                        "Continue the same operation identity.",
                    )
            except SandboxComputerError as error:
                if error.code != "instance-not-found":
                    raise
            else:
                if (
                    existing.owner != owner
                    or existing.baseline_id != selection.candidate.baseline.id
                    or existing.baseline_revision != selection.candidate.baseline.revision
                ):
                    raise SandboxComputerError(
                        "ownership-conflict",
                        "The selected operation belongs to different work.",
                        "Inspect its recorded owner and baseline before continuing.",
                    )
                if existing.pending_action is not None or existing.state in ("creating", "starting"):
                    raise SandboxComputerError(
                        "operation-recovery-required",
                        "Launch was interrupted before readiness was committed.",
                        "Inspect and recover the reserved instance; no second environment is created.",
                        details={"instance_id": existing.id},
                    )
                return LaunchResult(
                    selection=selection, instance=lifecycle.inspect(existing.id, store.root), selection_reused=True
                )
        # Serialize new managed launches in this registry while capacity is
        # reobserved and the engine starts. Other applications remain outside it.
        with store.lock("launch-capacity"):
            if row is None:
                selection = select(request, store.root, candidate_id)
                pinned = selection.candidate.baseline
                with store.lock("baseline-" + pinned.id):
                    current = store.baseline(pinned.id, pinned.revision)
                    if current.retired or current.purged or current.quarantine:
                        raise SandboxComputerError(
                            "selection-changed",
                            "The selected baseline became unavailable before reservation.",
                            "Observe current inventory before a new explicit selection; no fallback was launched.",
                        )
                    with store.connection() as db:
                        db.execute(
                            "INSERT INTO launch_requests VALUES (?,?,?)",
                            (operation_id, fingerprint, selection.model_dump_json(by_alias=True)),
                        )
            fresh = inventory(store.root)
            if not any(c.id == selection.candidate.id for c in validate_request(selection.resolved, fresh).eligible):
                raise SandboxComputerError(
                    "selection-changed",
                    "Pinned selection is no longer eligible.",
                    "Restore prerequisites/approval or use a new operation id; no fallback candidate is launched.",
                )
            baseline = selection.candidate.baseline
            value = lifecycle.acquire(
                baseline.id,
                operation_id,
                owner,
                baseline.revision,
                retention,
                selection.resolved.network,
                store.root,
                profile=selection.resolved.profile,
            )
            return LaunchResult(selection=selection, instance=value, selection_reused=row is not None)
