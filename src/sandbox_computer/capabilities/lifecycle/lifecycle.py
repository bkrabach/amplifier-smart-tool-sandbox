"""Owned baseline and instance workflows, independent of CLI or agent sessions."""

from contextlib import suppress
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import time
import uuid

from sandbox_computer.capabilities.policy.policy import require_profile
from sandbox_computer.engines import network as network_policy
from sandbox_computer.engines import qemu_tools, saved_state
from sandbox_computer.engines.qemu import QemuEngine, _run
from sandbox_computer.engines.tart import TartEngine
from sandbox_computer.runtime import process
from sandbox_computer.runtime.models import BootSpec, EngineFacts, ExecutionResult, ManagedBaseline, ManagedInstance
from sandbox_computer.runtime.store import Store, checked_id, digest, identity_for, now
from sandbox_computer.schemas import SandboxComputerError


def engine_facts(state_root: Path | None = None) -> list[EngineFacts]:
    from sandbox_computer.capabilities.windows_sandbox.windows_sandbox import WindowsSandboxEngine

    native = WindowsSandboxEngine().facts()
    if platform.system() == "Windows":
        return [native]
    store = Store(state_root)
    return [QemuEngine(store.root).facts(), TartEngine(store.root).facts(), native]


def import_baseline(
    identity: str,
    spec: BootSpec,
    state_root: Path | None = None,
    *,
    source_instance_id: str | None = None,
    capture_id: str | None = None,
    source_provenance: dict[str, str] | None = None,
    engine_tools: qemu_tools.ToolSet | None = None,
) -> ManagedBaseline:
    store = Store(state_root)
    checked_id(identity)
    with store.lock("baseline-" + identity):
        revisions = [b.revision for b in store.baselines() if b.id == identity]
        revision = max(revisions, default=0) + 1
        path = store.root / "baselines" / f"{identity}-r{revision}"
        if path.exists():
            raise SandboxComputerError(
                "uncertain-baseline-import",
                "A previous import left a directory without a registry record.",
                "Inspect and reconcile that owned import before retrying; no directory is overwritten.",
            )
        path.mkdir(mode=0o700)
        copied: dict[str, object] = {}
        try:
            if spec.engine == "qemu":
                if spec.disk is not None:
                    _regular(spec.disk)
                    image_tool = str((engine_tools or qemu_tools.resolve(spec.architecture)).image)
                    try:
                        details = json.loads(
                            _run(
                                [image_tool, "info", "-f", spec.disk_format, "--output=json", str(spec.disk.absolute())]
                            ).stdout
                        )
                        if not isinstance(details, dict):
                            raise ValueError("Expected image information object")
                    except ValueError as error:
                        raise SandboxComputerError(
                            "invalid-image-information",
                            "Image information is malformed.",
                            "Inspect the retained import and engine version before retrying.",
                        ) from error
                    if details.get("backing-filename") or "data-file" in json.dumps(details.get("format-specific", {})):
                        raise SandboxComputerError(
                            "unsafe-image-dependency",
                            "Imported images must not reference external backing or data files.",
                            "Flatten the source in a trusted environment and import a standalone image.",
                        )
                    _run(
                        [
                            image_tool,
                            "convert",
                            "-f",
                            spec.disk_format,
                            "-O",
                            "qcow2",
                            str(spec.disk.absolute()),
                            str(path / "disk.qcow2"),
                        ],
                        timeout=1800,
                    )
                    copied["disk"] = path / "disk.qcow2"
                    copied["disk_format"] = "qcow2"
                elif not spec.kernel and not spec.cdrom:
                    raise SandboxComputerError(
                        "missing-boot-media",
                        "The baseline has no disk, kernel or installation media.",
                        "Supply explicit boot media in BootSpec.",
                    )
                for name in ("kernel", "initrd", "firmware", "firmware_vars", "cdrom", "answer_iso"):
                    source = getattr(spec, name)
                    if source is not None:
                        _regular(source)
                        destination = path / name
                        shutil.copyfile(source, destination)
                        copied[name] = destination
                if spec.tpm_state is not None:
                    if spec.tpm_state.is_symlink() or not spec.tpm_state.is_dir():
                        raise SandboxComputerError(
                            "unsafe-input",
                            "TPM state must be an owned real directory.",
                            "Capture a stopped managed software TPM.",
                        )
                    for artifact in spec.tpm_state.rglob("*"):
                        if artifact.is_symlink() or not (artifact.is_dir() or artifact.is_file()):
                            raise SandboxComputerError(
                                "unsafe-input",
                                "TPM state contains a link or special file.",
                                "Use stopped software TPM state only.",
                            )
                    shutil.copytree(spec.tpm_state, path / "tpm")
                    copied["tpm_state"] = path / "tpm"
            else:
                if not spec.engine_image:
                    raise SandboxComputerError(
                        "missing-provider-image",
                        "Tart import needs an explicit image identity.",
                        "Create a private source image or supply an authorized OCI image reference.",
                    )
                for name in ("cdrom", "answer_iso"):
                    source = getattr(spec, name)
                    if source is not None:
                        _regular(source)
                        destination = path / name
                        if any(char in str(destination) for char in (":", "\r")):
                            raise SandboxComputerError(
                                "unsafe-input-media-path",
                                "Tart media paths cannot contain colons or control characters.",
                                "Use a private registry path compatible with Tart's disk option syntax.",
                            )
                        shutil.copyfile(source, destination)
                        copied[name] = destination
                image = f"base-{identity}-r{revision}"
                TartEngine(store.root).clone_image(spec.engine_image, image)
                copied["engine_image"] = image
            updated = spec.model_copy(update=copied)
            hashes = {}
            if updated.engine == "tart":
                assert updated.engine_image is not None
                for name, file in TartEngine(store.root).artifacts(updated.engine_image).items():
                    hashes["tart/" + name] = digest(file)
                    # Tart copies file modes before rewriting the destination's
                    # identity. Read-only source modes therefore break cloning.
                    # The private store and verified hashes protect this source.
                    file.chmod(0o600)
            for file in path.rglob("*"):
                if file.is_file():
                    hashes[str(file.relative_to(path))] = digest(file)
                    file.chmod(0o400)
            baseline = ManagedBaseline(
                id=identity,
                revision=revision,
                spec=updated,
                sha256=hashes,
                created_at=now(),
                source_instance_id=source_instance_id,
                capture_id=capture_id,
                provenance={
                    "kind": "captured-instance" if source_instance_id else "operator-import",
                    "declared_source_url": spec.source_url,
                    **(source_provenance or {}),
                },
            )
            store.save_baseline(baseline)
            return baseline
        except Exception:
            # Retain uncertain engine effects and input provenance for inspection rather than retrying effects.
            (path / "failed-import.json").write_text(spec.model_dump_json(indent=2))
            raise


def create_macos(identity: str, ipsw: str = "latest", state_root: Path | None = None) -> dict[str, str]:
    store = Store(state_root)
    checked_id(identity)
    with store.lock("macos-" + identity):
        if shutil.disk_usage(store.root).free < 40 * 1024**3:
            raise SandboxComputerError(
                "insufficient-storage",
                "At least 40 GiB of free space is required for a fresh macOS restore.",
                "Use a larger private state volume; no existing images or other files are removed.",
            )
        TartEngine(store.root).create_macos("source-" + identity, ipsw)
        return {
            "engine_image": "source-" + identity,
            "fidelity": "first-boot",
            "source": ipsw,
            "verification": "restored-image-only; onboard and verify before a minimally-onboarded capture",
        }


def _verify_baseline(store: Store, baseline: ManagedBaseline) -> None:
    if baseline.purged:
        raise SandboxComputerError(
            "baseline-unavailable",
            "This baseline revision has been purged.",
            "Its provenance remains available; import a new explicit revision instead of recreating an old operation.",
        )
    root = store.root / "baselines" / f"{baseline.id}-r{baseline.revision}"
    if root.is_symlink():
        raise SandboxComputerError(
            "baseline-changed",
            "Protected baseline directory is a symlink.",
            "Restore the recorded immutable baseline revision.",
        )
    tart_artifacts = {}
    if baseline.spec.engine == "tart":
        if not baseline.sha256 or baseline.spec.engine_image is None:
            raise SandboxComputerError(
                "unsealed-baseline",
                "This older Tart baseline has no protected artifact hashes.",
                "Import a new revision before booting or cloning it.",
            )
        tart_artifacts = TartEngine(store.root).artifacts(baseline.spec.engine_image)
    for name, expected in baseline.sha256.items():
        file = tart_artifacts[name.removeprefix("tart/")] if name.startswith("tart/") else root / name
        if file.is_symlink() or not file.is_file() or digest(file) != expected:
            raise SandboxComputerError(
                "baseline-changed",
                f"Protected baseline artifact {name} changed.",
                "Restore it from its recorded source or import a new revision; no instance was booted.",
            )


def acquire_fingerprint(baseline_id, revision, owner, retention, network, start, profile="installer") -> str:
    fields = [baseline_id, revision, owner, retention, network, start]
    if profile != "installer":
        fields.append(profile)
    return hashlib.sha256(json.dumps(fields).encode()).hexdigest()


def acquire(
    baseline_id: str,
    operation_id: str,
    owner: str,
    revision: int | None = None,
    retention: str = "destroy",
    network: str = "none",
    state_root: Path | None = None,
    start: bool = True,
    profile: str = "installer",
) -> ManagedInstance:
    value, created = _clone_instance(
        baseline_id, operation_id, owner, revision, retention, network, state_root, start, profile
    )
    if created and start:
        try:
            value = mutate(value.id, "start", owner, state_root=state_root)
        except SandboxComputerError as error:
            if retention == "destroy":
                _cleanup_failed_ephemeral_start(value.id, owner, error, state_root)
            raise
    if created:
        _trigger_auto_prune(state_root, owner=owner, exclude_instances={value.id})
    return value


ACTIVE_ENGINE_STATES = frozenset({"running", "paused", "postmigrate", "inmigrate", "prelaunch"})
CONFIRMED_INACTIVE_ENGINE_STATES = frozenset({"stopped", "absent", "not-found"})


def _engine_confirmed_inactive(
    engine: QemuEngine | TartEngine,
    identity: str,
    *,
    directory: Path,
    value: ManagedInstance,
) -> tuple[bool, str | None]:
    """Return (True, None) only when engine state positively confirms the VM is stopped or absent."""
    try:
        actual = engine.status(identity)
    except Exception:
        return False, "engine-state-unconfirmed"
    state = actual.lower() if isinstance(actual, str) else ""
    if state in ACTIVE_ENGINE_STATES:
        return False, "vm-running"
    if state == "suspended" or value.state == "suspended":
        return False, "vm-suspended"
    if directory.exists() and (directory / "session.bin").exists():
        return False, "vm-suspended"
    if state in CONFIRMED_INACTIVE_ENGINE_STATES:
        return True, None
    return False, "engine-state-unconfirmed"


def _cleanup_failed_ephemeral_clone(store: Store, value: ManagedInstance, baseline: ManagedBaseline) -> bool:
    """Clean up a confirmed-inactive destroy-mode clone that failed with a domain error."""
    try:
        directory = store.directory(value.id, verify=False)
        if directory.is_symlink():
            return False
        storage_exists = directory.exists()
        if storage_exists:
            store.directory(value.id)
        tart_vm_dir: Path | None = None
        tart_engine: TartEngine | None = None
        tart_state = ""
        if baseline.spec.engine == "tart":
            tart_vm_dir = store.root / "tart" / "vms" / value.id
            if tart_vm_dir.is_symlink():
                return False
            if tart_vm_dir.exists():
                tart_engine = TartEngine(store.root)
                state = tart_engine.status(value.id)
                tart_state = state.lower() if isinstance(state, str) else ""
                if tart_state not in CONFIRMED_INACTIVE_ENGINE_STATES:
                    return False
        else:
            qemu_engine = QemuEngine(store.root)
            if isinstance(qemu_engine, QemuEngine) and qemu_engine.socket(value.id, "qmp").exists():
                return False
        pending_context: dict[str, str] = {"prior_state": value.state, "started_at": now()}
        if storage_exists:
            info = directory.stat()
            pending_context["storage_device"] = str(info.st_dev)
            pending_context["storage_inode"] = str(info.st_ino)
        store.save_instance(value.model_copy(update={"pending_action": "destroy", "pending_context": pending_context}))
        if tart_vm_dir is not None and tart_vm_dir.exists():
            if tart_state == "stopped":
                assert tart_engine is not None
                tart_engine.destroy(value.id)
                if tart_vm_dir.exists():
                    return False
            else:
                from sandbox_computer.capabilities.maintenance.prune import _remove_tree_no_symlinks

                _remove_tree_no_symlinks(tart_vm_dir)
        if storage_exists:
            _remove_storage(directory)
        return True
    except Exception:
        return False


def _cleanup_failed_ephemeral_start(
    identity: str, owner: str, error: SandboxComputerError, state_root: Path | None
) -> None:
    """Automatically destroy a confirmed-inactive destroy-mode instance after a failed start."""
    if error.code == "uncertain-provider-effect":
        return
    with suppress(Exception):
        store = Store(state_root)
        with store.lock(identity):
            current = store.instance(identity)
            if current.retention != "destroy" or current.state == "destroyed" or current.owner != owner:
                return
            directory = store.directory(identity, verify=False)
            if directory.is_symlink():
                return
            baseline = store.baseline(current.baseline_id, current.baseline_revision)
            engine = _engine(store, baseline.spec)
            confirmed_inactive, _ = _engine_confirmed_inactive(engine, identity, directory=directory, value=current)
            if not confirmed_inactive:
                return
            if directory.exists():
                for receipt_name in ("provider-process.json", "provider-process.json.new"):
                    if process.verified(directory, receipt_name, identity) is not None:
                        return
            if current.pid is not None and _process_alive(current.pid, current.process_identity):
                return
            destroyed = _destroy(store, current, baseline)
            store.save_instance(
                destroyed.model_copy(
                    update={
                        "generation": current.generation + 1,
                        "pending_action": None,
                        "pending_context": {},
                        "error": str(error),
                        "updated_at": now(),
                    }
                )
            )


def _trigger_auto_prune(
    state_root: Path | None,
    *,
    owner: str | None = None,
    exclude_instances: set[str] | None = None,
) -> None:
    """Run bounded, cooldown-gated, non-blocking automatic storage pruning."""
    with suppress(Exception):
        from sandbox_computer.capabilities.maintenance import prune as prune_capability

        prune_capability.maybe_auto_prune(Store(state_root), owner=owner, exclude_instances=exclude_instances)


def _clone_instance(
    baseline_id: str,
    operation_id: str,
    owner: str,
    revision: int | None,
    retention: str,
    network: str,
    state_root: Path | None,
    start: bool,
    profile: str,
) -> tuple[ManagedInstance, bool]:
    if network not in ("none", "internet-only"):
        raise SandboxComputerError(
            "unsupported-policy",
            "Unknown network policy.",
            "Request none or the explicitly supported restricted Internet policy; no NAT fallback is allowed.",
        )
    if not operation_id or not owner or retention not in ("destroy", "retain-on-failure", "persistent", "park"):
        raise SandboxComputerError(
            "invalid-acquire",
            "A stable operation id, owner and valid retention policy are required.",
            "Use a caller-persisted operation id and an explicit owner.",
        )
    store = Store(state_root)
    fingerprint = acquire_fingerprint(baseline_id, revision, owner, retention, network, start, profile)
    identity = identity_for(operation_id)
    with store.lock(identity), store.lock("baseline-" + baseline_id):
        existing = store.operation(operation_id, fingerprint)
        if existing is not None:
            if existing.owner != owner:
                raise SandboxComputerError(
                    "ownership-conflict",
                    "This operation was handed to another owner.",
                    "Inspect its accepted ownership; the operation is never recreated or adopted by retry.",
                )
            if existing.pending_action is not None or existing.state in ("creating", "starting", "failed", "unknown"):
                raise SandboxComputerError(
                    "operation-recovery-required",
                    "A recorded acquire or lifecycle operation has an unresolved outcome.",
                    "Inspect this operation's recorded instance; its identity is reserved and no second VM will be created.",
                    details={"instance_id": existing.id},
                )
            return _inspect(store, existing), False
        baseline = store.baseline(baseline_id, revision)
        if baseline.retired or baseline.purged or baseline.quarantine:
            raise SandboxComputerError(
                "baseline-unavailable",
                "This revision is retired, purged or quarantined.",
                "Inspect its recorded status and choose an explicitly eligible revision; no fallback or new clone is made.",
            )
        chosen_profile = require_profile(profile, baseline.spec, network)
        if network == "internet-only" and (
            baseline.spec.engine != "qemu"
            or baseline.spec.guest_os != "linux"
            or not baseline.spec.guest_agent
            or not baseline.spec.network_proxy
            or not network_policy.supported()
        ):
            raise SandboxComputerError(
                "unsupported-policy",
                "Restricted Internet requires a disclosed prepared Linux Python3/QGA proxy baseline on Linux QEMU.",
                "Use that supported path or explicitly request offline networking; no engine or policy fallback occurs.",
            )
        _verify_baseline(store, baseline)
        value = ManagedInstance(
            id=identity,
            operation_id=operation_id,
            baseline_id=baseline.id,
            baseline_revision=baseline.revision,
            owner=owner,
            state="creating",
            retention=retention,
            network=network,
            profile=chosen_profile,
            created_at=now(),
            updated_at=now(),
        )
        store.save_instance(value, fingerprint)
        try:
            directory = store.create_directory(identity)
            if baseline.spec.engine == "qemu":
                QemuEngine(store.root).clone(
                    baseline.spec.disk,
                    directory / "disk.qcow2",
                    baseline.spec.disk_size_gb,
                    architecture=baseline.spec.architecture,
                )
                if baseline.spec.firmware_vars:
                    shutil.copyfile(baseline.spec.firmware_vars, directory / "firmware-vars")
                if baseline.spec.tpm_state:
                    shutil.copytree(baseline.spec.tpm_state, directory / "tpm")
                    for artifact in (directory / "tpm").rglob("*"):
                        if artifact.is_file():
                            artifact.chmod(0o600)
            else:
                source_image = baseline.spec.engine_image
                if source_image is None:
                    raise SandboxComputerError(
                        "invalid-baseline",
                        "The Tart baseline has no image identity.",
                        "Import a valid baseline revision.",
                    )
                TartEngine(store.root).clone_image(source_image, identity)
                for artifact in TartEngine(store.root).artifacts(identity).values():
                    artifact.chmod(0o600)
            value = value.model_copy(update={"state": "stopped", "updated_at": now()})
            store.save_instance(value)
            return value, True
        except Exception as error:
            if (
                isinstance(error, SandboxComputerError)
                and error.code != "uncertain-provider-effect"
                and retention == "destroy"
                and _cleanup_failed_ephemeral_clone(store, value, baseline)
            ):
                store.save_instance(
                    store.instance(identity).model_copy(
                        update={
                            "state": "destroyed",
                            "pending_action": None,
                            "pending_context": {},
                            "error": str(error),
                            "updated_at": now(),
                        }
                    )
                )
                raise
            store.save_instance(
                store.instance(identity).model_copy(
                    update={"state": "failed", "error": str(error), "updated_at": now()}
                )
            )
            raise


def list_instances(state_root: Path | None = None) -> list[ManagedInstance]:
    store = Store(state_root)
    return [_inspect(store, item, engine_reference=True) for item in store.instances()]


def inspect(identity: str, state_root: Path | None = None) -> ManagedInstance:
    store = Store(state_root)
    return _inspect(store, store.instance(identity), engine_reference=True)


def _inspect(store: Store, value: ManagedInstance, *, engine_reference: bool = False) -> ManagedInstance:
    if value.state == "destroyed":
        return value.model_copy(
            update={"connection": {k: v for k, v in value.connection.items() if k != "engine_prefix"}}
        )
    if value.state == "creating" and not store.directory(value.id, verify=False).exists():
        return value.model_copy(
            update={
                "state": "unknown",
                "error": "Acquire interrupted before owned directory creation; operation identity retained",
            }
        )
    store.directory(value.id)
    baseline = store.baseline(value.baseline_id, value.baseline_revision)
    if engine_reference and baseline.spec.engine == "qemu":
        # Public dependency projection, not a prerequisite for owned stop/discard.
        # Retain missing/changed files without inventorying them on ordinary reads.
        tools = qemu_tools.recorded(store.directory(value.id), value.id, baseline.spec.architecture, verify_files=False)
        connection = {k: v for k, v in value.connection.items() if k != "engine_prefix"}
        if tools is not None and tools.prefix is not None:
            connection["engine_prefix"] = str(tools.prefix)
        value = value.model_copy(update={"connection": connection})
    engine = _engine(store, baseline.spec)
    actual = engine.status(value.id)
    directory = store.directory(value.id)
    if (directory / "session.partial").exists():
        return value.model_copy(
            update={"state": "unknown", "error": "Saved-state transfer needs explicit recovery; partial state retained"}
        )
    if actual == "unreachable" and value.pid is not None and _process_alive(value.pid, value.process_identity):
        return value.model_copy(
            update={"state": "unknown", "error": "Recorded engine is alive without a reliable control channel"}
        )
    if actual == "unreachable" and (directory / "session.bin").exists():
        return value.model_copy(update={"state": "suspended"})
    if actual in ("running", "paused", "postmigrate", "inmigrate", "prelaunch"):
        state = "running" if actual == "running" else "unknown"
    elif actual == "suspended":
        state = "suspended"
    elif actual == "stopped":
        state = "stopped"
    elif value.state in ("stopped", "suspended", "failed"):
        state = value.state
    elif value.pid is not None and not _process_alive(value.pid, value.process_identity):
        state = "stopped" if value.state != "creating" else "unknown"
    else:
        state = "unknown"
    # Inspect reports an observation without changing guest state, ownership or generation.
    return value.model_copy(update={"state": state})


def mutate(
    identity: str,
    action: str,
    owner: str,
    generation: int | None = None,
    force: bool = False,
    failed: bool = False,
    state_root: Path | None = None,
) -> ManagedInstance:
    store = Store(state_root)
    with store.lock(identity):
        value = _owned(store, identity, owner, generation)
        if value.state == "destroyed":
            if action == "destroy":
                return value
            raise SandboxComputerError(
                "invalid-state", "Instance was destroyed.", "Acquire a fresh instance with a new operation id."
            )
        if value.pending_action is not None:
            raise SandboxComputerError(
                "operation-recovery-required",
                f"Interrupted {value.pending_action} needs reconciliation.",
                "Use recover with current ownership and generation; the operation is not replayed.",
                details={"instance_id": identity, "generation": value.generation},
            )
        directory = store.directory(identity)

        baseline = store.baseline(value.baseline_id, value.baseline_revision)
        engine = _engine(store, baseline.spec)
        actual = _inspect(store, value)
        try:
            if action in ("start", "resume"):
                expected = "suspended" if action == "resume" else "stopped"
                if actual.state != expected:
                    raise SandboxComputerError(
                        "invalid-state",
                        f"{action} requires {expected}, observed {actual.state}.",
                        "Inspect the instance and choose the matching operation; suspend and stop are distinct.",
                    )
                _verify_baseline(store, baseline)
                value = _begin(store, value, action, actual.state)
                store.save_instance(value.model_copy(update={"state": "starting", "updated_at": now()}))
                options: dict[str, object] = {"policy": value.network} if value.network != "none" else {}
                use_preview = False
                if baseline.spec.engine == "qemu":
                    use_reach = _uses_reach_channel(baseline.spec, directory, action)
                    if use_reach:
                        options["reach_channel"] = True
                    elif baseline.spec.reach_channel:
                        options["reach_channel"] = False
                    use_preview = _uses_preview_channel(baseline.spec, directory, action)
                    if use_preview:
                        options["preview_channel"] = True
                    elif baseline.spec.preview_channel:
                        options["preview_channel"] = False
                pid = engine.start(identity, directory, baseline.spec, resume=action == "resume", **options)
                value = value.model_copy(
                    update={"pid": pid, "process_identity": _process_identity(pid), "state": "running", "error": None}
                )
                store.save_instance(value)
                if baseline.spec.guest_agent and baseline.spec.engine == "qemu":
                    QemuEngine(store.root).wait_agent(identity)
                    value = value.model_copy(update={"connection": {"readiness": "guest-agent-ready"}})
                if baseline.spec.desktop:
                    connection = (
                        engine.desktop(identity, directory)
                        if baseline.spec.engine == "tart"
                        else engine.desktop(identity)
                    )
                    value = value.model_copy(update={"connection": connection})
                if value.network == "internet-only":
                    proxy_conn = _prepare_guest_proxy(
                        engine,
                        identity,
                        preview_channel=baseline.spec.engine == "qemu" and use_preview,
                    )
                    value = value.model_copy(
                        update={
                            "connection": {
                                **value.connection,
                                **proxy_conn,
                            }
                        }
                    )
                if action == "resume" and baseline.spec.engine == "qemu":
                    (directory / "session.bin").unlink(missing_ok=True)
                    (directory / "session.json").unlink(missing_ok=True)
            elif action == "suspend":
                if actual.state != "running":
                    raise SandboxComputerError(
                        "invalid-state",
                        f"Suspend requires running, observed {actual.state}.",
                        "Inspect the instance; stop is not a substitute for suspend.",
                    )
                value = _begin(store, value, action, actual.state)
                value = _suspend_instance(store, engine, directory, baseline, value)
            elif action == "stop":
                if actual.state != "running":
                    raise SandboxComputerError(
                        "invalid-state",
                        f"Stop requires running, observed {actual.state}.",
                        "Inspect the instance; saved running state is never discarded implicitly.",
                    )
                if baseline.spec.engine == "tart" and not force:
                    raise SandboxComputerError(
                        "unsupported-operation",
                        "Uninstrumented Tart guests require shutdown inside the guest.",
                        "Use the desktop or an explicit force stop.",
                    )
                value = _begin(store, value, action, actual.state)
                engine.stop(identity, force=force)
                _wait_released(value)
                network_policy.stop(directory, identity)
                value = value.model_copy(update={"state": "stopped", "pid": None, "process_identity": None})
            elif action == "release":
                if value.retention == "destroy" or (value.retention == "retain-on-failure" and not failed):
                    value = _destroy(store, value, baseline)
                elif value.retention == "park" and actual.state == "running":
                    value = _begin(store, value, "suspend", actual.state)
                    value = _suspend_instance(store, engine, directory, baseline, value)
                else:
                    value = actual
            elif action == "destroy":
                value = _destroy(store, value, baseline)
            else:
                raise SandboxComputerError(
                    "unsupported-operation",
                    f"Unknown lifecycle action {action}.",
                    "Use start, stop, suspend, resume, release or destroy.",
                )
            value = value.model_copy(
                update={
                    "generation": value.generation + 1,
                    "updated_at": now(),
                    "pending_action": None,
                    "pending_context": {},
                }
            )
            store.save_instance(value)
        except SandboxComputerError as error:
            retained = store.instance(identity).model_copy(update={"error": str(error), "updated_at": now()})
            store.save_instance(retained)
            raise
    if action in ("release", "destroy"):
        _trigger_auto_prune(state_root, owner=owner, exclude_instances={identity})
    return value


_PROXY_CONNECTION_KEYS = (
    "network_proxy_url",
    "network_http_proxy_url",
    "network_transport",
    "guest_proxy_pid",
    "guest_proxy_start",
)


def _active_preview_channel(spec: BootSpec, directory: Path, identity: str, receipt: dict | None = None) -> bool:
    if spec.engine != "qemu":
        return False
    verified = receipt if receipt is not None else process.verified(directory, "provider-process.json", identity)
    if verified is not None and "preview_channel" in verified:
        return bool(verified["preview_channel"])
    if verified is not None and "runtime_signature" in verified:
        return False
    return bool(spec.preview_channel)


def _guest_proxy_extra_listen(preview_channel: bool) -> tuple[str, ...]:
    if not preview_channel:
        return ()
    from sandbox_computer.capabilities.sources import ubuntu_dtu

    return (ubuntu_dtu.DEFAULT_CONTAINER_PROXY_LISTEN,)


def _prepare_guest_proxy(engine, identity: str, *, preview_channel: bool) -> dict[str, str]:
    extra_listen = _guest_proxy_extra_listen(preview_channel)
    if extra_listen:
        return network_policy.prepare_guest(engine, identity, extra_listen=extra_listen)
    return network_policy.prepare_guest(engine, identity)


def _suspend_instance(
    store: Store,
    engine,
    directory: Path,
    baseline: ManagedBaseline,
    value: ManagedInstance,
) -> ManagedInstance:
    identity = value.id
    quiesced = False
    if value.network == "internet-only":
        network_policy.quiesce_guest(engine, identity, value.connection)
        quiesced = True
        cleared = {k: v for k, v in value.connection.items() if k not in _PROXY_CONNECTION_KEYS}
        value = value.model_copy(update={"connection": cleared})
        store.save_instance(value)
    try:
        engine.suspend(identity, directory, baseline.spec)
    except Exception as suspend_error:
        if quiesced and engine.status(identity) == "running":
            try:
                if baseline.spec.guest_agent and baseline.spec.engine == "qemu":
                    engine.wait_agent(identity)
                proxy_conn = _prepare_guest_proxy(
                    engine,
                    identity,
                    preview_channel=_active_preview_channel(baseline.spec, directory, identity),
                )
            except SandboxComputerError as restore_error:
                suspend_code = (
                    suspend_error.code
                    if isinstance(suspend_error, SandboxComputerError)
                    else type(suspend_error).__name__
                )
                suspend_msg = (
                    suspend_error.message if isinstance(suspend_error, SandboxComputerError) else str(suspend_error)
                )
                raise SandboxComputerError(
                    "suspend-rollback-degraded",
                    f"Suspend failed ({suspend_code}: {suspend_msg}) and restoring the internet-only guest proxy failed ({restore_error.code}: {restore_error.message}).",
                    "The guest is still running without a verified internet-only proxy; recover the instance (discard-incomplete-save or discard-instance) before using guest networking.",
                    details={
                        "suspend_error_code": suspend_code,
                        "proxy_restore_error_code": restore_error.code,
                    },
                ) from restore_error
            value = value.model_copy(update={"connection": {**value.connection, **proxy_conn}})
            store.save_instance(value)
        raise
    _wait_released(value)
    network_policy.stop(directory, identity)
    return value.model_copy(update={"state": "suspended", "pid": None, "process_identity": None})


def _resolve_saved_reach_channel(spec: BootSpec, directory: Path, *, partial: bool = False) -> bool:
    with suppress(SandboxComputerError):
        return bool(saved_state.read_receipt(directory, partial=partial).get("reach_channel", False))
    return bool(spec.reach_channel)


def _uses_reach_channel(spec: BootSpec, directory: Path, action: str) -> bool:
    if action == "resume":
        return _resolve_saved_reach_channel(spec, directory)
    return bool(spec.reach_channel)


def _resolve_saved_preview_channel(spec: BootSpec, directory: Path, *, partial: bool = False) -> bool:
    with suppress(SandboxComputerError):
        return bool(saved_state.read_receipt(directory, partial=partial).get("preview_channel", False))
    return bool(spec.preview_channel)


def _uses_preview_channel(spec: BootSpec, directory: Path, action: str) -> bool:
    if action == "resume":
        return _resolve_saved_preview_channel(spec, directory)
    return bool(spec.preview_channel)


def _begin(store: Store, value: ManagedInstance, action: str, prior: str) -> ManagedInstance:
    value = value.model_copy(
        update={"pending_action": action, "pending_context": {"prior_state": prior, "started_at": now()}}
    )
    store.save_instance(value)
    return value


def _destroy(store: Store, value: ManagedInstance, baseline: ManagedBaseline) -> ManagedInstance:
    if value.state == "destroyed":
        return value
    directory = store.directory(value.id)
    engine = _engine(store, baseline.spec)
    state = engine.status(value.id)
    value = _begin(store, value, "destroy", value.state)
    if state in ("running", "paused", "postmigrate", "inmigrate", "prelaunch"):
        if value.pid is None or value.process_identity is None or not _process_alive(value.pid, value.process_identity):
            raise SandboxComputerError(
                "operation-recovery-required",
                "An engine is reachable but its process identity was not committed.",
                "Reconcile the retained process before deletion; resource release cannot yet be verified.",
            )
        recorded = process.verified(directory, "provider-process.json", value.id)
        if recorded is not None and (recorded["pid"] != value.pid or recorded["identity"] != value.process_identity):
            raise SandboxComputerError(
                "operation-recovery-required",
                "The reachable engine differs from the committed process.",
                "Reconcile its identity before deletion; no stopped-process receipt is accepted for a live VM.",
            )
        engine.stop(value.id, force=True)
        _wait_released(value)
    elif value.pid is not None and _process_alive(value.pid, value.process_identity):
        raise SandboxComputerError(
            "uncertain-provider-effect",
            "The recorded process is alive but its control channel is unavailable.",
            "Reconcile it before destroy; no process is killed by an unverified PID.",
        )
    if baseline.spec.engine == "tart":
        TartEngine(store.root).destroy(value.id)
    else:
        process.stop_verified(directory, "tpm-process.json", value.id)
        network_policy.stop(directory, value.id)
    info = directory.stat()
    value = value.model_copy(
        update={
            "pending_context": {
                **value.pending_context,
                "storage_device": str(info.st_dev),
                "storage_inode": str(info.st_ino),
            }
        }
    )
    store.save_instance(value)
    try:
        _remove_storage(directory)
    except OSError as error:
        raise SandboxComputerError(
            "destroy-incomplete",
            "Engine resources stopped but owned storage removal did not complete.",
            "Inspect recovery and explicitly discard the remaining instance; deletion is not replayed automatically.",
        ) from error
    if directory.exists():
        raise SandboxComputerError(
            "destroy-incomplete",
            "Managed storage still exists after removal.",
            "Inspect retained ownership state before retrying.",
        )
    return value.model_copy(update={"state": "destroyed", "pid": None, "process_identity": None})


def _remove_storage(directory: Path) -> None:
    """Keep the ownership marker until all other contents have been removed."""
    for child in directory.iterdir():
        if child.name == "ownership.json":
            continue
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)
        else:
            child.unlink()
    (directory / "ownership.json").unlink(missing_ok=True)
    directory.rmdir()


def execute(
    identity: str,
    argv: list[str],
    owner: str,
    timeout: float = 60,
    generation: int | None = None,
    state_root: Path | None = None,
) -> ExecutionResult:
    if not argv or not all(isinstance(arg, str) and "\x00" not in arg for arg in argv) or not 0 < timeout <= 3600:
        raise SandboxComputerError(
            "invalid-command",
            "Command argv and bounded timeout are required.",
            "Supply an explicit guest argv and timeout between 0 and 3600 seconds.",
        )
    store = Store(state_root)
    with store.lock(identity):
        value = _owned(store, identity, owner, generation)
        if value.pending_action is not None:
            raise SandboxComputerError(
                "operation-recovery-required",
                "Guest state has a pending lifecycle effect.",
                "Reconcile the owned operation before issuing another guest command.",
            )
        baseline = store.baseline(value.baseline_id, value.baseline_revision)
        if not baseline.spec.guest_agent:
            raise SandboxComputerError(
                "unsupported-operation",
                "This baseline has no disclosed guest command agent.",
                "Use its desktop, or explicitly prepare a separate instrumented baseline; no helper is installed automatically.",
            )
        if _inspect(store, value).state != "running":
            raise SandboxComputerError(
                "invalid-state",
                "Guest execution requires a running instance.",
                "Inspect and explicitly start or resume it.",
            )
        return _engine(store, baseline.spec).execute(identity, argv, timeout)


def desktop(identity: str, state_root: Path | None = None) -> dict[str, str]:
    store = Store(state_root)
    value = store.instance(identity)
    baseline = store.baseline(value.baseline_id, value.baseline_revision)
    if not baseline.spec.desktop:
        raise SandboxComputerError(
            "unsupported-operation",
            "This baseline does not declare a desktop.",
            "Use a graphical baseline; an unverified display is not substituted.",
        )
    engine = _engine(store, baseline.spec)
    return (
        engine.desktop(identity, store.directory(identity))
        if baseline.spec.engine == "tart"
        else engine.desktop(identity)
    )


def capture(
    identity: str,
    baseline_id: str,
    owner: str,
    state_root: Path | None = None,
    fidelity: str = "prepared",
    generation: int | None = None,
) -> ManagedBaseline:
    store = Store(state_root)
    checked_id(baseline_id)
    with store.lock(identity):
        value = _owned(store, identity, owner, generation)
        if value.pending_action is not None:
            raise SandboxComputerError(
                "operation-recovery-required",
                "An interrupted operation must be reconciled before capture.",
                "Observe/recover the existing instance; capture is not replayed.",
            )
        if _inspect(store, value).state != "stopped":
            raise SandboxComputerError(
                "capture-requires-stop",
                "Baseline capture requires a stopped consistent guest.",
                "Gracefully shut down first; live/suspended state is not treated as a consistent disk.",
            )
        if fidelity not in ("first-boot", "minimally-onboarded", "prepared"):
            raise SandboxComputerError(
                "invalid-fidelity",
                "Unknown baseline preparation level.",
                "Declare the actual preparation level explicitly.",
            )
        token = uuid.uuid4().hex
        value = _begin(store, value, "capture", "stopped")
        value = value.model_copy(
            update={"pending_context": {**value.pending_context, "target": baseline_id, "capture_id": token}}
        )
        store.save_instance(value)
        baseline = _capture_baseline(store, value, baseline_id, fidelity, token)
        value = value.model_copy(
            update={
                "pending_action": None,
                "pending_context": {},
                "generation": value.generation + 1,
                "updated_at": now(),
            }
        )
        store.save_instance(value)
        return baseline


def _capture_baseline(
    store: Store, value: ManagedInstance, baseline_id: str, fidelity: str, token: str
) -> ManagedBaseline:
    previous = store.baseline(value.baseline_id, value.baseline_revision)
    captured_spec = previous.spec.model_copy(
        update={
            "fidelity": fidelity,
            "cdrom": None,
            "answer_iso": None,
            "deviations": [
                *previous.spec.deviations,
                "Captured from a mutable instance; preparation is caller-declared and requires verification",
            ],
        }
    )
    if previous.spec.engine == "tart":
        return import_baseline(
            baseline_id,
            captured_spec.model_copy(update={"engine_image": value.id}),
            store.root,
            source_instance_id=value.id,
            capture_id=token,
        )
    directory = store.directory(value.id)
    captured_spec = captured_spec.model_copy(
        update={
            "cdrom": None,
            "answer_iso": None,
            "firmware_vars": directory / "firmware-vars" if previous.spec.firmware_vars else None,
            "tpm_state": directory / "tpm" if previous.spec.tpm else None,
        }
    )
    flattened = directory / "capture.qcow2"
    if flattened.exists() or flattened.is_symlink():
        raise SandboxComputerError(
            "capture-recovery-required",
            "An earlier capture left a temporary image.",
            "Recover the recorded capture before retrying; no temporary image is overwritten.",
        )
    tools = qemu_tools.recorded(directory, value.id, previous.spec.architecture) or qemu_tools.resolve(
        previous.spec.architecture
    )
    _run([str(tools.image), "convert", "-O", "qcow2", str(directory / "disk.qcow2"), str(flattened)], timeout=1800)
    result = import_baseline(
        baseline_id,
        captured_spec.model_copy(update={"disk": flattened}),
        store.root,
        source_instance_id=value.id,
        capture_id=token,
        engine_tools=tools,
    )
    flattened.unlink(missing_ok=True)
    return result


def claim(
    identity: str, owner: str, new_owner: str, generation: int, state_root: Path | None = None
) -> ManagedInstance:
    store = Store(state_root)
    with store.lock(identity):
        _owned(store, identity, owner, generation)
        if not new_owner:
            raise SandboxComputerError(
                "invalid-owner", "The receiving owner must be named.", "Supply the accepted receiving owner identity."
            )
        raise SandboxComputerError(
            "handoff-acceptance-required",
            "Ownership transfer requires separate receiving-owner acceptance.",
            "Use lease offer, then lease accept with its nonce and expected generation; the legacy one-step claim does not transfer ownership.",
        )


def _owned(
    store: Store, identity: str, owner: str, generation: int | None, allow_expired: bool = False
) -> ManagedInstance:
    value = store.instance(identity)
    if value.owner != owner:
        raise SandboxComputerError(
            "ownership-conflict",
            "This owner does not hold the managed instance.",
            "Arrange an explicit claim handoff from the current owner.",
        )
    if generation is not None and value.generation != generation:
        raise SandboxComputerError(
            "stale-generation",
            "The caller holds a stale instance generation.",
            "Inspect current ownership and generation before another mutation.",
        )
    from sandbox_computer.capabilities.lease import lease

    lease.require_live(value, generation, allow_expired)
    return value


def _engine(store: Store, spec: BootSpec):
    return QemuEngine(store.root) if spec.engine == "qemu" else TartEngine(store.root)


def _regular(path: Path) -> None:
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise OSError("Input is not a regular file")
    except OSError as error:
        raise SandboxComputerError(
            "unsafe-input",
            f"Cannot import {path.name}: {error}",
            "Use an explicitly authorized regular file, not a link or device.",
        ) from error


def _process_identity(pid: int) -> str | None:
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    except OSError:
        result = subprocess.run(
            ["ps", "-p", str(pid), "-o", "lstart="], capture_output=True, text=True, timeout=3, check=False
        )
        return result.stdout.strip() or None


def _process_alive(pid: int, identity: str | None) -> bool:
    if identity is None or _process_identity(pid) != identity:
        return False
    try:
        stat_path = Path(f"/proc/{pid}/stat")
        if stat_path.exists() and stat_path.read_text().rsplit(")", 1)[1].split()[0] == "Z":
            return False
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


def _wait_released(value: ManagedInstance) -> None:
    deadline = time.monotonic() + 20
    while value.pid is not None and _process_alive(value.pid, value.process_identity):
        if time.monotonic() >= deadline:
            raise SandboxComputerError(
                "resource-release-unverified",
                "The engine process has not exited.",
                "Inspect it before claiming CPU/RAM release.",
            )
        time.sleep(0.1)
    if value.pid is not None:
        with suppress(ChildProcessError):
            os.waitpid(value.pid, os.WNOHANG)


def prepare_macos(
    identity: str, owner: str, state_root: Path | None = None, generation: int | None = None
) -> ManagedInstance:
    store = Store(state_root)
    with store.lock(identity):
        value = _owned(store, identity, owner, generation)
        if value.pending_action is not None:
            raise SandboxComputerError(
                "operation-recovery-required",
                "A lifecycle effect remains pending.",
                "Reconcile it before preparing or starting another guest process.",
            )
        baseline = store.baseline(value.baseline_id, value.baseline_revision)
        if (
            baseline.spec.engine != "tart"
            or baseline.spec.fidelity != "first-boot"
            or _inspect(store, value).state != "stopped"
        ):
            raise SandboxComputerError(
                "unsupported-preparation",
                "Automatic onboarding requires a stopped first-boot Tart instance on macOS 27 or newer.",
                "Use the original first-boot image; no prepared baseline is relabelled implicitly.",
            )
        directory = store.directory(identity)
        value = _begin(store, value, "prepare", "stopped")
        store.save_instance(value.model_copy(update={"state": "starting", "updated_at": now()}))
        pid = TartEngine(store.root).start(identity, directory, baseline.spec, provision=True)
        value = value.model_copy(
            update={
                "state": "running",
                "pending_action": None,
                "pending_context": {},
                "pid": pid,
                "process_identity": _process_identity(pid),
                "generation": value.generation + 1,
                "updated_at": now(),
                "error": "Preparation requested: local sandbox account, automatic login, SSH disabled. Verify the desktop before minimally-onboarded capture.",
            }
        )
        store.save_instance(value)
        return value


# Legacy Python alias; new integrations use engine_facts.
provider_facts = engine_facts
