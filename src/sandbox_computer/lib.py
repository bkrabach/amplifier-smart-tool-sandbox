"""Top level entry point for the Sandbox Computer library."""

from pathlib import Path

from sandbox_computer.capabilities.agent.agent import Verification
from sandbox_computer.capabilities.discover import discover as discovery
from sandbox_computer.capabilities.plan.plan import Plan
from sandbox_computer.capabilities.policy.policy import PolicyReport
from sandbox_computer.capabilities.readiness.readiness import ReadinessChecks
from sandbox_computer.capabilities.sources.sources import SourceRecord
from sandbox_computer.capabilities.validate import validate as validation
from sandbox_computer.core import manifest
from sandbox_computer.core import skill as skill_module
from sandbox_computer.intelligence.interface import Intelligence
from sandbox_computer.runtime.models import BootSpec, EngineFacts, ExecutionResult, ManagedBaseline, ManagedInstance
from sandbox_computer.schemas import EnvironmentRequest, HostFacts, Inventory, Manifest, ValidationReport


def load_manifest() -> Manifest:
    """The tool's manifest as structured data, read from the SMART_TOOL.md shipped inside the package."""
    return manifest.load_manifest()


def skill(capability: str | None = None) -> str:
    """The tool's skill, or the named capability's own skill, wrapped so a reader knows where the tool's files are."""
    return skill_module.skill(capability)


def version() -> str:
    """The installed package's version, from its metadata."""
    return skill_module.version()


def adapter_call(payload: dict, owner: str, state_root: Path | None = None) -> dict:
    from sandbox_computer.capabilities.adapter import adapter

    return adapter.call(payload, owner, state_root)


def parse_remote_profile(content: str):
    from sandbox_computer.capabilities.remote.remote import RemoteProfile
    from sandbox_computer.core.parsing import parse_model

    return parse_model(RemoteProfile, content, "RemoteProfile")


def remote_call(profile, payload: dict, owner: str, timeout: float = 180) -> dict:
    from sandbox_computer.capabilities.remote import remote

    return remote.call(profile, payload, owner, timeout)


def remote_serve(owner: str, state_root: Path | None = None) -> None:
    from sandbox_computer.capabilities.remote import remote

    remote.serve(owner, state_root)


def serve_mcp(owner: str, state_root: Path | None = None) -> None:
    from sandbox_computer.capabilities.adapter import adapter

    adapter.serve(owner, state_root)


def diagnose(
    instance_id: str, owner: str, action: str = "observe", generation: int | None = None, state_root: Path | None = None
) -> dict:
    from sandbox_computer.capabilities.maintenance import diagnose as operation

    return operation.diagnose(instance_id, owner, action, generation, state_root)


def checkpoint(
    instance_id: str,
    operation_id: str,
    owner: str,
    generation: int | None = None,
    action: str = "plan",
    state_root: Path | None = None,
) -> dict:
    from sandbox_computer.capabilities.maintenance import checkpoint as operation

    return operation.checkpoint(instance_id, operation_id, owner, generation, action, state_root)


def schedule(
    schedule_id: str,
    owner: str,
    action: str = "show",
    instance_id: str | None = None,
    generation: int | None = None,
    job: str = "diagnose",
    due_at: str | None = None,
    reason: str | None = None,
    state_root: Path | None = None,
) -> dict:
    from sandbox_computer.capabilities.maintenance import schedule as operation

    return operation.schedule(schedule_id, owner, action, instance_id, generation, job, due_at, reason, state_root)


def prune(
    dry_run: bool = False,
    owner: str | None = None,
    retain_on_failure_ttl: int = 86400,
    staging_ttl: int = 86400,
    backup_ttl: int = 14 * 86400,
    keep_backups: int = 1,
    state_root: Path | None = None,
    media_ttl: int = 86400,
) -> dict:
    from sandbox_computer.capabilities.maintenance import prune as operation

    return operation.prune(
        dry_run, owner, retain_on_failure_ttl, staging_ttl, backup_ttl, keep_backups, state_root, media_ttl
    )


def discover() -> HostFacts:
    """Read local OS, architecture and runtime facts; engine support remains unverified."""
    return discovery.discover(version())


def parse_request(content: str) -> EnvironmentRequest:
    """Parse JSON content into a strict typed request, raising an actionable domain failure."""
    return validation.parse_request(content)


def parse_inventory(content: str) -> Inventory:
    """Parse JSON content into a strict, explicitly labelled inventory."""
    return validation.parse_inventory(content)


def validate_request(request: EnvironmentRequest, inventory: Inventory) -> ValidationReport:
    """Return eligible candidates and all exclusions, or fail with a complete exclusion report."""
    return validation.validate_request(request, inventory)


# Managed capabilities are imported lazily so manifest/validation do not depend on
# engine binaries, POSIX state or optional model packages at import time.
def state_location() -> Path:
    """Name the default managed state directory without opening or creating it."""
    from sandbox_computer.runtime.store import default_state_root

    return default_state_root().absolute()


def engines(state_root: Path | None = None) -> list[EngineFacts]:
    from sandbox_computer.capabilities.lifecycle import lifecycle

    return lifecycle.engine_facts(state_root)


def inventory(state_root: Path | None = None) -> Inventory:
    from sandbox_computer.capabilities.environments import environments

    return environments.inventory(state_root)


def baseline_approve(
    identity: str,
    revision: int,
    license_eligible: bool,
    no_charge: bool,
    rationale: str,
    state_root: Path | None = None,
) -> dict:
    from sandbox_computer.capabilities.environments import environments

    return environments.approve_baseline(identity, revision, license_eligible, no_charge, rationale, state_root)


def select(request: EnvironmentRequest, state_root: Path | None = None, candidate_id: str | None = None):
    from sandbox_computer.capabilities.environments import environments

    return environments.select(request, state_root, candidate_id)


def launch(
    request: EnvironmentRequest,
    operation_id: str,
    owner: str,
    state_root: Path | None = None,
    retention: str = "destroy",
    candidate_id: str | None = None,
):
    from sandbox_computer.capabilities.environments import environments

    return environments.launch(request, operation_id, owner, state_root, retention, candidate_id)


def baseline_import(name: str, spec: BootSpec, state_root: Path | None = None) -> ManagedBaseline:
    from sandbox_computer.capabilities.lifecycle import lifecycle

    return lifecycle.import_baseline(name, spec, state_root)


def baselines(state_root: Path | None = None) -> list[ManagedBaseline]:
    from sandbox_computer.runtime.store import Store

    return Store(state_root).baselines()


def baseline_manage(
    baseline_id: str,
    revision: int,
    action: str = "show",
    reason: str | None = None,
    expected_token: str | None = None,
    state_root: Path | None = None,
) -> dict:
    from sandbox_computer.capabilities.baselines import baselines as operation

    return operation.manage(baseline_id, revision, action, reason, expected_token, state_root)


def baseline_observe(
    instance_id: str,
    owner: str,
    programs: list[str] | None = None,
    packages: list[str] | None = None,
    generation: int | None = None,
    state_root: Path | None = None,
) -> dict:
    from sandbox_computer.capabilities.baselines import observe as operation

    return operation.observe(instance_id, owner, programs, packages, generation, state_root)


def macos_create(name: str, ipsw: str = "latest", state_root: Path | None = None) -> dict[str, str]:
    from sandbox_computer.capabilities.lifecycle import lifecycle

    return lifecycle.create_macos(name, ipsw, state_root)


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
    from sandbox_computer.capabilities.lifecycle import lifecycle

    return lifecycle.acquire(baseline_id, operation_id, owner, revision, retention, network, state_root, start, profile)


def policy(profile: str = "installer") -> PolicyReport:
    from sandbox_computer.capabilities.policy import policy as operation

    return operation.policy(profile)


def instances(state_root: Path | None = None) -> list[ManagedInstance]:
    from sandbox_computer.capabilities.lifecycle import lifecycle

    return lifecycle.list_instances(state_root)


def inspect(instance_id: str, state_root: Path | None = None) -> ManagedInstance:
    from sandbox_computer.capabilities.lifecycle import lifecycle

    return lifecycle.inspect(instance_id, state_root)


def lifecycle(
    instance_id: str,
    action: str,
    owner: str,
    generation: int | None = None,
    force: bool = False,
    failed: bool = False,
    state_root: Path | None = None,
) -> ManagedInstance:
    from sandbox_computer.capabilities.lifecycle import lifecycle as operations

    return operations.mutate(instance_id, action, owner, generation, force, failed, state_root)


def claim(
    instance_id: str, owner: str, new_owner: str, generation: int, state_root: Path | None = None
) -> ManagedInstance:
    from sandbox_computer.capabilities.lifecycle import lifecycle

    return lifecycle.claim(instance_id, owner, new_owner, generation, state_root)


def capture(
    instance_id: str,
    name: str,
    owner: str,
    state_root: Path | None = None,
    fidelity: str = "prepared",
    generation: int | None = None,
) -> ManagedBaseline:
    from sandbox_computer.capabilities.lifecycle import lifecycle

    return lifecycle.capture(instance_id, name, owner, state_root, fidelity, generation)


def desktop(instance_id: str, state_root: Path | None = None) -> dict[str, str]:
    from sandbox_computer.capabilities.lifecycle import lifecycle

    return lifecycle.desktop(instance_id, state_root)


def execute(
    instance_id: str,
    argv: list[str],
    owner: str,
    timeout: float = 60,
    generation: int | None = None,
    state_root: Path | None = None,
) -> ExecutionResult:
    from sandbox_computer.capabilities.lifecycle import lifecycle

    return lifecycle.execute(instance_id, argv, owner, timeout, generation, state_root)


def transfer(
    instance_id: str,
    direction: str,
    guest_path: str,
    owner: str,
    source: Path | None = None,
    state_root: Path | None = None,
    generation: int | None = None,
    *,
    create_parents: bool = False,
    mode: int = 0o600,
) -> dict[str, object]:
    from sandbox_computer.capabilities.transfer import transfer as operation

    return operation.transfer(
        instance_id,
        direction,
        guest_path,
        owner,
        source,
        state_root,
        generation,
        create_parents=create_parents,
        mode=mode,
    )


def guest_transfer_bytes(
    engine: object,
    identity: str,
    direction: str,
    guest_path: str,
    *,
    content: bytes | bytearray | None = None,
    create_parents: bool = False,
    mode: int = 0o600,
    timeout: float = 60.0,
) -> dict[str, object]:
    from sandbox_computer.capabilities.transfer import transfer as operation

    return operation.guest_transfer_bytes(
        engine,
        identity,
        direction,
        guest_path,
        content=content,
        create_parents=create_parents,
        mode=mode,
        timeout=timeout,
    )


def source_resolve(
    os_name: str, architecture: str, selector: str = "latest-stable", state_root: Path | None = None
) -> SourceRecord:
    from sandbox_computer.capabilities.sources import sources

    return sources.resolve_source(os_name, architecture, selector, state_root)


def source_fetch(record: SourceRecord, state_root: Path | None = None) -> dict[str, object]:
    from sandbox_computer.capabilities.sources import sources

    return sources.fetch_source(record, state_root)


def source_onboard(
    record: SourceRecord | None = None,
    name: str = "",
    operation_id: str = "",
    spec: BootSpec | None = None,
    license_eligible: bool = False,
    no_charge: bool = False,
    rationale: str = "",
    action: str = "plan",
    state_root: Path | None = None,
    *,
    preset: str | None = None,
    architecture: str | None = None,
    firmware: Path | None = None,
    firmware_vars: Path | None = None,
) -> dict:
    """Prepare/import source media, or unpin a completed import by its saved name and operation."""
    from sandbox_computer.capabilities.sources import onboarding

    return onboarding.onboard(
        record,
        name,
        operation_id,
        spec,
        license_eligible,
        no_charge,
        rationale,
        action,
        state_root,
        preset=preset,
        architecture=architecture,
        firmware=firmware,
        firmware_vars=firmware_vars,
    )


def source_qualify(
    operation_id: str,
    instance_id: str,
    owner: str,
    generation: int | None = None,
    state_root: Path | None = None,
) -> dict:
    from sandbox_computer.capabilities.sources import onboarding

    return onboarding.qualify(operation_id, instance_id, owner, generation, state_root)


async def plan(
    intent: str,
    inventory: Inventory,
    requirements: EnvironmentRequest | None = None,
    context: str | None = None,
    intelligence: Intelligence | None = None,
    model: str | None = None,
    timeout: float = 90,
) -> Plan:
    from sandbox_computer.capabilities.plan import plan as operation

    return await operation.plan(intent, inventory, requirements, context, intelligence, model, timeout)


async def agent(
    instance_id: str,
    owner: str,
    objective: str,
    context: str | None = None,
    max_turns: int = 3,
    state_root: Path | None = None,
    intelligence: Intelligence | None = None,
    model: str | None = None,
    verification: Verification | None = None,
    generation: int | None = None,
) -> dict[str, object]:
    from sandbox_computer.capabilities.agent import agent as operation

    return await operation.run_agent(
        instance_id, owner, objective, context, max_turns, state_root, intelligence, model, verification, generation
    )


def parse_verification(content: str) -> Verification:
    from sandbox_computer.core.parsing import parse_model

    return parse_model(Verification, content, "Verification")


def parse_boot_spec(content: str) -> BootSpec:
    from sandbox_computer.core.parsing import parse_model

    return parse_model(BootSpec, content, "BootSpec")


def parse_source_record(content: str) -> SourceRecord:
    from sandbox_computer.core.parsing import parse_model

    return parse_model(SourceRecord, content, "SourceRecord")


def prepare_macos(
    instance_id: str, owner: str, state_root: Path | None = None, generation: int | None = None
) -> ManagedInstance:
    from sandbox_computer.capabilities.lifecycle import lifecycle

    return lifecycle.prepare_macos(instance_id, owner, state_root, generation)


def windows_sandbox(
    action: str = "config",
    owner: str = "",
    operation_id: str | None = None,
    session_id: str | None = None,
    memory_mb: int = 4096,
    state_root: Path | None = None,
    input_files: list[Path] | None = None,
    allow_output: bool = False,
    output_name: str | None = None,
    *,
    networking: str = "disable",
) -> dict:
    """Operate an owned desktop; inspect can use its original operation id after a lost start response."""
    from sandbox_computer.capabilities.windows_sandbox import windows_sandbox as operation

    return operation.run(
        action,
        owner,
        operation_id,
        session_id,
        memory_mb,
        state_root,
        input_files,
        allow_output,
        output_name,
        networking=networking,
    )


def recover(
    instance_id: str,
    owner: str,
    generation: int | None = None,
    resolution: str = "observe",
    state_root: Path | None = None,
):
    from sandbox_computer.capabilities.recovery import recovery

    return recovery.recover(instance_id, owner, generation, resolution, state_root)


def readiness(
    instance_id: str,
    owner: str,
    checks: ReadinessChecks | None = None,
    state_root: Path | None = None,
    history: bool = False,
    generation: int | None = None,
) -> dict:
    from sandbox_computer.capabilities.readiness import readiness as operation

    return operation.readiness(instance_id, owner, checks, state_root, history, generation)


def measure(
    baseline_id: str,
    operation_id: str,
    owner: str,
    runs: int = 3,
    checks: ReadinessChecks | None = None,
    continuity: bool = True,
    capture: bool = False,
    force_stop: bool = False,
    action: str = "plan",
    state_root: Path | None = None,
) -> dict:
    from sandbox_computer.capabilities.measure import measure as operation

    return operation.measure(
        baseline_id, operation_id, owner, runs, checks, continuity, capture, force_stop, action, state_root
    )


def parse_readiness_checks(content: str) -> ReadinessChecks:
    from sandbox_computer.core.parsing import parse_model

    return parse_model(ReadinessChecks, content, "ReadinessChecks")


def task_create(
    task_id: str,
    instance_id: str,
    owner: str,
    objective: str,
    context: str | None = None,
    max_turns: int = 3,
    verification: Verification | None = None,
    state_root: Path | None = None,
    executor: str = "host",
    generation: int | None = None,
):
    from sandbox_computer.capabilities.tasks import tasks

    return tasks.create(
        task_id, instance_id, owner, objective, context, max_turns, verification, state_root, executor, generation
    )


def lease(
    instance_id: str,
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
    from sandbox_computer.capabilities.lease import lease as operation

    return operation.apply(
        instance_id, owner, action, generation, ttl, new_owner, token, reason, accept_uncertain, state_root
    )


def task_control(
    task_id: str,
    owner: str,
    action: str = "show",
    message: str | None = None,
    state_root: Path | None = None,
    after: int = 0,
) -> dict:
    from sandbox_computer.capabilities.tasks import tasks

    return tasks.control(task_id, owner, action, message, state_root, after)


async def task_run(
    task_id: str,
    owner: str,
    state_root: Path | None = None,
    intelligence: Intelligence | None = None,
    model: str | None = None,
    additional_turns: int = 0,
):
    from sandbox_computer.capabilities.tasks import tasks

    return await tasks.run(task_id, owner, state_root, intelligence, model, additional_turns)


# Legacy discovery alias; kept out of normal capability listings.
providers = engines
