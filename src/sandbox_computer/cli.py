"""Command line entry point for Sandbox Computer."""

from collections.abc import Callable
import io
import json
from pathlib import Path
import sys
from typing import Annotated, Any

import typer

# Typer 0.27 vendors Click, so a command that overrides Click's own hooks has to speak the vendored types.
from typer._click import Context, Parameter
from typer._coercion import bool_flag_type_descriptor
from typer.core import TyperCommand, TyperOption
from typer.models import CommandFunctionType

from sandbox_computer import lib
from sandbox_computer.core.skill import DISTRIBUTION
from sandbox_computer.schemas import SandboxComputerError


class CapabilityCommand(TyperCommand):
    """Every capability answers `-h` with the generated summary and `--help` with its skill from the library."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs["add_help_option"] = False
        super().__init__(*args, **kwargs)

    def get_params(self, ctx: Context) -> list[Parameter]:
        def short(ctx: Context, param: Parameter, value: bool) -> None:
            if value and not ctx.resilient_parsing:
                typer.echo(ctx.get_help())
                ctx.exit()

        def capability_skill(ctx: Context, param: Parameter, value: bool) -> None:
            if value and not ctx.resilient_parsing:
                typer.echo(lib.skill(self.name))
                ctx.exit()

        return [
            *super().get_params(ctx),
            TyperOption(
                param_decls=["-h"],
                type_descriptor=bool_flag_type_descriptor(),
                is_flag=True,
                is_eager=True,
                expose_value=False,
                callback=short,
                help="Terse summary of this capability.",
            ),
            TyperOption(
                param_decls=["--help"],
                type_descriptor=bool_flag_type_descriptor(),
                is_flag=True,
                is_eager=True,
                expose_value=False,
                callback=capability_skill,
                help="This capability's skill, for an agent about to call it.",
            ),
        ]


class SmartToolTyper(typer.Typer):
    """A Typer whose commands are CapabilityCommand by default, so a capability added later inherits the help split."""

    def command(
        self, *args: Any, cls: type[TyperCommand] | None = None, **kwargs: Any
    ) -> Callable[[CommandFunctionType], CommandFunctionType]:
        return super().command(*args, cls=cls or CapabilityCommand, **kwargs)


app = SmartToolTyper(
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,
    # `-h` is the terse summary and `--help` is the skill, at both scopes. On the root, the callback's parameter
    # claims `--help` and Click drops a help option name a parameter already took, which leaves the generated
    # summary on `-h`; on a capability, CapabilityCommand splits the two itself.
    context_settings={"help_option_names": ["-h", "--help"]},
)


def _print_skill(value: bool) -> None:
    """Answer the root `--help` with the skill the library composes, leaving `-h` to Typer."""
    if value:
        typer.echo(lib.skill())
        raise typer.Exit()


def _print_version(value: bool) -> None:
    if value:
        typer.echo(f"{DISTRIBUTION} {lib.version()}")
        raise typer.Exit()


@app.callback()
def cli(
    version: Annotated[
        bool,
        typer.Option("--version", "-V", is_eager=True, callback=_print_version, help="Print the version and exit."),
    ] = False,
    help: Annotated[
        bool,
        typer.Option(
            "--help", is_eager=True, callback=_print_skill, help="This tool's skill, for an agent driving it."
        ),
    ] = False,
) -> None:
    """Manage isolated guest computers and bounded model-driven experiments."""


@app.command()
def manifest() -> None:
    """Print the tool's manifest as JSON. Deterministic."""
    typer.echo(lib.load_manifest().model_dump_json(indent=2))


@app.command()
def discover() -> None:
    """Read local host facts as JSON. Deterministic; no engine probes."""
    typer.echo(lib.discover().model_dump_json(indent=2))


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise SandboxComputerError(
            "input-unreadable", f"Cannot read {path}: {error}", "Provide an existing readable UTF-8 JSON file."
        ) from error


@app.command("validate")
def validate(
    request: Annotated[Path, typer.Option(help="Environment request JSON file.")],
    inventory: Annotated[Path, typer.Option(help="Explicit test or reported inventory JSON file.")],
) -> None:
    """Return eligible candidates and exclusions as JSON. Deterministic."""
    report = lib.validate_request(lib.parse_request(_read(request)), lib.parse_inventory(_read(inventory)))
    typer.echo(report.model_dump_json(indent=2))


def _emit(value: object) -> None:
    from pydantic import BaseModel

    def encode(item: object) -> object:
        if isinstance(item, BaseModel):
            return item.model_dump(mode="json")
        if isinstance(item, Path):
            return str(item)
        raise TypeError(f"Unsupported CLI result {type(item).__name__}")

    typer.echo(json.dumps(value, default=encode, indent=2))


@app.command("adapter-call")
def adapter_call(
    payload: Annotated[Path, typer.Option(help="Closed adapter request JSON file.")],
    owner: Annotated[str, typer.Option(help="Explicit bound owner.")],
    state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None,
) -> None:
    try:
        value = json.loads(_read(payload))
    except json.JSONDecodeError as error:
        raise SandboxComputerError(
            "invalid-input", "Invalid adapter JSON.", "Provide a valid request JSON file."
        ) from error
    _emit(lib.adapter_call(value, owner, state_root))


@app.command()
def diagnose(
    instance_id: Annotated[str, typer.Option(help="Exact owned instance.")],
    owner: Annotated[str, typer.Option(help="Current owner.")],
    action: Annotated[str, typer.Option(help="observe or explicit prepared Linux probe.")] = "observe",
    generation: Annotated[int | None, typer.Option(help="Current generation; required for probe.")] = None,
    state_root: Annotated[Path | None, typer.Option(help="Private managed state.")] = None,
) -> None:
    _emit(lib.diagnose(instance_id, owner, action, generation, state_root))


@app.command()
def checkpoint(
    instance_id: Annotated[str, typer.Option(help="Exact stopped instance.")],
    operation_id: Annotated[str, typer.Option(help="Stable checkpoint identity.")],
    owner: Annotated[str, typer.Option(help="Current owner.")],
    generation: Annotated[int | None, typer.Option(help="Current explicit generation.")] = None,
    action: Annotated[str, typer.Option(help="plan, apply, report or reconcile.")] = "plan",
    state_root: Annotated[Path | None, typer.Option(help="Private managed state.")] = None,
) -> None:
    _emit(lib.checkpoint(instance_id, operation_id, owner, generation, action, state_root))


@app.command()
def schedule(
    owner: Annotated[str, typer.Option(help="Schedule owner.")],
    schedule_id: Annotated[str, typer.Option(help="Stable schedule identity; omit only for list.")] = "",
    action: Annotated[str, typer.Option(help="create/show/list/cancel/run-due/reconcile/review.")] = "show",
    instance_id: Annotated[str | None, typer.Option(help="Owned instance for creation.")] = None,
    generation: Annotated[int | None, typer.Option(help="Pinned current generation for creation.")] = None,
    job: Annotated[str, typer.Option(help="diagnose or checkpoint.")] = "diagnose",
    due_at: Annotated[str | None, typer.Option(help="Timezone-aware ISO8601 due time.")] = None,
    reason: Annotated[str | None, typer.Option(help="Independent findings for uncertainty review.")] = None,
    state_root: Annotated[Path | None, typer.Option(help="Private managed state.")] = None,
) -> None:
    _emit(lib.schedule(schedule_id, owner, action, instance_id, generation, job, due_at, reason, state_root))


@app.command()
def prune(
    dry_run: Annotated[bool, typer.Option(help="Report eligible storage and bytes without deleting anything.")] = False,
    owner: Annotated[
        str | None,
        typer.Option(help="Optional owner filter; prunes only that owner's instances and skips global sweeps."),
    ] = None,
    retain_on_failure_ttl: Annotated[
        int, typer.Option(help="Seconds to keep stopped/failed retain-on-failure instances (default 86400).")
    ] = 86400,
    staging_ttl: Annotated[
        int, typer.Option(help="Seconds to keep private staging directories (default 86400).")
    ] = 86400,
    media_ttl: Annotated[
        int, typer.Option(help="Seconds to keep unreferenced .iso/.cdr scratch media (default 86400).")
    ] = 86400,
    backup_ttl: Annotated[
        int, typer.Option(help="Seconds to keep registry migration backups beyond the newest kept (default 1209600).")
    ] = 14 * 86400,
    keep_backups: Annotated[
        int, typer.Option(help="Minimum newest registry migration backups to always retain (default 1).")
    ] = 1,
    state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None,
) -> None:
    """Explicitly prune expired/abandoned VMs, orphaned Tart dirs and scratch storage."""
    _emit(
        lib.prune(dry_run, owner, retain_on_failure_ttl, staging_ttl, backup_ttl, keep_backups, state_root, media_ttl)
    )


@app.command("serve-mcp")
def serve_mcp(
    owner: Annotated[str, typer.Option(help="Owner bound for this process.")],
    state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None,
) -> None:
    lib.serve_mcp(owner, state_root)


@app.command("remote-call")
def remote_call(
    profile: Annotated[Path, typer.Option(help="Explicit private RemoteProfile JSON.")],
    payload: Annotated[Path, typer.Option(help="Closed adapter operation JSON.")],
    owner: Annotated[str, typer.Option(help="Current remote work owner.")],
    timeout: Annotated[float, typer.Option(help="Response timeout in seconds, at most300.")] = 180,
) -> None:
    try:
        value = json.loads(_read(payload))
    except json.JSONDecodeError as error:
        raise SandboxComputerError(
            "invalid-input", "Invalid remote request JSON.", "Provide valid request JSON."
        ) from error
    _emit(lib.remote_call(lib.parse_remote_profile(_read(profile)), value, owner, timeout))


@app.command("remote-serve")
def remote_serve(
    owner: Annotated[str, typer.Option(help="Owner bound for this SSH process.")],
    state_root: Annotated[Path | None, typer.Option(help="Private state on the remote host.")] = None,
) -> None:
    lib.remote_serve(owner, state_root)


@app.command()
def policy(
    profile: Annotated[
        str, typer.Option(help="installer, automation or unavailable hostile-guest profile.")
    ] = "installer",
) -> None:
    """Describe threat assumptions, enforced boundaries and explicit limitations."""
    _emit(lib.policy(profile))


@app.command("providers", hidden=True)
@app.command()
def engines(state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None) -> None:
    """Discover installed engines and adapter limitations. Deterministic."""
    _emit(lib.engines(state_root))


@app.command("baseline-import")
def baseline_import(
    name: Annotated[str, typer.Argument(help="New baseline name.")],
    spec: Annotated[Path, typer.Option(help="BootSpec JSON file.")],
    state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None,
) -> None:
    """Import explicit source media as an immutable baseline revision."""
    _emit(lib.baseline_import(name, lib.parse_boot_spec(_read(spec)), state_root))


@app.command("baseline-manage")
def baseline_manage(
    baseline_id: Annotated[str, typer.Option(help="Exact baseline identity.")],
    revision: Annotated[int, typer.Option(help="Exact immutable revision.")],
    action: Annotated[
        str,
        typer.Option(
            help="show, check-files, protect, unprotect, retire, restore, quarantine, unquarantine, retained-private or purge."
        ),
    ] = "show",
    reason: Annotated[str | None, typer.Option(help="Explicit maintenance findings.")] = None,
    expected_token: Annotated[str | None, typer.Option(help="Fresh state token required for physical purge.")] = None,
    state_root: Annotated[Path | None, typer.Option(help="Private registry.")] = None,
) -> None:
    """Inspect baseline evidence and perform bounded reference-aware maintenance."""
    _emit(lib.baseline_manage(baseline_id, revision, action, reason, expected_token, state_root))


@app.command("baseline-observe")
def baseline_observe(
    instance_id: Annotated[str, typer.Option(help="Owned running prepared Linux Python3/QGA instance.")],
    owner: Annotated[str, typer.Option(help="Current work owner.")],
    program: Annotated[list[str] | None, typer.Option(help="Explicit guest program path; repeat up to32.")] = None,
    package: Annotated[list[str] | None, typer.Option(help="Explicit Debian package name; repeat up to32.")] = None,
    generation: Annotated[int | None, typer.Option(help="Expected generation; required when leased.")] = None,
    state_root: Annotated[Path | None, typer.Option(help="Private registry.")] = None,
) -> None:
    """Persist field-scoped OS/program observations with private keyed identity comparisons."""
    _emit(lib.baseline_observe(instance_id, owner, program, package, generation, state_root))


@app.command()
def baselines(state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None) -> None:
    """List recorded baseline revisions."""
    _emit(lib.baselines(state_root))


@app.command("macos-create")
def macos_create(
    name: Annotated[str, typer.Argument(help="Owned source image name.")],
    ipsw: Annotated[str, typer.Option(help="Explicit Apple restore URL/path or latest compatible.")] = "latest",
    state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None,
) -> None:
    """Restore a first-boot macOS source image on Apple Silicon."""
    _emit(lib.macos_create(name, ipsw, state_root))


@app.command()
def acquire(
    baseline: Annotated[str, typer.Option(help="Baseline name.")],
    operation_id: Annotated[str, typer.Option(help="Caller-persisted idempotent operation identity.")],
    owner: Annotated[str, typer.Option(help="Explicit work owner.")],
    revision: Annotated[
        int | None, typer.Option(help="Pinned baseline revision; latest recorded when omitted.")
    ] = None,
    retention: Annotated[str, typer.Option(help="destroy, retain-on-failure, persistent or park.")] = "destroy",
    network: Annotated[
        str, typer.Option(help="none (default) or internet-only for an explicitly prepared Linux QEMU proxy baseline.")
    ] = "none",
    profile: Annotated[
        str, typer.Option(help="Explicit installer (default) or offline prepared automation profile.")
    ] = "installer",
    stopped: Annotated[
        bool, typer.Option(help="Clone without starting, for first-boot onboarding or inspection.")
    ] = False,
    state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None,
) -> None:
    """Clone and start an independent instance; report guest-agent or display-channel readiness."""
    _emit(
        lib.acquire(
            baseline, operation_id, owner, revision, retention, network, state_root, start=not stopped, profile=profile
        )
    )


@app.command("prepare-macos")
def prepare_macos(
    instance_id: Annotated[str, typer.Option(help="Stopped first-boot Tart instance.")],
    owner: Annotated[str, typer.Option(help="Current work owner.")],
    generation: Annotated[int | None, typer.Option(help="Expected generation; required when leased.")] = None,
    state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None,
) -> None:
    """Explicitly onboard a macOS guest with a generated local account and SSH disabled."""
    _emit(lib.prepare_macos(instance_id, owner, state_root, generation))


@app.command()
def instances(state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None) -> None:
    """List observed managed instances without changing guest state."""
    _emit(lib.instances(state_root))


@app.command()
def inspect(
    instance_id: Annotated[str, typer.Option(help="Managed instance identity.")],
    state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None,
) -> None:
    """Inspect engine observations, ownership and saved lifecycle state."""
    _emit(lib.inspect(instance_id, state_root))


def _register_lifecycle(action: str) -> None:
    def command(
        instance_id: Annotated[str, typer.Option(help="Managed instance identity.")],
        owner: Annotated[str, typer.Option(help="Current work owner.")],
        generation: Annotated[int | None, typer.Option(help="Expected generation for fencing stale callers.")] = None,
        force: Annotated[
            bool, typer.Option(help="Explicit force stop; no implicit graceful-to-force fallback.")
        ] = False,
        failed: Annotated[bool, typer.Option(help="Retain a failed test when release policy requests it.")] = False,
        state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None,
    ) -> None:
        _emit(lib.lifecycle(instance_id, action, owner, generation, force, failed, state_root))

    command.__doc__ = f"Apply the managed {action} operation. Deterministic."
    app.command(action)(command)


for _action in ("start", "stop", "suspend", "resume", "release", "destroy"):
    _register_lifecycle(_action)


@app.command()
def claim(
    instance_id: Annotated[str, typer.Option(help="Managed instance identity.")],
    owner: Annotated[str, typer.Option(help="Current owner accepting the handoff.")],
    new_owner: Annotated[str, typer.Option(help="Receiving work owner.")],
    generation: Annotated[int, typer.Option(help="Current generation; stale claims are rejected.")],
    state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None,
) -> None:
    """Explain the required offer/accept workflow; one-step transfer is retired."""
    _emit(lib.claim(instance_id, owner, new_owner, generation, state_root))


@app.command()
def lease(
    instance_id: Annotated[str, typer.Option(help="Managed instance identity.")],
    owner: Annotated[str, typer.Option(help="Acting owner label; receiver for accept/recover.")],
    action: Annotated[str, typer.Option(help="show, renew, offer, accept, withdraw or recover.")] = "show",
    generation: Annotated[int | None, typer.Option(help="Current generation; required for changes.")] = None,
    ttl: Annotated[int, typer.Option(help="Explicit 60-86400 second lease/offer duration.")] = 3600,
    new_owner: Annotated[str | None, typer.Option(help="Receiving owner for an offer.")] = None,
    token: Annotated[str | None, typer.Option(help="Offer nonce supplied to receiver acceptance.")] = None,
    reason: Annotated[str | None, typer.Option(help="Independent abandoned-owner recovery findings.")] = None,
    accept_uncertain: Annotated[
        bool, typer.Option(help="Explicitly accept transfer of retained unresolved effects.")
    ] = False,
    state_root: Annotated[Path | None, typer.Option(help="Private registry.")] = None,
) -> None:
    """Coordinate expiration, renewal, accepted handoff and abandoned-owner recovery."""
    _emit(
        lib.lease(instance_id, owner, action, generation, ttl, new_owner, token, reason, accept_uncertain, state_root)
    )


@app.command()
def capture(
    instance_id: Annotated[str, typer.Option(help="Stopped managed instance.")],
    name: Annotated[str, typer.Option(help="New baseline name.")],
    owner: Annotated[str, typer.Option(help="Current work owner.")],
    generation: Annotated[int | None, typer.Option(help="Expected generation; required when leased.")] = None,
    fidelity: Annotated[str, typer.Option(help="Actual preparation level; defaults to prepared.")] = "prepared",
    state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None,
) -> None:
    """Capture a stopped instance as a new immutable baseline."""
    _emit(lib.capture(instance_id, name, owner, state_root, fidelity, generation))


@app.command()
def desktop(
    instance_id: Annotated[str, typer.Option(help="Managed instance identity.")],
    state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None,
) -> None:
    """Return a private display connection; distinguish channel from OS readiness."""
    _emit(lib.desktop(instance_id, state_root))


@app.command()
def measure(
    baseline_id: Annotated[str, typer.Option(help="Exact approved private baseline name.")],
    operation_id: Annotated[str, typer.Option(help="Stable measurement identity; unfinished work never replays.")],
    owner: Annotated[str, typer.Option(help="Measurement work owner.")],
    runs: Annotated[int, typer.Option(help="Sequential trial count,1-5.")] = 3,
    checks: Annotated[Path | None, typer.Option(help="Caller-owned read-only readiness checks JSON.")] = None,
    continuity: Annotated[bool, typer.Option(help="Measure suspend/resume and cold restart.")] = True,
    capture: Annotated[
        bool, typer.Option(help="Measure graceful stopped capture; protected images remain private.")
    ] = False,
    force_stop: Annotated[bool, typer.Option(help="Explicit forced cold stop; incompatible with capture.")] = False,
    action: Annotated[str, typer.Option(help="plan(default), run or report.")] = "plan",
    state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None,
) -> None:
    """Measure sequential owned guest lifecycle, readiness and storage without replay."""
    _emit(
        lib.measure(
            baseline_id,
            operation_id,
            owner,
            runs,
            lib.parse_readiness_checks(_read(checks)) if checks else None,
            continuity,
            capture,
            force_stop,
            action,
            state_root,
        )
    )


@app.command()
def readiness(
    instance_id: Annotated[str, typer.Option(help="Managed instance identity.")],
    owner: Annotated[str, typer.Option(help="Current work owner.")],
    generation: Annotated[int | None, typer.Option(help="Expected generation; required for leased probes.")] = None,
    checks: Annotated[Path | None, typer.Option(help="Explicit caller-owned guest readiness checks JSON.")] = None,
    history: Annotated[bool, typer.Option(help="Return latest observations and current-run applicability.")] = False,
    state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None,
) -> None:
    """Observe display, OS boot, login and application readiness separately."""
    _emit(
        lib.readiness(
            instance_id,
            owner,
            lib.parse_readiness_checks(_read(checks)) if checks else None,
            state_root,
            history,
            generation,
        )
    )


@app.command("exec")
def execute(
    instance_id: Annotated[str, typer.Option(help="Managed instance identity.")],
    owner: Annotated[str, typer.Option(help="Current work owner.")],
    argv: Annotated[list[str], typer.Argument(help="Guest executable and arguments; use -- before argv.")],
    timeout: Annotated[float, typer.Option(help="Bounded guest execution timeout in seconds.")] = 60,
    generation: Annotated[int | None, typer.Option(help="Expected owner generation.")] = None,
    state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None,
) -> None:
    """Execute only inside a disclosed guest-agent baseline."""
    result = lib.execute(instance_id, argv, owner, timeout, generation, state_root)
    _emit(result)
    if result.exit_code:
        raise typer.Exit(1)


@app.command()
def transfer(
    instance_id: Annotated[str, typer.Option(help="Managed instance identity.")],
    direction: Annotated[str, typer.Option(help="upload or export.")],
    guest_path: Annotated[str, typer.Option(help="Explicit file below the guest staging root.")],
    owner: Annotated[str, typer.Option(help="Current work owner.")],
    source: Annotated[Path | None, typer.Option(help="Authorized regular host input for upload only.")] = None,
    state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None,
    generation: Annotated[int | None, typer.Option(help="Optional current ownership generation fence.")] = None,
) -> None:
    """Stage bounded files without host mounts or automatic adoption."""
    _emit(lib.transfer(instance_id, direction, guest_path, owner, source, state_root, generation))


@app.command("source-resolve")
def source_resolve(
    os_name: Annotated[str, typer.Option(help="ubuntu, macos or windows.")],
    architecture: Annotated[str, typer.Option(help="arm64 or x86_64.")],
    selector: Annotated[
        str, typer.Option(help="latest-stable, latest-lts (Ubuntu), or pinned release.")
    ] = "latest-stable",
    state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None,
) -> None:
    """Resolve an exact release and media provenance from official sources."""
    _emit(lib.source_resolve(os_name, architecture, selector, state_root))


@app.command("source-fetch")
def source_fetch(
    record: Annotated[Path, typer.Option(help="SourceRecord JSON with an official published SHA256.")],
    state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None,
) -> None:
    """Fetch bounded official media and verify its pinned checksum."""
    _emit(lib.source_fetch(lib.parse_source_record(_read(record)), state_root))


@app.command("source-onboard")
def source_onboard(
    name: Annotated[str, typer.Option(help="Baseline name; cleanup uses the exact saved name.")],
    operation_id: Annotated[str, typer.Option(help="Stable source onboarding operation identity.")],
    record: Annotated[
        Path | None, typer.Option(help="Exact source-resolve JSON; omit with --preset or for cleanup.")
    ] = None,
    spec: Annotated[
        Path | None, typer.Option(help="Matching BootSpec JSON; omit with --preset or for cleanup.")
    ] = None,
    preset: Annotated[
        str | None,
        typer.Option(help="ubuntu-command or ubuntu-reach-dtu: reviewed Ubuntu/Python/QGA presets."),
    ] = None,
    architecture: Annotated[str | None, typer.Option(help="Preset native architecture; defaults to this host.")] = None,
    firmware: Annotated[
        Path | None, typer.Option(help="Preset ARM UEFI code file; never downloaded automatically.")
    ] = None,
    firmware_vars: Annotated[Path | None, typer.Option(help="Preset ARM UEFI variable template.")] = None,
    action: Annotated[str, typer.Option(help="plan, apply, status, reconcile or unpin.")] = "plan",
    license_eligible: Annotated[bool, typer.Option(help="Explicit intended-use licensing declaration.")] = False,
    no_charge: Annotated[bool, typer.Option(help="Explicit no-charge declaration.")] = False,
    rationale: Annotated[str, typer.Option(help="Reviewed licensing/engine/media rationale.")] = "",
    state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None,
) -> None:
    """Connect pinned official cloud media to a protected private baseline."""
    _emit(
        lib.source_onboard(
            lib.parse_source_record(_read(record)) if record else None,
            name,
            operation_id,
            lib.parse_boot_spec(_read(spec)) if spec else None,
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
    )


@app.command("source-qualify")
def source_qualify(
    operation_id: Annotated[str, typer.Option(help="Completed source onboarding operation.")],
    instance_id: Annotated[str, typer.Option(help="Owned direct clone of that source revision.")],
    owner: Annotated[str, typer.Option(help="Current work owner.")],
    generation: Annotated[int | None, typer.Option(help="Current generation; required for leased effects.")] = None,
    state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None,
) -> None:
    """Connect one prepared guest identity observation to its imported official source."""
    _emit(lib.source_qualify(operation_id, instance_id, owner, generation, state_root))


@app.command()
def plan(
    intent: Annotated[str, typer.Argument(help="Natural-language environment objective.")],
    inventory: Annotated[Path | None, typer.Option(help="Inventory JSON; omit to observe the local registry.")] = None,
    request: Annotated[Path | None, typer.Option(help="Optional immutable hard-requirements JSON.")] = None,
    context: Annotated[Path | None, typer.Option(help="Optional UTF-8 context file passed as data.")] = None,
    model: Annotated[str | None, typer.Option(help="Configured model identifier.")] = None,
    timeout: Annotated[float, typer.Option(help="Bounded model request timeout.")] = 90,
    state_root: Annotated[Path | None, typer.Option(help="Local registry when no inventory file is supplied.")] = None,
) -> None:
    """Interpret intent with a tool-free model, then validate the typed proposal."""
    import asyncio

    _emit(
        asyncio.run(
            lib.plan(
                intent,
                lib.parse_inventory(_read(inventory)) if inventory else lib.inventory(state_root),
                requirements=lib.parse_request(_read(request)) if request else None,
                context=_read(context) if context else None,
                model=model,
                timeout=timeout,
            )
        )
    )


@app.command()
def agent(
    objective: Annotated[str, typer.Argument(help="Bounded guest-only experimental objective.")],
    instance_id: Annotated[str, typer.Option(help="Owned running guest-agent instance.")],
    owner: Annotated[str, typer.Option(help="Current work owner.")],
    generation: Annotated[int | None, typer.Option(help="Expected generation; required when leased.")] = None,
    context: Annotated[Path | None, typer.Option(help="Explicit context data file.")] = None,
    max_turns: Annotated[int, typer.Option(help="Hard turn budget, 1 to 10.")] = 3,
    model: Annotated[str | None, typer.Option(help="Configured model identifier.")] = None,
    verification: Annotated[
        Path | None, typer.Option(help="Caller-owned verification JSON with argv and optional timeout.")
    ] = None,
    state_root: Annotated[Path | None, typer.Option(help="Private managed state directory.")] = None,
) -> None:
    """Run a bounded model loop whose only action executes in the owned VM."""
    import asyncio

    _emit(
        asyncio.run(
            lib.agent(
                instance_id,
                owner,
                objective,
                context=_read(context) if context else None,
                max_turns=max_turns,
                state_root=state_root,
                model=model,
                verification=lib.parse_verification(_read(verification)) if verification else None,
                generation=generation,
            )
        )
    )


@app.command("windows-sandbox")
def windows_sandbox(
    action: Annotated[
        str, typer.Option(help="config, discover, start, inspect, connect, destroy or export.")
    ] = "config",
    owner: Annotated[str, typer.Option(help="Work owner; required for native session operations.")] = "",
    operation_id: Annotated[
        str | None, typer.Option(help="Persisted operation id for native start or inspection after a lost response.")
    ] = None,
    session_id: Annotated[str | None, typer.Option(help="Owned native UUID for inspect/connect/destroy.")] = None,
    memory_mb: Annotated[int, typer.Option(help="Guest memory allocation, 2048-65536 MiB.")] = 4096,
    state_root: Annotated[Path | None, typer.Option(help="Private Windows native-session registry.")] = None,
    input_file: Annotated[
        list[Path] | None,
        typer.Option(help="Explicit installer file copied into read-only guest input; repeat for each file."),
    ] = None,
    allow_output: Annotated[
        bool, typer.Option(help="Create one empty operation-owned writable result folder.")
    ] = False,
    output_name: Annotated[
        str | None, typer.Option(help="One plain result filename to export after confirmed guest disposal.")
    ] = None,
    networking: Annotated[
        str,
        typer.Option(
            help="disable (default) or enable ordinary Windows networking for config/start; can reach host/LAN."
        ),
    ] = "disable",
) -> None:
    """Use an already installed Windows Sandbox client for disposable desktops."""
    _emit(
        lib.windows_sandbox(
            action,
            owner,
            operation_id,
            session_id,
            memory_mb,
            state_root,
            input_file,
            allow_output,
            output_name,
            networking=networking,
        )
    )


@app.command("task-create")
def task_create(
    objective: Annotated[str, typer.Argument(help="Bounded guest-only objective.")],
    task_id: Annotated[str, typer.Option(help="Stable task identity; retries do not run it.")],
    instance_id: Annotated[str, typer.Option(help="Owned running automation instance.")],
    owner: Annotated[str, typer.Option(help="Current work owner.")],
    generation: Annotated[int | None, typer.Option(help="Expected generation; required when leased.")] = None,
    context: Annotated[Path | None, typer.Option(help="Explicit context data file.")] = None,
    max_turns: Annotated[int, typer.Option(help="Initial model-call budget, 1-10.")] = 3,
    verification: Annotated[Path | None, typer.Option(help="Caller-owned verification JSON.")] = None,
    executor: Annotated[str, typer.Option(help="host controller or prepared guest worker; host or guest.")] = "host",
    state_root: Annotated[Path | None, typer.Option(help="Private registry.")] = None,
) -> None:
    """Record a durable guest task without configuring a model or executing work."""
    _emit(
        lib.task_create(
            task_id,
            instance_id,
            owner,
            objective,
            _read(context) if context else None,
            max_turns,
            lib.parse_verification(_read(verification)) if verification else None,
            state_root,
            executor,
            generation,
        )
    )


@app.command("task-control")
def task_control(
    task_id: Annotated[str, typer.Option(help="Recorded task identity.")],
    owner: Annotated[str, typer.Option(help="Current work owner.")],
    action: Annotated[str, typer.Option(help="show, cancel, steer or review.")] = "show",
    message: Annotated[str | None, typer.Option(help="Explicit steering or independent uncertainty review.")] = None,
    after: Annotated[int, typer.Option(help="Read events after this cursor.")] = 0,
    state_root: Annotated[Path | None, typer.Option(help="Private registry.")] = None,
) -> None:
    """Inspect progress, request cooperative cancellation, steer or review uncertainty."""
    _emit(lib.task_control(task_id, owner, action, message, state_root, after))


@app.command("task-run")
def task_run(
    task_id: Annotated[str, typer.Option(help="Recorded task identity.")],
    owner: Annotated[str, typer.Option(help="Current work owner.")],
    additional_turns: Annotated[int, typer.Option(help="Explicit extra model calls, 0-10; total at most 100.")] = 0,
    model: Annotated[str | None, typer.Option(help="Authorized model identifier.")] = None,
    state_root: Annotated[Path | None, typer.Option(help="Private registry.")] = None,
) -> None:
    """Run or explicitly continue a task; stored guest commands are never replayed."""
    import asyncio

    _emit(asyncio.run(lib.task_run(task_id, owner, state_root, model=model, additional_turns=additional_turns)))


@app.command()
def inventory(state_root: Annotated[Path | None, typer.Option(help="Private registry to observe.")] = None) -> None:
    """Observe local baselines, engine prerequisites, capacity and approvals."""
    _emit(lib.inventory(state_root))


@app.command("baseline-approve")
def baseline_approve(
    baseline_id: Annotated[str, typer.Option(help="Imported baseline identity.")],
    revision: Annotated[int, typer.Option(help="Exact immutable revision.")],
    rationale: Annotated[str, typer.Option(help="Intended-use licensing/cost determination.")],
    license_eligible: Annotated[bool, typer.Option(help="Explicit operator license eligibility declaration.")] = False,
    no_charge: Annotated[bool, typer.Option(help="Explicit no-charge intended-use declaration.")] = False,
    state_root: Annotated[Path | None, typer.Option(help="Private registry.")] = None,
) -> None:
    """Record or revoke explicit licensing/cost approval for one baseline revision."""
    _emit(lib.baseline_approve(baseline_id, revision, license_eligible, no_charge, rationale, state_root))


@app.command()
def select(
    request: Annotated[Path, typer.Option(help="Typed environment requirements JSON.")],
    candidate_id: Annotated[
        str | None, typer.Option(help="Optional candidate, still subject to all requirements.")
    ] = None,
    state_root: Annotated[Path | None, typer.Option(help="Private registry.")] = None,
) -> None:
    """Resolve and select from local inventory without creating a guest."""
    _emit(lib.select(lib.parse_request(_read(request)), state_root, candidate_id))


@app.command()
def launch(
    request: Annotated[Path, typer.Option(help="Typed environment requirements JSON.")],
    operation_id: Annotated[str, typer.Option(help="Caller-persisted unique launch operation.")],
    owner: Annotated[str, typer.Option(help="Work owner.")],
    retention: Annotated[str, typer.Option(help="destroy, retain-on-failure, persistent or park.")] = "destroy",
    candidate_id: Annotated[str | None, typer.Option(help="Optional eligible local candidate.")] = None,
    state_root: Annotated[Path | None, typer.Option(help="Private registry.")] = None,
) -> None:
    """Select an eligible local baseline, pin the choice and create one owned environment."""
    _emit(lib.launch(lib.parse_request(_read(request)), operation_id, owner, state_root, retention, candidate_id))


@app.command()
def recover(
    instance_id: Annotated[str, typer.Option(help="Owned instance to inspect or reconcile.")],
    owner: Annotated[str, typer.Option(help="Current work owner.")],
    generation: Annotated[
        int | None, typer.Option(help="Required current generation for any changing resolution.")
    ] = None,
    resolution: Annotated[
        str,
        typer.Option(
            help="observe, reconcile, finalize-suspend, discard-incomplete-save, discard-capture or discard-instance."
        ),
    ] = "observe",
    state_root: Annotated[Path | None, typer.Option(help="Private registry.")] = None,
) -> None:
    """Observe and explicitly reconcile uncertain effects without replay."""
    _emit(lib.recover(instance_id, owner, generation, resolution, state_root))


def main() -> int:
    # A Windows console or pipe defaults to a legacy code page, which cannot encode much of what a tool prints.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8")
    try:
        app()
    except SandboxComputerError as error:
        typer.echo(
            json.dumps(
                {
                    "error": {
                        "code": error.code,
                        "message": error.message,
                        "remedy": error.remedy,
                        "details": error.details,
                    }
                }
            ),
            err=True,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
