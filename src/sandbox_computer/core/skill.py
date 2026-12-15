"""Skill: what the tool tells an agent that has decided to drive it."""

from importlib.metadata import metadata
from importlib.metadata import version as distribution_version
from pathlib import Path

from sandbox_computer.core.manifest import MANIFEST_PATH, load_manifest
from sandbox_computer.schemas import Capability, SandboxComputerError

DISTRIBUTION = "sandbox-computer"

# One table drives the skill's capability list, so it cannot drift from what the CLI exposes.
# Every capability added to the library gets a row here, naming the capability's own skill:
# the Markdown in the `skills/` folder beside its code, at `capabilities/<name>/skills/skill_<capability>.md`.
CAPABILITIES = (
    Capability(
        "remote-call",
        "Call a closed library operation on an explicitly pinned trusted SSH host.",
        False,
        "capabilities/remote/skills/skill_remote_call.md",
        resources=("capabilities/remote/remote.py",),
    ),
    Capability(
        "remote-serve",
        "Serve one fixed versioned request within an authenticated SSH process.",
        False,
        "capabilities/remote/skills/skill_remote_serve.md",
    ),
    Capability(
        "diagnose",
        "Observe owned metadata or explicitly probe prepared Linux without repair.",
        False,
        "capabilities/maintenance/skills/skill_diagnose.md",
    ),
    Capability(
        "checkpoint",
        "Plan or journal one protected stopped-disk checkpoint without replay.",
        False,
        "capabilities/maintenance/skills/skill_checkpoint.md",
    ),
    Capability(
        "schedule",
        "Queue and explicitly run one-shot fenced diagnosis or stopped checkpoints.",
        False,
        "capabilities/maintenance/skills/skill_schedule.md",
    ),
    Capability(
        "prune",
        "Explicitly and safely prune expired/abandoned VMs, orphaned Tart dirs and scratch storage.",
        False,
        "capabilities/maintenance/skills/skill_prune.md",
    ),
    Capability(
        "adapter-call",
        "Dispatch a closed deterministic operation with startup-bound owner and state.",
        False,
        "capabilities/adapter/skills/skill_adapter_call.md",
        resources=("capabilities/adapter/adapter.py",),
    ),
    Capability(
        "serve-mcp",
        "Serve optional local stdio MCP tools using the existing library boundary.",
        False,
        "capabilities/adapter/skills/skill_serve_mcp.md",
    ),
    Capability(
        "baseline-manage",
        "Inspect evidence and protect, retire, quarantine or explicitly purge unreferenced revisions.",
        False,
        "capabilities/baselines/skills/skill_baseline_manage.md",
    ),
    Capability(
        "baseline-observe",
        "Record scoped live guest identity and preparation inventory without raw machine identifiers.",
        False,
        "capabilities/baselines/skills/skill_baseline_observe.md",
    ),
    Capability(
        "lease",
        "Coordinate expiry/renewal, receiving-owner handoff and abandoned-owner recovery.",
        False,
        "capabilities/lease/skills/skill_lease.md",
    ),
    Capability(
        "task-create",
        "Record a durable owned guest task without model calls.",
        False,
        "capabilities/tasks/skills/skill_task_create.md",
    ),
    Capability(
        "task-control",
        "Read durable progress, cancel, steer or review uncertain guest effects.",
        False,
        "capabilities/tasks/skills/skill_task_control.md",
    ),
    Capability(
        "task-run",
        "Run or continue a durable bounded model task without replaying stored commands.",
        True,
        "capabilities/tasks/skills/skill_task_run.md",
    ),
    Capability(
        "policy",
        "Describe enforced threat profiles, assumptions, credential boundaries and unavailable guarantees.",
        False,
        "capabilities/policy/skills/skill_policy.md",
    ),
    Capability(
        "readiness",
        "Observe display, boot, login and application readiness independently.",
        False,
        "capabilities/readiness/skills/skill_readiness.md",
    ),
    Capability(
        "recover",
        "Observe or explicitly reconcile uncertain owned effects without replay.",
        False,
        "capabilities/recovery/skills/skill_recover.md",
    ),
    Capability(
        "inventory",
        "Observe local baseline/engine prerequisites, resources and approvals.",
        False,
        "capabilities/environments/skills/skill_inventory.md",
    ),
    Capability(
        "baseline-approve",
        "Record intended-use licensing and no-charge declarations for an immutable revision.",
        False,
        "capabilities/environments/skills/skill_baseline_approve.md",
    ),
    Capability(
        "select",
        "Resolve and rank eligible local baselines without creating a guest.",
        False,
        "capabilities/environments/skills/skill_select.md",
    ),
    Capability(
        "launch",
        "Select a local baseline and create one owned instance with a durable pinned choice.",
        False,
        "capabilities/environments/skills/skill_launch.md",
    ),
    Capability(
        "windows-sandbox",
        "Use Windows Sandbox desktops, offline by default, with explicit networking, copied installer files and post-disposal result export options.",
        model_backed=False,
        skill="capabilities/windows_sandbox/skills/skill_windows_sandbox.md",
    ),
    Capability(
        "manifest", "Print the tool's manifest as JSON.", model_backed=False, skill="core/skills/skill_manifest.md"
    ),
    Capability(
        "discover",
        "Read local host facts; engine capabilities remain unverified.",
        model_backed=False,
        skill="capabilities/discover/skills/skill_discover.md",
    ),
    Capability(
        "validate",
        "Validate requirements against a supplied test or reported inventory.",
        model_backed=False,
        skill="capabilities/validate/skills/skill_validate.md",
        resources=("schemas.py",),
    ),
    Capability(
        "engines",
        "Discover installed engines and adapter limitations. Deterministic.",
        model_backed=False,
        skill="capabilities/lifecycle/skills/skill_engines.md",
    ),
    Capability(
        "baseline-import",
        "Import explicit source media as an immutable baseline revision.",
        model_backed=False,
        skill="capabilities/lifecycle/skills/skill_baseline_import.md",
    ),
    Capability(
        "baselines",
        "List recorded baseline revisions.",
        model_backed=False,
        skill="capabilities/lifecycle/skills/skill_baselines.md",
    ),
    Capability(
        "macos-create",
        "Restore a first-boot macOS source image on Apple Silicon.",
        model_backed=False,
        skill="capabilities/lifecycle/skills/skill_macos_create.md",
    ),
    Capability(
        "acquire",
        "Clone and start an independent instance; report guest-agent or display-channel readiness.",
        model_backed=False,
        skill="capabilities/lifecycle/skills/skill_acquire.md",
    ),
    Capability(
        "prepare-macos",
        "Explicitly onboard a macOS guest with a generated local account and SSH disabled.",
        model_backed=False,
        skill="capabilities/lifecycle/skills/skill_prepare_macos.md",
    ),
    Capability(
        "instances",
        "List observed managed instances without changing guest state.",
        model_backed=False,
        skill="capabilities/lifecycle/skills/skill_instances.md",
    ),
    Capability(
        "inspect",
        "Inspect engine observations, ownership and saved lifecycle state.",
        model_backed=False,
        skill="capabilities/lifecycle/skills/skill_inspect.md",
    ),
    Capability(
        "start",
        "Apply the managed start operation. Deterministic.",
        model_backed=False,
        skill="capabilities/lifecycle/skills/skill_start.md",
    ),
    Capability(
        "stop",
        "Apply the managed stop operation. Deterministic.",
        model_backed=False,
        skill="capabilities/lifecycle/skills/skill_stop.md",
    ),
    Capability(
        "suspend",
        "Apply the managed suspend operation. Deterministic.",
        model_backed=False,
        skill="capabilities/lifecycle/skills/skill_suspend.md",
    ),
    Capability(
        "resume",
        "Apply the managed resume operation. Deterministic.",
        model_backed=False,
        skill="capabilities/lifecycle/skills/skill_resume.md",
    ),
    Capability(
        "release",
        "Apply the managed release operation. Deterministic.",
        model_backed=False,
        skill="capabilities/lifecycle/skills/skill_release.md",
    ),
    Capability(
        "destroy",
        "Apply the managed destroy operation. Deterministic.",
        model_backed=False,
        skill="capabilities/lifecycle/skills/skill_destroy.md",
    ),
    Capability(
        "claim",
        "Explain retired one-step transfer; use lease offer and receiving acceptance.",
        model_backed=False,
        skill="capabilities/lifecycle/skills/skill_claim.md",
    ),
    Capability(
        "capture",
        "Capture a stopped instance as a new immutable baseline.",
        model_backed=False,
        skill="capabilities/lifecycle/skills/skill_capture.md",
    ),
    Capability(
        "desktop",
        "Return a private display connection; distinguish channel from OS readiness.",
        model_backed=False,
        skill="capabilities/lifecycle/skills/skill_desktop.md",
    ),
    Capability(
        "exec",
        "Execute only inside a disclosed guest-agent baseline.",
        model_backed=False,
        skill="capabilities/lifecycle/skills/skill_exec.md",
    ),
    Capability(
        "transfer",
        "Stage bounded files without host mounts or automatic adoption.",
        model_backed=False,
        skill="capabilities/transfer/skills/skill_transfer.md",
    ),
    Capability(
        "measure",
        "Measure sequential owned guest lifecycle, readiness and storage without replay.",
        model_backed=False,
        skill="capabilities/measure/skills/skill_measure.md",
    ),
    Capability(
        "source-resolve",
        "Resolve an exact release and media provenance from official sources.",
        model_backed=False,
        skill="capabilities/sources/skills/skill_source_resolve.md",
    ),
    Capability(
        "source-fetch",
        "Fetch bounded official media and verify its pinned checksum.",
        model_backed=False,
        skill="capabilities/sources/skills/skill_source_fetch.md",
    ),
    Capability(
        "source-onboard",
        "Prepare the fixed offline Ubuntu command preset or import pinned official cloud media; never boot implicitly.",
        model_backed=False,
        skill="capabilities/sources/skills/skill_source_onboard.md",
    ),
    Capability(
        "source-qualify",
        "Connect one prepared guest identity observation to its imported official source.",
        model_backed=False,
        skill="capabilities/sources/skills/skill_source_qualify.md",
    ),
    Capability(
        "plan",
        "Interpret intent with a tool-free model, then validate the typed proposal.",
        model_backed=True,
        skill="capabilities/plan/skills/skill_plan.md",
    ),
    Capability(
        "agent",
        "Run a bounded model loop whose only action executes in the owned VM.",
        model_backed=True,
        skill="capabilities/agent/skills/skill_agent.md",
    ),
)

# Paths relative to the skill directory. Both ship inside the package, so both resolve after installation.
SKILL_RESOURCES = ("SMART_TOOL.md", "lib.py")


def skill_directory() -> Path:
    """The installed package root, resolved at runtime, where the tool's own files live."""
    return MANIFEST_PATH.parent.resolve()


def version() -> str:
    """The installed package's version, from its metadata."""
    return distribution_version(DISTRIBUTION)


def repository_url() -> str | None:
    """The tool's canonical source, from the package metadata, or None when the package declares none."""
    for entry in metadata(DISTRIBUTION).get_all("Project-URL") or []:
        label, _, url = str(entry).partition(",")
        if label.strip().lower() == "repository":
            return url.strip()
    return None


def capability(name: str) -> Capability:
    """The capability that answers to `name`, as the skill and the CLI both present it."""
    if name == "providers":
        name = "engines"
    for entry in CAPABILITIES:
        if entry.name == name:
            return entry
    known = ", ".join(entry.name for entry in CAPABILITIES)
    raise SandboxComputerError(
        code="unknown-capability",
        message=f"'{name}' is not a capability of this tool.",
        remedy=f"Name one of: {known}.",
    )


def skill_resources() -> list[str]:
    """The files the skill lists, as paths relative to the skill directory."""
    return _installed(SKILL_RESOURCES)


def skill(capability: str | None = None) -> str:
    """The tool's skill, or one capability's skill when named."""
    if capability is None:
        return _tool_skill()
    return _capability_skill(capability)


def _tool_skill() -> str:
    """The tool's skill: the manifest body, the capability list, and where the tool's files are."""
    manifest = load_manifest()
    body = [
        manifest.body,
        "",
        "## Capabilities",
        "",
        f"Each has its own skill: `{manifest.name} <capability> --help`.",
        "",
    ]
    for entry in CAPABILITIES:
        kind = "model-backed" if entry.model_backed else "deterministic"
        body.append(f"- `{entry.name}` [{kind}] -- {entry.summary}")
    return _document(manifest.name, [], manifest.name, body, skill_resources())


def _capability_skill(name: str) -> str:
    """One capability's skill: the same shape as the tool's, scoped to what it takes, returns, and fails on."""
    entry = capability(name)
    tool = load_manifest().name
    # The body and the resources are checked together, so neither can name a file the package does not ship.
    body_path, *resources = _installed((entry.skill, *entry.resources))
    kind = "Model-backed." if entry.model_backed else "Deterministic."
    body = [kind, "", (skill_directory() / body_path).read_text(encoding="utf-8").strip()]
    return _document(
        f"{tool} {entry.name}",
        [f"Part of `{tool}`; `{tool} --help` is the tool's skill."],
        f"{tool} {entry.name}",
        body,
        resources,
    )


def _document(name: str, header: list[str], heading: str, body: list[str], resources: list[str]) -> str:
    """Render one skill, so the tool's and a capability's cannot drift apart in shape."""
    repository = repository_url()
    lines = [f'<skill_content name="{name}">', f"Skill directory: {skill_directory()}"]
    # A caller that can run the tool cannot always read its files, so the canonical source stands in for them.
    if repository:
        lines.append(f"Repository: {repository}")
    lines.append(f"Version: {version()}")
    lines.append("Relative paths in this skill are relative to the skill directory.")
    lines += header
    lines += ["", f"# {heading}", "", *body]
    if resources:
        lines += ["", "<skill_resources>"]
        lines += [f"  <file>{path}</file>" for path in resources]
        lines.append("</skill_resources>")
    lines.append("</skill_content>")
    return "\n".join(lines)


def _installed(paths: tuple[str, ...]) -> list[str]:
    """The given paths, checked against the installed package so a skill can never name a path that is not there."""
    root = skill_directory()
    missing = [path for path in paths if not (root / path).exists()]
    if missing:
        raise SandboxComputerError(
            code="skill-file-missing",
            message=f"The skill names paths that are not in the installed package: {', '.join(missing)}.",
            remedy=f"Ship them under {root} or drop them from the skill.",
        )
    return list(paths)
