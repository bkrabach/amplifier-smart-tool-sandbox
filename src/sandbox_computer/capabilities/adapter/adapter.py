"""A closed typed boundary shared by optional transports, never a host shell."""

from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, Field, TypeAdapter, ValidationError

from sandbox_computer.schemas import DataModel, EnvironmentRequest, SandboxComputerError


class InventoryCall(DataModel):
    operation: Literal["inventory"]


class PolicyCall(DataModel):
    operation: Literal["policy"]
    profile: Literal["installer", "automation", "hostile-guest"] = "installer"


class SelectCall(DataModel):
    operation: Literal["select"]
    request: EnvironmentRequest
    candidate_id: str | None = None


class LaunchCall(DataModel):
    operation: Literal["launch"]
    request: EnvironmentRequest
    operation_id: str = Field(min_length=1, max_length=128)
    retention: Literal["destroy", "persistent", "retain-on-failure"] = "destroy"
    candidate_id: str | None = None


class InspectCall(DataModel):
    operation: Literal["inspect"]
    instance_id: str = Field(min_length=1, max_length=128)


class ExecuteCall(DataModel):
    operation: Literal["execute"]
    instance_id: str = Field(min_length=1, max_length=128)
    argv: list[str] = Field(min_length=1, max_length=128)
    timeout: float = Field(default=60, gt=0, le=60)
    generation: int = Field(ge=1)


class LifecycleCall(DataModel):
    operation: Literal["lifecycle"]
    instance_id: str = Field(min_length=1, max_length=128)
    action: Literal["start", "stop", "suspend", "resume", "release", "destroy"]
    generation: int = Field(ge=1)
    force: bool = False
    failed: bool = False


class PruneCall(DataModel):
    operation: Literal["prune"]
    dry_run: bool = False
    retain_on_failure_ttl: int = Field(default=86400, ge=0, le=365 * 86400)
    staging_ttl: int = Field(default=86400, ge=0, le=365 * 86400)
    backup_ttl: int = Field(default=14 * 86400, ge=0, le=365 * 86400)
    keep_backups: int = Field(default=1, ge=1, le=100)


AdapterCall = Annotated[
    InventoryCall | PolicyCall | SelectCall | LaunchCall | InspectCall | ExecuteCall | LifecycleCall | PruneCall,
    Field(discriminator="operation"),
]
CALLS = TypeAdapter(AdapterCall)


def call(payload: dict, owner: str, state_root: Path | None = None) -> dict:
    """Validate a fixed operation and delegate all guest semantics to the library."""
    from sandbox_computer import lib

    if not isinstance(owner, str) or not owner.strip() or len(owner) > 128:
        raise SandboxComputerError("adapter-owner-invalid", "An explicit owner is required.", "Bind a nonempty owner.")
    try:
        request = CALLS.validate_python(payload)
    except ValidationError as error:
        raise SandboxComputerError(
            "adapter-input-invalid",
            "Invalid adapter request.",
            "Use the published closed schema.",
            {"validation": str(error)},
        ) from error
    match request:
        case InventoryCall():
            value = lib.inventory(state_root)
        case PolicyCall():
            value = lib.policy(request.profile)
        case SelectCall():
            value = lib.select(request.request, state_root, request.candidate_id)
        case LaunchCall():
            value = lib.launch(
                request.request, request.operation_id, owner, state_root, request.retention, request.candidate_id
            )
        case PruneCall():
            value = lib.prune(
                dry_run=request.dry_run,
                owner=owner,
                retain_on_failure_ttl=request.retain_on_failure_ttl,
                staging_ttl=request.staging_ttl,
                backup_ttl=request.backup_ttl,
                keep_backups=request.keep_backups,
                state_root=state_root,
            )
        case InspectCall() | ExecuteCall() | LifecycleCall():
            observed = lib.inspect(request.instance_id, state_root)
            if observed.owner != owner:
                raise SandboxComputerError(
                    "owner-mismatch", "The instance belongs to another owner.", "Use the accepted current owner."
                )
            match request:
                case InspectCall():
                    value = observed
                case ExecuteCall():
                    value = lib.execute(
                        request.instance_id, request.argv, owner, request.timeout, request.generation, state_root
                    )
                case LifecycleCall():
                    value = lib.lifecycle(
                        request.instance_id,
                        request.action,
                        owner,
                        request.generation,
                        request.force,
                        request.failed,
                        state_root,
                    )
    return {"result": value.model_dump(mode="json") if isinstance(value, BaseModel) else value}


def serve(owner: str, state_root: Path | None = None) -> None:
    """Run only the optional official SDK's stdio server, with startup-bound scope."""
    try:
        from sandbox_computer.capabilities.adapter.mcp_server import server
    except ImportError as error:
        raise SandboxComputerError(
            "mcp-unavailable",
            "The optional MCP adapter is not installed.",
            "Install the matching sandbox-computer[mcp] release.",
        ) from error
    server(owner, state_root).run(transport="stdio")
