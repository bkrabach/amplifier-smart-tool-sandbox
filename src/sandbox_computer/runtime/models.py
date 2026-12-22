"""Managed identities and persisted engine configuration."""

from pathlib import Path
from typing import Any, Literal

from pydantic import AliasChoices, Field, SerializerFunctionWrapHandler, model_serializer

from sandbox_computer.schemas import Architecture, DataModel, Fidelity, GuestOS, ThreatProfile


class BootSpec(DataModel):
    guest_os: GuestOS
    architecture: Architecture
    release: str = Field(min_length=1)
    build: str | None = None
    fidelity: Fidelity
    source_url: str = Field(min_length=1)
    engine: Literal["qemu", "tart"] = Field(
        default="qemu", validation_alias=AliasChoices("engine", "provider"), serialization_alias="provider"
    )
    disk: Path | None = None
    disk_format: Literal["raw", "qcow2"] = "qcow2"
    kernel: Path | None = None
    initrd: Path | None = None
    firmware: Path | None = None
    firmware_vars: Path | None = None
    cdrom: Path | None = None
    answer_iso: Path | None = None
    disk_size_gb: int = Field(default=16, ge=1, le=2048)
    disk_bus: Literal["virtio", "sata"] = "virtio"
    tpm: bool = False
    tpm_state: Path | None = None
    kernel_args: str = "console=ttyAMA0"
    guest_agent: bool = False
    network_proxy: bool = False
    guest_python: bool = False
    desktop: bool = False
    engine_image: str | None = Field(
        default=None,
        validation_alias=AliasChoices("engine_image", "provider_image"),
        serialization_alias="provider_image",
    )

    @property
    def provider(self) -> str:
        """Legacy Python attribute; new integrations use engine."""
        return self.engine

    @property
    def provider_image(self) -> str | None:
        """Legacy Python attribute; new integrations use engine_image."""
        return self.engine_image

    memory_mb: int = Field(default=1024, ge=256, le=65536)
    cpus: int = Field(default=2, ge=1, le=32)
    accelerator: Literal["kvm", "tcg", "hvf"] = "kvm"
    deviations: list[str] = Field(default_factory=list)
    distribution: str | None = None
    reach_channel: bool = False
    preview_channel: bool = False

    @model_serializer(mode="wrap")
    def _serialize(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        data = handler(self)
        if not self.reach_channel:
            data.pop("reach_channel", None)
        if not self.preview_channel:
            data.pop("preview_channel", None)
        return data


class ManagedBaseline(DataModel):
    id: str
    revision: int
    spec: BootSpec
    sha256: dict[str, str]
    created_at: str
    verification: Literal["unverified", "observed"] = "unverified"
    source_instance_id: str | None = None
    capture_id: str | None = None
    protected: bool = True
    retired: bool = False
    purged: bool = False
    quarantine: str | None = None
    identity_policy: Literal["unknown-private", "retained-private"] = "unknown-private"
    provenance: dict[str, str] = Field(default_factory=dict)
    last_observation_id: str | None = None
    purge_pending: dict[str, str] = Field(default_factory=dict)


class ManagedInstance(DataModel):
    id: str
    operation_id: str
    baseline_id: str
    baseline_revision: int
    owner: str
    generation: int = 1
    state: Literal["creating", "stopped", "starting", "running", "suspended", "failed", "unknown", "destroyed"]
    retention: Literal["destroy", "retain-on-failure", "persistent", "park"] = "destroy"
    network: Literal["none", "internet-only"] = "none"
    profile: ThreatProfile = "installer"
    pid: int | None = None
    process_identity: str | None = None
    created_at: str
    updated_at: str
    connection: dict[str, str] = Field(default_factory=dict)
    error: str | None = None
    pending_action: str | None = None
    pending_context: dict[str, str] = Field(default_factory=dict)
    lease_expires_at: str | None = None
    lease_issued_at: str | None = None
    handoff: dict[str, str] = Field(default_factory=dict)


class ExecutionResult(DataModel):
    instance_id: str
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False


class EngineFacts(DataModel):
    name: str
    installed: bool
    version: str | None = None
    host_compatible: bool
    accelerator_accessible: bool = False
    operations: list[str] = Field(default_factory=list)
    policies: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


# Import compatibility; normal discovery and help use EngineFacts.
ProviderFacts = EngineFacts
