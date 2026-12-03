from typing import Literal, NamedTuple, Self

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, model_validator

SEMVER_PATTERN = r"^\d+\.\d+\.\d+$"
SLUG_PATTERN = r"^[a-z0-9]+(-[a-z0-9]+)*$"


class SandboxComputerError(Exception):
    """Raised for any failure the library can name and explain how to fix.

    `code` is stable and kebab-case, for a caller to branch on; `message` says what went wrong and `remedy` how to
    fix it.
    """

    def __init__(self, code: str, message: str, remedy: str, details: dict[str, object] | None = None) -> None:
        super().__init__(code, message, remedy)
        self.code = code
        self.message = message
        self.remedy = remedy
        self.details = details or {}

    def __str__(self) -> str:
        return f"{self.message} {self.remedy}"


# region: Manifest


class ManifestRequirement(BaseModel):
    """One environment prerequisite; `install` references documentation, never a command."""

    name: str
    purpose: str
    install: str
    optional: bool = False


class Manifest(BaseModel):
    """The structured form of SMART_TOOL.md."""

    smart_tool_format: int
    name: str = Field(pattern=SLUG_PATTERN)
    version: str = Field(pattern=SEMVER_PATTERN)
    description: str
    use_cases: list[str]
    platforms: list[str]
    requires: list[ManifestRequirement] = Field(default_factory=list)
    body: str = Field(description="The Markdown below the frontmatter: the skill `--help` renders")


# endregion


GuestOS = Literal["macos", "windows", "linux"]
Architecture = Literal["arm64", "x86_64", "x86_32"]
ExecutionMode = Literal["native", "emulated"]
Fidelity = Literal["first-boot", "minimally-onboarded", "prepared"]
ThreatProfile = Literal["installer", "automation", "hostile-guest"]


def _default_profiles() -> list[ThreatProfile]:
    return ["installer"]


Isolation = Literal["workspace", "container", "vm", "emulated-vm"]
Operation = Literal["clone", "start", "stop", "suspend", "resume", "destroy", "desktop", "exec"]
Restriction = Literal[
    "no-host-mounts",
    "no-host-credentials",
    "no-host-privileged-interfaces",
    "deny-host-lan",
    "deny-network",
    "internet-only",
]


class DataModel(BaseModel):
    """Reject unknown fields and coercion at request and inventory boundaries."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class EnvironmentRequest(DataModel):
    """Hard requirements only; inventory selection has no provisioning side effects."""

    guest_os: GuestOS
    guest_architecture: Architecture | None = None
    execution_mode: ExecutionMode | None = None
    guest_release: str | None = Field(default=None, min_length=1)
    fidelity: Fidelity | None = None
    isolation: Isolation = "vm"
    desktop: bool = False
    network: Literal["none", "internet-only"] = "none"
    profile: ThreatProfile = "installer"
    clone_identity: Literal["retained-private", "unique-os"] = "retained-private"
    source_identity: Literal["declared", "observed-instance"] = "declared"
    required_operations: list[Operation] = Field(default_factory=list)
    distribution: str | None = Field(default=None, min_length=1)
    memory_mb: int | None = Field(default=None, ge=256, le=65536)
    cpus: int | None = Field(default=None, ge=1, le=32)
    disk_size_gb: int | None = Field(default=None, ge=1, le=2048)
    host_ids: list[str] = Field(default_factory=list)
    max_hourly_cost: float = Field(default=0.0, ge=0, allow_inf_nan=False)
    preferred_engines: list[str] = Field(
        default_factory=list,
        validation_alias=AliasChoices("preferred_engines", "preferred_providers"),
        serialization_alias="preferred_providers",
    )

    @property
    def preferred_providers(self) -> list[str]:
        """Legacy Python attribute; new integrations use preferred_engines."""
        return self.preferred_engines


class Baseline(DataModel):
    """Identity and declared preparation of one immutable baseline revision."""

    id: str = Field(min_length=1)
    revision: int = Field(ge=1)
    fidelity: Fidelity


class Candidate(DataModel):
    """An inventory claim; supplying it does not establish engine behavior."""

    id: str = Field(min_length=1)
    host_id: str = Field(min_length=1)
    host_os: GuestOS
    host_architecture: Architecture
    engine: str = Field(
        min_length=1, validation_alias=AliasChoices("engine", "provider"), serialization_alias="provider"
    )
    guest_os: GuestOS
    guest_architecture: Architecture
    guest_release: str = Field(min_length=1)
    execution_mode: ExecutionMode
    application_translation: list[Architecture] = Field(default_factory=list)
    baseline: Baseline
    isolation: Isolation
    desktop: bool = False
    no_charge: bool = False
    license_eligible: bool = False
    operations: list[Operation] = Field(default_factory=list)
    restrictions: list[Restriction] = Field(default_factory=list)
    missing_prerequisites: list[str] = Field(default_factory=list)
    distribution: str | None = None
    memory_mb: int | None = Field(default=None, ge=256)
    cpus: int | None = Field(default=None, ge=1)
    disk_size_gb: int | None = Field(default=None, ge=1)
    hourly_cost: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    evidence: list[str] = Field(default_factory=list)
    engine_version: str | None = Field(
        default=None,
        validation_alias=AliasChoices("engine_version", "provider_version"),
        serialization_alias="provider_version",
    )

    @property
    def provider(self) -> str:
        """Legacy Python attribute; new integrations use engine."""
        return self.engine

    @property
    def provider_version(self) -> str | None:
        """Legacy Python attribute; new integrations use engine_version."""
        return self.engine_version

    profiles: list[ThreatProfile] = Field(default_factory=_default_profiles)
    source_identity_observed: bool = False

    @model_validator(mode="after")
    def coherent_execution(self) -> Self:
        if self.execution_mode == "native" and self.host_architecture != self.guest_architecture:
            raise ValueError("Native execution requires the same host and guest architecture.")
        return self


class Inventory(DataModel):
    """Explicit test or unverified reported inventory; no live verification implied."""

    schema_version: Literal[1] = 1
    kind: Literal["test", "reported", "local"]
    candidates: list[Candidate]
    observed_at: str | None = None
    host_id: str | None = None
    available_memory_mb: int | None = None
    free_storage_mb: int | None = None
    logical_cpus: int | None = None
    unavailable_baselines: list[dict[str, str]] = Field(default_factory=list)

    @model_validator(mode="after")
    def unique_ids(self) -> Self:
        ids = [candidate.id for candidate in self.candidates]
        if len(ids) != len(set(ids)):
            raise ValueError("Candidate ids must be unique within the inventory.")
        return self


class Exclusion(DataModel):
    code: str
    message: str
    remedy: str


class CandidateDecision(DataModel):
    candidate: Candidate
    reasons: list[Exclusion]

    @property
    def eligible(self) -> bool:
        return not self.reasons


class ValidationReport(DataModel):
    """Eligibility relative to supplied claims, never a containment certificate."""

    inventory_kind: Literal["test", "reported", "local"]
    evidence: Literal["supplied-inventory-only"] = "supplied-inventory-only"
    request: EnvironmentRequest
    eligible: list[Candidate]
    excluded: list[CandidateDecision]
    limitations: list[str] = Field(
        default_factory=lambda: [
            "No engine was contacted and no environment was created.",
            "Inventory claims, licensing, OS identity and policy enforcement were not independently verified.",
        ]
    )


class HostFacts(DataModel):
    host_os: str
    architecture: str
    python_version: str
    tool_version: str
    engine_discovery: Literal["not-requested"] = Field(
        default="not-requested", validation_alias=AliasChoices("engine_discovery", "provider_discovery")
    )
    virtualization: Literal["unverified"] = "unverified"
    verified_operations: list[Operation] = Field(default_factory=list)


# region: Skill


class Capability(NamedTuple):
    """One capability of the tool: its line in the skill's capability list and its own skill."""

    name: str
    summary: str
    model_backed: bool
    skill: str  # the capability's skill body, a Markdown file relative to the skill directory
    resources: tuple[str, ...] = ()  # the files and folders that skill refers to, relative to the skill directory


# endregion
