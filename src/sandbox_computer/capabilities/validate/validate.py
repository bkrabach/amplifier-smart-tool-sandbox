"""Fail closed against every hard requirement using only explicit inventory data."""

from pydantic import ValidationError

from sandbox_computer.capabilities.policy.policy import policy
from sandbox_computer.schemas import (
    Candidate,
    CandidateDecision,
    EnvironmentRequest,
    Exclusion,
    Inventory,
    Restriction,
    SandboxComputerError,
    ValidationReport,
)

RELEASE_SELECTORS = {"latest", "latest-stable", "latest-lts", "previous-stable", "stable", "lts"}


def parse_request(content: str) -> EnvironmentRequest:
    try:
        return EnvironmentRequest.model_validate_json(content)
    except ValidationError as error:
        raise SandboxComputerError(
            "invalid-request",
            f"Invalid environment request: {error}",
            "Pass a JSON object matching EnvironmentRequest; inspect sandbox-computer validate --help.",
        ) from error


def parse_inventory(content: str) -> Inventory:
    try:
        return Inventory.model_validate_json(content)
    except ValidationError as error:
        raise SandboxComputerError(
            "invalid-inventory",
            f"Invalid inventory: {error}",
            "Provide an explicitly labelled test or reported inventory with unique candidate ids and coherent architectures.",
        ) from error


def validate_request(request: EnvironmentRequest, inventory: Inventory) -> ValidationReport:
    if request.clone_identity == "unique-os":
        raise SandboxComputerError(
            "unsupported-clone-identity",
            "Unique guest OS identity and credential sanitation are not qualified by these templates.",
            "Use explicit private retained-identity work or a separately qualified template; a unique virtual hardware UUID is not proof of a unique OS identity.",
        )
    if request.guest_release and request.guest_release.lower() in RELEASE_SELECTORS:
        raise SandboxComputerError(
            "unresolved-release-selector",
            f"Release selector '{request.guest_release}' has not been resolved.",
            "Use select/launch to resolve it from official sources, or validate an explicitly pinned release.",
        )
    decisions = [
        CandidateDecision(candidate=candidate, reasons=_reasons(request, candidate))
        for candidate in inventory.candidates
    ]
    eligible = [decision.candidate for decision in decisions if decision.eligible]
    preferences = request.preferred_providers
    eligible.sort(
        key=lambda candidate: (
            preferences.index(candidate.provider) if candidate.provider in preferences else len(preferences),
            candidate.hourly_cost or 0,
            candidate.id,
        )
    )
    report = ValidationReport(
        inventory_kind=inventory.kind,
        request=request,
        eligible=eligible,
        excluded=[decision for decision in decisions if not decision.eligible],
    )
    if not report.eligible:
        causes = (
            "; ".join(
                f"{decision.candidate.id}: " + ", ".join(reason.message for reason in decision.reasons)
                for decision in report.excluded
            )
            or "the inventory contains no candidates"
        )
        raise SandboxComputerError(
            "no-eligible-environment",
            f"No candidate satisfies the request: {causes}.",
            "Supply a compatible eligible candidate; inspect details.excluded for reasons and remedies. Do not weaken requirements silently.",
            details=report.model_dump(mode="json"),
        )
    return report


def _reasons(request: EnvironmentRequest, candidate: Candidate) -> list[Exclusion]:
    reasons: list[Exclusion] = []

    def reject(code: str, message: str, remedy: str) -> None:
        reasons.append(Exclusion(code=code, message=message, remedy=remedy))

    if request.source_identity == "observed-instance" and not candidate.source_identity_observed:
        reject(
            "source-identity-unobserved",
            "the pinned official source lineage has no matched direct-child identity observation",
            "Use source-onboard then explicitly source-qualify an owned prepared clone. Observations are historical instance evidence, not parent attestation.",
        )

    profile = policy(request.profile)
    if (
        not profile.available
        or request.profile not in candidate.profiles
        or request.network not in profile.network_choices
    ):
        reject(
            "profile-ineligible",
            "requested threat profile is unavailable or incompatible with this candidate/network",
            "Inspect policy and select an explicitly eligible environment; no stronger protection is inferred from a VM label.",
        )
    if request.profile == "automation" and (
        candidate.provider != "qemu"
        or candidate.guest_os != "linux"
        or candidate.baseline.fidelity != "prepared"
        or "exec" not in candidate.operations
    ):
        reject(
            "profile-ineligible",
            "automation requires a prepared Linux QEMU guest command channel",
            "Choose the disclosed prepared runtime; a profile label cannot add unsupported provider operations.",
        )
    for field in ("guest_os", "guest_architecture", "execution_mode", "guest_release", "isolation"):
        wanted, offered = getattr(request, field), getattr(candidate, field)
        if wanted is not None and wanted != offered:
            reject(
                field.replace("_", "-") + "-mismatch",
                f"{field} requires {wanted}, candidate offers {offered}",
                f"Provide a candidate whose {field} matches the request; application translation does not change guest architecture.",
            )
    if request.fidelity is not None and candidate.baseline.fidelity != request.fidelity:
        reject(
            "fidelity-mismatch",
            f"baseline is {candidate.baseline.fidelity}, requires {request.fidelity}",
            "Select a baseline with the requested preparation level; an onboarded or prepared image cannot stand in for first boot.",
        )
    if request.desktop and not candidate.desktop:
        reject("desktop-unavailable", "interactive desktop is unavailable", "Provide a candidate with desktop access.")
    if not candidate.no_charge and (candidate.hourly_cost is None or candidate.hourly_cost > request.max_hourly_cost):
        reject(
            "cost-ineligible",
            "cost is unknown or exceeds the caller's explicit hourly budget",
            "Declare a no-charge path or an explicitly authorized priced candidate within the request budget.",
        )
    if request.host_ids and candidate.host_id not in request.host_ids:
        reject("host-scope-mismatch", "candidate is outside the allowed hosts", "Select an explicitly allowed host.")
    if request.distribution is not None and candidate.distribution != request.distribution:
        reject(
            "distribution-mismatch",
            "guest distribution does not match",
            "Use a baseline with the requested distribution.",
        )
    for field in ("memory_mb", "cpus", "disk_size_gb"):
        wanted, offered = getattr(request, field), getattr(candidate, field)
        if wanted is not None and (offered is None or offered < wanted):
            reject(
                "insufficient-" + field.replace("_", "-"),
                f"{field} requires {wanted}, candidate declares {offered}",
                "Choose a baseline with sufficient explicitly configured resources.",
            )
    if not candidate.license_eligible:
        reject(
            "license-ineligible",
            "license eligibility is not declared",
            "Establish provider and guest-media licensing eligibility for the intended use.",
        )
    if candidate.missing_prerequisites:
        reject(
            "missing-prerequisite",
            "missing prerequisites: " + ", ".join(candidate.missing_prerequisites),
            "Install or configure the named prerequisites within an authorized assignment, then refresh the inventory.",
        )
    for operation in request.required_operations:
        if operation not in candidate.operations:
            reject(
                "unsupported-operation",
                f"operation {operation} is unsupported",
                f"Choose a provider supporting {operation}; suspend must not fall back to shutdown.",
            )
    required: list[Restriction] = [
        "no-host-mounts",
        "no-host-credentials",
        "no-host-privileged-interfaces",
        "deny-host-lan",
    ]
    required.append("deny-network" if request.network == "none" else "internet-only")
    for restriction in required:
        if restriction not in candidate.restrictions:
            reject(
                "policy-ineligible",
                f"restriction {restriction} is not declared",
                "Choose a candidate that enforces every required restriction; NAT alone does not establish host/LAN isolation.",
            )
    return reasons
