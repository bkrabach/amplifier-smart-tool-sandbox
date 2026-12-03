"""Profiles name concrete boundaries and unavailable guarantees."""

from sandbox_computer.runtime.models import BootSpec
from sandbox_computer.schemas import DataModel, SandboxComputerError, ThreatProfile


class PolicyReport(DataModel):
    profile: ThreatProfile
    available: bool
    purpose: str
    network_choices: list[str]
    assumptions: list[str]
    enforced_boundaries: list[str]
    credential_policy: str
    limitations: list[str]
    next_step: str


def policy(profile: str = "installer") -> PolicyReport:
    if profile not in ("installer", "automation", "hostile-guest"):
        raise SandboxComputerError(
            "unknown-profile", "Unknown threat profile.", "Use policy --profile installer, automation or hostile-guest."
        )
    chosen = profile
    return PolicyReport(
        profile=chosen,
        available=chosen != "hostile-guest",
        purpose={
            "installer": "Ordinary installer/dependency experiments in an independent guest.",
            "automation": "Bounded offline guest commands and model tasks in a disclosed prepared Linux runtime.",
            "hostile-guest": "Malicious guest kernel, hypervisor exploit or unrestricted hostile-code containment.",
        }[chosen],
        network_choices=["none", "internet-only"] if chosen == "installer" else ["none"],
        assumptions=[
            "The host kernel, hypervisor, tool installation and registry owner are trusted.",
            "A host-side harness can still act through any unrelated host tools it retains.",
            "Guest root/kernel can forge guest observations; output is never host authority.",
        ],
        enforced_boundaries=[
            "Owned independent disk; no implicit host mounts, devices or forwarded credentials.",
            "Offline by default; explicit web exception only through the qualified prepared Linux gateway.",
            "Packaged model adapter has no tools; deterministic ownership/generation checks guard guest effects.",
            "Exports stay bounded untrusted data in generated private host staging; never automatically executed.",
        ],
        credential_policy="No host tokens or credential stores enter the guest. The optional prepared guest worker uses scoped host model mediation with no guest key or general host API. Raw guest credential exceptions remain unavailable; further exceptions require explicit scoped configuration.",
        limitations=[
            "No independent escape or denial-of-service audit; hostile-guest profile is unavailable.",
            "Public NAT/hairpin forwarding and arbitrary public services are not inferred from local interface addresses.",
            "Atomic guest filesystem scope depends on the declared Linux/Python runtime and trusted guest kernel; it cannot attest malicious guest root.",
            "Built-in Windows Sandbox remains a separate experimental session adapter.",
            "Custom intelligence adapters are caller-owned host code; callers must enforce their authority boundary.",
        ],
        next_step=(
            "Use select/launch or acquire with this explicit profile and inspect provider/runtime readiness."
            if chosen != "hostile-guest"
            else "Keep this profile ineligible; use an independently reviewed environment for that threat model."
        ),
    )


def require_profile(profile: str, spec: BootSpec, network: str) -> ThreatProfile:
    report = policy(profile)
    if not report.available:
        raise SandboxComputerError(
            "unsupported-threat-profile",
            "The hostile-guest containment profile is unavailable.",
            "Do not substitute an ordinary VM for a stronger requirement; inspect policy --profile hostile-guest.",
        )
    if network not in report.network_choices or (
        profile == "automation"
        and (spec.provider != "qemu" or spec.guest_os != "linux" or not spec.guest_agent or spec.fidelity != "prepared")
    ):
        raise SandboxComputerError(
            "profile-ineligible",
            "This provider/runtime/network does not satisfy the requested profile.",
            "Automation requires an explicitly prepared offline Linux QEMU guest agent; inspect policy before selecting.",
        )
    return report.profile
