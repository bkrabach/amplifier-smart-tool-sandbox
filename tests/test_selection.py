"""Exercise requirements that a convenient provider must never silently weaken."""

import json
from pathlib import Path
from typing import Any

import pytest

from sandbox_computer import lib
from sandbox_computer.schemas import EnvironmentRequest, Inventory, SandboxComputerError, ValidationReport

EXAMPLES = Path(__file__).parents[1] / "examples"


@pytest.fixture
def request_data() -> dict[str, Any]:
    return json.loads((EXAMPLES / "request.json").read_text())


@pytest.fixture
def inventory_data() -> dict[str, Any]:
    return json.loads((EXAMPLES / "test-inventory.json").read_text())


def evaluate(request_data: dict[str, Any], inventory_data: dict[str, Any]) -> ValidationReport:
    return lib.validate_request(
        lib.parse_request(json.dumps(request_data)), lib.parse_inventory(json.dumps(inventory_data))
    )


def test_complete_selection_preserves_identity_and_all_exclusions(
    request_data: dict[str, Any], inventory_data: dict[str, Any]
) -> None:
    report = evaluate(request_data, inventory_data)
    assert [candidate.id for candidate in report.eligible] == ["test-linux-minimal"]
    assert report.eligible[0].baseline.revision == 1
    assert report.inventory_kind == "test"
    assert report.evidence == "supplied-inventory-only"
    reasons = {decision.candidate.id: {reason.code for reason in decision.reasons} for decision in report.excluded}
    assert reasons == {
        "test-arm-translated": {"guest-architecture-mismatch"},
        "test-prepared": {"fidelity-mismatch"},
        "test-no-policy": {"policy-ineligible"},
        "test-no-suspend": {"unsupported-operation"},
        "test-missing-provider": {"missing-prerequisite"},
    }


def test_translated_app_is_not_a_native_guest(request_data: dict[str, Any], inventory_data: dict[str, Any]) -> None:
    inventory_data["candidates"] = [inventory_data["candidates"][1]]
    with pytest.raises(SandboxComputerError) as failure:
        evaluate(request_data, inventory_data)
    assert failure.value.code == "no-eligible-environment"
    assert "guest_architecture requires x86_64" in failure.value.message
    assert failure.value.details["eligible"] == []


@pytest.mark.parametrize(
    ("field", "value", "code"),
    [
        ("guest_os", "windows", "guest-os-mismatch"),
        ("guest_release", "different-test-release", "guest-release-mismatch"),
        ("execution_mode", "emulated", "execution-mode-mismatch"),
        ("isolation", "workspace", "isolation-mismatch"),
        ("desktop", False, "desktop-unavailable"),
    ],
)
def test_other_hard_requirements_cannot_be_overridden_by_convenience(
    request_data: dict[str, Any], inventory_data: dict[str, Any], field: str, value: object, code: str
) -> None:
    inventory_data["candidates"] = inventory_data["candidates"][:1]
    inventory_data["candidates"][0][field] = value
    with pytest.raises(SandboxComputerError) as failure:
        evaluate(request_data, inventory_data)
    report = ValidationReport.model_validate(failure.value.details)
    assert [reason.code for reason in report.excluded[0].reasons] == [code]


def test_separate_incomplete_candidates_never_combine_into_an_eligible_one(
    request_data: dict[str, Any], inventory_data: dict[str, Any]
) -> None:
    inventory_data["candidates"] = inventory_data["candidates"][1:]
    with pytest.raises(SandboxComputerError) as failure:
        evaluate(request_data, inventory_data)
    report = ValidationReport.model_validate(failure.value.details)
    assert report.eligible == []
    assert len(report.excluded) == 5


@pytest.mark.parametrize("preparation", ["minimally-onboarded", "prepared"])
def test_first_boot_rejects_already_prepared_baselines(
    request_data: dict[str, Any], inventory_data: dict[str, Any], preparation: str
) -> None:
    request_data["fidelity"] = "first-boot"
    inventory_data["candidates"] = inventory_data["candidates"][:1]
    candidate = inventory_data["candidates"][0]
    candidate["baseline"]["fidelity"] = preparation
    with pytest.raises(SandboxComputerError, match="first-boot"):
        evaluate(request_data, inventory_data)
    candidate["baseline"]["fidelity"] = "first-boot"
    assert evaluate(request_data, inventory_data).eligible


@pytest.mark.parametrize(
    "restriction",
    ["no-host-mounts", "no-host-credentials", "no-host-privileged-interfaces", "deny-host-lan", "deny-network"],
)
def test_each_missing_restriction_is_independently_disqualifying(
    request_data: dict[str, Any], inventory_data: dict[str, Any], restriction: str
) -> None:
    inventory_data["candidates"] = inventory_data["candidates"][:1]
    inventory_data["candidates"][0]["restrictions"].remove(restriction)
    with pytest.raises(SandboxComputerError) as failure:
        evaluate(request_data, inventory_data)
    decision = ValidationReport.model_validate(failure.value.details).excluded[0]
    assert decision.reasons[0].code == "policy-ineligible"
    assert restriction in decision.reasons[0].message


def test_internet_allowance_still_requires_host_lan_denial(
    request_data: dict[str, Any], inventory_data: dict[str, Any]
) -> None:
    request_data["network"] = "internet-only"
    inventory_data["candidates"] = inventory_data["candidates"][:1]
    candidate = inventory_data["candidates"][0]
    candidate["restrictions"] = [
        "no-host-mounts",
        "no-host-credentials",
        "no-host-privileged-interfaces",
        "internet-only",
    ]
    with pytest.raises(SandboxComputerError, match="deny-host-lan"):
        evaluate(request_data, inventory_data)
    candidate["restrictions"].append("deny-host-lan")
    assert evaluate(request_data, inventory_data).eligible


def test_suspend_never_degrades_to_stop_start(request_data: dict[str, Any], inventory_data: dict[str, Any]) -> None:
    inventory_data["candidates"] = [inventory_data["candidates"][4]]
    with pytest.raises(SandboxComputerError) as failure:
        evaluate(request_data, inventory_data)
    reasons = ValidationReport.model_validate(failure.value.details).excluded[0].reasons
    assert {reason.message for reason in reasons} == {
        "operation suspend is unsupported",
        "operation resume is unsupported",
    }


@pytest.mark.parametrize("field", ["license_eligible", "no_charge"])
def test_unstated_cost_or_licensing_eligibility_fails_closed(
    request_data: dict[str, Any], inventory_data: dict[str, Any], field: str
) -> None:
    inventory_data["candidates"] = inventory_data["candidates"][:1]
    del inventory_data["candidates"][0][field]
    with pytest.raises(SandboxComputerError):
        evaluate(request_data, inventory_data)


def test_missing_prerequisite_names_the_dependency_and_preserves_recovery_details(
    request_data: dict[str, Any], inventory_data: dict[str, Any]
) -> None:
    inventory_data["candidates"] = [inventory_data["candidates"][5]]
    with pytest.raises(SandboxComputerError) as failure:
        evaluate(request_data, inventory_data)
    reason = ValidationReport.model_validate(failure.value.details).excluded[0].reasons[0]
    assert reason.code == "missing-prerequisite"
    assert "test-provider executable" in reason.message
    assert "authorized assignment" in reason.remedy


@pytest.mark.parametrize("kind", ["test", "reported"])
def test_supplied_inventory_never_becomes_verified_evidence(
    request_data: dict[str, Any], inventory_data: dict[str, Any], kind: str
) -> None:
    inventory_data["kind"] = kind
    report = evaluate(request_data, inventory_data)
    assert report.evidence == "supplied-inventory-only"
    assert report.inventory_kind == kind


def test_unknown_or_coerced_request_fields_fail_instead_of_being_ignored(request_data: dict[str, Any]) -> None:
    for data in [
        dict(request_data, network="unrestricted"),
        dict(request_data, desktop="false"),
        dict(request_data, netwrok="none"),
    ]:
        with pytest.raises(SandboxComputerError) as failure:
            lib.parse_request(json.dumps(data))
        assert failure.value.code == "invalid-request"


def test_inventory_requires_label_unique_ids_and_coherent_native_architectures(inventory_data: dict[str, Any]) -> None:
    for mutation in ["label", "duplicate", "architecture"]:
        data = json.loads(json.dumps(inventory_data))
        if mutation == "label":
            del data["kind"]
        elif mutation == "duplicate":
            data["candidates"].append(data["candidates"][0])
        else:
            data["candidates"][0]["host_architecture"] = "arm64"
        with pytest.raises(SandboxComputerError) as failure:
            lib.parse_inventory(json.dumps(data))
        assert failure.value.code == "invalid-inventory"


def test_empty_inventory_fails_explicitly() -> None:
    with pytest.raises(SandboxComputerError) as failure:
        lib.validate_request(EnvironmentRequest(guest_os="macos"), Inventory(kind="test", candidates=[]))
    assert failure.value.code == "no-eligible-environment"
    assert failure.value.details["excluded"] == []


def test_unresolved_latest_is_never_silently_a_pinned_release(
    request_data: dict[str, Any], inventory_data: dict[str, Any]
) -> None:
    request_data["guest_release"] = "latest-stable"
    with pytest.raises(SandboxComputerError) as failure:
        evaluate(request_data, inventory_data)
    assert failure.value.code == "unresolved-release-selector"
