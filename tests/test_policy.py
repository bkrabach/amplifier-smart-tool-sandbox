"""A stronger threat profile cannot be inferred from a VM or an inventory claim."""

from pathlib import Path

import pytest

from sandbox_computer import lib
from sandbox_computer.schemas import SandboxComputerError


def test_profile_description_is_explicit_about_host_harness_and_unavailable_guarantees():
    ordinary = lib.policy()
    automation = lib.policy("automation")
    unavailable = lib.policy("hostile-guest")
    assert ordinary.available
    assert automation.available
    assert automation.network_choices == ["none"]
    assert not unavailable.available
    assert "unrelated host tools" in " ".join(automation.assumptions)
    assert "No host tokens" in automation.credential_policy
    with pytest.raises(SandboxComputerError) as rejected:
        lib.policy("certified-safe")
    assert rejected.value.code == "unknown-profile"


def test_inventory_claim_cannot_make_hostile_profile_eligible():
    examples = Path(__file__).parents[1] / "examples"
    request = lib.parse_request((examples / "request.json").read_text()).model_copy(update={"profile": "hostile-guest"})
    inventory = lib.parse_inventory((examples / "test-inventory.json").read_text())
    inventory = inventory.model_copy(
        update={
            "candidates": [
                c.model_copy(update={"profiles": ["installer", "hostile-guest"]}) for c in inventory.candidates
            ]
        }
    )
    with pytest.raises(SandboxComputerError) as rejected:
        lib.validate_request(request, inventory)
    assert rejected.value.code == "no-eligible-environment"
    excluded = rejected.value.details["excluded"]
    assert isinstance(excluded, list)
    assert all(any(reason["code"] == "profile-ineligible" for reason in candidate["reasons"]) for candidate in excluded)
