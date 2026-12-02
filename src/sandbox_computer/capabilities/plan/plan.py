"""Model-backed intent interpretation followed by deterministic eligibility checks."""

import json

from pydantic import Field, ValidationError

from sandbox_computer.capabilities.validate.validate import validate_request
from sandbox_computer.intelligence.interface import Intelligence
from sandbox_computer.intelligence.openai import OpenAIIntelligence
from sandbox_computer.schemas import DataModel, EnvironmentRequest, Inventory, SandboxComputerError, ValidationReport


class Proposal(DataModel):
    request: EnvironmentRequest
    candidate_ids: list[str] = Field(min_length=1)
    rationale: str


class Plan(DataModel):
    proposal: Proposal
    validation: ValidationReport
    session_id: str | None
    authority: str = "proposal-only; no provisioning or policy change authorized"


async def plan(
    intent: str,
    inventory: Inventory,
    requirements: EnvironmentRequest | None = None,
    context: str | None = None,
    intelligence: Intelligence | None = None,
    model: str | None = None,
    timeout: float = 90,
) -> Plan:
    if not intent.strip():
        raise SandboxComputerError(
            "invalid-intent",
            "An environment objective is required.",
            "Describe the desired computer and any hard requirements.",
        )
    engine = intelligence or OpenAIIntelligence(model)
    engine.preflight()
    prompt = json.dumps(
        {
            "task": "Interpret intent and select only eligible candidate ids. Respect exact hard_requirements when supplied. Never substitute application translation for a native guest or prepared images for first boot. Network defaults to none. Use only inventory claims; do not invent capabilities, releases or licensing eligibility.",
            "intent": intent,
            "context": context,
            "hard_requirements": requirements.model_dump(mode="json") if requirements else None,
            "inventory": inventory.model_dump(mode="json"),
        }
    )
    run = await engine.start(prompt, Proposal.model_json_schema(), timeout)
    try:
        answer = await run.result()
    except BaseException:
        await run.cancel()
        raise
    if answer.cancelled:
        raise SandboxComputerError(
            "model-cancelled", "Planning was cancelled.", "Start a new plan if needed; no resources were created."
        )
    try:
        proposal = Proposal.model_validate(answer.output)
    except ValidationError as error:
        raise SandboxComputerError(
            "plan-rejected",
            "The model returned an invalid typed plan.",
            "Revise the request or model; no resource was provisioned.",
        ) from error
    if requirements is not None and proposal.request != requirements:
        raise SandboxComputerError(
            "plan-rejected",
            "The model changed caller-supplied hard requirements.",
            "Keep the original request; policy and fidelity requirements cannot be weakened by a model.",
        )
    report = validate_request(requirements or proposal.request, inventory)
    eligible = {candidate.id for candidate in report.eligible}
    if not set(proposal.candidate_ids).issubset(eligible) or len(set(proposal.candidate_ids)) != len(
        proposal.candidate_ids
    ):
        raise SandboxComputerError(
            "plan-rejected",
            "The model selected an ineligible, invented or duplicate candidate.",
            "Use only deterministically eligible candidates; no fallback is applied.",
        )
    return Plan(proposal=proposal, validation=report, session_id=answer.session_id)
