"""Transport authority, restart steering and deterministic plan rejection."""

import asyncio
import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from sandbox_computer import lib
from sandbox_computer.intelligence import openai as transport
from sandbox_computer.intelligence.interface import ModelResult
from sandbox_computer.schemas import SandboxComputerError


@pytest.fixture
def sdk(monkeypatch):
    requests = []
    gates = []
    started = []

    class Stream:
        def __init__(self, index):
            self.index = index

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def __aiter__(self):
            yield SimpleNamespace(type="response.created", response=SimpleNamespace(id=f"response-{self.index}"))
            await gates[self.index].wait()
            yield SimpleNamespace(type="response.output_text.delta", delta=json.dumps({"value": self.index}))

    class Client:
        def __init__(self, **kwargs):
            self.index = len(gates)
            gates.append(asyncio.Event())
            started.append(asyncio.Event())
            self.responses = self

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def create(self, **kwargs):
            requests.append(kwargs)
            started[self.index].set()
            return Stream(self.index)

    monkeypatch.setattr(transport, "import_module", lambda name: SimpleNamespace(AsyncOpenAI=Client))
    monkeypatch.setenv("OPENAI_API_KEY", "test-only")
    return requests, gates, started


async def ready(sdk, index=0):
    _, gates, started = sdk
    for _ in range(20):
        if len(started) > index:
            await started[index].wait()
            return gates[index]
        await asyncio.sleep(0)
    pytest.fail("transport did not start")


async def collect(run):
    return [event async for event in run.events()]


async def test_model_transport_has_no_tools_and_emits_terminal_event(sdk):
    engine = transport.OpenAIIntelligence("test-model")
    run = await engine.start(
        "Explicit data", {"type": "object", "properties": {"value": {"type": "integer", "default": 0}}}
    )
    events = asyncio.create_task(collect(run))
    gate = await ready(sdk)
    gate.set()
    result = await run.result()
    observed = await events
    assert result.output == {"value": 0}
    assert result.session_id == "response-0"
    request = sdk[0][0]
    assert request["tools"] == []
    assert request["text"]["format"]["schema"] == {
        "type": "object",
        "properties": {"value": {"type": "integer"}},
        "additionalProperties": False,
        "required": ["value"],
    }
    assert observed[0].kind == "started"
    assert observed[-1].kind == "terminal"
    assert observed[-1].text == "completed"


async def test_cancel_stops_transport_and_unblocks_event_consumers(sdk):
    run = await transport.OpenAIIntelligence().start("data", {})
    events = asyncio.create_task(collect(run))
    await ready(sdk)
    await run.cancel()
    assert (await run.result()).cancelled
    observed = await events
    assert observed[-1].text == "cancelled"


async def test_restart_steering_keeps_existing_result_and_event_consumers_attached(sdk):
    run = await transport.OpenAIIntelligence().start("initial", {})
    events = asyncio.create_task(collect(run))
    result_task = asyncio.create_task(run.result())
    await ready(sdk)
    await run.steer("revised data")
    gate = await ready(sdk, 1)
    gate.set()
    result = await result_task
    observed = await events
    assert not result.cancelled
    assert result.output == {"value": 1}
    assert len(sdk[0]) == 2
    assert "revised data" in sdk[0][1]["input"]
    assert observed[-1].kind == "terminal"
    assert observed[-1].text == "completed"
    assert any(event.kind == "restart" for event in observed)


async def test_oversized_steering_is_rejected_without_cancelling_the_run(sdk):
    run = await transport.OpenAIIntelligence().start("initial", {})
    gate = await ready(sdk)
    try:
        with pytest.raises(SandboxComputerError) as rejected:
            await run.steer("x" * 256001)
        assert rejected.value.code == "invalid-model-request"
        gate.set()
        assert not (await run.result()).cancelled
    finally:
        await run.cancel()


async def test_timeout_is_named_and_does_not_invent_an_answer(sdk):
    run = await transport.OpenAIIntelligence().start("data", {}, timeout=0.02)
    with pytest.raises(SandboxComputerError) as failed:
        await run.result()
    assert failed.value.code == "intelligence-failed"


class Answer:
    session_id = "test-session"

    async def events(self):
        if False:
            yield

    async def steer(self, message):
        pass

    def __init__(self, output, cancelled=False):
        self.output = output
        self.cancelled = cancelled
        self.was_cancelled = False

    async def result(self):
        return ModelResult(output=self.output, cancelled=self.cancelled, session_id="test-session")

    async def cancel(self):
        self.was_cancelled = True


class Intelligence:
    implementation = "test-only"
    steering = "none"

    def __init__(self, output, cancelled=False):
        self.answer = Answer(output, cancelled)
        self.starts = 0

    def preflight(self):
        pass

    async def start(self, prompt, schema, timeout=90):
        self.starts += 1
        return self.answer


@pytest.fixture
def selection():
    root = Path(__file__).parents[1] / "examples"
    request = lib.parse_request((root / "request.json").read_text())
    inventory = lib.parse_inventory((root / "test-inventory.json").read_text())
    proposal = {
        "request": request.model_dump(mode="json"),
        "candidate_ids": ["test-linux-minimal"],
        "rationale": "Test fixture",
    }
    return request, inventory, proposal


async def test_valid_model_plan_is_still_deterministically_checked(selection):
    request, inventory, proposal = selection
    result = await lib.plan("test", inventory, requirements=request, intelligence=Intelligence(proposal))
    assert result.validation.evidence == "supplied-inventory-only"
    assert result.authority.startswith("proposal-only")


@pytest.mark.parametrize("mutation", ["hard-requirements", "invented", "ineligible", "duplicate", "extra-field"])
async def test_model_cannot_weaken_requirements_or_invent_eligible_environments(selection, mutation):
    request, inventory, original = selection
    proposal = copy.deepcopy(original)
    if mutation == "hard-requirements":
        proposal["request"]["network"] = "internet-only"
    elif mutation == "invented":
        proposal["candidate_ids"] = ["invented"]
    elif mutation == "ineligible":
        proposal["candidate_ids"] = ["test-no-policy"]
    elif mutation == "duplicate":
        proposal["candidate_ids"] *= 2
    else:
        proposal["host_command"] = "forbidden"
    with pytest.raises(SandboxComputerError) as rejected:
        await lib.plan("test", inventory, requirements=request, intelligence=Intelligence(proposal))
    assert rejected.value.code == "plan-rejected"


async def test_cancelled_model_plan_is_not_substituted(selection):
    request, inventory, proposal = selection
    with pytest.raises(SandboxComputerError) as failed:
        await lib.plan("test", inventory, requirements=request, intelligence=Intelligence(proposal, True))
    assert failed.value.code == "model-cancelled"
