"""Transport scope is closed; actual subprocess roundtrips use the official SDK."""

import os
import sys
from types import SimpleNamespace

from mcp import types
from mcp.client import Client
from mcp.client.stdio import StdioServerParameters
import pytest
from typer.testing import CliRunner

from sandbox_computer import lib
from sandbox_computer.capabilities.adapter.adapter import CALLS
from sandbox_computer.cli import app
from sandbox_computer.schemas import SandboxComputerError


@pytest.mark.parametrize(
    "payload",
    [
        {"operation": "execute", "instance_id": "x", "argv": ["id"]},
        {"operation": "execute", "instance_id": "x", "argv": ["id"], "generation": True},
        {"operation": "lifecycle", "instance_id": "x", "action": "destroy", "generation": 0},
        {"operation": "inventory", "state_root": "/different"},
        {"operation": "policy", "owner": "someone-else"},
        {"operation": "__import__"},
        {"operation": "transfer", "source": "/private/host-file"},
        {"operation": "execute", "instance_id": "x", "argv": [], "generation": 1},
    ],
)
def test_closed_dispatch_refuses_before_effects(payload, monkeypatch):
    monkeypatch.setattr(lib, "inspect", lambda *a: pytest.fail("invalid input dispatched"))
    with pytest.raises(SandboxComputerError, match="Invalid adapter request"):
        lib.adapter_call(payload, "me")


def test_owner_and_generation_are_preserved(monkeypatch, tmp_path):
    monkeypatch.setattr(lib, "inspect", lambda *a: SimpleNamespace(owner="me"))
    calls = []
    monkeypatch.setattr(lib, "execute", lambda *args: calls.append(args) or {"ok": True})
    payload = {"operation": "execute", "instance_id": "x", "argv": ["/bin/echo", "literal;$HOME"], "generation": 3}
    assert lib.adapter_call(payload, "me", tmp_path) == {"result": {"ok": True}}
    assert calls == [("x", payload["argv"], "me", 60, 3, tmp_path)]
    with pytest.raises(SandboxComputerError) as failure:
        lib.adapter_call(payload, "other", tmp_path)
    assert failure.value.code == "owner-mismatch"
    assert len(calls) == 1
    with pytest.raises(SandboxComputerError):
        lib.adapter_call({"operation": "policy"}, " ", tmp_path)


@pytest.mark.asyncio
async def test_real_mcp_stdio_discovery_schema_errors_and_help(tmp_path):
    environment = {
        key: value
        for key, value in os.environ.items()
        if not any(part in key.upper() for part in ["API_KEY", "TOKEN", "SECRET", "OPENAI", "ANTHROPIC", "MODEL"])
    }
    async with Client(
        StdioServerParameters(
            command=sys.executable,
            args=["-m", "sandbox_computer.cli", "serve-mcp", "--owner", "me", "--state-root", str(tmp_path / "state")],
            env=environment,
        ),
        read_timeout_seconds=15,
    ) as client:
        tools = await client.list_tools()
        assert {tool.name for tool in tools.tools} == {"help", "discover", "sandbox_call"}
        schema = next(tool.input_schema for tool in tools.tools if tool.name == "sandbox_call")
        assert "state_root" not in str(schema)
        assert "generation" in str(schema)
        result = await client.call_tool("discover", {})
        assert not result.is_error
        assert result.structured_content["tool_version"] == lib.version()
        result = await client.call_tool("sandbox_call", {"request": {"operation": "policy", "profile": "automation"}})
        assert not result.is_error
        assert result.structured_content == lib.adapter_call(
            {"operation": "policy", "profile": "automation"}, "me", tmp_path / "state"
        )
        result = await client.call_tool("sandbox_call", {"request": {"operation": "inventory", "owner": "other"}})
        assert result.is_error
        if sys.platform in ("linux", "darwin"):
            result = await client.call_tool(
                "sandbox_call",
                {"request": {"operation": "execute", "instance_id": "missing", "argv": ["id"], "generation": 1}},
            )
            assert result.is_error
            assert result.structured_content["error"]["code"] == "instance-not-found"
        result = await client.call_tool("help", {"capability": "serve-mcp"})
        assert not result.is_error
        assert isinstance(result.content[0], types.TextContent)
        assert "local stdio" in result.content[0].text
    if sys.platform in ("linux", "darwin"):
        assert not list((tmp_path / "state" / "instances").iterdir())


def test_cli_invalid_adapter_json_is_named(tmp_path):
    path = tmp_path / "request.json"
    path.write_text("{")
    result = CliRunner().invoke(app, ["adapter-call", "--payload", str(path), "--owner", "me"])
    assert result.exit_code == 1
    assert isinstance(result.exception, SandboxComputerError)
    assert result.exception.code == "invalid-input"
    assert CALLS.json_schema()["discriminator"]["propertyName"] == "operation"
