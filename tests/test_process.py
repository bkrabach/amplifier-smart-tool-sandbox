"""Check real process I/O and equivalence with the directly called library."""

import json
import os
from pathlib import Path
import subprocess
import sys

from sandbox_computer import lib

ROOT = Path(__file__).parents[1]


def invoke(arguments: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    environment = {
        key: value
        for key, value in os.environ.items()
        if not any(part in key.upper() for part in ("API_KEY", "PROVIDER", "OPENAI", "ANTHROPIC", "MODEL"))
    }
    return subprocess.run(
        [sys.executable, "-m", "sandbox_computer.cli", *arguments],
        cwd=cwd,
        env=environment,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )


def test_process_and_library_return_same_selection_without_credentials(tmp_path: Path) -> None:
    request = ROOT / "examples/request.json"
    inventory = ROOT / "examples/test-inventory.json"
    result = invoke(["validate", "--request", str(request), "--inventory", str(inventory)], tmp_path)
    expected = lib.validate_request(lib.parse_request(request.read_text()), lib.parse_inventory(inventory.read_text()))
    assert result.returncode == 0, result.stderr
    assert not result.stderr
    assert json.loads(result.stdout) == expected.model_dump(mode="json")
    assert not list(tmp_path.iterdir())


def test_named_failure_is_json_on_stderr_and_nonzero(tmp_path: Path) -> None:
    result = invoke(["validate", "--request", "absent.json", "--inventory", "absent.json"], tmp_path)
    assert result.returncode == 1
    assert not result.stdout
    error = json.loads(result.stderr)["error"]
    assert error["code"] == "input-unreadable"
    assert error["remedy"]


def test_bad_invocation_is_nonzero_and_does_not_wait_for_stdin(tmp_path: Path) -> None:
    result = invoke(["no-such-capability"], tmp_path)
    assert result.returncode == 2
    assert not result.stdout


def test_discovery_observes_architecture_without_claiming_provider_support(tmp_path: Path) -> None:
    result = invoke(["discover"], tmp_path)
    assert result.returncode == 0, result.stderr
    facts = json.loads(result.stdout)
    assert facts == lib.discover().model_dump(mode="json")
    assert facts["virtualization"] == "unverified"
    assert facts["provider_discovery"] == "not-implemented"
    assert facts["verified_operations"] == []


def test_missing_prerequisite_failure_survives_the_cli_boundary(tmp_path: Path) -> None:
    source = json.loads((ROOT / "examples/test-inventory.json").read_text())
    source["candidates"] = [source["candidates"][5]]
    inventory = tmp_path / "missing-provider.json"
    inventory.write_text(json.dumps(source))
    result = invoke(
        ["validate", "--request", str(ROOT / "examples/request.json"), "--inventory", str(inventory)], tmp_path
    )
    assert result.returncode == 1
    assert not result.stdout
    error = json.loads(result.stderr)["error"]
    assert error["code"] == "no-eligible-environment"
    assert "test-provider executable" in error["message"]
    assert error["details"]["excluded"][0]["reasons"][0]["code"] == "missing-prerequisite"
