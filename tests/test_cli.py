import io
import json
import sys

import pytest
import typer
from typer.core import TyperCommand

from sandbox_computer import cli
from sandbox_computer.cli import CapabilityCommand, SmartToolTyper
from sandbox_computer.schemas import SandboxComputerError


@pytest.mark.parametrize("networking", [None, "disable", "enable"])
def test_native_installer_cli_forwards_explicit_permissions_to_the_library(monkeypatch, tmp_path, networking):
    from typer.testing import CliRunner

    seen = []
    monkeypatch.setattr(
        cli.lib, "windows_sandbox", lambda *args, **kwargs: seen.append((args, kwargs)) or {"forwarded": True}
    )
    source = tmp_path / "prepared.zip"
    result = CliRunner().invoke(
        cli.app,
        [
            "windows-sandbox",
            "--action",
            "start",
            "--owner",
            "fixture",
            "--operation-id",
            "one",
            "--input-file",
            str(source),
            "--allow-output",
        ]
        + (["--networking", networking] if networking is not None else []),
    )
    assert result.exit_code == 0, result.output
    arguments, options = seen[0]
    assert len(arguments) == 9
    assert arguments[0:3] == ("start", "fixture", "one")
    assert arguments[6:9] == ([source], True, None)
    assert options == {"networking": networking or "disable"}


def test_cli_networking_option_uses_the_library_configuration():
    from typer.testing import CliRunner

    result = CliRunner().invoke(cli.app, ["windows-sandbox", "--networking", "enable"])
    assert result.exit_code == 0, result.output
    assert "<Networking>Enable</Networking>" in json.loads(result.output)["configuration"]


# A Windows console's code page, which has the accent but not the check mark.
LEGACY_ENCODING = "cp1252"
NON_ASCII = "caf\u00e9 \u2713"


def test_a_command_takes_capability_command_unless_it_names_its_own_class() -> None:
    commands = SmartToolTyper()

    @commands.command()
    def plain() -> None:
        """A command that names no class."""

    @commands.command(cls=TyperCommand)
    def custom() -> None:
        """A command that names its own class."""

    built = typer.main.get_group(commands).commands
    assert type(built["plain"]) is CapabilityCommand
    assert type(built["custom"]) is TyperCommand


def test_the_entry_point_writes_utf_8_to_streams_with_a_legacy_encoding(monkeypatch: pytest.MonkeyPatch) -> None:
    stdout = io.TextIOWrapper(io.BytesIO(), encoding=LEGACY_ENCODING)
    stderr = io.TextIOWrapper(io.BytesIO(), encoding=LEGACY_ENCODING)
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(sys, "stderr", stderr)

    def echo() -> None:
        typer.echo(NON_ASCII)
        typer.echo(NON_ASCII, err=True)

    with pytest.raises(UnicodeEncodeError):
        echo()
    monkeypatch.setattr(cli, "app", echo)

    assert cli.main() == 0
    for stream in (stdout, stderr):
        stream.flush()
        assert isinstance(stream.buffer, io.BytesIO)
        assert stream.buffer.getvalue().decode("utf-8").strip() == NON_ASCII


def test_the_entry_point_prints_a_named_failure_as_its_message_then_its_remedy_to_stderr_and_exits_1(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    error = SandboxComputerError(code="no-input", message="There is no input.", remedy="Pass a file.")

    def fails() -> None:
        raise error

    monkeypatch.setattr(cli, "app", fails)

    assert cli.main() == 1
    assert (error.code, error.message, error.remedy) == ("no-input", "There is no input.", "Pass a file.")
    captured = capsys.readouterr()
    assert not captured.out
    assert json.loads(captured.err) == {
        "error": {"code": "no-input", "message": "There is no input.", "remedy": "Pass a file.", "details": {}}
    }
