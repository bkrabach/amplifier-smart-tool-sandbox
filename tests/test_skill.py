import pytest
import typer
from typer.testing import CliRunner

from sandbox_computer import lib
from sandbox_computer.cli import app
from sandbox_computer.core import skill as skill_module
from sandbox_computer.core.skill import CAPABILITIES
from sandbox_computer.schemas import SandboxComputerError

RELATIVE_PATHS_LINE = "Relative paths in this skill are relative to the skill directory."
# The tool's skill routes to the capability skills, so it stays a router rather than a manual.
MAXIMUM_BODY_LINES = 120

runner = CliRunner()


def test_the_tool_s_skill_is_a_wrapped_router_naming_every_capability() -> None:
    document = lib.skill()
    body = lib.load_manifest().body

    assert document.startswith('<skill_content name="sandbox-computer">')
    assert document.endswith("</skill_content>")
    assert "# sandbox-computer" in document
    assert body in document
    assert not body.startswith("#")
    assert len(body.splitlines()) < MAXIMUM_BODY_LINES
    assert "Each has its own skill: `sandbox-computer <capability> --help`." in document
    for capability in CAPABILITIES:
        kind = "model-backed" if capability.model_backed else "deterministic"
        assert f"- `{capability.name}` [{kind}] -- {capability.summary}" in document


@pytest.mark.parametrize("repository", [None, "https://example.invalid/sandbox-computer"])
def test_every_skill_s_header_names_its_directory_the_repository_when_declared_and_the_version(
    monkeypatch: pytest.MonkeyPatch, repository: str | None
) -> None:
    monkeypatch.setattr(skill_module, "repository_url", lambda: repository)
    expected = [f"Repository: {repository}"] if repository else []
    expected += [f"Version: {lib.load_manifest().version}", RELATIVE_PATHS_LINE]

    for name in [None, *(capability.name for capability in CAPABILITIES)]:
        header = skill_module.skill(name).splitlines()
        assert header[1].startswith("Skill directory: ")
        assert header[2 : 2 + len(expected)] == expected


def test_every_skill_resource_ships_under_the_skill_directory() -> None:
    root = skill_module.skill_directory()
    lines = [line.strip() for line in lib.skill().splitlines()]
    listed = lines[lines.index("<skill_resources>") + 1 : lines.index("</skill_resources>")]
    resources = [line.removeprefix("<file>").removesuffix("</file>") for line in listed]

    assert resources
    assert resources == skill_module.skill_resources()
    assert (root / "SMART_TOOL.md").is_file()
    for resource in resources:
        assert (root / resource).is_file()
    for capability in CAPABILITIES:
        assert (root / capability.skill).is_file()
        for resource in capability.resources:
            assert (root / resource).exists()


def test_every_capability_skill_is_its_markdown_in_the_tool_s_shape() -> None:
    for capability in CAPABILITIES:
        document = lib.skill(capability.name)
        body = (skill_module.skill_directory() / capability.skill).read_text(encoding="utf-8").strip()
        kind = "Model-backed." if capability.model_backed else "Deterministic."

        assert document.startswith(f'<skill_content name="sandbox-computer {capability.name}">')
        assert f"# sandbox-computer {capability.name}" in document
        assert kind in document
        assert body in document
        assert document.endswith("</skill_content>")
        if not capability.resources:
            assert "<skill_resources>" not in document


def test_an_unknown_capability_and_a_file_the_package_does_not_ship_are_named_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(SandboxComputerError) as unknown:
        lib.skill("nope")
    monkeypatch.setattr(skill_module, "SKILL_RESOURCES", ("SMART_TOOL.md", "missing.md"))
    with pytest.raises(SandboxComputerError) as missing:
        lib.skill()

    assert unknown.value.code == "unknown-capability"
    for capability in CAPABILITIES:
        assert capability.name in unknown.value.remedy
    assert missing.value.code == "skill-file-missing"
    assert "missing.md" in missing.value.message


def test_help_prints_the_skill_and_short_help_the_terse_summary_for_the_tool_and_every_command() -> None:
    assert runner.invoke(app, ["--help"]).stdout.strip() == lib.skill()
    for arguments in (["-h"], []):
        terse = runner.invoke(app, arguments).stdout
        assert "<skill_content" not in terse
        assert "manifest" in terse
    for capability in CAPABILITIES:
        helped = runner.invoke(app, [capability.name, "--help"])
        short = runner.invoke(app, [capability.name, "-h"])
        assert (helped.exit_code, short.exit_code) == (0, 0)
        assert helped.stdout.strip() == lib.skill(capability.name)
        assert "Usage:" in short.stdout
        assert "<skill_content" not in short.stdout


def test_the_cli_exposes_exactly_the_capabilities_and_each_skill_documents_every_argument() -> None:
    commands = typer.main.get_group(app).commands

    assert {name for name, command in commands.items() if not command.hidden} == {
        capability.name for capability in CAPABILITIES
    }
    assert {name for name, command in commands.items() if command.hidden} == {"providers"}
    for capability in CAPABILITIES:
        document = lib.skill(capability.name)
        for parameter in commands[capability.name].get_params(typer.Context(commands[capability.name])):
            names = [name for name in parameter.opts if name.startswith("-")]
            if not names:
                assert parameter.name is not None
                assert parameter.name.upper() in document
            for name in names:
                assert name in document or name in {"-h", "--help"}


@pytest.mark.parametrize("flag", ["--version", "-V"])
def test_version_prints_the_distribution_and_its_installed_version(flag: str) -> None:
    result = runner.invoke(app, [flag])

    assert result.exit_code == 0
    assert result.output == f"sandbox-computer {lib.version()}\n"
