from pathlib import Path

import yaml

from sandbox_computer import lib

AGENT_SKILL = Path(__file__).parents[1] / "skills" / "sandbox-computer" / "SKILL.md"


def test_the_agent_skill_carries_the_package_version() -> None:
    frontmatter = yaml.safe_load(AGENT_SKILL.read_text(encoding="utf-8").split("---")[1])

    assert frontmatter["metadata"]["version"] == lib.version()
