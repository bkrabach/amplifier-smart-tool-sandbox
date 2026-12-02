"""Observe process-level host facts without probing or installing providers."""

import platform

from sandbox_computer.schemas import HostFacts


def discover(tool_version: str) -> HostFacts:
    system = platform.system().lower()
    machine = platform.machine().lower()
    return HostFacts(
        host_os={"darwin": "macos"}.get(system, system),
        architecture={"aarch64": "arm64", "amd64": "x86_64"}.get(machine, machine),
        python_version=platform.python_version(),
        tool_version=tool_version,
    )
