"""Fixed read-only prepared guest observations, without implicit repair."""

import json
from pathlib import Path

from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.runtime.store import Store, now
from sandbox_computer.schemas import SandboxComputerError

PROBE = r"""
import json,os,platform
unavailable=[]
def read(path,limit=8192):
    try:
        with open(path) as f:return f.read(limit)
    except OSError:
        unavailable.append(path);return ''
release={}
for line in read('/etc/os-release').splitlines():
    key,sep,value=line.partition('=')
    if sep and key in ('ID','VERSION_ID','PRETTY_NAME'):release[key]=value.strip('"')[:256]
memory={}
for line in read('/proc/meminfo').splitlines():
    key,_,value=line.partition(':')
    if key in ('MemTotal','MemAvailable'):memory[key]=value.strip()
v=os.statvfs('/workspace' if os.path.isdir('/workspace') else '/')
print(json.dumps({'os':release,'architecture':platform.machine(),'kernel':platform.release(),
 'memory':memory,'filesystem':{'total_bytes':v.f_blocks*v.f_frsize,'available_bytes':v.f_bavail*v.f_frsize},
 'network_interfaces':sorted(os.listdir('/sys/class/net'))[:32],
 'process_count':sum(x.isdecimal() for x in os.listdir('/proc')),'unavailable':unavailable}))
"""


def diagnose(
    identity: str, owner: str, action: str = "observe", generation: int | None = None, state_root: Path | None = None
) -> dict:
    if action not in ("observe", "probe"):
        raise SandboxComputerError(
            "invalid-diagnosis", "Use observe or probe.", "Observe never executes guest commands."
        )
    if action == "probe" and (type(generation) is not int or generation < 1):
        raise SandboxComputerError(
            "generation-required",
            "A probe needs an explicit positive integer generation.",
            "Observe first, then pass the current generation.",
        )
    store = Store(state_root)
    with store.lock(identity):
        value = lifecycle._owned(store, identity, owner, generation, allow_expired=action == "observe")
        observed = lifecycle._inspect(store, value)
        baseline = store.baseline(value.baseline_id, value.baseline_revision)
        report = {
            "schema": "sandbox-diagnosis/v1",
            "observed_at": now(),
            "instance": observed.model_dump(mode="json"),
            "action": action,
            "baseline_preparation": baseline.spec.fidelity,
            "pending_effect": value.pending_action,
            "notes": [
                "Observation does not repair, resume, install or attest guest health.",
                "Guest observations are untrusted and private; no credentials or process arguments are requested.",
            ],
        }
        if action == "observe":
            return report
        spec = baseline.spec
        if generation is None:
            raise SandboxComputerError(
                "generation-required",
                "A probe needs an explicit current generation.",
                "Observe first, then pass the current generation.",
            )
        if not (
            spec.provider == "qemu"
            and spec.guest_os == "linux"
            and spec.fidelity == "prepared"
            and spec.guest_agent
            and (spec.guest_python or spec.network_proxy)
        ):
            raise SandboxComputerError(
                "diagnosis-unavailable",
                "This fixed probe needs prepared Linux Python3/QGA.",
                "Use metadata observation or a deliberately prepared baseline; no helper is installed.",
            )
    # execute rechecks ownership, lease, generation, running and pending state under its own lock.
    result = lifecycle.execute(identity, ["/usr/bin/python3", "-c", PROBE], owner, 15, generation, state_root)
    try:
        if result.exit_code != 0 or result.timed_out or len(result.stdout.encode()) > 16384:
            raise ValueError("Failed/bounded probe")
        facts = json.loads(result.stdout)
        if not isinstance(facts, dict) or set(facts) != {
            "os",
            "architecture",
            "kernel",
            "memory",
            "filesystem",
            "network_interfaces",
            "process_count",
            "unavailable",
        }:
            raise ValueError("Unexpected probe fields")
    except (ValueError, TypeError) as error:
        raise SandboxComputerError(
            "diagnosis-probe-failed",
            "The bounded guest probe did not return expected facts.",
            "Inspect this exact guest; no probe, repair or command is automatically replayed.",
        ) from error
    return {**report, "guest": facts, "attestation": "unattested-guest-report"}
