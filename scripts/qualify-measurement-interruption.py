"""Opt-in live qualification of measurement interruption on your prepared guest.

Requires an existing approved offline Linux Python3/QGA baseline. No provider,
media, model access or credentials are installed. Failures retain owned work.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

from sandbox_computer import lib
from sandbox_computer.capabilities.lifecycle.lifecycle import _verify_baseline
from sandbox_computer.capabilities.measure import measure
from sandbox_computer.runtime.store import Store
from sandbox_computer.schemas import SandboxComputerError


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--operation-id", required=True)
    parser.add_argument("--owner", required=True)
    parser.add_argument("--state-root", required=True, type=Path)
    parser.add_argument("--output", type=Path, help="New private receipt; never overwrite an earlier result")
    parser.add_argument("--child", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    marker = "/tmp/sc-measure-" + hashlib.sha256(args.operation_id.encode()).hexdigest()[:32]
    program = (
        "from pathlib import Path;p=Path("
        + repr(marker)
        + ");p.parent.mkdir(exist_ok=True);f=p.open('a');f.write('once\\n');f.close();print('effect-recorded')"
    )
    checks = lib.parse_readiness_checks(
        json.dumps(
            {
                "boot": {
                    "argv": ["/usr/bin/python3", "-I", "-c", program],
                    "stdout_contains": "effect-recorded",
                    "timeout": 15,
                }
            }
        )
    )

    def perform(action):
        return lib.measure(
            args.baseline,
            args.operation_id,
            args.owner,
            runs=1,
            checks=checks,
            continuity=False,
            state_root=args.state_root,
            action=action,
        )

    if args.child:
        original = measure._checks

        def interrupted(store, value, checks):
            original(store, value, checks)
            os._exit(75)

        with patch.object(measure, "_checks", side_effect=interrupted):
            perform("run")
        raise AssertionError("Expected interruption after real guest effect")
    if args.output is None or args.output.exists() or args.output.is_symlink():
        parser.error("Choose a new --output path for this private qualification receipt")
    store = Store(args.state_root)
    baseline = store.baseline(args.baseline)
    if (
        baseline.spec.guest_os != "linux"
        or baseline.spec.provider != "qemu"
        or not baseline.spec.guest_agent
        or not (baseline.spec.guest_python or baseline.spec.network_proxy)
    ):
        parser.error("Use an explicitly prepared Linux Python3/QGA baseline")
    _verify_baseline(store, baseline)
    try:
        perform("report")
    except SandboxComputerError as error:
        if error.code != "measurement-not-found":
            raise
    else:
        parser.error("This operation already exists; inspect it and use a new identity")
    perform("plan")
    child = subprocess.run(
        [
            sys.executable,
            str(Path(__file__).absolute()),
            "--baseline",
            args.baseline,
            "--operation-id",
            args.operation_id,
            "--owner",
            args.owner,
            "--state-root",
            str(args.state_root.absolute()),
            "--child",
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    if child.returncode != 75:
        raise SandboxComputerError(
            "qualification-child-failed",
            "The child did not reach the intended interruption boundary.",
            "Inspect measure report and its retained instance; do not rerun this operation or discard unrelated resources.",
            details={"child_exit_code": child.returncode, "operation_id": args.operation_id},
        )
    report = perform("report")
    if report["pending_phase"] != "initial-readiness":
        raise AssertionError("Unexpected pending phase; retain the instance for inspection")
    instance = lib.inspect(report["active_instance_id"], args.state_root)
    read = [
        "/usr/bin/python3",
        "-I",
        "-c",
        "from pathlib import Path;print(repr(Path(" + repr(marker) + ").read_text()))",
    ]
    observed = lib.execute(instance.id, read, args.owner, generation=instance.generation, state_root=args.state_root)
    assert observed.exit_code == 0
    assert observed.stdout.strip() == repr("once\n"), "Expected exactly one guest effect; retain it for inspection"
    try:
        perform("run")
    except SandboxComputerError as error:
        if error.code != "measurement-recovery-required":
            raise
    else:
        raise AssertionError("An uncertain workflow was replayed")
    repeated = lib.execute(instance.id, read, args.owner, generation=instance.generation, state_root=args.state_root)
    assert repeated.exit_code == 0
    assert repeated.stdout == observed.stdout, "Guest effect changed after refused workflow replay"
    discarded = lib.lifecycle(
        instance.id, "destroy", args.owner, generation=instance.generation, state_root=args.state_root
    )
    assert discarded.state == "destroyed"
    _verify_baseline(store, store.baseline(baseline.id, baseline.revision))
    receipt = {
        "scenario": "measurement-process-death-after-guest-effect",
        "tool_version": lib.version(),
        "real_child_exit": child.returncode,
        "journal_phase": report["pending_phase"],
        "independent_guest_effect_count": 1,
        "workflow_replay_refused": True,
        "independent_effect_unchanged_after_retry": True,
        "owned_test_instance_cleanup": "destroyed",
        "protected_baseline_hashes_unchanged": True,
        "scope": "One prepared offline Linux instance; no hostile-kernel attestation. Historical unfinished measurement remains retained; exact test instance was independently inspected and explicitly discarded.",
    }
    descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        stream.write(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt))


if __name__ == "__main__":
    main()
