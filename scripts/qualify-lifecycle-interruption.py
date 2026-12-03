"""Opt-in caller-death checks for saved Linux QEMU execution state.

Uses one new owned offline prepared Python3/QGA guest. Kills only qualification
callers at version-pinned test boundaries, then observes/reconciles actual work.
Success explicitly destroys that guest; failure retains it and a private journal.
No provider, media, helper, model access or credential is installed.
"""

import argparse
import hashlib
from itertools import pairwise
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import tomllib
from typing import Any
from unittest.mock import patch
import uuid

from sandbox_computer import lib
from sandbox_computer.capabilities.lifecycle.lifecycle import _verify_baseline
from sandbox_computer.providers.qemu import QemuProvider
from sandbox_computer.providers.qmp import QMP
from sandbox_computer.runtime import process
from sandbox_computer.runtime.store import Store, identity_for
from sandbox_computer.schemas import SandboxComputerError


def require(condition, message):
    if not condition:
        raise RuntimeError(message + "; retain the journal and exact instance for inspection")


def refused(function, code):
    try:
        function()
    except SandboxComputerError as error:
        require(error.code == code, f"Expected {code}, received {error.code}")
    else:
        raise RuntimeError(f"Expected {code}; no further operation is safe to assume")


def provider_pids(identity):
    result = []
    for directory in Path("/proc").iterdir():
        if not directory.name.isdecimal():
            continue
        try:
            if directory.stat().st_uid != os.getuid() or not (directory / "comm").read_text().startswith("qemu-system"):
                continue
            arguments = (directory / "cmdline").read_bytes().split(b"\0")
            if any(a == b"-name" and b == identity.encode() for a, b in pairwise(arguments)):
                result.append(int(directory.name))
        except (FileNotFoundError, ProcessLookupError):
            continue
    return sorted(result)


def interrupt(args):
    """Test-only fault injection; ordinary library/provider calls stay unchanged."""
    if args.phase == "suspend-unpublished":
        original = Path.replace
        directory = Store(args.state_root).directory(args.instance_id)

        def before_publication(source, target):
            if source == directory / "session.partial" and Path(target) == directory / "session.bin":
                os._exit(75)
            return original(source, target)

        with patch.object(Path, "replace", before_publication):
            lib.lifecycle(
                args.instance_id, "suspend", args.owner, generation=args.generation, state_root=args.state_root
            )
    else:
        method = "suspend" if args.phase == "suspend-sealed" else "start"
        original = getattr(QemuProvider, method)

        def after_provider(provider, identity, *positional, **keywords):
            result = original(provider, identity, *positional, **keywords)
            if identity == args.instance_id:
                os._exit(75)
            return result

        with patch.object(QemuProvider, method, after_provider):
            lib.lifecycle(
                args.instance_id,
                "suspend" if method == "suspend" else "resume",
                args.owner,
                generation=args.generation,
                state_root=args.state_root,
            )
    raise RuntimeError("The selected qualification boundary was not reached")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--revision", type=int)
    parser.add_argument("--operation-id", required=True)
    parser.add_argument("--owner", required=True)
    parser.add_argument("--state-root", required=True, type=Path)
    parser.add_argument("--output", type=Path, help="New private journal; never overwrite or rerun a prior attempt")
    parser.add_argument("--child", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--instance-id", help=argparse.SUPPRESS)
    parser.add_argument("--generation", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--phase", choices=["suspend-unpublished", "suspend-sealed", "resume"], help=argparse.SUPPRESS)
    args = parser.parse_args()
    checkout = Path(__file__).resolve().parents[1]
    expected = tomllib.loads((checkout / "pyproject.toml").read_text())["project"]["version"]
    if lib.version() != expected or "site-packages" not in Path(lib.__file__).parts:
        parser.error("Use an installed distribution matching this qualification script's source version")
    if sys.platform != "linux" or not (args.state_root / "registry.sqlite3").is_file():
        parser.error("Use an existing private Linux QEMU registry")
    if args.child:
        require(bool(args.instance_id and args.generation and args.phase), "Incomplete child qualification identity")
        interrupt(args)
        return
    if args.output is None or args.output.is_symlink() or args.output.exists():
        parser.error("Choose a new --output path; inspect retained attempts before any new work")
    store = Store(args.state_root)
    baseline = store.baseline(args.baseline, args.revision)
    if not (
        baseline.spec.provider == "qemu"
        and baseline.spec.guest_os == "linux"
        and baseline.spec.guest_agent
        and (baseline.spec.guest_python or baseline.spec.network_proxy)
        and baseline.spec.memory_mb <= 1024
    ):
        parser.error("Use an explicitly prepared Linux Python3/QGA fixture with at most1024 MiB RAM")
    before = {value.id: value.model_dump_json() for value in store.instances()}
    identity = identity_for(args.operation_id)
    if identity in before or store.directory(identity, verify=False).exists():
        parser.error("This operation/instance already exists; do not replay a qualification attempt")
    _verify_baseline(store, baseline)
    descriptor = os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    receipt: dict[str, Any] = {
        "scenario": "saved-state-caller-death",
        "state": "running",
        "phase": "reserved",
        "tool_version": lib.version(),
        "baseline": {"id": baseline.id, "revision": baseline.revision},
        "instance_id": identity,
        "owner": args.owner,
        "checks": {},
        "boundaries": [],
        "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "observations": [],
        "recovery_observations": [],
    }
    with os.fdopen(descriptor, "w") as stream:
        json.dump(receipt, stream, indent=2)
        stream.flush()
        os.fsync(stream.fileno())

    def save(phase):
        receipt["phase"] = phase
        temporary = args.output.with_name(args.output.name + "." + uuid.uuid4().hex + ".new")
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as stream:
            json.dump(receipt, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(args.output)
        process.sync_directory(args.output.parent)

    def execute(argv, value):
        result = lib.execute(identity, argv, args.owner, generation=value.generation, state_root=args.state_root)
        require(result.exit_code == 0, "Guest proof command failed")
        return result.stdout

    token = uuid.uuid4().hex
    suffix = hashlib.sha256(args.operation_id.encode()).hexdigest()[:24]
    ram = "/tmp/sc-recovery-" + suffix
    disk = "/workspace/sc-recovery-" + suffix
    counter = (
        "import json,os,sys,time;from pathlib import Path;p=Path(sys.argv[1]);n=0;"
        "\nwhile True:\n n+=1;q=p.with_suffix('.new');q.write_text(json.dumps({'nonce':sys.argv[2],'ticks':n}));"
        "os.replace(q,p);time.sleep(.2)"
    )
    setup = (
        "import os,subprocess,sys;from pathlib import Path;"
        f"f=Path({disk!r}).open('x');f.write({token!r});f.flush();os.fsync(f.fileno());f.close();"
        f"p=subprocess.Popen([sys.executable,'-I','-c',{counter!r},{ram!r},{token!r}],"
        "stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True);print(p.pid)"
    )
    try:
        save("acquire")
        value = lib.acquire(
            baseline.id,
            args.operation_id,
            args.owner,
            revision=baseline.revision,
            retention="persistent",
            network="none",
            state_root=args.state_root,
        )
        require(value.id == identity and value.state == "running", "Unexpected acquired instance")
        save("guest-proof-setup")
        guest_pid = int(execute(["/usr/bin/python3", "-I", "-c", setup], value).strip())
        read = (
            "import json,platform;from pathlib import Path;"
            f"v=json.loads(Path({ram!r}).read_text());v['disk']=Path({disk!r}).read_text();"
            "v['boot']=Path('/proc/sys/kernel/random/boot_id').read_text().strip();"
            "v['architecture']=platform.machine();v['kernel']=platform.release();"
            f"v['birth']=Path('/proc/{guest_pid}/stat').read_text().rsplit(')',1)[1].split()[19];"
            "print(json.dumps(v))"
        )

        def proof(current, direct=False):
            argv = ["/usr/bin/python3", "-I", "-c", read]
            if direct:
                directory = store.directory(identity)
                require(
                    process.verified(directory, "provider-process.json", identity) is not None, "Provider is unverified"
                )
                provider = QemuProvider(store.root)
                with QMP(provider.socket(identity, "qmp")) as qmp:
                    require(qmp.call("query-name").get("name") == identity, "Provider control identity changed")
                result = provider.execute(identity, argv, 15)
                require(result.exit_code == 0, "Independent guest observation failed")
                text = result.stdout
            else:
                text = execute(argv, current)
            data = json.loads(text)
            require(data["nonce"] == token and data["disk"] == token, "RAM or disk proof changed")
            return data

        time.sleep(0.5)
        initial = proof(value)
        receipt["guest_pid"] = guest_pid
        receipt["observations"].append({"phase": "initial", "via": "library", "facts": initial})
        previous = initial

        def continuation(current, direct=False):
            nonlocal previous
            deadline = time.monotonic() + 5
            while True:
                time.sleep(0.2)
                observed = proof(current, direct)
                receipt["observations"].append(
                    {"phase": receipt["phase"], "via": "provider" if direct else "library", "facts": observed}
                )
                require(
                    observed["boot"] == initial["boot"] and observed["birth"] == initial["birth"],
                    "Guest boot/process changed",
                )
                if observed["ticks"] > previous["ticks"] or time.monotonic() >= deadline:
                    break
            require(observed["ticks"] > previous["ticks"], "RAM counter did not continue advancing")
            previous = observed

        def child(phase, current):
            save(phase + "-dispatch-no-replay")
            began = time.monotonic()
            completed = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "--baseline",
                    baseline.id,
                    "--operation-id",
                    args.operation_id,
                    "--owner",
                    args.owner,
                    "--state-root",
                    str(args.state_root.resolve()),
                    "--child",
                    "--instance-id",
                    identity,
                    "--generation",
                    str(current.generation),
                    "--phase",
                    phase,
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=240,
                check=False,
            )
            require(completed.returncode == 75, "Caller did not exit at the intended boundary")
            report = lib.recover(identity, args.owner, state_root=args.state_root)
            receipt["recovery_observations"].append({"phase": phase, "report": report.model_dump(mode="json")})
            require(
                report.instance.pending_action == ("resume" if phase == "resume" else "suspend"),
                "Pending action changed",
            )
            refused(
                lambda: lib.lifecycle(
                    identity,
                    report.instance.pending_action,
                    args.owner,
                    generation=report.instance.generation,
                    state_root=args.state_root,
                ),
                "operation-recovery-required",
            )
            receipt["boundaries"].append(
                {"phase": phase, "caller_exit": 75, "seconds": time.monotonic() - began, "replay_refused": True}
            )
            save(phase + "-observed")
            return report

        for phase in ("suspend-unpublished", "suspend-sealed"):
            previous_pid, previous_identity = value.pid, value.process_identity
            report = child(phase, value)
            require(
                previous_pid is not None and not process.alive(previous_pid, previous_identity),
                "Suspended provider has not released its process",
            )
            require(not report.provider_process_verified, "A provider remained after suspend")
            if phase == "suspend-unpublished":
                require("session.partial" in report.retained_artifacts, "Expected sealed unpublished memory state")
                refused(
                    lambda report=report: lib.recover(
                        identity, args.owner, report.instance.generation, "reconcile", args.state_root
                    ),
                    "recovery-resolution-required",
                )
            value = lib.recover(
                identity,
                args.owner,
                report.instance.generation,
                "finalize-suspend" if phase == "suspend-unpublished" else "reconcile",
                args.state_root,
            ).instance
            require(value.state == "suspended", "Saved execution state was not recovered")
            refused(
                lambda report=report: lib.lifecycle(
                    identity, "resume", args.owner, generation=report.instance.generation, state_root=args.state_root
                ),
                "stale-generation",
            )
            value = lib.lifecycle(
                identity, "resume", args.owner, generation=value.generation, state_root=args.state_root
            )
            continuation(value)
            receipt["checks"][phase] = True
            save(phase + "-continuity-verified")

        value = lib.lifecycle(identity, "suspend", args.owner, generation=value.generation, state_root=args.state_root)
        report = child("resume", value)
        require(
            report.provider_state == "running" and report.provider_process_verified, "Resumed provider was not verified"
        )
        live_receipt = process.verified(store.directory(identity), "provider-process.json", identity)
        if live_receipt is None:
            raise RuntimeError("Resumed provider receipt disappeared; retain the exact instance")
        require(provider_pids(identity) == [live_receipt["pid"]], "Expected exactly one provider for this instance")
        continuation(report.instance, direct=True)
        refused(
            lambda: lib.recover(
                identity, args.owner + "-foreign", report.instance.generation, "reconcile", args.state_root
            ),
            "ownership-conflict",
        )
        value = lib.recover(identity, args.owner, report.instance.generation, "reconcile", args.state_root).instance
        require(value.pid == live_receipt["pid"], "Reconciliation adopted a different provider")
        require(provider_pids(identity) == [value.pid], "Provider count changed during reconciliation")
        continuation(value)
        receipt["checks"]["resume_original_provider_and_ram_continuity"] = True
        value = lib.lifecycle(identity, "destroy", args.owner, generation=value.generation, state_root=args.state_root)
        require(value.state == "destroyed", "Owned guest cleanup incomplete")
        require(provider_pids(identity) == [], "An owned provider remains after destruction")
        _verify_baseline(store, store.baseline(baseline.id, baseline.revision))
        for old_identity, serialized in before.items():
            require(store.instance(old_identity).model_dump_json() == serialized, "Unrelated registry entry changed")
        receipt["checks"].update(
            {"protected_baseline_hashes": True, "prior_instance_records_unchanged": True, "owned_guest_destroyed": True}
        )
        receipt["state"] = "complete"
        save("complete")
        print(json.dumps({"state": "complete", "checks": receipt["checks"], "output": str(args.output)}))
    except BaseException as error:
        receipt["state"] = "failed-retained"
        receipt["error"] = {"type": type(error).__name__, "message": str(error)}
        save(receipt["phase"])
        raise


if __name__ == "__main__":
    main()
