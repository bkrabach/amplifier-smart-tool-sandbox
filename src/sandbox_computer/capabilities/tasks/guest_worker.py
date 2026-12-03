"""Guest-only resumable worker. The host broker owns model access and budgets.

Standard library only; never contains host credentials or host tool handles.
Guest root/kernel is trusted for these observations, not attested by this file.
"""

from contextlib import suppress
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import time
from typing import Any
import uuid

try:
    import fcntl
except ImportError:
    fcntl = None

PROTOCOL = "sandbox-guest-worker/v1"
MAX_INPUT = 131072
MAX_OUTPUT = 65536


class WorkerError(Exception):
    pass


def saved(directory, value):
    temporary = ".state-" + uuid.uuid4().hex
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, "state.json", src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        with suppress(FileNotFoundError):
            os.unlink(temporary, dir_fd=directory)


def observed(command):
    if (
        not isinstance(command, list)
        or not 1 <= len(command) <= 64
        or any(not isinstance(a, str) or "\x00" in a for a in command)
    ):
        raise WorkerError("Invalid bounded guest argv")
    process = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        cwd="/workspace",
        env={"PATH": "/usr/bin:/bin", "HOME": "/root", "LANG": "C.UTF-8"},
    )
    assert process.stdout is not None
    assert process.stderr is not None
    chunks = {"stdout": bytearray(), "stderr": bytearray()}
    deadline = time.monotonic() + 30
    try:
        with selectors.DefaultSelector() as selected:
            for key, stream in [("stdout", process.stdout), ("stderr", process.stderr)]:
                os.set_blocking(stream.fileno(), False)
                selected.register(stream, selectors.EVENT_READ, key)
            while selected.get_map():
                if time.monotonic() >= deadline:
                    raise WorkerError("Guest command timed out; effects may already exist")
                for event, _ in selected.select(0.1):
                    block = os.read(event.fd, 8192)
                    if not block:
                        selected.unregister(event.fileobj)
                    else:
                        chunks[event.data].extend(block)
                        if sum(map(len, chunks.values())) > MAX_OUTPUT:
                            raise WorkerError("Guest command output exceeded64KiB; effects may already exist")
            remaining = max(0.01, deadline - time.monotonic())
            process.wait(timeout=remaining)
        result = {"argv": command, "exit_code": process.returncode}
        for key, data in chunks.items():
            result[key] = bytes(data[:4096]).decode("utf-8", errors="replace")
            result[key + "_bytes"] = len(data)
            result[key + "_sha256"] = hashlib.sha256(data).hexdigest()
            result[key + "_truncated"] = len(data) > 4096
        return result
    finally:
        # This is cleanup of the worker's own guest process group. It is neither
        # rollback nor a guarantee against descendants that deliberately detach.
        if process.poll() is None:
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)
        process.stdout.close()
        process.stderr.close()


def snapshot(value):
    return {
        "protocol": PROTOCOL,
        "session": value["session"],
        "sequence": value["sequence"],
        "phase": value["phase"],
        "history": value["history"][-8:],
        "earlier_history": max(0, value.get("history_count", len(value["history"])) - 8),
    }


def remember(value, observation):
    value["history_count"] = value.get("history_count", len(value["history"])) + 1
    value["history"].append(observation)
    value["history"] = value["history"][-32:]


def dispatch(directory, message):
    value: dict[str, Any]
    try:
        fd = os.open("state.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    except FileNotFoundError:
        if message["operation"] != "init":
            raise WorkerError("Guest worker state is missing; no command replay") from None
        value = {
            "protocol": PROTOCOL,
            "session": message["session"],
            "objective_sha256": message["objective_sha256"],
            "sequence": 0,
            "batch_sequence": 0,
            "phase": "model-request",
            "history": [],
            "history_count": 0,
            "pending": None,
            "last_input": None,
            "last_response": None,
        }
        saved(directory, value)
    else:
        with os.fdopen(fd) as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > 4 * 1024 * 1024:
                raise WorkerError("Guest journal is not a bounded regular file")
            encoded = stream.read(4 * 1024 * 1024 + 1)
        if len(encoded) > 4 * 1024 * 1024:
            raise WorkerError("Guest journal exceeds its bound")
        value = json.loads(encoded)
    if not isinstance(value, dict):
        raise WorkerError("Invalid guest journal")
    if (
        value.get("protocol") != PROTOCOL
        or value.get("session") != message["session"]
        or value.get("objective_sha256") != message["objective_sha256"]
    ):
        raise WorkerError("Guest worker identity/configuration mismatch")
    operation = message["operation"]
    if operation == "init":
        return snapshot(value)
    if operation == "review":
        if value["pending"]:
            remember(
                value, {**value["pending"], "effect": "operator-reviewed-uncertain", "review": message["review"][:8192]}
            )
        value["pending"] = None
        value["sequence"] = max(value["sequence"], value.get("batch_sequence", 0))
        value["phase"] = "model-request"
        value["last_input"] = None
        value["last_response"] = None
        saved(directory, value)
        return snapshot(value)
    if operation != "step":
        raise WorkerError("Unsupported guest worker operation")
    signature = hashlib.sha256(json.dumps(message, sort_keys=True).encode()).hexdigest()
    if message["sequence"] == value["sequence"] and value["last_input"] == signature and value["last_response"]:
        # Returning the saved acknowledgement never executes a stored argv.
        return value["last_response"]
    if value["pending"] or value["phase"] != "model-request":
        raise WorkerError("Guest worker has unresolved effects or already completed; no command replay")
    if type(message.get("sequence")) is not int or message["sequence"] != value["sequence"] + 1:
        raise WorkerError("Stale guest worker sequence")
    step = message["step"]
    if (
        not isinstance(step, dict)
        or set(step) != {"done", "summary", "commands"}
        or type(step["done"]) is not bool
        or not isinstance(step["summary"], str)
    ):
        raise WorkerError("Invalid model step")
    commands = step["commands"]
    if not isinstance(commands, list) or len(commands) > 3 or len(json.dumps(commands).encode()) > 32768:
        raise WorkerError("Guest command batch exceeds its bound")
    if step["done"] and (commands or not any(row.get("effect") == "known-result" for row in value["history"])):
        raise WorkerError("Completion requires prior results and no commands")
    for command in commands:
        if (
            not isinstance(command, list)
            or not 1 <= len(command) <= 64
            or any(not isinstance(a, str) or "\x00" in a for a in command)
        ):
            raise WorkerError("Invalid guest argv")
    value["batch_sequence"] = message["sequence"]
    value["phase"] = "batch-pending"
    saved(directory, value)
    for index, command in enumerate(commands):
        value["pending"] = {"sequence": message["sequence"], "command_index": index, "argv": command}
        value["phase"] = "command-pending"
        saved(directory, value)
        result = observed(command)
        remember(value, {**result, "sequence": message["sequence"], "effect": "known-result"})
        value["pending"] = None
        value["phase"] = "batch-pending"
        saved(directory, value)
    value["sequence"] = message["sequence"]
    value["phase"] = "completed" if step["done"] else "model-request"
    value["last_input"] = signature
    response = snapshot(value)
    value["last_response"] = response
    saved(directory, value)
    return response


def main():
    try:
        data = sys.stdin.buffer.read(MAX_INPUT + 1)
        if len(data) > MAX_INPUT:
            raise WorkerError("Guest worker input exceeds128KiB")
        message = json.loads(data)
        if (
            not isinstance(message, dict)
            or message.get("protocol") != PROTOCOL
            or not re.fullmatch("[a-f0-9]{32}", message.get("session", ""))
            or not re.fullmatch("[a-f0-9]{64}", message.get("objective_sha256", ""))
        ):
            raise WorkerError("Invalid guest worker envelope")
        root = "/var/lib/sandbox-computer-agent"
        if fcntl is None or sys.platform != "linux":
            raise WorkerError("The disclosed Linux guest runtime is required")
        Path(root).mkdir(parents=True, mode=0o700, exist_ok=True)
        base = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        directory = None
        lock = None
        try:
            with suppress(FileExistsError):
                os.mkdir(message["session"], 0o700, dir_fd=base)
            directory = os.open(message["session"], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=base)
            lock = os.open("worker.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600, dir_fd=directory)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            print(json.dumps(dispatch(directory, message)))
        finally:
            if lock is not None:
                os.close(lock)
            if directory is not None:
                os.close(directory)
            os.close(base)
    except (WorkerError, OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as error:
        print(
            json.dumps({"protocol": PROTOCOL, "code": "guest-worker-uncertain", "message": str(error)}), file=sys.stderr
        )
        sys.exit(1)


if __name__ == "__main__":
    main()
