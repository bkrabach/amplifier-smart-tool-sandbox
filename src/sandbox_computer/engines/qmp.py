"""Bounded QMP and guest-agent calls over private Unix sockets."""

import array
import base64
import binascii
from contextlib import suppress
import json
import math
from pathlib import Path
import socket
import time
from typing import Any

from sandbox_computer.schemas import SandboxComputerError


class QMP:
    def __init__(self, path: Path, timeout: float = 10, guest_agent: bool = False) -> None:
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.settimeout(timeout)
        self.stream = None
        try:
            self.socket.connect(str(path))
            self.stream = self.socket.makefile("rb")
            if not guest_agent:
                self._receive()
                self.call("qmp_capabilities")
        except (OSError, ValueError) as error:
            self.close()
            raise SandboxComputerError(
                "channel-unavailable",
                f"Cannot connect to {path.name}: {error}",
                "Inspect the instance and its engine log before retrying.",
            ) from error

    def __enter__(self):
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def close(self) -> None:
        if self.stream is not None:
            self.stream.close()
        self.socket.close()

    def _receive(self) -> dict[str, Any]:
        assert self.stream is not None
        line = self.stream.readline(16 * 1024 * 1024)
        if not line:
            raise OSError("Engine closed the control channel")
        if not line.endswith(b"\n"):
            raise ValueError("Control response exceeds its size limit")
        value = json.loads(line)
        if not isinstance(value, dict):
            raise ValueError("Control response is not a JSON object")
        return value

    def sync_guest(
        self,
        sync_id: int,
        *,
        timeout: float | None = None,
        max_stale_lines: int = 256,
        max_bytes: int = 65536,
    ) -> None:
        """Synchronize a QEMU guest-agent stream using ``guest-sync`` to drain stale queued replies."""
        if type(sync_id) is not int or sync_id <= 0:
            raise ValueError(f"sync_id must be a positive integer; got {sync_id!r}")
        if timeout is not None and (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError(f"timeout must be a positive finite number; got {timeout!r}")
        if type(max_stale_lines) is not int or max_stale_lines < 1:
            raise ValueError(f"max_stale_lines must be a positive integer; got {max_stale_lines!r}")
        if type(max_bytes) is not int or max_bytes < 1:
            raise ValueError(f"max_bytes must be a positive integer; got {max_bytes!r}")

        original_timeout = self.socket.gettimeout()
        effective_timeout = (
            float(timeout)
            if timeout is not None
            else (original_timeout if original_timeout is not None and original_timeout > 0 else 10.0)
        )
        deadline = time.monotonic() + effective_timeout
        message = (json.dumps({"execute": "guest-sync", "arguments": {"id": sync_id}}) + "\n").encode()
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("No matching guest-sync response before the deadline")
            self.socket.settimeout(max(0.01, remaining))
            self.socket.sendall(message)
            buffer = bytearray()
            total_bytes = 0
            seen = 0
            while True:
                while b"\n" in buffer:
                    nl_idx = buffer.index(b"\n")
                    line = bytes(buffer[: nl_idx + 1])
                    del buffer[: nl_idx + 1]
                    seen += 1
                    try:
                        reply = json.loads(line)
                    except (ValueError, RecursionError):
                        reply = None
                    if isinstance(reply, dict):
                        ret = reply.get("return")
                        if isinstance(ret, int) and not isinstance(ret, bool) and ret == sync_id:
                            return
                    if seen >= max_stale_lines:
                        raise ValueError(f"Exceeded max_stale_lines ({max_stale_lines}) while draining guest-sync")
                if total_bytes >= max_bytes:
                    raise ValueError(f"guest-sync response exceeded {max_bytes} byte budget")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("No matching guest-sync response before the deadline")
                self.socket.settimeout(max(0.01, remaining))
                chunk_limit = min(4096, max_bytes - total_bytes + 1)
                chunk = self.socket.recv(chunk_limit)
                if not chunk:
                    raise OSError("Engine closed the control channel")
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise ValueError(f"guest-sync response exceeded {max_bytes} byte budget")
                buffer.extend(chunk)
        except (OSError, ValueError) as error:
            raise SandboxComputerError(
                "uncertain-provider-effect",
                f"guest-sync did not return a reliable acknowledgement: {error}",
                "Inspect and reconcile the instance before retrying the operation.",
            ) from error
        finally:
            with suppress(OSError):
                self.socket.settimeout(original_timeout)

    def call(self, execute: str, arguments: dict[str, Any] | None = None, fd: int | None = None) -> Any:
        message = json.dumps({"execute": execute, **({"arguments": arguments} if arguments is not None else {})}) + "\n"
        try:
            if fd is None:
                self.socket.sendall(message.encode())
            else:
                self.socket.sendmsg(
                    [message.encode()], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))]
                )
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                reply = self._receive()
                if "error" in reply:
                    raise SandboxComputerError(
                        "provider-operation-failed",
                        f"{execute}: {reply['error']}",
                        "Inspect engine state; do not replay uncertain effects automatically.",
                    )
                if "return" in reply:
                    value = reply["return"]
                    if execute.startswith("guest-"):
                        _validate_guest_response(execute, value)
                    return value
            raise TimeoutError("No control response before the deadline")
        except (OSError, ValueError) as error:
            raise SandboxComputerError(
                "uncertain-provider-effect",
                f"{execute} did not return a reliable acknowledgement: {error}",
                "Inspect and reconcile the instance before retrying the operation.",
            ) from error


def _validate_guest_response(command: str, value: Any) -> None:
    """Treat even the disclosed guest agent's control responses as untrusted."""
    valid = True
    if command == "guest-file-open":
        valid = type(value) is int and value >= 0
    elif command in (
        "guest-exec",
        "guest-exec-status",
        "guest-file-read",
        "guest-file-write",
        "guest-ping",
        "guest-file-close",
    ):
        valid = isinstance(value, dict)
        if valid and command == "guest-exec":
            valid = type(value.get("pid")) is int and value["pid"] > 0
        elif valid and command == "guest-exec-status":
            valid = type(value.get("exited")) is bool
            if value.get("out-truncated") is True or value.get("err-truncated") is True:
                raise SandboxComputerError(
                    "guest-output-truncated",
                    "The guest command exceeded the agent's output capture bound.",
                    "Inspect its guest-side artifacts; incomplete output is not accepted as complete evidence.",
                )
            if valid and value["exited"]:
                valid = any(type(value.get(key)) is int for key in ("exitcode", "signal"))
                valid = valid and all(key not in value or type(value[key]) is int for key in ("exitcode", "signal"))
        elif valid and command == "guest-file-read":
            valid = type(value.get("eof")) is bool and type(value.get("count")) is int
            valid = valid and 0 <= value["count"] <= 32768
        elif valid and command == "guest-file-write":
            valid = type(value.get("count")) is int and 0 <= value["count"] <= 32768
        if valid:
            for key in ("out-data", "err-data", "buf-b64"):
                if key in value:
                    encoded = value[key]
                    try:
                        if not isinstance(encoded, str) or len(encoded) > 16 * 1024 * 1024:
                            valid = False
                            break
                        decoded = base64.b64decode(encoded, validate=True)
                        if key == "buf-b64" and len(decoded) != value.get("count"):
                            valid = False
                    except (ValueError, binascii.Error):
                        valid = False
            if command == "guest-file-read" and value.get("count", 0) and "buf-b64" not in value:
                valid = False
    if not valid:
        raise SandboxComputerError(
            "malformed-guest-response",
            f"The guest agent returned an invalid {command} response.",
            "Inspect the retained guest. The command may have taken effect and is never automatically replayed.",
        )
