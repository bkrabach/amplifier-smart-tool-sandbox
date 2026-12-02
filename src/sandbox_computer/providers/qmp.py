"""Bounded QMP and guest-agent calls over private Unix sockets."""

import array
import json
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
                "Inspect the instance and its provider log before retrying.",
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
            raise OSError("Provider closed the control channel")
        if not line.endswith(b"\n"):
            raise ValueError("Control response exceeds its size limit")
        value = json.loads(line)
        if not isinstance(value, dict):
            raise ValueError("Control response is not a JSON object")
        return value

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
                        "Inspect provider state; do not replay uncertain effects automatically.",
                    )
                if "return" in reply:
                    return reply["return"]
            raise TimeoutError("No control response before the deadline")
        except (OSError, ValueError) as error:
            raise SandboxComputerError(
                "uncertain-provider-effect",
                f"{execute} did not return a reliable acknowledgement: {error}",
                "Inspect and reconcile the instance before retrying the operation.",
            ) from error
