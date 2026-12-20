"""Experimental host-to-guest initiator-only bridge and guest systemd helpers for org.amplifier.reach.

These are experimental host/guest bridge primitives; full live-VM baseline image wiring lands separately.
"""

from contextlib import suppress
import errno
import http.client
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import socket
import stat
import threading
import time
from typing import Any, Self

from sandbox_computer.engines.network_stream import Multiplexer
from sandbox_computer.engines.reach_guest import (
    DEFAULT_TARGET_HOST,
    DEFAULT_TARGET_PORT,
    REACH_PORT_NAME,
    ReachGuestAcceptor,
    guest_acceptor_script,
    validate_port_name,
    validate_target,
)
from sandbox_computer.schemas import SandboxComputerError

DEFAULT_GUEST_LIB_DIR = "/usr/local/lib/sandbox-computer"
DEFAULT_REACH_BINARY = "/usr/local/bin/amplifier-reach"
DEFAULT_REACH_STATE_DIR = "/var/lib/amplifier-reach"
DEFAULT_GUEST_USER = "sandbox"
GUEST_PROXY_URL = "socks5h://127.0.0.1:1080"
PREVIEW_PORT_NAME = "org.amplifier.preview"
ALLOWED_POLICIES = ("none", "internet-only")
MAX_HEALTH_RESPONSE_BYTES = 65536
MAX_CONNECTION_FILE_BYTES = 65536
MAX_CONNECTION_FIELD_CHARS = 512
_MAX_GUEST_DETAIL_CHARS = 256
DEFAULT_HEALTH_TIMEOUT = 60.0
DEFAULT_HEALTH_POLL_INTERVAL = 0.5
DEFAULT_CONNECTION_READ_TIMEOUT = 15.0
_MAX_HEALTH_PROBE_SECONDS = 2.0
_HEALTHY_STATUS_VALUES = frozenset({"ok", "healthy", "ready"})
_REACH_HEALTH_NAME = "Amplifier Reach"
_REACH_PROTOCOL_NAME = "amplifier-reach"
_USER_NAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_LOOPBACK_PROXY_RE = re.compile(r"^(?:http|socks5h)://127\.0\.0\.1:([1-9][0-9]{0,4})$")
_SAFE_PLAYWRIGHT_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]+$")
_ALLOWED_PLAYWRIGHT_ROOTS = (
    PurePosixPath("/opt"),
    PurePosixPath("/usr/local"),
)
_RESERVED_PLAYWRIGHT_DIRS = frozenset(
    {
        PurePosixPath("/usr/local/etc"),
        PurePosixPath("/usr/local/games"),
        PurePosixPath("/usr/local/include"),
        PurePosixPath("/usr/local/lib"),
        PurePosixPath("/usr/local/man"),
        PurePosixPath("/usr/local/share"),
        PurePosixPath("/usr/local/src"),
    }
)
_RESERVED_PLAYWRIGHT_PREFIXES = (
    PurePosixPath("/usr/local/bin"),
    PurePosixPath("/usr/local/sbin"),
    PurePosixPath(DEFAULT_GUEST_LIB_DIR),
)
_READ_CONNECTION_PYTHON = (
    "import os, stat, sys\n"
    "path = sys.argv[1]\n"
    "fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))\n"
    "with os.fdopen(fd, 'rb') as stream:\n"
    "    if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):\n"
    "        raise SystemExit('not a regular file')\n"
    f"    data = stream.read({MAX_CONNECTION_FILE_BYTES + 1})\n"
    f"if len(data) > {MAX_CONNECTION_FILE_BYTES}:\n"
    f"    raise SystemExit('file exceeds {MAX_CONNECTION_FILE_BYTES} bytes')\n"
    "sys.stdout.buffer.write(data)\n"
)

__all__ = [
    "ALLOWED_POLICIES",
    "DEFAULT_CONNECTION_READ_TIMEOUT",
    "DEFAULT_GUEST_LIB_DIR",
    "DEFAULT_GUEST_USER",
    "DEFAULT_HEALTH_POLL_INTERVAL",
    "DEFAULT_HEALTH_TIMEOUT",
    "DEFAULT_REACH_BINARY",
    "DEFAULT_REACH_STATE_DIR",
    "DEFAULT_TARGET_HOST",
    "DEFAULT_TARGET_PORT",
    "GUEST_PROXY_URL",
    "MAX_CONNECTION_FILE_BYTES",
    "MAX_HEALTH_RESPONSE_BYTES",
    "PREVIEW_PORT_NAME",
    "REACH_PORT_NAME",
    "ReachBridge",
    "ReachGuestAcceptor",
    "bridge_systemd_unit",
    "guest_acceptor_script",
    "guest_reach_units",
    "open_reach_bridge",
    "reach_systemd_unit",
    "read_guest_reach_connection",
    "wait_for_reach_health",
]


def _verify_private_parent(path: Path) -> None:
    parent = path.parent
    if parent.is_symlink():
        raise SandboxComputerError(
            "unsafe-socket-root",
            "Reach bridge directory is a symlink.",
            "Use an owned mode-0700 control directory.",
        )
    info = parent.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise SandboxComputerError(
            "unsafe-socket-root",
            "Reach bridge directory is not private.",
            "Use an owned mode-0700 control directory.",
        )


def _socket_has_live_owner(path: Path) -> bool:
    """Return True if a process is actively listening on path (or ownership cannot be probed safely)."""
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.setblocking(False)
        err = probe.connect_ex(str(path))
        # Only ECONNREFUSED/ENOENT prove the socket is stale; any other errno (0, EINPROGRESS, EACCES, etc.) fails closed.
        return err not in (errno.ECONNREFUSED, errno.ENOENT)
    except OSError:
        return True
    finally:
        with suppress(OSError):
            probe.close()


def _prepare_local_socket(path: Path) -> None:
    _verify_private_parent(path)
    if path.is_symlink():
        raise SandboxComputerError(
            "unsafe-control-path",
            "Reach bridge path is a symlink.",
            "Inspect owned control state before retrying.",
        )
    if path.exists():
        info = path.lstat()
        if not stat.S_ISSOCK(info.st_mode):
            raise SandboxComputerError(
                "unsafe-control-path",
                "Reach bridge path is not a Unix socket.",
                "Inspect owned control state before retrying.",
            )
        if info.st_uid != os.getuid():
            raise SandboxComputerError(
                "unsafe-control-path",
                "Reach bridge socket is not owned by the current user.",
                "Inspect owned control state before retrying.",
            )
        if _socket_has_live_owner(path):
            raise SandboxComputerError(
                "reach-bridge-conflict",
                "An active Reach bridge is already listening on this socket.",
                "Close the existing Reach bridge or inspect its owner before starting another one.",
            )
        path.unlink(missing_ok=True)


class ReachBridge:
    """Experimental host-bridge primitive exposing a private mode-0600 Unix socket over virtio-serial.

    The host Multiplexer always runs with accept=None (initiator-only), so a guest
    cannot initiate outbound streams toward the host even if compromised.
    """

    def __init__(
        self,
        vm_socket: Path | None,
        local_socket: Path,
        *,
        connect_timeout: float = 5.0,
        vm_channel: socket.socket | None = None,
    ) -> None:
        if vm_socket is None and vm_channel is None:
            raise ValueError("ReachBridge requires either vm_socket or vm_channel")
        self.vm_socket = vm_socket
        self.local_socket = local_socket
        self.connect_timeout = connect_timeout
        self._fixed_channel = vm_channel
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._listener: socket.socket | None = None
        self._bound_id: tuple[int, int] | None = None
        self._vm_channel: socket.socket | None = None
        self._mux: Multiplexer | None = None
        self._threads: list[threading.Thread] = []

    def _unlink_owned_socket(self) -> None:
        bound_id = self._bound_id
        self._bound_id = None
        if bound_id is None:
            return
        with suppress(OSError):
            current = self.local_socket.lstat()
            if stat.S_ISSOCK(current.st_mode) and (current.st_dev, current.st_ino) == bound_id:
                self.local_socket.unlink(missing_ok=True)

    def start(self) -> Path:
        _prepare_local_socket(self.local_socket)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            listener.bind(str(self.local_socket))
            info = self.local_socket.lstat()
            self._bound_id = (info.st_dev, info.st_ino)
            listener.listen(64)
            self.local_socket.chmod(0o600)
            listener.settimeout(0.2)
        except Exception:
            listener.close()
            self._unlink_owned_socket()
            raise
        self._listener = listener
        transport_thread = threading.Thread(target=self._transport_loop, daemon=True)
        accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._threads = [transport_thread, accept_thread]
        transport_thread.start()
        accept_thread.start()
        return self.local_socket

    def wait_ready(self, timeout: float = 5.0) -> bool:
        deadline = time.monotonic() + timeout
        while not self._stop.is_set() and time.monotonic() < deadline:
            with self._lock:
                mux = self._mux
            if mux is not None and mux.ready.is_set() and not mux.closed.is_set():
                return True
            time.sleep(0.02)
        return False

    def _open_vm_channel(self) -> socket.socket:
        if self._fixed_channel is not None:
            return self._fixed_channel
        assert self.vm_socket is not None
        channel = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        channel.settimeout(self.connect_timeout)
        channel.connect(str(self.vm_socket))
        return channel

    def _transport_loop(self) -> None:
        while not self._stop.is_set():
            try:
                channel = self._open_vm_channel()
            except OSError:
                if self._fixed_channel is not None:
                    return
                self._stop.wait(0.1)
                continue
            mux = Multiplexer(channel.fileno(), accept=None)
            with self._lock:
                self._vm_channel = channel
                self._mux = mux
            try:
                mux.run()
            finally:
                with self._lock:
                    self._mux = None
                    self._vm_channel = None
                with suppress(OSError):
                    channel.close()
            if self._fixed_channel is not None:
                return
            self._stop.wait(0.1)

    def _accept_loop(self) -> None:
        listener = self._listener
        assert listener is not None
        while not self._stop.is_set():
            try:
                client, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            client.settimeout(self.connect_timeout)
            if not self._attach_client(client):
                with suppress(OSError):
                    client.close()

    def _attach_client(self, client: socket.socket) -> bool:
        deadline = time.monotonic() + self.connect_timeout
        while not self._stop.is_set() and time.monotonic() < deadline:
            with self._lock:
                mux = self._mux
            if mux is not None and not mux.closed.is_set():
                if mux.ready.wait(max(0.0, deadline - time.monotonic())):
                    mux.add_client(client)
                    return True
            else:
                time.sleep(0.02)
        return False

    def wait_health(
        self,
        *,
        target_port: int = DEFAULT_TARGET_PORT,
        timeout: float = DEFAULT_HEALTH_TIMEOUT,
        poll_interval: float = DEFAULT_HEALTH_POLL_INTERVAL,
    ) -> dict[str, Any]:
        """Poll guest Reach ``GET /health`` over this bridge's local socket until affirmative 200 Reach JSON."""
        return _wait_for_reach_health(
            self.local_socket,
            target_port=target_port,
            timeout=timeout,
            poll_interval=poll_interval,
            stop_event=self._stop,
        )

    @staticmethod
    def wait_for_reach_health(
        socket_path: Path | str,
        *,
        target_port: int = DEFAULT_TARGET_PORT,
        timeout: float = DEFAULT_HEALTH_TIMEOUT,
        poll_interval: float = DEFAULT_HEALTH_POLL_INTERVAL,
    ) -> dict[str, Any]:
        """Poll guest Reach ``GET /health`` over an ``AF_UNIX`` bridge socket until affirmative 200 Reach JSON."""
        return wait_for_reach_health(
            socket_path,
            target_port=target_port,
            timeout=timeout,
            poll_interval=poll_interval,
        )

    def close(self) -> None:
        self._stop.set()
        with self._lock:
            mux = self._mux
            channel = self._vm_channel
            listener = self._listener
            self._listener = None
        if mux is not None:
            mux.close()
        if channel is not None:
            with suppress(OSError):
                channel.shutdown(socket.SHUT_RDWR)
            with suppress(OSError):
                channel.close()
        if listener is not None:
            with suppress(OSError):
                listener.close()
        for thread in self._threads:
            thread.join(timeout=2)
        self._threads = []
        self._unlink_owned_socket()

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class _DeadlineSocket(socket.socket):
    """Stream socket that clamps connect, send, and recv calls to an absolute monotonic deadline."""

    def __init__(self, family: int, sock_type: int, *, deadline: float) -> None:
        super().__init__(family, sock_type)
        self._deadline = deadline

    def _apply_deadline(self) -> None:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("health probe exceeded deadline")
        self.settimeout(max(0.001, remaining))

    def connect(self, address: Any) -> None:
        self._apply_deadline()
        super().connect(address)

    def send(self, data: Any, flags: int = 0) -> int:
        self._apply_deadline()
        return super().send(data, flags)

    def sendall(self, data: Any, flags: int = 0) -> None:
        self._apply_deadline()
        super().sendall(data, flags)

    def recv(self, bufsize: int, flags: int = 0) -> bytes:
        self._apply_deadline()
        return super().recv(bufsize, flags)

    def recv_into(self, buffer: Any, nbytes: int | None = 0, flags: int = 0) -> int:
        self._apply_deadline()
        return super().recv_into(buffer, 0 if nbytes is None else nbytes, flags)


class _UnixHTTPConnection(http.client.HTTPConnection):
    """Stdlib HTTP/1.1 connection over a host-private AF_UNIX bridge socket."""

    def __init__(self, socket_path: Path, target_port: int, *, deadline: float) -> None:
        remaining = max(0.05, deadline - time.monotonic())
        super().__init__(DEFAULT_TARGET_HOST, target_port, timeout=remaining)
        self._socket_path = str(socket_path)
        self._deadline = deadline

    def connect(self) -> None:
        af_unix = getattr(socket, "AF_UNIX", None)
        if af_unix is None:
            raise SandboxComputerError(
                "unsupported-transport",
                "AF_UNIX sockets are not supported on this platform.",
                "Use a POSIX host supporting host-private Unix bridge sockets.",
            )
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("health probe exceeded deadline before connect")
        sock = _DeadlineSocket(af_unix, socket.SOCK_STREAM, deadline=self._deadline)
        try:
            sock.settimeout(max(0.001, remaining))
            sock.connect(self._socket_path)
        except BaseException:
            with suppress(OSError):
                sock.close()
            raise
        self.sock = sock


def _validate_positive_finite(value: float, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{label} must be a positive finite number; got {value!r}")
    return float(value)


def _read_bounded_body(
    response: http.client.HTTPResponse,
    sock: socket.socket | None,
    *,
    deadline: float,
    max_bytes: int,
) -> bytes:
    chunks: list[bytes] = []
    total = 0
    limit = max_bytes + 1
    while total < limit:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("health probe exceeded deadline while reading response body")
        if sock is not None:
            sock.settimeout(max(0.001, remaining))
        chunk = response.read1(min(4096, limit - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def _reject_unhealthy_health_fields(payload: dict[str, Any]) -> None:
    if "error" in payload and payload["error"] is not None:
        raise RuntimeError(f"health endpoint reported error={payload['error']!r}")
    if "ok" in payload and payload["ok"] is not True:
        raise RuntimeError(f"health endpoint reported ok={payload['ok']!r}")
    if "status" in payload:
        status = payload["status"]
        if not isinstance(status, str) or status.strip().lower() not in _HEALTHY_STATUS_VALUES:
            raise RuntimeError(f"health endpoint reported non-ready status={status!r}")


def _validate_reach_health_payload(payload: object) -> dict[str, Any]:
    """Validate an affirmative Amplifier Reach ``GET /health`` (``system.info``) JSON payload.

    Amplifier Reach ``GET /health`` returns ``system.info`` JSON identifying the
    helper (``name == "Amplifier Reach"``, ``protocol.name == "amplifier-reach"``,
    integer ``protocol.version >= 1``, non-empty ``device_id`` and ``version``).
    Empty objects, unrelated services, or payloads carrying error/non-ready status
    fields fail closed.
    """
    if not isinstance(payload, dict):
        raise ValueError(f"health response must be a JSON object; got {type(payload).__name__}")
    _reject_unhealthy_health_fields(payload)
    if payload.get("name") != _REACH_HEALTH_NAME:
        raise RuntimeError(
            f"health response did not affirmatively identify {_REACH_HEALTH_NAME!r} (got name={payload.get('name')!r})"
        )
    protocol = payload.get("protocol")
    if not isinstance(protocol, dict) or protocol.get("name") != _REACH_PROTOCOL_NAME:
        raise RuntimeError(f"health response missing {_REACH_PROTOCOL_NAME!r} protocol metadata")
    protocol_version = protocol.get("version")
    if isinstance(protocol_version, bool) or not isinstance(protocol_version, int) or protocol_version < 1:
        raise RuntimeError(f"health response protocol.version must be an integer >= 1 (got {protocol_version!r})")
    for field in ("device_id", "version"):
        value = payload.get(field)
        if not isinstance(value, str) or not value.strip():
            raise RuntimeError(f"health response missing non-empty {field}")
    return payload


def _probe_reach_health(socket_path: Path, target_port: int, *, deadline: float) -> dict[str, Any]:
    if socket_path.is_symlink():
        raise SandboxComputerError(
            "unsafe-control-path",
            "Reach bridge socket path cannot be a symlink.",
            "Inspect owned control state before retrying.",
        )
    conn = _UnixHTTPConnection(socket_path, target_port, deadline=deadline)
    try:
        conn.putrequest("GET", "/health", skip_host=True)
        conn.putheader("Host", f"{DEFAULT_TARGET_HOST}:{target_port}")
        conn.putheader("Accept", "application/json")
        conn.putheader("Connection", "close")
        conn.endheaders()
        response = conn.getresponse()
        raw = _read_bounded_body(response, conn.sock, deadline=deadline, max_bytes=MAX_HEALTH_RESPONSE_BYTES)
    finally:
        conn.close()
    if len(raw) > MAX_HEALTH_RESPONSE_BYTES:
        raise ValueError(f"health response exceeded {MAX_HEALTH_RESPONSE_BYTES} bytes")
    if response.status != 200:
        raise RuntimeError(f"HTTP {response.status} {response.reason}")
    payload = json.loads(raw.decode("utf-8"))
    return _validate_reach_health_payload(payload)


def _normalize_socket_path(socket_path: Path | str) -> Path:
    if isinstance(socket_path, Path):
        return socket_path
    if isinstance(socket_path, str) and socket_path:
        return Path(socket_path)
    raise ValueError(f"socket_path must be a non-empty Path or str; got {socket_path!r}")


def _wait_for_next_poll(stop_event: threading.Event | None, sleep_for: float) -> bool:
    if stop_event is not None:
        return stop_event.wait(sleep_for)
    time.sleep(sleep_for)
    return False


def _wait_for_reach_health(
    socket_path: Path | str,
    *,
    target_port: int = DEFAULT_TARGET_PORT,
    timeout: float = DEFAULT_HEALTH_TIMEOUT,
    poll_interval: float = DEFAULT_HEALTH_POLL_INTERVAL,
    stop_event: threading.Event | None = None,
) -> dict[str, Any]:
    path = _normalize_socket_path(socket_path)
    _, validated_port = validate_target(DEFAULT_TARGET_HOST, target_port)
    validated_timeout = _validate_positive_finite(timeout, "timeout")
    validated_poll = _validate_positive_finite(poll_interval, "poll_interval")
    if getattr(socket, "AF_UNIX", None) is None:
        raise SandboxComputerError(
            "unsupported-transport",
            "AF_UNIX sockets are not supported on this platform.",
            "Use a POSIX host supporting host-private Unix bridge sockets.",
        )

    deadline = time.monotonic() + validated_timeout
    last_error = "no probe attempt completed"
    attempts = 0
    while True:
        if stop_event is not None and stop_event.is_set():
            last_error = "bridge closed before guest Reach became healthy"
            break
        now = time.monotonic()
        remaining = deadline - now
        if attempts > 0 and remaining <= 0:
            break
        attempts += 1
        probe_deadline = min(deadline, now + _MAX_HEALTH_PROBE_SECONDS)
        if probe_deadline <= now:
            probe_deadline = now + 0.05
        try:
            return _probe_reach_health(path, validated_port, deadline=probe_deadline)
        except SandboxComputerError:
            raise
        except (OSError, http.client.HTTPException, ValueError, RuntimeError, UnicodeDecodeError) as error:
            last_error = f"{type(error).__name__}: {error}"
        remaining = deadline - time.monotonic()
        if remaining <= 0 or _wait_for_next_poll(stop_event, min(validated_poll, remaining)):
            if stop_event is not None and stop_event.is_set():
                last_error = "bridge closed before guest Reach became healthy"
            break

    raise SandboxComputerError(
        "reach-readiness-timeout",
        f"Guest Reach service did not return healthy 200 JSON on {path} ({DEFAULT_TARGET_HOST}:{validated_port}) "
        f"within {validated_timeout:g}s (attempts={attempts}, last_error={last_error}).",
        "Inspect guest amplifier-reach.service and amplifier-reach-bridge.service logs; no replacement guest was started.",
        details={
            "socket_path": str(path),
            "target_port": validated_port,
            "timeout": validated_timeout,
            "attempts": attempts,
            "last_error": last_error,
        },
    )


def wait_for_reach_health(
    socket_path: Path | str,
    *,
    target_port: int = DEFAULT_TARGET_PORT,
    timeout: float = DEFAULT_HEALTH_TIMEOUT,
    poll_interval: float = DEFAULT_HEALTH_POLL_INTERVAL,
) -> dict[str, Any]:
    """Poll guest Reach ``GET /health`` over an ``AF_UNIX`` bridge socket until affirmative 200 Reach JSON."""
    return _wait_for_reach_health(
        socket_path,
        target_port=target_port,
        timeout=timeout,
        poll_interval=poll_interval,
    )


def open_reach_bridge(
    engine: Any,
    identity: str,
    *,
    connect_timeout: float = 5.0,
) -> ReachBridge:
    """Open a host-initiator-only ``ReachBridge`` via ``engine.open_reach_bridge``."""
    if not isinstance(identity, str) or not identity:
        raise ValueError(f"identity must be a non-empty string; got {identity!r}")
    validated_timeout = _validate_positive_finite(connect_timeout, "connect_timeout")
    return engine.open_reach_bridge(identity, connect_timeout=validated_timeout)


def _validate_state_dir_for_connection(state_dir: str) -> str:
    validated = _validate_systemd_path(state_dir, "state_dir")
    if len(validated) > 256 or "//" in validated:
        raise ValueError(f"Invalid guest Reach state_dir path: {state_dir!r}")
    normalized = validated.rstrip("/")
    if not normalized:
        raise ValueError("state_dir cannot be filesystem root")
    if any(part in (".", "..") for part in normalized.split("/")[1:]):
        raise ValueError(f"Invalid guest Reach state_dir path (dot segments are not allowed): {state_dir!r}")
    return normalized


def _sanitize_guest_detail(text: str, *, max_chars: int = _MAX_GUEST_DETAIL_CHARS) -> str:
    cleaned = "".join(ch if (32 <= ord(ch) < 127) else " " for ch in text)
    return " ".join(cleaned.split())[:max_chars]


def _validate_connection_field(value: object, field: str, connection_path: str) -> str:
    if (
        not isinstance(value, str)
        or not (1 <= len(value) <= MAX_CONNECTION_FIELD_CHARS)
        or not value.strip()
        or any(ord(ch) < 32 or ord(ch) >= 127 for ch in value)
    ):
        raise SandboxComputerError(
            "invalid-reach-connection",
            f"Guest Reach connection file {connection_path} has an invalid {field!r} value.",
            "Inspect amplifier-reach.service state inside the guest.",
        )
    return value


def read_guest_reach_connection(
    engine: Any,
    identity: str,
    *,
    state_dir: str = DEFAULT_REACH_STATE_DIR,
    timeout: float = DEFAULT_CONNECTION_READ_TIMEOUT,
) -> dict[str, str]:
    """Read and validate ``<state_dir>/local-connection.json`` from a running guest via QGA ``execute``."""
    if not isinstance(identity, str) or not identity:
        raise ValueError(f"identity must be a non-empty string; got {identity!r}")
    normalized_state_dir = _validate_state_dir_for_connection(state_dir)
    validated_timeout = _validate_positive_finite(timeout, "timeout")
    connection_path = f"{normalized_state_dir}/local-connection.json"
    result = engine.execute(
        identity,
        ["/usr/bin/python3", "-I", "-c", _READ_CONNECTION_PYTHON, connection_path],
        validated_timeout,
    )
    if result.timed_out or result.exit_code != 0:
        detail = _sanitize_guest_detail(result.stderr, max_chars=_MAX_GUEST_DETAIL_CHARS)
        suffix = f" ({detail})" if detail else ""
        details: dict[str, object] = {
            "instance_id": identity,
            "state_dir": normalized_state_dir,
            "exit_code": result.exit_code,
            "timed_out": result.timed_out,
        }
        if detail:
            details["stderr"] = detail
        raise SandboxComputerError(
            "reach-connection-unavailable",
            f"Could not read guest Reach connection file {connection_path} (exit_code={result.exit_code}){suffix}.",
            "Ensure amplifier-reach.service is running inside the guest and has created local-connection.json.",
            details=details,
        )
    raw = result.stdout.encode("utf-8")
    if len(raw) > MAX_CONNECTION_FILE_BYTES:
        raise SandboxComputerError(
            "invalid-reach-connection",
            f"Guest Reach connection file {connection_path} exceeded {MAX_CONNECTION_FILE_BYTES} bytes.",
            "Inspect amplifier-reach.service state inside the guest.",
        )
    try:
        payload = json.loads(result.stdout)
    except (ValueError, RecursionError) as error:
        raise SandboxComputerError(
            "invalid-reach-connection",
            f"Guest Reach connection file {connection_path} is not valid JSON.",
            "Inspect amplifier-reach.service state inside the guest.",
        ) from error
    if not isinstance(payload, dict):
        raise SandboxComputerError(
            "invalid-reach-connection",
            f"Guest Reach connection file {connection_path} must contain a JSON object.",
            "Inspect amplifier-reach.service state inside the guest.",
        )
    validated: dict[str, str] = {
        "token": _validate_connection_field(payload.get("token"), "token", connection_path),
        "device_id": _validate_connection_field(payload.get("device_id"), "device_id", connection_path),
    }
    if payload.get("access_mode") is not None:
        validated["access_mode"] = _validate_connection_field(
            payload.get("access_mode"), "access_mode", connection_path
        )
    return validated


def _validate_policy(policy: str) -> str:
    if not isinstance(policy, str) or policy not in ALLOWED_POLICIES:
        raise ValueError(f"Unsupported guest Reach network policy: {policy!r} (expected one of {ALLOWED_POLICIES})")
    return policy


def _validate_systemd_path(value: str, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value.startswith("/")
        or any(ord(ch) < 32 or ord(ch) == 127 or ch in (" ", "\t", '"', "'", "\\", "$", "`", "%") for ch in value)
        or ".." in PurePosixPath(value).parts
    ):
        raise ValueError(f"Invalid {label} path for systemd unit: {value!r}")
    return value


def _validate_playwright_browsers_path(value: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 256
        or not _SAFE_PLAYWRIGHT_PATH_RE.fullmatch(value)
        or "//" in value
    ):
        raise ValueError(
            f"Invalid playwright_browsers_path (must be a clean absolute POSIX path under /opt or /usr/local): {value!r}"
        )
    normalized = value.rstrip("/")
    if not normalized or any(part in (".", "..") for part in normalized.split("/")[1:]):
        raise ValueError(f"Invalid playwright_browsers_path (dot segments or root are not allowed): {value!r}")
    candidate = PurePosixPath(normalized)
    if not any(candidate != root and candidate.is_relative_to(root) for root in _ALLOWED_PLAYWRIGHT_ROOTS):
        raise ValueError(f"Invalid playwright_browsers_path (must be strictly beneath /opt or /usr/local): {value!r}")
    if candidate in _RESERVED_PLAYWRIGHT_DIRS:
        raise ValueError(
            f"Invalid playwright_browsers_path (cannot target reserved directory {normalized!r}): {value!r}"
        )
    for reserved in _RESERVED_PLAYWRIGHT_PREFIXES:
        if candidate == reserved or candidate.is_relative_to(reserved) or reserved.is_relative_to(candidate):
            raise ValueError(
                f"Invalid playwright_browsers_path (cannot overlap reserved directory {str(reserved)!r}): {value!r}"
            )
    return normalized


def _validate_user(user: str) -> str:
    if not isinstance(user, str) or not _USER_NAME_RE.fullmatch(user):
        raise ValueError(f"Invalid guest systemd user name: {user!r}")
    return user


def _validate_loopback_proxy_url(proxy_url: str) -> str:
    if not isinstance(proxy_url, str):
        raise ValueError(f"Invalid loopback proxy URL: {proxy_url!r}")
    match = _LOOPBACK_PROXY_RE.fullmatch(proxy_url)
    if not match or not (1 <= int(match.group(1)) <= 65535):
        raise ValueError(f"Guest Reach proxy URL must be a credential-free 127.0.0.1 URL; got {proxy_url!r}")
    return proxy_url


def bridge_systemd_unit(
    *,
    port: int = DEFAULT_TARGET_PORT,
    port_name: str = REACH_PORT_NAME,
    script_path: str = f"{DEFAULT_GUEST_LIB_DIR}/reach_guest.py",
    python_executable: str = "/usr/bin/python3",
    user: str | None = None,
) -> str:
    """Generate the guest ``amplifier-reach-bridge.service`` systemd unit."""
    _, validated_port = validate_target(DEFAULT_TARGET_HOST, port)
    validated_port_name = validate_port_name(port_name)
    validated_script = _validate_systemd_path(script_path, "script_path")
    validated_python = _validate_systemd_path(python_executable, "python_executable")
    user_lines: list[str] = []
    if user is not None:
        validated_user = _validate_user(user)
        user_lines.extend([f"User={validated_user}", f"Group={validated_user}"])
    lines = [
        "[Unit]",
        "Description=Sandbox host-to-guest Reach virtio-serial bridge",
        "After=local-fs.target amplifier-reach.service",
        "Wants=amplifier-reach.service",
        "",
        "[Service]",
        "Type=simple",
        *user_lines,
        f"ExecStart={validated_python} -I {validated_script} --port {validated_port} --port-name {validated_port_name}",
        "Restart=always",
        "RestartSec=1",
        "NoNewPrivileges=yes",
        "PrivateTmp=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        "",
    ]
    return "\n".join(lines)


def reach_systemd_unit(
    *,
    policy: str = "none",
    port: int = DEFAULT_TARGET_PORT,
    executable: str = DEFAULT_REACH_BINARY,
    state_dir: str = DEFAULT_REACH_STATE_DIR,
    user: str = DEFAULT_GUEST_USER,
    proxy_url: str = GUEST_PROXY_URL,
    playwright_browsers_path: str | None = None,
) -> str:
    """Generate the guest ``amplifier-reach.service`` systemd unit.

    Sets ``AMPLIFIER_REACH_PROXY`` and ``AMPLIFIER_REACH_PROXY_RESOLVE=remote``
    ONLY when ``policy == "internet-only"``; leaves proxy unset in clean-room
    (``policy == "none"``) mode. Emits ``PLAYWRIGHT_BROWSERS_PATH`` only when
    ``playwright_browsers_path`` is explicitly supplied.
    """
    validated_policy = _validate_policy(policy)
    _, validated_port = validate_target(DEFAULT_TARGET_HOST, port)
    validated_exec = _validate_systemd_path(executable, "executable")
    validated_state = _validate_systemd_path(state_dir, "state_dir")
    validated_user = _validate_user(user)
    validated_browsers = (
        _validate_playwright_browsers_path(playwright_browsers_path) if playwright_browsers_path is not None else None
    )
    state_dir_lines: list[str] = []
    state_posix = PurePosixPath(validated_state)
    if len(state_posix.parts) >= 4 and state_posix.parts[:3] == ("/", "var", "lib") and ".." not in state_posix.parts:
        state_dir_lines.append(f"StateDirectory={'/'.join(state_posix.parts[3:])}")
        state_dir_lines.append("StateDirectoryMode=0700")
    env_lines: list[str] = []
    if validated_policy == "internet-only":
        validated_proxy = _validate_loopback_proxy_url(proxy_url)
        env_lines.extend(
            [
                f"Environment=AMPLIFIER_REACH_PROXY={validated_proxy}",
                "Environment=AMPLIFIER_REACH_PROXY_RESOLVE=remote",
            ]
        )
    if validated_browsers is not None:
        env_lines.append(f"Environment=PLAYWRIGHT_BROWSERS_PATH={validated_browsers}")
    lines = [
        "[Unit]",
        "Description=Amplifier Reach guest loopback service",
        "After=local-fs.target",
        "",
        "[Service]",
        "Type=simple",
        f"User={validated_user}",
        f"Group={validated_user}",
        *state_dir_lines,
        *env_lines,
        f"ExecStart={validated_exec} --state-dir {validated_state} serve --host {DEFAULT_TARGET_HOST} --port {validated_port}",
        "Restart=on-failure",
        "RestartSec=2",
        "NoNewPrivileges=yes",
        "PrivateTmp=yes",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        "",
    ]
    return "\n".join(lines)


def guest_reach_units(
    *,
    policy: str = "none",
    port: int = DEFAULT_TARGET_PORT,
    port_name: str = REACH_PORT_NAME,
    lib_dir: str = DEFAULT_GUEST_LIB_DIR,
    executable: str = DEFAULT_REACH_BINARY,
    state_dir: str = DEFAULT_REACH_STATE_DIR,
    user: str = DEFAULT_GUEST_USER,
    bridge_user: str | None = None,
    proxy_url: str = GUEST_PROXY_URL,
    playwright_browsers_path: str | None = None,
) -> dict[str, str]:
    """Return guest file paths and contents for embedding Reach + virtio-serial bridge in a baseline."""
    validated_lib = _validate_systemd_path(lib_dir, "lib_dir").rstrip("/")
    if not validated_lib:
        raise ValueError("lib_dir cannot be filesystem root")
    network_stream_path = Path(__file__).with_name("network_stream.py")
    script_path = f"{validated_lib}/reach_guest.py"
    return {
        f"{validated_lib}/network_stream.py": network_stream_path.read_text(encoding="utf-8"),
        script_path: guest_acceptor_script(port=port, port_name=port_name),
        "/etc/systemd/system/amplifier-reach.service": reach_systemd_unit(
            policy=policy,
            port=port,
            executable=executable,
            state_dir=state_dir,
            user=user,
            proxy_url=proxy_url,
            playwright_browsers_path=playwright_browsers_path,
        ),
        "/etc/systemd/system/amplifier-reach-bridge.service": bridge_systemd_unit(
            port=port,
            port_name=port_name,
            script_path=script_path,
            user=bridge_user,
        ),
    }
