"""Guest-side virtio-serial acceptor for the org.amplifier.reach channel.

Standard library only (Python 3.10+): this file runs inside minimal Ubuntu
guests using stock ``/usr/bin/python3 -I`` alongside ``network_stream.py``.
It never binds a listening socket inside the guest and never dials any
address other than loopback ``127.0.0.1:<port>``.
"""

from __future__ import annotations

import argparse
from contextlib import suppress
from functools import lru_cache
import importlib.util
import math
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import sys
import threading
import time
from typing import Any

REACH_PORT_NAME = "org.amplifier.reach"
DEFAULT_TARGET_HOST = "127.0.0.1"
DEFAULT_TARGET_PORT = 7331

DEFAULT_CONNECT_TIMEOUT = 5.0
DEFAULT_IDLE_TIMEOUT = 240.0
DEFAULT_MAX_SECONDS = 300.0
DEFAULT_MAX_BYTES = 256 * 1024 * 1024
_RELAY_CHUNK = 32768
_POLL_SLICE = 0.5
_PORT_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def validate_target(host: str, port: int) -> tuple[str, int]:
    """Validate that the guest acceptor target is strictly loopback 127.0.0.1:<port>."""
    if not isinstance(host, str) or host != DEFAULT_TARGET_HOST:
        raise ValueError(f"Reach guest acceptor only dials loopback {DEFAULT_TARGET_HOST}; got {host!r}")
    if type(port) is not int or port < 1 or port > 65535:
        raise ValueError(f"Reach guest target port must be an integer in 1..65535; got {port!r}")
    return host, port


def validate_port_name(port_name: str) -> str:
    """Validate a virtio-serial port name against path traversal or control characters."""
    if not isinstance(port_name, str) or not _PORT_NAME_RE.fullmatch(port_name) or ".." in port_name:
        raise ValueError(f"Invalid virtio-serial port name: {port_name!r}")
    return port_name


@lru_cache(maxsize=1)
def _load_multiplexer() -> type[Any]:
    """Load Multiplexer from sandbox_computer or from sibling network_stream.py under python3 -I."""
    try:
        from sandbox_computer.engines.network_stream import Multiplexer

        return Multiplexer
    except ImportError:
        sibling = Path(__file__).resolve().with_name("network_stream.py")
        if not sibling.is_file():
            raise ImportError(f"Sibling network_stream.py not found at {sibling}") from None
        spec = importlib.util.spec_from_file_location("network_stream", sibling)
        if spec is None or spec.loader is None:
            raise ImportError(f"Unable to load network_stream.py from {sibling}") from None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.Multiplexer


def guest_device(port_name: str = REACH_PORT_NAME) -> Path:
    """Resolve the guest virtio-serial device path for ``org.amplifier.reach``."""
    validated = validate_port_name(port_name)
    by_name = Path("/dev/virtio-ports") / validated
    if by_name.exists():
        return by_name
    for path in Path("/sys/class/virtio-ports").glob("*/name"):
        with suppress(OSError):
            if path.read_text(encoding="utf-8").strip() == validated:
                return Path("/dev") / path.parent.name
    raise OSError(f"The explicitly configured Reach virtio-serial port {validated!r} is absent")


def _forward_chunk(
    source: socket.socket,
    target: socket.socket,
    readers: list[socket.socket],
    *,
    max_chunk: int = _RELAY_CHUNK,
) -> int | None:
    """Read up to ``min(_RELAY_CHUNK, max_chunk)`` bytes from source and write to target."""
    read_limit = min(_RELAY_CHUNK, max_chunk)
    if read_limit <= 0:
        return None
    try:
        data = source.recv(read_limit)
    except (OSError, ValueError):
        return None
    if not data:
        readers.remove(source)
        with suppress(OSError):
            target.shutdown(socket.SHUT_WR)
        return 0
    try:
        target.sendall(data)
    except (OSError, ValueError):
        return None
    return len(data)


def relay_stream(
    left: socket.socket,
    right: socket.socket,
    *,
    stop_event: threading.Event | None = None,
    idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
    max_seconds: float = DEFAULT_MAX_SECONDS,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> None:
    """Relay bytes bidirectionally with bounded idle/total timeouts, byte cap, and clean half-close."""
    if left.gettimeout() is None:
        left.settimeout(min(idle_timeout, 5.0))
    if right.gettimeout() is None:
        right.settimeout(min(idle_timeout, 5.0))
    started = time.monotonic()
    last_activity = started
    transferred = 0
    readers = [left, right]
    while readers and transferred < max_bytes and (stop_event is None or not stop_event.is_set()):
        now = time.monotonic()
        wait = min(_POLL_SLICE, max_seconds - (now - started), idle_timeout - (now - last_activity))
        if wait <= 0:
            return
        try:
            readable, _, _ = select.select(readers, [], [], wait)
        except (OSError, ValueError):
            return
        if not readable:
            continue
        last_activity = time.monotonic()
        for source in readable:
            count = _forward_chunk(
                source,
                right if source is left else left,
                readers,
                max_chunk=max_bytes - transferred,
            )
            if count is None:
                return
            transferred += count
            if transferred >= max_bytes:
                return


class ReachGuestAcceptor:
    """Guest-side daemon accepting host-initiated streams over org.amplifier.reach.

    Every accepted stream is forwarded strictly to guest ``127.0.0.1:<target_port>``.
    """

    def __init__(
        self,
        *,
        target_host: str = DEFAULT_TARGET_HOST,
        target_port: int = DEFAULT_TARGET_PORT,
        device: Path | str | None = None,
        port_name: str = REACH_PORT_NAME,
        channel: socket.socket | None = None,
        fd: int | None = None,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
        idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
        max_seconds: float = DEFAULT_MAX_SECONDS,
        max_bytes: int = DEFAULT_MAX_BYTES,
        reconnect_delay: float = 0.2,
    ) -> None:
        self.target_host, self.target_port = validate_target(target_host, target_port)
        self.port_name = validate_port_name(port_name)
        if sum(item is not None for item in (device, channel, fd)) > 1:
            raise ValueError("Specify at most one of device, channel, or fd")
        if (
            not math.isfinite(connect_timeout)
            or connect_timeout <= 0
            or not math.isfinite(idle_timeout)
            or idle_timeout <= 0
            or not math.isfinite(max_seconds)
            or max_seconds <= 0
            or type(max_bytes) is not int
            or max_bytes <= 0
            or not math.isfinite(reconnect_delay)
            or reconnect_delay < 0
        ):
            raise ValueError("Timeouts and byte limits must be finite positive numbers")
        self.device = Path(device) if device is not None else None
        self._fixed_channel = channel
        self._fixed_fd = fd
        self.connect_timeout = connect_timeout
        self.idle_timeout = idle_timeout
        self.max_seconds = max_seconds
        self.max_bytes = max_bytes
        self.reconnect_delay = reconnect_delay
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._mux: Any | None = None
        self._active_socket: socket.socket | None = None
        self._active_fd: int | None = None
        self._thread: threading.Thread | None = None
        self.error: BaseException | None = None

    def _dial_loopback(self) -> socket.socket:
        host, port = validate_target(self.target_host, self.target_port)
        upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            upstream.settimeout(self.connect_timeout)
            upstream.connect((host, port))
            return upstream
        except BaseException:
            with suppress(OSError):
                upstream.close()
            raise

    def _accept_stream(self, stream: socket.socket) -> None:
        try:
            upstream = self._dial_loopback()
        except (OSError, ValueError):
            return
        with upstream:
            relay_stream(
                stream,
                upstream,
                stop_event=self._stop,
                idle_timeout=self.idle_timeout,
                max_seconds=self.max_seconds,
                max_bytes=self.max_bytes,
            )

    def _open_device_transport(self, path: Path) -> tuple[int, socket.socket | None]:
        info = path.stat()
        if stat.S_ISSOCK(info.st_mode):
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.settimeout(self.connect_timeout)
                sock.connect(str(path))
                return sock.fileno(), sock
            except BaseException:
                with suppress(OSError):
                    sock.close()
                raise
        if stat.S_ISCHR(info.st_mode):
            flags = os.O_RDWR | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
            return os.open(path, flags), None
        raise ValueError(f"Unsupported Reach transport device type at {path}")

    def _close_active_transport(self, *, close_owned: bool = True) -> None:
        with self._lock:
            mux = self._mux
            sock = self._active_socket
            active_fd = self._active_fd
            self._mux = None
            if close_owned:
                self._active_socket = None
                self._active_fd = None
        if mux is not None:
            mux.close()
        if not close_owned:
            return
        if sock is not None:
            with suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            with suppress(OSError):
                sock.close()
        elif active_fd is not None:
            with suppress(OSError):
                os.close(active_fd)

    def _run_session(self, transport_fd: int, sock: socket.socket | None, *, close_transport: bool) -> None:
        multiplexer_cls = _load_multiplexer()
        mux = multiplexer_cls(transport_fd, accept=self._accept_stream)
        with self._lock:
            self._mux = mux
            self._active_socket = sock if close_transport else None
            self._active_fd = transport_fd if (close_transport and sock is None) else None
        try:
            if not self._stop.is_set():
                mux.run()
        finally:
            self._close_active_transport(close_owned=close_transport)

    def run(self) -> None:
        """Run the acceptor loop until EOF (fixed transport) or close()."""
        try:
            if self._fixed_channel is not None:
                self._run_session(self._fixed_channel.fileno(), self._fixed_channel, close_transport=True)
                return
            if self._fixed_fd is not None:
                self._run_session(self._fixed_fd, None, close_transport=False)
                return
            while not self._stop.is_set():
                try:
                    path = self.device if self.device is not None else guest_device(self.port_name)
                    transport_fd, sock = self._open_device_transport(path)
                except ValueError:
                    raise
                except OSError:
                    self._stop.wait(self.reconnect_delay)
                    continue
                self._run_session(transport_fd, sock, close_transport=True)
                if not self._stop.is_set():
                    self._stop.wait(self.reconnect_delay)
        except BaseException as exc:
            self.error = exc

    def start(self) -> ReachGuestAcceptor:
        if self._thread is not None and self._thread.is_alive():
            return self
        self._stop.clear()
        self.error = None
        thread = threading.Thread(target=self.run, daemon=True)
        self._thread = thread
        thread.start()
        return self

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def wait_ready(self, timeout: float = 5.0) -> bool:
        deadline = time.monotonic() + timeout
        while not self._stop.is_set() and time.monotonic() < deadline:
            with self._lock:
                mux = self._mux
            if mux is not None and mux.ready.is_set() and not mux.closed.is_set():
                return True
            if self.error is not None:
                return False
            time.sleep(0.02)
        return False

    def close(self) -> None:
        self._stop.set()
        self._close_active_transport(close_owned=True)
        thread = self._thread
        if thread is not None:
            thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> ReachGuestAcceptor:
        return self.start()

    def __exit__(self, *args: object) -> None:
        self.close()


def guest_acceptor_script(
    port: int = DEFAULT_TARGET_PORT,
    *,
    port_name: str = REACH_PORT_NAME,
) -> str:
    """Return a stdlib-only guest acceptor script configured for ``127.0.0.1:<port>``."""
    _, validated_port = validate_target(DEFAULT_TARGET_HOST, port)
    validated_port_name = validate_port_name(port_name)
    source = Path(__file__).read_text(encoding="utf-8")
    source, port_subs = re.subn(
        r"^DEFAULT_TARGET_PORT = \d+$",
        f"DEFAULT_TARGET_PORT = {validated_port}",
        source,
        count=1,
        flags=re.MULTILINE,
    )
    source, name_subs = re.subn(
        r'^REACH_PORT_NAME = ["\'][^"\']+["\']$',
        f'REACH_PORT_NAME = "{validated_port_name}"',
        source,
        count=1,
        flags=re.MULTILINE,
    )
    if port_subs != 1 or name_subs != 1:
        raise RuntimeError("Unable to render guest acceptor script defaults cleanly")
    return source


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Guest-side virtio-serial acceptor for org.amplifier.reach.")
    parser.add_argument("--host", default=DEFAULT_TARGET_HOST, help="Target guest loopback host (must be 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_TARGET_PORT, help="Target guest Reach TCP port")
    parser.add_argument("--device", default=None, help="Explicit virtio-serial device or Unix socket path")
    parser.add_argument("--port-name", default=REACH_PORT_NAME, help="Virtio-serial port name")
    parser.add_argument("--connect-timeout", type=float, default=DEFAULT_CONNECT_TIMEOUT)
    parser.add_argument("--idle-timeout", type=float, default=DEFAULT_IDLE_TIMEOUT)
    parser.add_argument("--max-seconds", type=float, default=DEFAULT_MAX_SECONDS)
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        acceptor = ReachGuestAcceptor(
            target_host=args.host,
            target_port=args.port,
            device=args.device,
            port_name=args.port_name,
            connect_timeout=args.connect_timeout,
            idle_timeout=args.idle_timeout,
            max_seconds=args.max_seconds,
            max_bytes=args.max_bytes,
        )
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 2

    shutdown_flag = [False]
    wake_r, wake_w = os.pipe()
    os.set_blocking(wake_r, False)
    os.set_blocking(wake_w, False)

    def _on_signal(_signum: int, _frame: object) -> None:
        # Async-signal-safe wakeup: no lock acquisition inside the signal handler.
        shutdown_flag[0] = True
        with suppress(OSError):
            os.write(wake_w, b"\x01")

    previous_term = signal.signal(signal.SIGTERM, _on_signal)
    previous_int = signal.signal(signal.SIGINT, _on_signal)
    try:
        acceptor.start()
        while not shutdown_flag[0] and acceptor.is_running():
            try:
                readable, _, _ = select.select([wake_r], [], [], 0.2)
            except OSError:
                break
            if readable:
                with suppress(OSError):
                    os.read(wake_r, 64)
                break
        acceptor.close()
        if acceptor.error is not None and not shutdown_flag[0]:
            print(str(acceptor.error), file=sys.stderr)
            return 1
        return 0
    finally:
        signal.signal(signal.SIGTERM, previous_term)
        signal.signal(signal.SIGINT, previous_int)
        with suppress(OSError):
            os.close(wake_r)
        with suppress(OSError):
            os.close(wake_w)


if __name__ == "__main__":
    raise SystemExit(main())
