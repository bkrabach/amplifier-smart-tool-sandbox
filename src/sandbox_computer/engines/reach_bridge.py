"""Experimental host-to-guest initiator-only bridge for the org.amplifier.reach virtio-serial channel.

This is an experimental host-bridge primitive; end-to-end guest-side acceptor integration lands in Phase 3.
"""

from contextlib import suppress
import errno
import os
from pathlib import Path
import socket
import stat
import threading
import time
from typing import Self

from sandbox_computer.engines.network_stream import Multiplexer
from sandbox_computer.schemas import SandboxComputerError

REACH_PORT_NAME = "org.amplifier.reach"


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
        if err in (0, errno.EINPROGRESS, errno.EAGAIN, errno.EWOULDBLOCK):
            return True
        if err in (errno.ECONNREFUSED, errno.ENOENT):
            return False
        # EACCES or any unexpected errno: fail closed rather than unlinking another owner's socket.
        return True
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
