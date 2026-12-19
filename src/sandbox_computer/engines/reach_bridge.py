"""Experimental host-to-guest initiator-only bridge and guest systemd helpers for org.amplifier.reach.

These are experimental host/guest bridge primitives; full live-VM baseline image wiring lands separately.
"""

from contextlib import suppress
import errno
import os
from pathlib import Path, PurePosixPath
import re
import socket
import stat
import threading
import time
from typing import Self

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
_USER_NAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_LOOPBACK_PROXY_RE = re.compile(r"^(?:http|socks5h)://127\.0\.0\.1:([1-9][0-9]{0,4})$")

__all__ = [
    "ALLOWED_POLICIES",
    "DEFAULT_GUEST_LIB_DIR",
    "DEFAULT_GUEST_USER",
    "DEFAULT_REACH_BINARY",
    "DEFAULT_REACH_STATE_DIR",
    "DEFAULT_TARGET_HOST",
    "DEFAULT_TARGET_PORT",
    "GUEST_PROXY_URL",
    "PREVIEW_PORT_NAME",
    "REACH_PORT_NAME",
    "ReachBridge",
    "ReachGuestAcceptor",
    "bridge_systemd_unit",
    "guest_acceptor_script",
    "guest_reach_units",
    "reach_systemd_unit",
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
) -> str:
    """Generate the guest ``amplifier-reach.service`` systemd unit.

    Sets ``AMPLIFIER_REACH_PROXY`` and ``AMPLIFIER_REACH_PROXY_RESOLVE=remote``
    ONLY when ``policy == "internet-only"``; leaves proxy unset in clean-room
    (``policy == "none"``) mode.
    """
    validated_policy = _validate_policy(policy)
    _, validated_port = validate_target(DEFAULT_TARGET_HOST, port)
    validated_exec = _validate_systemd_path(executable, "executable")
    validated_state = _validate_systemd_path(state_dir, "state_dir")
    validated_user = _validate_user(user)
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
        ),
        "/etc/systemd/system/amplifier-reach-bridge.service": bridge_systemd_unit(
            port=port,
            port_name=port_name,
            script_path=script_path,
            user=bridge_user,
        ),
    }
