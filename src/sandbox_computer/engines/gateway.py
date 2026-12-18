"""Bounded SOCKS5 and HTTP CONNECT gateway. Standalone worker; no guest-selected host tools."""

from contextlib import suppress
import ctypes
import ipaddress
import json
import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

MAX_BYTES = 1024**3
MAX_SECONDS = 300
IDLE_SECONDS = 30
MAX_CONNECT_HEADER = 8192
MAX_CONTROL_LINE = 4096
SERVICE_ADDRESSES = {"168.63.129.16"}


class _SockAddrDarwin(ctypes.Structure):
    _fields_ = [("sa_len", ctypes.c_uint8), ("sa_family", ctypes.c_uint8)]


class _SockAddrInDarwin(ctypes.Structure):
    _fields_ = [
        ("sin_len", ctypes.c_uint8),
        ("sin_family", ctypes.c_uint8),
        ("sin_port", ctypes.c_uint16),
        ("sin_addr", ctypes.c_ubyte * 4),
    ]


class _SockAddrIn6Darwin(ctypes.Structure):
    _fields_ = [
        ("sin6_len", ctypes.c_uint8),
        ("sin6_family", ctypes.c_uint8),
        ("sin6_port", ctypes.c_uint16),
        ("sin6_flowinfo", ctypes.c_uint32),
        ("sin6_addr", ctypes.c_ubyte * 16),
        ("sin6_scope_id", ctypes.c_uint32),
    ]


class _SockAddrLinux(ctypes.Structure):
    _fields_ = [("sa_family", ctypes.c_uint16)]


class _SockAddrInLinux(ctypes.Structure):
    _fields_ = [
        ("sin_family", ctypes.c_uint16),
        ("sin_port", ctypes.c_uint16),
        ("sin_addr", ctypes.c_ubyte * 4),
    ]


class _SockAddrIn6Linux(ctypes.Structure):
    _fields_ = [
        ("sin6_family", ctypes.c_uint16),
        ("sin6_port", ctypes.c_uint16),
        ("sin6_flowinfo", ctypes.c_uint32),
        ("sin6_addr", ctypes.c_ubyte * 16),
        ("sin6_scope_id", ctypes.c_uint32),
    ]


class _IfAddrs(ctypes.Structure):
    pass


_IfAddrs._fields_ = [
    ("ifa_next", ctypes.POINTER(_IfAddrs)),
    ("ifa_name", ctypes.c_char_p),
    ("ifa_flags", ctypes.c_uint),
    ("ifa_addr", ctypes.c_void_p),
    ("ifa_netmask", ctypes.c_void_p),
]


def _host_addresses_getifaddrs() -> set[str]:
    if sys.platform == "darwin":
        sa_type, sin_type, sin6_type = _SockAddrDarwin, _SockAddrInDarwin, _SockAddrIn6Darwin
    elif sys.platform == "linux":
        sa_type, sin_type, sin6_type = _SockAddrLinux, _SockAddrInLinux, _SockAddrIn6Linux
    else:
        raise OSError("Unsupported platform for getifaddrs")

    libc = ctypes.CDLL(None, use_errno=True)
    getifaddrs = libc.getifaddrs
    freeifaddrs = libc.freeifaddrs
    getifaddrs.argtypes = [ctypes.POINTER(ctypes.POINTER(_IfAddrs))]
    getifaddrs.restype = ctypes.c_int
    freeifaddrs.argtypes = [ctypes.POINTER(_IfAddrs)]
    freeifaddrs.restype = None

    head = ctypes.POINTER(_IfAddrs)()
    if getifaddrs(ctypes.byref(head)) != 0:
        raise OSError(ctypes.get_errno(), "getifaddrs failed")
    addresses: set[str] = set()
    try:
        current = head
        while current:
            entry = current.contents
            if entry.ifa_addr:
                family = ctypes.cast(entry.ifa_addr, ctypes.POINTER(sa_type)).contents.sa_family
                if family == socket.AF_INET:
                    sin = ctypes.cast(entry.ifa_addr, ctypes.POINTER(sin_type)).contents
                    addresses.add(str(ipaddress.IPv4Address(bytes(sin.sin_addr))))
                elif family == socket.AF_INET6:
                    sin6 = ctypes.cast(entry.ifa_addr, ctypes.POINTER(sin6_type)).contents
                    raw = bytearray(bytes(sin6.sin6_addr))
                    # Strip BSD/macOS KAME embedded interface scope index from link-local IPv6.
                    if sys.platform == "darwin" and raw[0] == 0xFE and (raw[1] & 0xC0) == 0x80:
                        raw[2] = 0
                        raw[3] = 0
                    addresses.add(str(ipaddress.IPv6Address(bytes(raw))))
            current = entry.ifa_next
    finally:
        freeifaddrs(head)
    return addresses


def _host_addresses_ip_command() -> set[str]:
    result = subprocess.run(
        ["ip", "-j", "address", "show"],
        capture_output=True,
        check=True,
        timeout=3,
        env={"PATH": os.defpath + ":/usr/sbin:/sbin"},
    )
    interfaces = json.loads(result.stdout)
    return {
        str(ipaddress.ip_address(address["local"]))
        for interface in interfaces
        for address in interface["addr_info"]
        if address["family"] in ("inet", "inet6")
    }


def host_addresses() -> set[str]:
    try:
        addresses = _host_addresses_getifaddrs()
    except (AttributeError, OSError):
        if sys.platform != "linux":
            raise ValueError("Host interface inspection incomplete") from None
        addresses = _host_addresses_ip_command()
    if not addresses or "127.0.0.1" not in addresses:
        raise ValueError("Host interface inspection incomplete")
    return addresses


def public_addresses(host: str, port: int) -> list[str]:
    if port not in (80, 443):
        raise ValueError("Only public web ports are allowed")
    name = host.rstrip(".").lower()
    if not name or name.endswith((".local", ".internal", ".localhost")) or name == "localhost":
        raise ValueError("Private names are forbidden")
    try:
        legacy = socket.inet_aton(name)
    except OSError:
        pass
    else:
        if socket.inet_ntoa(legacy) != name:
            raise ValueError("Ambiguous numeric destination")
    denied = host_addresses() | SERVICE_ADDRESSES
    answers = socket.getaddrinfo(name, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    result = []
    for _, _, _, _, address in answers:
        ip = ipaddress.ip_address(str(address[0]).split("%", 1)[0])
        # IPv6 is never dialled. Public AAAA answers are harmless but private or
        # mapped answers still invalidate the entire resolution.
        if (
            not ip.is_global
            or ip.is_multicast
            or ip.is_reserved
            or str(ip) in denied
            or (isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None)
        ):
            raise ValueError("Non-public or host destination")
        if ip.version == 4 and str(ip) not in result:
            result.append(str(ip))
    if not result:
        raise ValueError("No allowed IPv4 destination")
    return result


def open_public(host: str, port: int) -> socket.socket:
    addresses = public_addresses(host, port)
    # Connect directly to the validated numeric address. No second resolution,
    # environment proxy, redirect handler or private-address fallback is used.
    for address in addresses[:8]:
        channel = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        channel.settimeout(5)
        try:
            channel.connect((address, port))
            if channel.getpeername()[0] != address:
                raise ValueError("Connected peer differs from the pinned address")
            if address in host_addresses():
                raise ValueError("Destination became a host interface during connection")
            return channel
        except (OSError, ValueError):
            channel.close()
        except BaseException:
            channel.close()
            raise
    raise OSError("Allowed destination unavailable")


def receive(channel: socket.socket, count: int) -> bytes:
    result = bytearray()
    while len(result) < count:
        block = channel.recv(count - len(result))
        if not block:
            raise EOFError
        result.extend(block)
    return bytes(result)


def relay(left: socket.socket, right: socket.socket) -> None:
    started = time.monotonic()
    transferred = 0
    readers = [left, right]
    while readers and time.monotonic() - started < MAX_SECONDS:
        readable, _, _ = select.select(readers, [], [], IDLE_SECONDS)
        if not readable:
            return
        for source in readable:
            data = source.recv(32768)
            if not data:
                readers.remove(source)
                with suppress(OSError):
                    (right if source is left else left).shutdown(socket.SHUT_WR)
                continue
            transferred += len(data)
            if transferred > MAX_BYTES:
                return
            (right if source is left else left).sendall(data)


def _serve_socks_after_version(channel: socket.socket) -> None:
    try:
        count = receive(channel, 1)[0]
        if count == 0:
            return
        methods = receive(channel, count)
        if 0 not in methods:
            channel.sendall(b"\x05\xff")
            return
        channel.sendall(b"\x05\x00")
        version, command, reserved, kind = receive(channel, 4)
        if (version, command, reserved) != (5, 1, 0):
            raise ValueError("Only SOCKS5 CONNECT is supported")
        if kind == 1:
            host = socket.inet_ntoa(receive(channel, 4))
        elif kind == 3:
            length = receive(channel, 1)[0]
            host = receive(channel, length).decode("ascii")
            if any(ord(char) < 33 or ord(char) > 126 for char in host):
                raise ValueError("Invalid hostname")
        else:
            raise ValueError("IPv6 and unknown address types are forbidden")
        port = struct.unpack("!H", receive(channel, 2))[0]
        with open_public(host, port) as upstream:
            channel.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
            relay(channel, upstream)
    except (OSError, ValueError, EOFError, subprocess.SubprocessError, KeyError, TypeError):
        # Do not return host resolver errors, interface details or credentials.
        with suppress(OSError):
            channel.sendall(b"\x05\x02\x00\x01" + b"\x00" * 6)


def serve_socks(channel: socket.socket) -> None:
    channel.settimeout(5)
    try:
        version = receive(channel, 1)[0]
    except (OSError, EOFError):
        return
    if version != 5:
        return
    _serve_socks_after_version(channel)


def parse_connect_request(header: bytes) -> tuple[str, int]:
    if b"\x00" in header:
        raise ValueError("Invalid control character in CONNECT request")
    text = header.decode("ascii")
    lines = text.split("\r\n")
    if not lines:
        raise ValueError("Empty CONNECT request")
    parts = lines[0].split(" ")
    if len(parts) != 3 or parts[0] != "CONNECT" or parts[2] not in ("HTTP/1.0", "HTTP/1.1"):
        raise ValueError("Only HTTP CONNECT is supported")
    authority = parts[1]
    if not authority or any(ord(char) < 33 or ord(char) > 126 or char in "@/#?" for char in authority):
        raise ValueError("Invalid CONNECT authority")
    if authority.startswith("["):
        host_part, sep, port_text = authority[1:].partition("]:")
        if not sep or not host_part or "]" in host_part:
            raise ValueError("Invalid bracketed CONNECT authority")
        host = host_part
    else:
        host, sep, port_text = authority.rpartition(":")
        if not sep or not host or ":" in host:
            raise ValueError("Invalid host:port authority")
    if not port_text.isascii() or not port_text.isdigit():
        raise ValueError("Invalid port")
    port = int(port_text)
    if port < 1 or port > 65535:
        raise ValueError("Port out of range")
    return host, port


def serve_http_connect(channel: socket.socket, prefix: bytes = b"") -> None:
    channel.settimeout(5)
    try:
        buffer = bytearray(prefix)
        while b"\r\n\r\n" not in buffer:
            if len(buffer) >= MAX_CONNECT_HEADER:
                raise ValueError("CONNECT header exceeds size bound")
            chunk = channel.recv(min(4096, MAX_CONNECT_HEADER - len(buffer)))
            if not chunk:
                raise EOFError
            buffer.extend(chunk)
        header, _, trailing = bytes(buffer).partition(b"\r\n\r\n")
        host, port = parse_connect_request(header)
        with open_public(host, port) as upstream:
            channel.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if trailing:
                upstream.sendall(trailing)
            relay(channel, upstream)
    except (OSError, ValueError, EOFError, subprocess.SubprocessError, KeyError, TypeError):
        # Do not return host resolver errors, interface details or credentials.
        with suppress(OSError):
            channel.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")


def serve_client(channel: socket.socket) -> None:
    channel.settimeout(5)
    try:
        first = receive(channel, 1)
    except (OSError, EOFError):
        return
    if first == b"\x05":
        _serve_socks_after_version(channel)
    elif first == b"C":
        serve_http_connect(channel, first)
    elif b"A" <= first <= b"Z":
        with suppress(OSError):
            channel.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")


def _read_control_line(channel: socket.socket) -> bytes:
    buffer = bytearray()
    while b"\n" not in buffer:
        if len(buffer) >= MAX_CONTROL_LINE:
            raise ValueError("Control request exceeds size bound")
        chunk = channel.recv(MAX_CONTROL_LINE - len(buffer))
        if not chunk:
            break
        buffer.extend(chunk)
    return bytes(buffer).split(b"\n", 1)[0]


def _handle_control_client(
    client: socket.socket, identity: str, trigger_shutdown
) -> bool:
    client.settimeout(2)
    try:
        raw = _read_control_line(client)
        request = json.loads(raw) if raw else {}
        if not isinstance(request, dict):
            raise ValueError("Control request must be a JSON object")
        command = request.get("execute")
        arguments = request.get("arguments") or {}
        if command == "query-identity":
            reply = {"return": {"instance_id": identity, "pid": os.getpid()}}
            client.sendall((json.dumps(reply) + "\n").encode())
            return False
        if command == "quit":
            expected = arguments.get("instance_id") if isinstance(arguments, dict) else None
            if expected is not None and expected != identity:
                client.sendall((json.dumps({"error": "identity-mismatch"}) + "\n").encode())
                return False
            client.sendall((json.dumps({"return": {}}) + "\n").encode())
            trigger_shutdown()
            return True
        client.sendall((json.dumps({"error": "unsupported-command"}) + "\n").encode())
        return False
    except (OSError, ValueError):
        with suppress(OSError):
            client.sendall((json.dumps({"error": "invalid-request"}) + "\n").encode())
        return False


def _serve_control_loop(
    control_listener: socket.socket, identity: str, stop_event: threading.Event, trigger_shutdown
) -> None:
    control_listener.settimeout(0.5)
    while not stop_event.is_set():
        try:
            client, _ = control_listener.accept()
        except TimeoutError:
            continue
        except OSError:
            break
        with client:
            if _handle_control_client(client, identity, trigger_shutdown):
                break


def main() -> None:
    from sandbox_computer.engines.network_stream import Multiplexer
    from sandbox_computer.runtime import process

    path = Path(sys.argv[1])
    directory = Path(sys.argv[2])
    identity = sys.argv[3]
    control_path = Path(sys.argv[4]) if len(sys.argv) > 4 else path.with_name(f"{path.name}-ctl")
    for socket_path in (path, control_path):
        if socket_path.is_symlink():
            raise ValueError("Gateway socket path is a symlink")
    host_addresses()  # Fail before listening if the host cannot be inspected.

    stop_event = threading.Event()
    state_lock = threading.Lock()
    active_mux: list[Multiplexer | None] = [None]
    active_channel: list[socket.socket | None] = [None]
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    control_listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)

    def trigger_shutdown() -> None:
        stop_event.set()
        with state_lock:
            mux, channel = active_mux[0], active_channel[0]
        if mux is not None:
            mux.close()
        if channel is not None:
            with suppress(OSError):
                channel.shutdown(socket.SHUT_RDWR)
            with suppress(OSError):
                channel.close()
        with suppress(OSError):
            listener.close()

    signal.signal(signal.SIGTERM, lambda _signum, _frame: trigger_shutdown())

    def accept(channel: socket.socket) -> None:
        with channel:
            serve_client(channel)

    try:
        listener.bind(str(path))
        listener.listen(1)
        path.chmod(0o600)
        control_listener.bind(str(control_path))
        control_listener.listen(4)
        control_path.chmod(0o600)
        process.record(directory, "network-process.json", identity, os.getpid(), {"control_socket": str(control_path)})
        threading.Thread(
            target=_serve_control_loop,
            args=(control_listener, identity, stop_event, trigger_shutdown),
            daemon=True,
        ).start()
        listener.settimeout(0.5)
        while not stop_event.is_set():
            try:
                channel, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with channel:
                mux = Multiplexer(channel.fileno(), accept)
                with state_lock:
                    active_channel[0], active_mux[0] = channel, mux
                try:
                    if not stop_event.is_set():
                        mux.run()
                finally:
                    with state_lock:
                        active_mux[0] = active_channel[0] = None
    finally:
        stop_event.set()
        with suppress(OSError):
            listener.close()
        with suppress(OSError):
            control_listener.close()
        path.unlink(missing_ok=True)
        control_path.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
