"""Bounded SOCKS5, HTTP CONNECT, and HTTP forward gateway. Standalone worker; no guest-selected host tools."""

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
ALLOWED_HTTP_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"})
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "upgrade",
    }
)
_PROTECTED_END_TO_END_HEADERS = frozenset({"host", "content-length", "transfer-encoding"})
_HTTP_TOKEN_CHARS = frozenset("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&'*+-.^_`|~")
SERVICE_ADDRESSES = {"168.63.129.16"}
_IFF_LOOPBACK = 0x8
_IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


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


def _mask_to_prefixlen(raw: bytes) -> int | None:
    width = len(raw) * 8
    bits = int.from_bytes(raw, "big")
    if bits == 0:
        return 0
    inv = ((1 << width) - 1) ^ bits
    if inv & (inv + 1):
        return None
    return bits.bit_count()


def _extract_netmask_bytes_darwin(ptr: int, family: int) -> bytes | None:
    sa_len = ctypes.cast(ptr, ctypes.POINTER(_SockAddrDarwin)).contents.sa_len
    if sa_len == 0:
        return None
    if family == socket.AF_INET:
        offset, width = _SockAddrInDarwin.sin_addr.offset, 4
    elif family == socket.AF_INET6:
        offset, width = _SockAddrIn6Darwin.sin6_addr.offset, 16
    else:
        return None
    if sa_len <= offset:
        return b"\x00" * width
    raw = ctypes.string_at(ptr + offset, min(width, sa_len - offset))
    return raw.ljust(width, b"\x00")


def _extract_netmask_bytes_linux(ptr: int, family: int) -> bytes | None:
    nm_family = ctypes.cast(ptr, ctypes.POINTER(_SockAddrLinux)).contents.sa_family
    if nm_family not in (0, family):
        return None
    if family == socket.AF_INET:
        return bytes(ctypes.cast(ptr, ctypes.POINTER(_SockAddrInLinux)).contents.sin_addr)
    if family == socket.AF_INET6:
        return bytes(ctypes.cast(ptr, ctypes.POINTER(_SockAddrIn6Linux)).contents.sin6_addr)
    return None


def _host_interfaces_getifaddrs() -> tuple[set[str], list[_IPNetwork]]:
    if sys.platform == "darwin":
        sa_type, sin_type, sin6_type = _SockAddrDarwin, _SockAddrInDarwin, _SockAddrIn6Darwin
        extract_mask = _extract_netmask_bytes_darwin
    elif sys.platform == "linux":
        sa_type, sin_type, sin6_type = _SockAddrLinux, _SockAddrInLinux, _SockAddrIn6Linux
        extract_mask = _extract_netmask_bytes_linux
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
    networks: list[_IPNetwork] = []
    seen_networks: set[_IPNetwork] = set()
    saw_loopback = False
    try:
        current = head
        while current:
            entry = current.contents
            if entry.ifa_flags & _IFF_LOOPBACK:
                saw_loopback = True
            if entry.ifa_addr:
                family = ctypes.cast(entry.ifa_addr, ctypes.POINTER(sa_type)).contents.sa_family
                ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
                if family == socket.AF_INET:
                    sin = ctypes.cast(entry.ifa_addr, ctypes.POINTER(sin_type)).contents
                    ip_obj = ipaddress.IPv4Address(bytes(sin.sin_addr))
                elif family == socket.AF_INET6:
                    sin6 = ctypes.cast(entry.ifa_addr, ctypes.POINTER(sin6_type)).contents
                    raw = bytearray(bytes(sin6.sin6_addr))
                    # Strip BSD/macOS KAME embedded interface scope index from link-local IPv6.
                    if sys.platform == "darwin" and raw[0] == 0xFE and (raw[1] & 0xC0) == 0x80:
                        raw[2] = 0
                        raw[3] = 0
                    ip_obj = ipaddress.IPv6Address(bytes(raw))
                if ip_obj is not None:
                    if ip_obj.is_loopback:
                        saw_loopback = True
                    addresses.add(str(ip_obj))
                    if not entry.ifa_netmask:
                        raise ValueError("Host interface subnet inspection incomplete")
                    mask_bytes = extract_mask(entry.ifa_netmask, family)
                    if mask_bytes is None:
                        raise ValueError("Host interface subnet inspection incomplete")
                    prefixlen = _mask_to_prefixlen(mask_bytes)
                    if prefixlen is None or prefixlen <= 0 or prefixlen > ip_obj.max_prefixlen:
                        raise ValueError("Host interface subnet inspection incomplete")
                    net = ipaddress.ip_network((ip_obj, prefixlen), strict=False)
                    if net not in seen_networks:
                        seen_networks.add(net)
                        networks.append(net)
            current = entry.ifa_next
    finally:
        freeifaddrs(head)
    if not saw_loopback or not addresses or "127.0.0.1" not in addresses:
        raise ValueError("Host interface inspection incomplete")
    return addresses, networks


def _host_interfaces_ip_command() -> tuple[set[str], list[_IPNetwork]]:
    result = subprocess.run(
        ["ip", "-j", "address", "show"],
        capture_output=True,
        check=True,
        timeout=3,
        env={"PATH": os.defpath + ":/usr/sbin:/sbin"},
    )
    interfaces = json.loads(result.stdout)
    addresses: set[str] = set()
    networks: list[_IPNetwork] = []
    seen_networks: set[_IPNetwork] = set()
    saw_loopback = False
    for interface in interfaces:
        if "LOOPBACK" in interface.get("flags", ()):
            saw_loopback = True
        for address in interface.get("addr_info", ()):
            if address.get("family") not in ("inet", "inet6"):
                continue
            local = address.get("local")
            if not isinstance(local, str):
                raise ValueError("Host interface inspection incomplete")
            ip_obj = ipaddress.ip_address(local)
            if ip_obj.is_loopback:
                saw_loopback = True
            addresses.add(str(ip_obj))
            prefixlen = address.get("prefixlen")
            if (
                isinstance(prefixlen, bool)
                or not isinstance(prefixlen, int)
                or prefixlen <= 0
                or prefixlen > ip_obj.max_prefixlen
            ):
                raise ValueError("Host interface subnet inspection incomplete")
            net = ipaddress.ip_network((ip_obj, prefixlen), strict=False)
            if net not in seen_networks:
                seen_networks.add(net)
                networks.append(net)
    if not saw_loopback or not addresses or "127.0.0.1" not in addresses:
        raise ValueError("Host interface inspection incomplete")
    return addresses, networks


def _host_interfaces() -> tuple[set[str], list[_IPNetwork]]:
    try:
        return _host_interfaces_getifaddrs()
    except (AttributeError, OSError):
        if sys.platform != "linux":
            raise ValueError("Host interface inspection incomplete") from None
        return _host_interfaces_ip_command()


def host_addresses() -> set[str]:
    addresses, _ = _host_interfaces()
    return addresses


def host_networks() -> list[_IPNetwork]:
    _, networks = _host_interfaces()
    return networks


def _in_any_network(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, networks: list[_IPNetwork]) -> bool:
    return any(ip.version == net.version and ip in net for net in networks)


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
    denied_networks = host_networks()
    answers = socket.getaddrinfo(name, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    result = []
    for _, _, _, _, address in answers:
        ip = ipaddress.ip_address(str(address[0]).split("%", 1)[0])
        # IPv6 is never dialled. Public AAAA answers are harmless but private,
        # mapped, host, or connected-LAN answers still invalidate the entire resolution.
        if (
            not ip.is_global
            or ip.is_multicast
            or ip.is_reserved
            or str(ip) in denied
            or _in_any_network(ip, denied_networks)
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
            peer_ip = ipaddress.ip_address(address)
            if address in host_addresses() or _in_any_network(peer_ip, host_networks()):
                raise ValueError("Destination became a host or local subnet during connection")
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
    if left.gettimeout() is None:
        left.settimeout(IDLE_SECONDS)
    if right.gettimeout() is None:
        right.settimeout(IDLE_SECONDS)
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


class _HttpProxyError(ValueError):
    def __init__(self, status: int, reason: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.reason = reason


def _http_error_response(status: int, reason: str) -> bytes:
    return f"HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode("ascii")


def _parse_http_authority(authority: str) -> tuple[str, int]:
    if not authority or "@" in authority:
        raise _HttpProxyError(400, "Bad Request", "Invalid or credentialed HTTP URI authority")
    if authority.startswith("["):
        host_part, sep, remainder = authority[1:].partition("]")
        if not sep or not host_part or "]" in host_part:
            raise _HttpProxyError(400, "Bad Request", "Invalid bracketed HTTP authority")
        if remainder == "":
            port = 80
        elif remainder.startswith(":"):
            port_text = remainder[1:]
            if not port_text.isascii() or not port_text.isdigit():
                raise _HttpProxyError(400, "Bad Request", "Invalid HTTP port")
            port = int(port_text)
        else:
            raise _HttpProxyError(400, "Bad Request", "Invalid bracketed HTTP authority")
        host = host_part
    elif ":" in authority:
        host, _, port_text = authority.partition(":")
        if not host or ":" in port_text or not port_text.isascii() or not port_text.isdigit():
            raise _HttpProxyError(400, "Bad Request", "Invalid HTTP host:port authority")
        port = int(port_text)
    else:
        host = authority
        port = 80
    if not host or port < 1 or port > 65535:
        raise _HttpProxyError(400, "Bad Request", "HTTP host or port out of range")
    if port != 80:
        raise _HttpProxyError(403, "Forbidden", "Only port 80 is allowed for plain HTTP forwarding")
    return host, port


def _parse_http_target(target: str) -> tuple[str, str, int, str]:
    if not target or any(ord(char) < 33 or ord(char) > 126 or char in "#\\" for char in target):
        raise _HttpProxyError(400, "Bad Request", "Invalid HTTP request target")
    if "://" not in target:
        raise _HttpProxyError(400, "Bad Request", "Absolute http:// URI is required")
    scheme, _, rest = target.partition("://")
    if scheme.lower() != "http":
        raise _HttpProxyError(403, "Forbidden", "Only http:// targets are allowed for plain HTTP forwarding")
    if not rest:
        raise _HttpProxyError(400, "Bad Request", "Missing HTTP URI authority")
    slash_idx = rest.find("/")
    query_idx = rest.find("?")
    if slash_idx != -1 and (query_idx == -1 or slash_idx < query_idx):
        authority, origin_target = rest[:slash_idx], rest[slash_idx:]
    elif query_idx != -1:
        authority, origin_target = rest[:query_idx], "/" + rest[query_idx:]
    else:
        authority, origin_target = rest, "/"
    host, port = _parse_http_authority(authority)
    return authority, host, port, origin_target


def _rewrite_http_headers(header_lines: list[str], authority: str) -> tuple[list[tuple[str, str]], bool]:
    raw_headers: list[tuple[str, str]] = []
    connection_tokens: set[str] = set()
    host_count = 0
    for line in header_lines:
        if not line or line[0] in (" ", "\t") or ":" not in line:
            raise _HttpProxyError(400, "Bad Request", "Malformed HTTP header line")
        name, _, value = line.partition(":")
        if not name or any(char not in _HTTP_TOKEN_CHARS for char in name):
            raise _HttpProxyError(400, "Bad Request", "Malformed HTTP header name")
        if any(char != "\t" and (ord(char) < 32 or ord(char) > 126) for char in value):
            raise _HttpProxyError(400, "Bad Request", "Invalid control character in HTTP header value")
        lower_name = name.lower()
        if lower_name == "host":
            host_count += 1
            if host_count > 1:
                raise _HttpProxyError(400, "Bad Request", "Duplicate Host header")
        if lower_name in ("connection", "proxy-connection"):
            connection_tokens.update(tok.strip().lower() for tok in value.split(",") if tok.strip())
        raw_headers.append((name, value))

    strip_names = _HOP_BY_HOP_HEADERS | (connection_tokens - _PROTECTED_END_TO_END_HEADERS)
    kept_headers = [(name, value) for name, value in raw_headers if name.lower() not in strip_names]
    if host_count == 0:
        kept_headers.insert(0, ("Host", f" {authority}"))
    has_body = any(name.lower() in ("content-length", "transfer-encoding") for name, _ in kept_headers)
    kept_headers.append(("Connection", " close"))
    return kept_headers, has_body


def parse_http_forward_request(header: bytes) -> tuple[str, int, bytes, bool]:
    if b"\x00" in header:
        raise _HttpProxyError(400, "Bad Request", "Invalid control character in HTTP proxy request")
    try:
        text = header.decode("ascii")
    except UnicodeDecodeError as error:
        raise _HttpProxyError(400, "Bad Request", "Non-ASCII HTTP proxy header") from error
    lines = text.split("\r\n")
    if not lines or not lines[0]:
        raise _HttpProxyError(400, "Bad Request", "Empty HTTP proxy request")
    if any("\r" in line or "\n" in line for line in lines):
        raise _HttpProxyError(400, "Bad Request", "Bare CR or LF in HTTP proxy request")

    parts = lines[0].split(" ")
    if len(parts) != 3 or parts[2] not in ("HTTP/1.0", "HTTP/1.1"):
        raise _HttpProxyError(400, "Bad Request", "Malformed HTTP request line")
    method, target, version = parts
    if not method or any(char not in _HTTP_TOKEN_CHARS for char in method):
        raise _HttpProxyError(400, "Bad Request", "Malformed HTTP method")
    if method not in ALLOWED_HTTP_METHODS:
        raise _HttpProxyError(405, "Method Not Allowed", f"HTTP method {method} is not allowed")

    authority, host, port, origin_target = _parse_http_target(target)
    kept_headers, has_body = _rewrite_http_headers(lines[1:], authority)
    rebuilt = (
        f"{method} {origin_target} {version}\r\n"
        + "".join(f"{name}:{value}\r\n" for name, value in kept_headers)
        + "\r\n"
    ).encode("ascii")
    return host, port, rebuilt, has_body


def serve_http_forward(channel: socket.socket, prefix: bytes = b"") -> None:
    channel.settimeout(5)
    connected = False
    try:
        buffer = bytearray(prefix)
        while b"\r\n\r\n" not in buffer:
            if len(buffer) >= MAX_CONNECT_HEADER:
                raise _HttpProxyError(400, "Bad Request", "HTTP proxy header exceeds size bound")
            chunk = channel.recv(min(4096, MAX_CONNECT_HEADER - len(buffer)))
            if not chunk:
                raise EOFError
            buffer.extend(chunk)
        header, _, trailing = bytes(buffer).partition(b"\r\n\r\n")
        host, port, rewritten, has_body = parse_http_forward_request(header)
        with open_public(host, port) as upstream:
            connected = True
            upstream.sendall(rewritten)
            if has_body and trailing:
                upstream.sendall(trailing)
            relay(channel, upstream)
    except _HttpProxyError as error:
        if not connected:
            with suppress(OSError):
                channel.sendall(_http_error_response(error.status, error.reason))
    except EOFError:
        return
    except (OSError, ValueError, subprocess.SubprocessError, KeyError, TypeError):
        # Do not return host resolver errors, interface details or credentials.
        if not connected:
            with suppress(OSError):
                channel.sendall(_http_error_response(403, "Forbidden"))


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
        serve_http_forward(channel, first)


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


def _handle_control_client(client: socket.socket, identity: str, trigger_shutdown) -> bool:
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
            if not isinstance(expected, str) or expected != identity:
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
    control_listener: socket.socket,
    identity: str,
    stop_event: threading.Event,
    trigger_shutdown,
    wake_fd: int | None = None,
    shutdown_flag: list[bool] | None = None,
) -> None:
    control_listener.settimeout(0.5)
    while not stop_event.is_set():
        if shutdown_flag is not None and shutdown_flag[0]:
            trigger_shutdown()
            break
        watch: list[socket.socket | int] = [control_listener]
        if wake_fd is not None:
            watch.append(wake_fd)
        try:
            readable, _, _ = select.select(watch, [], [], 0.5)
        except OSError:
            break
        if wake_fd is not None and wake_fd in readable:
            with suppress(OSError):
                os.read(wake_fd, 64)
            trigger_shutdown()
            break
        if control_listener not in readable:
            continue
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
    host_networks()

    stop_event = threading.Event()
    shutdown_flag = [False]
    wake_r, wake_w = os.pipe()
    os.set_blocking(wake_r, False)
    os.set_blocking(wake_w, False)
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

    def _on_sigterm(_signum: int, _frame: object) -> None:
        # Lock-free async-signal-safe wakeup; never acquires state_lock in the signal handler.
        shutdown_flag[0] = True
        with suppress(OSError):
            os.write(wake_w, b"\x01")

    signal.signal(signal.SIGTERM, _on_sigterm)

    def accept(channel: socket.socket) -> None:
        with channel:
            serve_client(channel)

    control_thread: threading.Thread | None = None
    try:
        listener.bind(str(path))
        listener.listen(1)
        path.chmod(0o600)
        control_listener.bind(str(control_path))
        control_listener.listen(4)
        control_path.chmod(0o600)
        process.record(directory, "network-process.json", identity, os.getpid(), {"control_socket": str(control_path)})
        control_thread = threading.Thread(
            target=_serve_control_loop,
            args=(control_listener, identity, stop_event, trigger_shutdown, wake_r, shutdown_flag),
            daemon=True,
        )
        control_thread.start()
        listener.settimeout(0.5)
        while not stop_event.is_set() and not shutdown_flag[0]:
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
                    if not stop_event.is_set() and not shutdown_flag[0]:
                        mux.run()
                finally:
                    with state_lock:
                        active_mux[0] = active_channel[0] = None
    finally:
        stop_event.set()
        with suppress(OSError):
            os.write(wake_w, b"\x01")
        with suppress(OSError):
            listener.close()
        with suppress(OSError):
            control_listener.close()
        if control_thread is not None:
            control_thread.join(timeout=1)
        with suppress(OSError):
            os.close(wake_r)
        with suppress(OSError):
            os.close(wake_w)
        path.unlink(missing_ok=True)
        control_path.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
