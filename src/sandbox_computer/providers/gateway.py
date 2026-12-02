"""Bounded SOCKS5 gateway. Standalone worker; no guest-selected host tools."""

from contextlib import suppress
import ipaddress
import json
import os
from pathlib import Path
import select
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time

MAX_CONNECTIONS = 16
MAX_BYTES = 1024**3
MAX_SECONDS = 300
IDLE_SECONDS = 30
SERVICE_ADDRESSES = {"168.63.129.16"}


def host_addresses() -> set[str]:
    result = subprocess.run(
        ["ip", "-j", "address", "show"],
        capture_output=True,
        check=True,
        timeout=3,
        env={"PATH": os.defpath + ":/usr/sbin:/sbin"},
    )
    interfaces = json.loads(result.stdout)
    addresses = {
        address["local"]
        for interface in interfaces
        for address in interface["addr_info"]
        if address["family"] == "inet"
    }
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
        ip = ipaddress.ip_address(address[0])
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


def serve_socks(channel: socket.socket) -> None:
    channel.settimeout(5)
    try:
        version, count = receive(channel, 2)
        if version != 5 or count == 0:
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


class Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        serve_socks(self.request)


class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    request_queue_size = 8

    def __init__(self, path: str):
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(path, Handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def main() -> None:
    from sandbox_computer.providers.network_stream import Multiplexer
    from sandbox_computer.runtime import process

    path = Path(sys.argv[1])
    directory = Path(sys.argv[2])
    identity = sys.argv[3]
    process.record(directory, "network-process.json", identity, os.getpid())
    host_addresses()  # Fail before listening if the host cannot be inspected.
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        listener.listen(1)
        path.chmod(0o600)

        def accept(channel):
            with channel:
                serve_socks(channel)

        try:
            while True:
                channel, _ = listener.accept()
                with channel:
                    Multiplexer(channel.fileno(), accept).run()
        finally:
            path.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
