"""Bounded multiplexed byte streams over a disclosed guest virtio-serial port.

This file is also the guest helper: it imports only Python's standard library.
It never chooses a destination or host command; the host SOCKS policy does that.
"""

from contextlib import ExitStack, suppress
import ipaddress
import json
import os
from pathlib import Path
import select
import signal
import socket
import struct
import sys
import threading
import time

HEADER = struct.Struct("!BII")
MAGIC = b"SCNET\x00\x01"
MAX_DATA = 32768
MAX_STREAMS = 64
PORT_NAME = "org.sandbox-computer.network"
_IP_FREEBIND = getattr(socket, "IP_FREEBIND", 15)
_RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)


def read_exact(fd: int, count: int) -> bytes:
    output = bytearray()
    deadline = time.monotonic() + 60
    while len(output) < count:
        readable, _, _ = select.select([fd], [], [], max(0, deadline - time.monotonic()))
        if not readable:
            raise TimeoutError("Network transport stalled")
        block = os.read(fd, count - len(output))
        if not block:
            raise EOFError
        output.extend(block)
    return bytes(output)


class Multiplexer:
    def __init__(self, fd: int, accept=None):
        self.fd = fd
        os.set_blocking(fd, False)
        self.accept = accept
        self.streams: dict[int, socket.socket] = {}
        self.lock = threading.RLock()
        self.writer = threading.Lock()
        self.closed = threading.Event()
        self.ready = threading.Event()
        self.serial = 0
        self.local_eof: set[int] = set()
        self.remote_eof: set[int] = set()
        self.slots = threading.BoundedSemaphore(MAX_STREAMS)
        self.workers: dict[int, int] = {}

    def send(self, kind: int, identity: int, data: bytes = b"") -> None:
        self.write(HEADER.pack(kind, identity, len(data)) + data)

    def write(self, data: bytes) -> None:
        packet = memoryview(data)
        with self.writer:
            deadline = time.monotonic() + 5
            while packet and not self.closed.is_set():
                _, writable, _ = select.select([], [self.fd], [], max(0, deadline - time.monotonic()))
                if not writable:
                    raise TimeoutError("Network transport is not consuming output")
                sent = os.write(self.fd, packet)
                if not sent:
                    raise EOFError
                packet = packet[sent:]

    def drop(self, identity: int, notify: bool = True) -> None:
        with self.lock:
            channel = self.streams.pop(identity, None)
            self.local_eof.discard(identity)
            self.remote_eof.discard(identity)
        if channel is not None:
            with suppress(OSError):
                channel.shutdown(socket.SHUT_RDWR)
            channel.close()
            if notify and not self.closed.is_set():
                with suppress(OSError, EOFError):
                    self.send(3, identity)

    def close(self) -> None:
        self.closed.set()
        with self.lock:
            identities = list(self.streams)
        for identity in identities:
            self.drop(identity, notify=False)

    def worker_finished(self, identity: int) -> None:
        with self.lock:
            remaining = self.workers[identity] - 1
            if remaining:
                self.workers[identity] = remaining
            else:
                del self.workers[identity]
                self.slots.release()

    def serve(self, identity: int, channel: socket.socket) -> None:
        try:
            with channel:
                assert self.accept is not None
                self.accept(channel)
        finally:
            self.worker_finished(identity)

    def pump(self, identity: int, channel: socket.socket) -> None:
        try:
            self._pump(identity, channel)
        finally:
            if self.accept is not None:
                self.worker_finished(identity)

    def _pump(self, identity: int, channel: socket.socket) -> None:
        try:
            while not self.closed.is_set():
                readable, _, _ = select.select([channel], [], [], 1)
                if not readable:
                    continue
                data = channel.recv(MAX_DATA)
                if not data:
                    with self.lock:
                        if self.streams.get(identity) is not channel:
                            return
                        self.local_eof.add(identity)
                        complete = identity in self.remote_eof
                    self.send(4, identity)
                    if complete:
                        self.drop(identity)
                    return
                self.send(2, identity, data)
        except (OSError, EOFError, ValueError):
            pass
        self.drop(identity)

    def add_client(self, channel: socket.socket) -> None:
        if channel.gettimeout() is None:
            channel.settimeout(5)
        if not self.ready.wait(5):
            channel.close()
            return
        with self.lock:
            if self.closed.is_set() or len(self.streams) >= MAX_STREAMS or self.serial >= 2**32 - 1:
                channel.close()
                return
            self.serial += 1
            identity = self.serial
            self.streams[identity] = channel
        try:
            self.send(1, identity)
        except (OSError, EOFError):
            self.drop(identity, notify=False)
            return
        threading.Thread(target=self.pump, args=(identity, channel), daemon=True).start()

    def heartbeat(self) -> None:
        while not self.closed.wait(10):
            try:
                self.send(0, 0)
            except (OSError, EOFError):
                self.close()

    def run(self) -> None:
        try:
            if self.accept is None:
                self.write(MAGIC)
            if read_exact(self.fd, len(MAGIC)) != MAGIC:
                raise ValueError("Incompatible network transport version")
            if self.accept is not None:
                self.write(MAGIC)
            self.ready.set()
            threading.Thread(target=self.heartbeat, daemon=True).start()
            while not self.closed.is_set():
                kind, identity, count = HEADER.unpack(read_exact(self.fd, HEADER.size))
                if kind not in (0, 1, 2, 3, 4) or count > MAX_DATA:
                    raise ValueError("Malformed network frame")
                if kind == 0:
                    if identity or count:
                        raise ValueError("Malformed heartbeat")
                    continue
                if not identity or (kind != 2 and count):
                    raise ValueError("Malformed stream frame")
                data = read_exact(self.fd, count) if count else b""
                if kind == 1:
                    with self.lock:
                        if self.accept is None or identity in self.streams or identity in self.workers:
                            raise ValueError("Unexpected stream opening")
                        if len(self.streams) >= MAX_STREAMS or not self.slots.acquire(blocking=False):
                            self.send(3, identity)
                            continue
                        left, right = socket.socketpair()
                        left.settimeout(5)
                        right.settimeout(5)
                        self.streams[identity] = left
                        self.workers[identity] = 2
                    threading.Thread(target=self.serve, args=(identity, right), daemon=True).start()
                    threading.Thread(target=self.pump, args=(identity, left), daemon=True).start()
                elif kind == 3:
                    self.drop(identity, notify=False)
                elif kind == 4:
                    with self.lock:
                        channel = self.streams.get(identity)
                        if channel is None:
                            continue
                        self.remote_eof.add(identity)
                        complete = identity in self.local_eof
                    with suppress(OSError):
                        channel.shutdown(socket.SHUT_WR)
                    if complete:
                        self.drop(identity)
                else:
                    with self.lock:
                        channel = self.streams.get(identity)
                    if channel is not None:
                        try:
                            channel.sendall(data)
                        except OSError:
                            self.drop(identity)
        except (OSError, EOFError, ValueError):
            pass
        finally:
            self.close()


def parse_extra_listen(value: str) -> tuple[str, int]:
    """Validate an optional RFC 1918 IPv4 <ip>:<port> container-bridge listener address."""
    if not isinstance(value, str) or not value or any(ord(char) < 33 or ord(char) > 126 for char in value):
        raise ValueError(f"Invalid --extra-listen address: {value!r}")
    host, sep, port_text = value.partition(":")
    if not sep or not host or ":" in port_text:
        raise ValueError(f"Invalid --extra-listen host:port format: {value!r}")
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError as error:
        raise ValueError(f"--extra-listen host must be a canonical IPv4 address: {value!r}") from error
    if str(ip) != host or not any(ip in network for network in _RFC1918_NETWORKS):
        raise ValueError(f"--extra-listen host must be a private RFC 1918 IPv4 address: {value!r}")
    if not port_text.isascii() or not port_text.isdigit():
        raise ValueError(f"Invalid --extra-listen port: {value!r}")
    port = int(port_text)
    if str(port) != port_text or port < 1 or port > 65535:
        raise ValueError(f"--extra-listen port out of range 1..65535: {value!r}")
    return host, port


def parse_cli_args(argv: list[str]) -> tuple[tuple[str, int], ...]:
    """Parse optional CLI arguments for guest_main (currently repeatable --extra-listen)."""
    result: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()
    index = 0
    while index < len(argv):
        token = argv[index]
        if token == "--extra-listen":
            if index + 1 >= len(argv):
                raise ValueError("--extra-listen requires an <ip>:<port> argument")
            parsed = parse_extra_listen(argv[index + 1])
            index += 2
        elif token.startswith("--extra-listen="):
            parsed = parse_extra_listen(token.removeprefix("--extra-listen="))
            index += 1
        else:
            raise ValueError(f"Unsupported network_stream argument: {token!r}")
        if parsed not in seen:
            seen.add(parsed)
            result.append(parsed)
    return tuple(result)


def _open_extra_listener(host: str, port: int) -> socket.socket:
    extra = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        extra.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if sys.platform == "linux":
            extra.setsockopt(socket.IPPROTO_IP, _IP_FREEBIND, 1)
        extra.bind((host, port))
        extra.listen(MAX_STREAMS)
        extra.settimeout(1)
    except BaseException:
        extra.close()
        raise
    return extra


def guest_device(port_name: str = PORT_NAME) -> Path:
    for path in Path("/sys/class/virtio-ports").glob("*/name"):
        if path.read_text().strip() == port_name:
            return Path("/dev") / path.parent.name
    raise OSError("The explicitly configured proxy serial port is absent")


def guest_main(ready: int, extra_listeners: tuple[tuple[str, int], ...] = ()) -> None:
    device = guest_device()
    stop_event = threading.Event()

    def _on_sigterm(_signum: int, _frame: object) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _on_sigterm)

    with ExitStack() as stack:
        primary = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
        primary.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        primary.bind(("127.0.0.1", 1080))
        primary.listen(MAX_STREAMS)
        primary.settimeout(1)
        listeners: list[socket.socket] = [primary]
        for host, port in extra_listeners:
            listeners.append(stack.enter_context(_open_extra_listener(host, port)))
        current: list[Multiplexer | None] = [None]

        def accept_clients(sock: socket.socket) -> None:
            while not stop_event.is_set():
                try:
                    client, _ = sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                mux = current[0]
                if mux is None or stop_event.is_set():
                    client.close()
                else:
                    mux.add_client(client)

        for sock in listeners:
            threading.Thread(target=accept_clients, args=(sock,), daemon=True).start()
        reported = False
        while not stop_event.is_set():
            fd = os.open(device, os.O_RDWR | os.O_NONBLOCK | os.O_NOCTTY)
            mux: Multiplexer | None = None
            try:
                # Discard bytes from a previous, explicitly terminated proxy
                # session. The host replies only after this session's hello.
                with suppress(BlockingIOError):
                    while os.read(fd, MAX_DATA):
                        pass
                mux = Multiplexer(fd)
                worker = threading.Thread(target=mux.run, daemon=True)
                worker.start()
                deadline = time.monotonic() + 5
                while not mux.ready.is_set() and not stop_event.is_set():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    mux.ready.wait(min(0.2, remaining))
                if stop_event.is_set():
                    break
                if not mux.ready.is_set():
                    mux.close()
                    raise OSError("Guest network handshake unavailable")
                current[0] = mux
                if not reported:
                    identity = Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()[19]
                    record: dict[str, object] = {"guest_proxy_pid": os.getpid(), "guest_proxy_start": identity}
                    if extra_listeners:
                        record["extra_listen"] = [f"{host}:{port}" for host, port in extra_listeners]
                    receipt = os.open(
                        "/run/sandbox-network-proxy.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600
                    )
                    with os.fdopen(receipt, "w") as output:
                        json.dump(record, output)
                    os.write(ready, json.dumps(record).encode())
                    os.close(ready)
                    reported = True
                while worker.is_alive() and not stop_event.is_set():
                    worker.join(timeout=0.2)
            finally:
                current[0] = None
                if mux is not None:
                    mux.close()
                os.close(fd)
            if not stop_event.is_set():
                time.sleep(0.2)


def main() -> None:
    try:
        extra_listeners = parse_cli_args(sys.argv[1:])
    except ValueError as error:
        print(str(error), file=sys.stderr)
        sys.exit(2)
    read_fd, write_fd = os.pipe()
    child = os.fork()
    if child:
        os.close(write_fd)
        try:
            readable, _, _ = select.select([read_fd], [], [], 10)
            result = os.read(read_fd, 4096) if readable else b""
            if not result or result.startswith(b"error:"):
                print(result.decode() or "Guest proxy startup timed out", file=sys.stderr)
                sys.exit(1)
            print(result.decode())
        finally:
            os.close(read_fd)
        return
    os.close(read_fd)
    os.setsid()
    null = os.open(os.devnull, os.O_RDWR)
    for number in (0, 1, 2):
        os.dup2(null, number)
    if null > 2:
        os.close(null)
    try:
        guest_main(write_fd, extra_listeners=extra_listeners)
    except OSError as error:
        with suppress(OSError):
            os.write(write_fd, ("error:" + str(error)).encode()[:4096])
        os._exit(1)


if __name__ == "__main__":
    main()
