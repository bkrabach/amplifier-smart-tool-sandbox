"""Bounded multiplexed byte streams over a disclosed guest virtio-serial port.

This file is also the guest helper: it imports only Python's standard library.
It never chooses a destination or host command; the host SOCKS policy does that.
"""

from contextlib import suppress
import json
import os
from pathlib import Path
import select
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


def guest_device(port_name: str = PORT_NAME) -> Path:
    for path in Path("/sys/class/virtio-ports").glob("*/name"):
        if path.read_text().strip() == port_name:
            return Path("/dev") / path.parent.name
    raise OSError("The explicitly configured proxy serial port is absent")


def guest_main(ready: int) -> None:
    device = guest_device()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 1080))
        listener.listen(MAX_STREAMS)
        listener.settimeout(1)
        current: list[Multiplexer | None] = [None]

        def accept_clients():
            while True:
                try:
                    client, _ = listener.accept()
                except TimeoutError:
                    continue
                mux = current[0]
                if mux is None:
                    client.close()
                else:
                    mux.add_client(client)

        threading.Thread(target=accept_clients, daemon=True).start()
        reported = False
        while True:
            fd = os.open(device, os.O_RDWR | os.O_NONBLOCK | os.O_NOCTTY)
            try:
                # Discard bytes from a previous, explicitly terminated proxy
                # session. The host replies only after this session's hello.
                with suppress(BlockingIOError):
                    while os.read(fd, MAX_DATA):
                        pass
                mux = Multiplexer(fd)
                worker = threading.Thread(target=mux.run, daemon=True)
                worker.start()
                if not mux.ready.wait(5):
                    mux.close()
                    raise OSError("Guest network handshake unavailable")
                current[0] = mux
                if not reported:
                    identity = Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()[19]
                    record = {"guest_proxy_pid": os.getpid(), "guest_proxy_start": identity}
                    receipt = os.open(
                        "/run/sandbox-network-proxy.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600
                    )
                    with os.fdopen(receipt, "w") as output:
                        json.dump(record, output)
                    os.write(ready, json.dumps(record).encode())
                    os.close(ready)
                    reported = True
                worker.join()
            finally:
                current[0] = None
                os.close(fd)
            time.sleep(0.2)


def main() -> None:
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
        guest_main(write_fd)
    except OSError as error:
        with suppress(OSError):
            os.write(write_fd, ("error:" + str(error)).encode()[:4096])
        os._exit(1)


if __name__ == "__main__":
    main()
