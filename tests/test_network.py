"""Policy/parser regression checks; these do not qualify a real guest network."""

from concurrent.futures import ThreadPoolExecutor
import importlib
import socket
import struct
import sys
import threading

import pytest

if sys.platform not in ("linux", "darwin"):
    pytest.skip("Private Unix gateway requires POSIX", allow_module_level=True)

gateway = importlib.import_module("sandbox_computer.providers.gateway")
streams = importlib.import_module("sandbox_computer.providers.network_stream")


@pytest.fixture
def resolution(monkeypatch):
    monkeypatch.setattr(gateway, "host_addresses", lambda: {"127.0.0.1", "10.5.1.2", "93.184.215.20"})

    def answers(*addresses):
        monkeypatch.setattr(
            gateway.socket,
            "getaddrinfo",
            lambda *args: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 443)) for address in addresses],
        )

    return answers


@pytest.mark.parametrize(
    "address",
    [
        "0.0.0.0",
        "127.0.0.1",
        "10.0.2.2",
        "192.168.1.1",
        "172.16.0.1",
        "169.254.169.254",
        "100.100.100.200",
        "168.63.129.16",
        "224.0.0.1",
        "240.0.0.1",
        "93.184.215.20",
        "::1",
        "fe80::1",
        "::ffff:8.8.8.8",
    ],
)
def test_private_metadata_host_multicast_and_mapped_destinations_are_denied(resolution, address):
    resolution(address)
    with pytest.raises(ValueError, match=r"Non-public|inspection failed|Only public"):
        gateway.public_addresses("untrusted.example", 443)


def test_mixed_public_private_dns_is_refused_as_a_whole(resolution):
    resolution("93.184.215.14", "127.0.0.1")
    with pytest.raises(ValueError, match=r"Non-public|inspection failed|Only public"):
        gateway.public_addresses("rebinding.example", 443)


def test_resolution_is_pinned_without_a_second_hostname_lookup(resolution, monkeypatch):
    resolution("93.184.215.14", "2606:4700:4700::1111")
    calls = []

    class Channel:
        def settimeout(self, timeout):
            pass

        def connect(self, address):
            calls.append(address)

        def getpeername(self):
            return calls[-1]

    monkeypatch.setattr(gateway.socket, "socket", lambda *args: Channel())
    gateway.open_public("public.example", 443)
    assert calls == [("93.184.215.14", 443)]


@pytest.mark.parametrize("name", ["2130706433", "0x7f000001", "0177.0.0.1", "127.1"])
def test_alternate_numeric_loopback_encodings_cannot_bypass(monkeypatch, name):
    monkeypatch.setattr(gateway, "host_addresses", lambda: {"127.0.0.1"})
    with pytest.raises(ValueError, match=r"Non-public|inspection failed|Only public|Ambiguous"):
        gateway.public_addresses(name, 80)


def test_failed_host_inspection_never_dials(monkeypatch):
    monkeypatch.setattr(gateway, "host_addresses", lambda: (_ for _ in ()).throw(ValueError("inspection failed")))
    monkeypatch.setattr(gateway.socket, "getaddrinfo", lambda *args: pytest.fail("Resolved after inspection failure"))
    with pytest.raises(ValueError, match=r"Non-public|inspection failed|Only public"):
        gateway.public_addresses("example.com", 443)


@pytest.fixture
def proxy(monkeypatch):
    requests = []

    def refused(host, port):
        requests.append((host, port))
        raise ValueError("Test denies all real network effects")

    monkeypatch.setattr(gateway, "open_public", refused)
    channels = []
    threads = []

    def connect():
        client, server = socket.socketpair()
        channels.extend([client, server])

        def handle():
            with server:
                gateway.serve_socks(server)

        worker = threading.Thread(target=handle, daemon=True)
        worker.start()
        threads.append(worker)
        return client

    try:
        yield connect, requests
    finally:
        for channel in channels:
            channel.close()
        for worker in threads:
            worker.join(timeout=2)


@pytest.mark.parametrize("command", [2, 3])
def test_bind_and_udp_associate_never_reach_resolver(proxy, command):
    connect, requests = proxy
    with connect() as client:
        client.settimeout(1)
        client.sendall(b"\x05\x01\x00")
        assert gateway.receive(client, 2) == b"\x05\x00"
        client.sendall(bytes([5, command, 0, 1]) + socket.inet_aton("8.8.8.8") + struct.pack("!H", 443))
        assert gateway.receive(client, 10)[1] != 0
    assert not requests


def test_ipv6_request_is_rejected_before_resolution(proxy):
    connect, requests = proxy
    with connect() as client:
        client.settimeout(1)
        client.sendall(b"\x05\x01\x00")
        assert gateway.receive(client, 2) == b"\x05\x00"
        client.sendall(b"\x05\x01\x00\x04" + socket.inet_pton(socket.AF_INET6, "::1") + struct.pack("!H", 443))
        assert gateway.receive(client, 10)[1] != 0
    assert not requests


def test_web_ports_only_even_for_a_public_address(resolution):
    resolution("93.184.215.14")
    for port in (22, 53, 3128, 1080, 8080, 65535):
        with pytest.raises(ValueError, match=r"Non-public|inspection failed|Only public"):
            gateway.public_addresses("public.example", port)


def test_relay_preserves_response_after_request_half_close():
    caller, left = socket.socketpair()
    right, service = socket.socketpair()
    for channel in (caller, left, right, service):
        channel.settimeout(1)
    thread = threading.Thread(target=gateway.relay, args=(left, right), daemon=True)
    thread.start()
    try:
        caller.sendall(b"request")
        caller.shutdown(socket.SHUT_WR)
        assert gateway.receive(service, 7) == b"request"
        assert service.recv(1) == b""
        service.sendall(b"response")
        service.shutdown(socket.SHUT_WR)
        assert gateway.receive(caller, 8) == b"response"
        thread.join(timeout=2)
        assert not thread.is_alive()
    finally:
        for channel in (caller, left, right, service):
            channel.close()


def test_multiple_framed_socks_streams_keep_contents_and_half_closes_independent(monkeypatch):
    def open_fixture(host, port):
        assert port == 443
        upstream, service = socket.socketpair()
        upstream.settimeout(2)

        def respond():
            with service:
                assert gateway.receive(service, len(host)) == host.encode()
                assert service.recv(1) == b""  # Request half-close must propagate.
                service.sendall(("reply-" + host).encode())
                service.shutdown(socket.SHUT_WR)

        threading.Thread(target=respond, daemon=True).start()
        return upstream

    monkeypatch.setattr(gateway, "open_public", open_fixture)
    left, right = socket.socketpair()

    def serve(channel):
        with channel:
            gateway.serve_socks(channel)

    host = streams.Multiplexer(left.fileno(), serve)
    guest = streams.Multiplexer(right.fileno())
    workers = [threading.Thread(target=mux.run, daemon=True) for mux in (host, guest)]
    for thread in workers:
        thread.start()

    def request(index):
        caller, proxy_channel = socket.socketpair()
        caller.settimeout(3)
        guest.add_client(proxy_channel)
        name = ("fixture" + str(index)).encode()
        with caller:
            caller.sendall(b"\x05\x01\x00")
            assert gateway.receive(caller, 2) == b"\x05\x00"
            caller.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack("!H", 443))
            assert gateway.receive(caller, 10)[1] == 0
            caller.sendall(name)
            caller.shutdown(socket.SHUT_WR)
            assert gateway.receive(caller, len(name) + 6) == b"reply-" + name

    try:
        with ThreadPoolExecutor(max_workers=3) as pool:
            list(pool.map(request, range(3)))
    finally:
        host.close()
        guest.close()
        left.close()
        right.close()
        for worker in workers:
            worker.join(timeout=2)


def test_oversized_frame_closes_transport_before_accepting_or_reading_payload():
    left, right = socket.socketpair()
    host = streams.Multiplexer(left.fileno(), lambda channel: pytest.fail("Accepted an oversized frame"))
    thread = threading.Thread(target=host.run, daemon=True)
    thread.start()
    try:
        right.sendall(streams.MAGIC + streams.HEADER.pack(2, 1, streams.MAX_DATA + 1))
        thread.join(timeout=2)
        assert not thread.is_alive()
        assert host.closed.is_set()
        assert not host.streams
    finally:
        host.close()
        left.close()
        right.close()


def test_closed_streams_cannot_bypass_limit_while_handlers_are_still_running():
    left, right = socket.socketpair()
    release = threading.Event()
    all_started = threading.Event()
    entered = []
    lock = threading.Lock()

    def handler(channel):
        with lock:
            entered.append(channel)
            if len(entered) == streams.MAX_STREAMS:
                all_started.set()
        release.wait(timeout=5)

    host = streams.Multiplexer(left.fileno(), handler)
    thread = threading.Thread(target=host.run, daemon=True)
    thread.start()
    try:
        right.sendall(streams.MAGIC)
        for identity in range(1, streams.MAX_STREAMS * 2 + 1):
            right.sendall(streams.HEADER.pack(1, identity, 0) + streams.HEADER.pack(3, identity, 0))
        assert all_started.wait(timeout=2)
        right.sendall(streams.HEADER.pack(2, 1, streams.MAX_DATA + 1))
        thread.join(timeout=2)
        assert not thread.is_alive()
        assert len(entered) == streams.MAX_STREAMS
    finally:
        release.set()
        host.close()
        left.close()
        right.close()


@pytest.mark.skipif(sys.platform != "linux", reason="Named libc pidfd APIs are Linux-specific")
def test_portable_python_uses_atomic_libc_handles_for_owned_helper_cleanup(tmp_path, monkeypatch):
    import os
    import signal
    import subprocess

    from sandbox_computer.runtime import process

    monkeypatch.delattr(os, "pidfd_open", raising=False)
    monkeypatch.delattr(signal, "pidfd_send_signal", raising=False)
    if process._pidfd_api() is None:
        pytest.skip("This libc has no named pidfd API")
    child = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(30)"])
    try:
        original = process.command_hash
        samples = []

        def transient(pid):
            samples.append(pid)
            return None if len(samples) == 1 else original(pid)

        monkeypatch.setattr(process, "command_hash", transient)
        process.record(tmp_path, "network-process.json", "owned-test", child.pid)
        assert len(samples) >= 3
        assert set(samples) == {child.pid}
        process.stop_verified(tmp_path, "network-process.json", "owned-test")
        assert child.wait(timeout=2) == -signal.SIGTERM
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=2)
