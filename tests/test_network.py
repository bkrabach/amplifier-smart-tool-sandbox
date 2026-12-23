"""Policy/parser regression checks; these do not qualify a real guest network."""

from concurrent.futures import ThreadPoolExecutor
import importlib
import ipaddress
import os
from pathlib import Path
import socket
import struct
import sys
import threading
import time

import pytest

if sys.platform not in ("linux", "darwin"):
    pytest.skip("Private Unix gateway requires POSIX", allow_module_level=True)

gateway = importlib.import_module("sandbox_computer.engines.gateway")
network = importlib.import_module("sandbox_computer.engines.network")
streams = importlib.import_module("sandbox_computer.engines.network_stream")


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


def test_live_host_addresses_getifaddrs_and_network_supported():
    addrs = gateway.host_addresses()
    nets = gateway.host_networks()
    assert "127.0.0.1" in addrs
    assert any(net.version == 4 and ipaddress.IPv4Address("127.0.0.1") in net for net in nets)
    assert all(net.prefixlen > 0 for net in nets)
    for addr in addrs:
        ipaddress.ip_address(addr)
    assert network.supported() is True
    for addr in addrs:
        with pytest.raises(ValueError, match=r"Non-public|inspection failed|Only public|No allowed"):
            gateway.public_addresses(addr, 443)


def test_connected_public_lan_subnet_is_denied_even_for_non_host_peer(monkeypatch):
    monkeypatch.setattr(gateway, "host_addresses", lambda: {"127.0.0.1", "198.51.100.10"})
    monkeypatch.setattr(
        gateway,
        "host_networks",
        lambda: [
            ipaddress.ip_network("127.0.0.0/8"),
            ipaddress.ip_network("198.51.100.0/24"),
            ipaddress.ip_network("2606:4700:4700::/64"),
        ],
    )
    # Non-host peer inside a globally routable corporate LAN /24 must be denied.
    monkeypatch.setattr(
        gateway.socket,
        "getaddrinfo",
        lambda *_a: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.42", 443))],
    )
    with pytest.raises(ValueError, match=r"Non-public or host"):
        gateway.public_addresses("corp-peer.example", 443)

    # IPv6 answer inside a connected IPv6 subnet invalidates the whole resolution.
    monkeypatch.setattr(
        gateway.socket,
        "getaddrinfo",
        lambda *_a: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 443)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:4700:4700::1234", 443)),
        ],
    )
    with pytest.raises(ValueError, match=r"Non-public or host"):
        gateway.public_addresses("dualstack-lan.example", 443)

    # External public IPv4 outside every connected subnet remains allowed.
    monkeypatch.setattr(
        gateway.socket,
        "getaddrinfo",
        lambda *_a: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 443))],
    )
    assert gateway.public_addresses("external.example", 443) == ["93.184.215.14"]

    # Post-connect check in open_public also re-checks host_networks() against subnet shifts.
    net_calls = [0]

    def shifting_networks():
        net_calls[0] += 1
        if net_calls[0] == 1:
            return [ipaddress.ip_network("127.0.0.0/8")]
        return [ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("93.184.215.0/24")]

    class FakeChannel:
        def settimeout(self, _t):
            pass

        def connect(self, _addr):
            pass

        def getpeername(self):
            return ("93.184.215.14", 443)

        def close(self):
            pass

    monkeypatch.setattr(gateway, "host_networks", shifting_networks)
    monkeypatch.setattr(gateway.socket, "socket", lambda *_a, **_k: FakeChannel())
    with pytest.raises(OSError, match=r"Allowed destination unavailable"):
        gateway.open_public("external.example", 443)


def test_mask_to_prefixlen_and_missing_loopback_fail_closed(monkeypatch):
    assert gateway._mask_to_prefixlen(bytes([255, 255, 255, 0])) == 24
    assert gateway._mask_to_prefixlen(bytes([0, 0, 0, 0])) == 0
    assert gateway._mask_to_prefixlen(bytes([255, 0, 255, 0])) is None
    assert gateway._mask_to_prefixlen(b"\xff" * 8 + b"\x00" * 8) == 64

    # _host_interfaces_ip_command fails closed when no loopback interface/address is present.
    import subprocess as _subprocess

    monkeypatch.setattr(
        gateway.subprocess,
        "run",
        lambda *_a, **_k: _subprocess.CompletedProcess(
            ["ip"], 0, stdout=b'[{"flags":["UP"],"addr_info":[{"family":"inet","local":"10.0.0.5","prefixlen":24}]}]'
        ),
    )
    with pytest.raises(ValueError, match="Host interface inspection incomplete"):
        gateway._host_interfaces_ip_command()


def _install_fake_getifaddrs(monkeypatch, entries):
    import ctypes

    def fake_getifaddrs(head_ptr):
        addr = ctypes.c_void_p(ctypes.addressof(entries[0]) if entries else 0)
        ctypes.memmove(head_ptr, ctypes.byref(addr), ctypes.sizeof(ctypes.c_void_p))
        return 0

    class _Callable:
        def __init__(self, fn):
            self._fn = fn
            self.argtypes = None
            self.restype = None

        def __call__(self, *args):
            return self._fn(*args)

    class FakeLibC:
        def __init__(self):
            self.getifaddrs = _Callable(fake_getifaddrs)
            self.freeifaddrs = _Callable(lambda _head: None)

    fake_libc = FakeLibC()
    monkeypatch.setattr(gateway.ctypes, "CDLL", lambda *_a, **_k: fake_libc)


def _make_sockaddr_in(octets: tuple[int, int, int, int], *, sa_len: int | None = None, family: int = socket.AF_INET):
    import ctypes

    arr = (ctypes.c_ubyte * 4)(*octets)
    if sys.platform == "darwin":
        length = ctypes.sizeof(gateway._SockAddrInDarwin) if sa_len is None else sa_len
        return gateway._SockAddrInDarwin(sin_len=length, sin_family=family, sin_port=0, sin_addr=arr)
    return gateway._SockAddrInLinux(sin_family=family, sin_port=0, sin_addr=arr)


@pytest.mark.parametrize("case", ["missing_netmask", "non_contiguous", "zero_netmask", "unreadable_netmask"])
def test_getifaddrs_fails_closed_on_incomplete_or_invalid_netmask(monkeypatch, case):
    import ctypes

    lo_addr = _make_sockaddr_in((127, 0, 0, 1))
    lo_mask = _make_sockaddr_in((255, 0, 0, 0))
    lan_addr = _make_sockaddr_in((198, 51, 100, 10))
    if case == "missing_netmask":
        lan_mask = None
        lan_mask_ptr = 0
    elif case == "non_contiguous":
        lan_mask = _make_sockaddr_in((255, 0, 255, 0))
        lan_mask_ptr = ctypes.addressof(lan_mask)
    elif case == "zero_netmask":
        lan_mask = _make_sockaddr_in((0, 0, 0, 0))
        lan_mask_ptr = ctypes.addressof(lan_mask)
    else:
        if sys.platform == "darwin":
            lan_mask = _make_sockaddr_in((255, 255, 255, 0), sa_len=0)
        else:
            lan_mask = _make_sockaddr_in((255, 255, 255, 0), family=99)
        lan_mask_ptr = ctypes.addressof(lan_mask)

    lan_entry = gateway._IfAddrs(
        ifa_next=None,
        ifa_name=b"en0",
        ifa_flags=0x1,
        ifa_addr=ctypes.addressof(lan_addr),
        ifa_netmask=lan_mask_ptr,
    )
    lo_entry = gateway._IfAddrs(
        ifa_next=ctypes.pointer(lan_entry),
        ifa_name=b"lo0",
        ifa_flags=0x1 | gateway._IFF_LOOPBACK,
        ifa_addr=ctypes.addressof(lo_addr),
        ifa_netmask=ctypes.addressof(lo_mask),
    )
    # Keep backing ctypes structs alive for the duration of the call.
    _keepalive = (lo_addr, lo_mask, lan_addr, lan_mask, lan_entry, lo_entry)
    _install_fake_getifaddrs(monkeypatch, [lo_entry, lan_entry])
    monkeypatch.setattr(
        gateway.socket, "getaddrinfo", lambda *_a: pytest.fail("Must not resolve after failed inspection")
    )

    with pytest.raises(ValueError, match="Host interface subnet inspection incomplete"):
        gateway.host_networks()
    with pytest.raises(ValueError, match="Host interface subnet inspection incomplete"):
        gateway.open_public("example.com", 443)
    assert _keepalive is not None


def test_getifaddrs_accepts_valid_host_prefix_32(monkeypatch):
    import ctypes

    lo_addr = _make_sockaddr_in((127, 0, 0, 1))
    lo_mask = _make_sockaddr_in((255, 0, 0, 0))
    p2p_addr = _make_sockaddr_in((198, 51, 100, 10))
    p2p_mask = _make_sockaddr_in((255, 255, 255, 255))
    p2p_entry = gateway._IfAddrs(
        ifa_next=None,
        ifa_name=b"utun0",
        ifa_flags=0x11,
        ifa_addr=ctypes.addressof(p2p_addr),
        ifa_netmask=ctypes.addressof(p2p_mask),
    )
    lo_entry = gateway._IfAddrs(
        ifa_next=ctypes.pointer(p2p_entry),
        ifa_name=b"lo0",
        ifa_flags=0x1 | gateway._IFF_LOOPBACK,
        ifa_addr=ctypes.addressof(lo_addr),
        ifa_netmask=ctypes.addressof(lo_mask),
    )
    _keepalive = (lo_addr, lo_mask, p2p_addr, p2p_mask, p2p_entry, lo_entry)
    _install_fake_getifaddrs(monkeypatch, [lo_entry, p2p_entry])

    nets = gateway.host_networks()
    assert ipaddress.ip_network("127.0.0.0/8") in nets
    assert ipaddress.ip_network("198.51.100.10/32") in nets
    assert _keepalive is not None


@pytest.mark.parametrize(
    "bad_addr",
    [
        {"family": "inet", "local": "198.51.100.10"},
        {"family": "inet", "local": "198.51.100.10", "prefixlen": None},
        {"family": "inet", "local": "198.51.100.10", "prefixlen": "24"},
        {"family": "inet", "local": "198.51.100.10", "prefixlen": True},
        {"family": "inet", "local": "198.51.100.10", "prefixlen": 0},
        {"family": "inet", "local": "198.51.100.10", "prefixlen": -1},
        {"family": "inet", "local": "198.51.100.10", "prefixlen": 33},
        {"family": "inet6", "local": "2606:4700:4700::1", "prefixlen": 129},
        {"family": "inet6", "local": "2606:4700:4700::1"},
    ],
)
def test_ip_json_fails_closed_on_missing_or_malformed_prefixlen(monkeypatch, bad_addr):
    import json
    import subprocess as _subprocess

    payload = json.dumps(
        [
            {"flags": ["UP", "LOOPBACK"], "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
            {"flags": ["UP"], "addr_info": [bad_addr]},
        ]
    ).encode()
    monkeypatch.setattr(
        gateway.subprocess,
        "run",
        lambda *_a, **_k: _subprocess.CompletedProcess(["ip"], 0, stdout=payload),
    )
    monkeypatch.setattr(gateway, "_host_interfaces_getifaddrs", lambda: (_ for _ in ()).throw(OSError("no libc")))
    monkeypatch.setattr(gateway.sys, "platform", "linux")
    monkeypatch.setattr(
        gateway.socket, "getaddrinfo", lambda *_a: pytest.fail("Must not resolve after failed inspection")
    )

    with pytest.raises(ValueError, match="Host interface subnet inspection incomplete"):
        gateway.host_networks()
    with pytest.raises(ValueError, match="Host interface subnet inspection incomplete"):
        gateway.open_public("example.com", 443)


def test_ip_json_accepts_valid_host_prefixes_32_and_128(monkeypatch):
    import json
    import subprocess as _subprocess

    payload = json.dumps(
        [
            {"flags": ["UP", "LOOPBACK"], "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
            {
                "flags": ["UP", "POINTOPOINT"],
                "addr_info": [
                    {"family": "inet", "local": "198.51.100.10", "prefixlen": 32},
                    {"family": "inet6", "local": "2606:4700:4700::1", "prefixlen": 128},
                ],
            },
        ]
    ).encode()
    monkeypatch.setattr(
        gateway.subprocess,
        "run",
        lambda *_a, **_k: _subprocess.CompletedProcess(["ip"], 0, stdout=payload),
    )
    _, nets = gateway._host_interfaces_ip_command()
    assert ipaddress.ip_network("198.51.100.10/32") in nets
    assert ipaddress.ip_network("2606:4700:4700::1/128") in nets


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        (None, "reconnect=1"),
        ("8.2.2", "reconnect=1"),
        ("9.1.9", "reconnect=1"),
        ("9.2.0", "reconnect-ms=1000"),
        ("10.0.0", "reconnect-ms=1000"),
        ("11.1.4", "reconnect-ms=1000"),
    ],
)
def test_reconnect_option_selects_reconnect_ms_on_qemu_9_2_and_newer(version, expected):
    assert network._reconnect_option(version) == expected


@pytest.mark.parametrize(
    "target",
    [
        "127.0.0.1:443",
        "192.168.1.1:443",
        "10.0.0.1:443",
        "172.16.0.1:443",
        "100.64.0.1:443",
        "100.100.100.200:443",
        "169.254.169.254:80",
        "168.63.129.16:80",
        "224.0.0.1:443",
        "[::1]:443",
        "[fc00::1]:443",
        "[fe80::1]:443",
        "[::ffff:93.184.215.14]:443",
        "localhost:443",
        "service.local:443",
        "metadata.internal:80",
        "93.184.215.14:22",
        "93.184.215.14:8080",
        "93.184.215.14:1080",
    ],
)
def test_http_connect_denies_private_host_cgnat_metadata_ipv6_and_non_web_ports(target):
    client, server = socket.socketpair()
    client.settimeout(3)
    worker = threading.Thread(target=gateway.serve_client, args=(server,), daemon=True)
    worker.start()
    try:
        request = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode()
        client.sendall(request)
        response = client.recv(1024)
        assert response.startswith(b"HTTP/1.1 403 Forbidden\r\n"), f"Expected 403 for {target}, got {response!r}"
    finally:
        client.close()
        worker.join(timeout=3)
        server.close()


def test_http_connect_enforces_post_connect_getpeername_check(monkeypatch):
    monkeypatch.setattr(gateway, "host_addresses", lambda: {"127.0.0.1"})
    monkeypatch.setattr(
        gateway.socket,
        "getaddrinfo",
        lambda *_a: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 443))],
    )

    class MismatchedPeerSocket:
        def settimeout(self, _timeout):
            pass

        def connect(self, _addr):
            pass

        def getpeername(self):
            return ("127.0.0.1", 443)

        def close(self):
            pass

    client, server = socket.socketpair()
    client.settimeout(2)
    monkeypatch.setattr(gateway.socket, "socket", lambda *_a, **_k: MismatchedPeerSocket())
    worker = threading.Thread(target=gateway.serve_client, args=(server,), daemon=True)
    worker.start()
    try:
        client.sendall(b"CONNECT public.example:443 HTTP/1.1\r\nHost: public.example:443\r\n\r\n")
        assert client.recv(1024).startswith(b"HTTP/1.1 403 Forbidden\r\n")
    finally:
        client.close()
        worker.join(timeout=2)
        server.close()


def test_http_connect_rejects_non_connect_methods_and_malformed_authorities():
    client, server = socket.socketpair()
    client.settimeout(2)
    worker = threading.Thread(target=gateway.serve_client, args=(server,), daemon=True)
    worker.start()
    try:
        client.sendall(b"TRACE http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
        assert client.recv(1024).startswith(b"HTTP/1.1 405 Method Not Allowed\r\n")
    finally:
        client.close()
        worker.join(timeout=2)
        server.close()

    for bad in (
        b"CONNECT user@example.com:443 HTTP/1.1",
        b"CONNECT example.com/path:443 HTTP/1.1",
        b"CONNECT example.com:notaport HTTP/1.1",
        b"CONNECT example.com:0 HTTP/1.1",
        b"CONNECT example.com:99999 HTTP/1.1",
        b"CONNECT example.com:443 HTTP/2.0",
        b"CONNECT example.com:443\x00 HTTP/1.1",
    ):
        with pytest.raises(ValueError, match=r"Invalid|Only HTTP|Port"):
            gateway.parse_connect_request(bad)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://127.0.0.1:80/secret",
        "http://localhost/",
        "http://service.local/",
        "http://metadata.internal/",
        "http://192.168.1.1/",
        "http://10.0.0.1/",
        "http://172.16.0.1/",
        "http://100.64.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://168.63.129.16/machine/?comp=goalstate",
        "http://[::1]/",
        "http://[::ffff:93.184.215.14]/",
        "http://93.184.215.14:8080/",
        "http://93.184.215.14:443/",
        "http://93.184.215.14:22/",
        "https://example.com/",
        "ftp://example.com/file",
    ],
)
def test_http_forward_denies_private_host_lan_metadata_non_port_80_and_non_http_schemes(url):
    client, server = socket.socketpair()
    client.settimeout(3)
    worker = threading.Thread(target=gateway.serve_client, args=(server,), daemon=True)
    worker.start()
    try:
        request = f"GET {url} HTTP/1.1\r\nHost: target.example\r\n\r\n".encode()
        client.sendall(request)
        response = client.recv(1024)
        assert response.startswith(b"HTTP/1.1 403 Forbidden\r\n"), f"Expected 403 for {url}, got {response!r}"
        assert b"Content-Length: 0\r\n" in response
        assert b"Connection: close\r\n" in response
    finally:
        client.close()
        worker.join(timeout=3)
        server.close()


@pytest.mark.parametrize(
    ("raw_request", "expected_status"),
    [
        (b"GET http://user:pass@example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n", b"HTTP/1.1 400 Bad Request\r\n"),
        (b"GET /relative/path HTTP/1.1\r\nHost: example.com\r\n\r\n", b"HTTP/1.1 400 Bad Request\r\n"),
        (b"GET http://example.com/a#frag HTTP/1.1\r\nHost: example.com\r\n\r\n", b"HTTP/1.1 400 Bad Request\r\n"),
        (
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nHost: other.example\r\n\r\n",
            b"HTTP/1.1 400 Bad Request\r\n",
        ),
        (b"GET http://example.com/ HTTP/1.1\r\n Bad-Fold: 1\r\n\r\n", b"HTTP/1.1 400 Bad Request\r\n"),
        (b"GET http://example.com/\x00 HTTP/1.1\r\nHost: example.com\r\n\r\n", b"HTTP/1.1 400 Bad Request\r\n"),
        (b"PROPFIND http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n", b"HTTP/1.1 405 Method Not Allowed\r\n"),
    ],
)
def test_http_forward_rejects_credentialed_relative_malformed_and_disallowed_methods(raw_request, expected_status):
    client, server = socket.socketpair()
    client.settimeout(3)
    worker = threading.Thread(target=gateway.serve_client, args=(server,), daemon=True)
    worker.start()
    try:
        client.sendall(raw_request)
        response = client.recv(1024)
        assert response.startswith(expected_status), f"Expected {expected_status!r}, got {response!r}"
    finally:
        client.close()
        worker.join(timeout=3)
        server.close()


def test_http_forward_rewrites_origin_target_strips_hop_headers_and_relays_response(monkeypatch):
    captured: list[tuple[str, int, bytes]] = []

    def open_fixture(host, port):
        upstream, service = socket.socketpair()
        upstream.settimeout(3)

        def respond():
            with service:
                raw = bytearray()
                while b"\r\n\r\n" not in raw:
                    chunk = service.recv(4096)
                    if not chunk:
                        break
                    raw.extend(chunk)
                if b"Content-Length: 11\r\n" in raw:
                    header_end = raw.index(b"\r\n\r\n") + 4
                    while len(raw) - header_end < 11:
                        chunk = service.recv(4096)
                        if not chunk:
                            break
                        raw.extend(chunk)
                captured.append((host, port, bytes(raw)))
                body = b"forwarded-ok"
                service.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: "
                    + str(len(body)).encode()
                    + b"\r\nConnection: close\r\n\r\n"
                    + body
                )
                service.shutdown(socket.SHUT_WR)

        threading.Thread(target=respond, daemon=True).start()
        return upstream

    monkeypatch.setattr(gateway, "open_public", open_fixture)

    # 1. GET with hop-by-hop headers + custom Connection token + pipelined trailing bytes (must not be forwarded).
    client, server = socket.socketpair()
    client.settimeout(3)
    worker = threading.Thread(target=gateway.serve_client, args=(server,), daemon=True)
    worker.start()
    try:
        client.sendall(
            b"GET http://archive.ubuntu.com:80/ubuntu/dists/noble/InRelease?v=1 HTTP/1.1\r\n"
            b"Host: archive.ubuntu.com\r\n"
            b"User-Agent: apt-test/1.0\r\n"
            b"Proxy-Connection: keep-alive\r\n"
            b"Proxy-Authorization: Basic c2VjcmV0\r\n"
            b"Keep-Alive: timeout=5\r\n"
            b"TE: trailers\r\n"
            b"Trailer: Expires\r\n"
            b"Upgrade: h2c\r\n"
            b"Connection: keep-alive, X-Hop-Only\r\n"
            b"X-Hop-Only: drop-me\r\n"
            b"\r\n"
            b"GET http://evil.internal/smuggled HTTP/1.1\r\nHost: evil.internal\r\n\r\n"
        )
        chunks = []
        while True:
            block = client.recv(4096)
            if not block:
                break
            chunks.append(block)
        response = b"".join(chunks)
        assert response.startswith(b"HTTP/1.1 200 OK\r\n")
        assert response.endswith(b"forwarded-ok")
    finally:
        client.close()
        worker.join(timeout=3)
        server.close()

    host, port, forwarded = captured[0]
    assert (host, port) == ("archive.ubuntu.com", 80)
    assert forwarded.startswith(b"GET /ubuntu/dists/noble/InRelease?v=1 HTTP/1.1\r\n")
    assert b"Host: archive.ubuntu.com\r\n" in forwarded
    assert b"User-Agent: apt-test/1.0\r\n" in forwarded
    assert b"Connection: close\r\n" in forwarded
    for stripped in (
        b"Proxy-Connection",
        b"Proxy-Authorization",
        b"Keep-Alive",
        b"TE:",
        b"Trailer:",
        b"Upgrade:",
        b"X-Hop-Only",
        b"evil.internal",
    ):
        assert stripped not in forwarded

    # 2. POST with Content-Length forwards buffered body and synthesizes Host when omitted.
    client2, server2 = socket.socketpair()
    client2.settimeout(3)
    worker2 = threading.Thread(target=gateway.serve_client, args=(server2,), daemon=True)
    worker2.start()
    try:
        client2.sendall(b"POST http://upload.example/submit HTTP/1.1\r\nContent-Length: 11\r\n\r\nhello-world")
        chunks2 = []
        while True:
            block = client2.recv(4096)
            if not block:
                break
            chunks2.append(block)
        assert b"".join(chunks2).endswith(b"forwarded-ok")
    finally:
        client2.close()
        worker2.join(timeout=3)
        server2.close()

    host2, port2, forwarded2 = captured[1]
    assert (host2, port2) == ("upload.example", 80)
    assert forwarded2.startswith(b"POST /submit HTTP/1.1\r\n")
    assert b"Host: upload.example\r\n" in forwarded2
    assert b"Content-Length: 11\r\n" in forwarded2
    assert forwarded2.endswith(b"\r\n\r\nhello-world")


def test_network_stream_extra_listen_validation_and_prepare_guest_argv():
    assert streams.parse_extra_listen("172.30.0.1:1080") == ("172.30.0.1", 1080)
    assert streams.parse_extra_listen("10.0.0.1:8080") == ("10.0.0.1", 8080)
    assert streams.parse_extra_listen("192.168.10.1:3128") == ("192.168.10.1", 3128)
    assert streams.parse_cli_args([]) == ()
    assert streams.parse_cli_args(
        ["--extra-listen", "172.30.0.1:1080", "--extra-listen=172.30.0.1:1080", "--extra-listen=10.1.0.1:1080"]
    ) == (("172.30.0.1", 1080), ("10.1.0.1", 1080))

    for bad in (
        "",
        "0.0.0.0:1080",
        "127.0.0.1:1080",
        "127.0.0.2:1080",
        "8.8.8.8:1080",
        "1.1.1.1:1080",
        "169.254.169.254:1080",
        "100.64.0.1:1080",
        "[::1]:1080",
        "localhost:1080",
        "172.30.0.1",
        "172.30.0.1:0",
        "172.30.0.1:65536",
        "172.30.0.1:01080",
        "172.30.0.1:1080;id",
        "172.30.0.1:1080\n",
    ):
        with pytest.raises(ValueError, match="extra-listen"):
            streams.parse_extra_listen(bad)

    with pytest.raises(ValueError, match="extra-listen"):
        streams.parse_cli_args(["--extra-listen"])
    with pytest.raises(ValueError, match="Unsupported"):
        streams.parse_cli_args(["--unknown", "172.30.0.1:1080"])

    # prepare_guest keeps default argv identical when extra_listen is empty, passes flags when supplied,
    # and fails closed before provider.execute on invalid addresses.
    seen_argv: list[list[str]] = []

    class FakeProvider:
        def execute(self, _identity: str, argv: list[str], _timeout: float):
            seen_argv.append(list(argv))
            from types import SimpleNamespace

            return SimpleNamespace(exit_code=0, stdout='{"guest_proxy_pid": 42, "guest_proxy_start": "100"}', stderr="")

    provider = FakeProvider()
    network.prepare_guest(provider, "inst-default")
    assert seen_argv[0][:3] == ["/usr/bin/python3", "-I", "-c"]
    assert len(seen_argv[0]) == 4

    network.prepare_guest(provider, "inst-dtu", extra_listen=("172.30.0.1:1080",))
    assert seen_argv[2][:3] == ["/usr/bin/python3", "-I", "-c"]
    assert seen_argv[2][4:] == ["--extra-listen", "172.30.0.1:1080"]

    before = len(seen_argv)
    with pytest.raises(ValueError, match="extra-listen"):
        network.prepare_guest(provider, "inst-bad", extra_listen=("0.0.0.0:1080",))
    assert len(seen_argv) == before


def test_guest_main_sets_so_reuseaddr_before_binding_primary_listener(monkeypatch):
    events: list[tuple[object, ...]] = []

    class StopAfterListenError(Exception):
        pass

    class FakeSocket:
        def __init__(self, family, kind):
            events.append(("socket", family, kind))

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            events.append(("close",))

        def setsockopt(self, level, optname, value):
            events.append(("setsockopt", level, optname, value))

        def bind(self, address):
            events.append(("bind", address))

        def listen(self, backlog):
            events.append(("listen", backlog))
            raise StopAfterListenError

        def settimeout(self, _timeout):
            pass

    monkeypatch.setattr(streams, "guest_device", lambda: Path("/dev/vport0p1"))
    monkeypatch.setattr(streams.signal, "signal", lambda *_args: None)
    monkeypatch.setattr(streams.socket, "socket", FakeSocket)

    with pytest.raises(StopAfterListenError):
        streams.guest_main(ready=-1)

    reuse_idx = events.index(("setsockopt", socket.SOL_SOCKET, socket.SO_REUSEADDR, 1))
    bind_idx = events.index(("bind", ("127.0.0.1", 1080)))
    assert reuse_idx < bind_idx


def test_http_connect_and_socks5_both_multiplex_through_serve_client(monkeypatch):
    def open_fixture(host, port):
        assert host == "public.example"
        assert port == 443
        upstream, service = socket.socketpair()
        upstream.settimeout(2)

        def echo():
            with service:
                data = service.recv(1024)
                service.sendall(b"echo:" + data)
                service.shutdown(socket.SHUT_WR)

        threading.Thread(target=echo, daemon=True).start()
        return upstream

    monkeypatch.setattr(gateway, "open_public", open_fixture)
    left, right = socket.socketpair()

    def accept(channel):
        with channel:
            gateway.serve_client(channel)

    host = streams.Multiplexer(left.fileno(), accept)
    guest = streams.Multiplexer(right.fileno())
    threads = [threading.Thread(target=m.run, daemon=True) for m in (host, guest)]
    for t in threads:
        t.start()
    try:
        c1, p1 = socket.socketpair()
        c1.settimeout(3)
        guest.add_client(p1)
        with c1:
            c1.sendall(b"CONNECT public.example:443 HTTP/1.1\r\nHost: public.example:443\r\n\r\n")
            reply = gateway.receive(c1, len(b"HTTP/1.1 200 Connection Established\r\n\r\n"))
            assert reply == b"HTTP/1.1 200 Connection Established\r\n\r\n"
            c1.sendall(b"hello-connect")
            c1.shutdown(socket.SHUT_WR)
            assert gateway.receive(c1, len(b"echo:hello-connect")) == b"echo:hello-connect"

        c2, p2 = socket.socketpair()
        c2.settimeout(3)
        guest.add_client(p2)
        with c2:
            c2.sendall(b"\x05\x01\x00")
            assert gateway.receive(c2, 2) == b"\x05\x00"
            name = b"public.example"
            c2.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack("!H", 443))
            assert gateway.receive(c2, 10)[1] == 0
            c2.sendall(b"hello-socks")
            c2.shutdown(socket.SHUT_WR)
            assert gateway.receive(c2, len(b"echo:hello-socks")) == b"echo:hello-socks"
    finally:
        host.close()
        guest.close()
        left.close()
        right.close()
        for t in threads:
            t.join(timeout=2)


def test_max_streams_raised_to_64_supports_32_concurrent_streams():
    assert streams.MAX_STREAMS == 64
    left, right = socket.socketpair()

    def echo(channel):
        with channel:
            data = channel.recv(64)
            channel.sendall(b"ok:" + data)
            channel.shutdown(socket.SHUT_WR)

    host = streams.Multiplexer(left.fileno(), echo)
    guest = streams.Multiplexer(right.fileno())
    workers = [threading.Thread(target=m.run, daemon=True) for m in (host, guest)]
    for w in workers:
        w.start()

    def run_one(index: int) -> bytes:
        caller, proxy_sock = socket.socketpair()
        caller.settimeout(5)
        guest.add_client(proxy_sock)
        payload = f"s{index:02d}".encode()
        with caller:
            caller.sendall(payload)
            caller.shutdown(socket.SHUT_WR)
            return gateway.receive(caller, len(payload) + 3)

    try:
        with ThreadPoolExecutor(max_workers=32) as pool:
            results = list(pool.map(run_one, range(32)))
        assert results == [f"ok:s{i:02d}".encode() for i in range(32)]
    finally:
        host.close()
        guest.close()
        left.close()
        right.close()
        for w in workers:
            w.join(timeout=2)


def test_live_gateway_control_socket_lifecycle_without_pidfd(tmp_path, monkeypatch):
    import signal

    from sandbox_computer.runtime import process

    monkeypatch.setattr(process, "_pidfd_api", lambda: None)
    state_dir = tmp_path / "inst"
    state_dir.mkdir(mode=0o700)
    sock_dir = Path("/tmp") / f"sc-test-{os.getuid()}-{os.getpid()}-{int(time.time() * 1000) % 100000}"
    sock_dir.mkdir(mode=0o700, exist_ok=True)
    endpoint = sock_dir / "gw"
    control = endpoint.with_name("gw-ctl")
    identity = "inst-gateway-ctl-test"
    try:
        args = network.start(identity, state_dir, endpoint, qemu_version="11.1.4")
        assert any("org.sandbox-computer.network" in item for item in args)
        assert any("reconnect-ms=1000" in item for item in args)
        assert endpoint.is_socket()
        assert (endpoint.stat().st_mode & 0o777) == 0o600
        assert control.is_socket()
        assert (control.stat().st_mode & 0o777) == 0o600

        receipt = process.verified(state_dir, "network-process.json", identity)
        assert receipt is not None
        assert receipt["control_socket"] == str(control)

        # quit MUST require an explicit matching instance_id (missing, None, or wrong all fail).
        for bad_args in (None, {}, {"instance_id": None}, {"instance_id": "wrong-id"}):
            with pytest.raises(ValueError, match="identity-mismatch"):
                network._control_call(control, "quit", bad_args)
        assert process.verified(state_dir, "network-process.json", identity) is not None

        network.stop(state_dir, identity)
        assert process.verified(state_dir, "network-process.json", identity) is None
        assert not endpoint.exists()
        assert not control.exists()

        # Verify lock-free SIGTERM shutdown cleans up promptly too.
        args_sig = network.start(identity, state_dir, endpoint, qemu_version="8.2.2")
        assert any("reconnect=1" in item for item in args_sig)
        receipt2 = process.verified(state_dir, "network-process.json", identity)
        assert receipt2 is not None
        os.kill(receipt2["pid"], signal.SIGTERM)
        deadline = time.monotonic() + 5
        while process.alive(receipt2["pid"], receipt2["identity"]) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not process.alive(receipt2["pid"], receipt2["identity"])
        assert process.verified(state_dir, "network-process.json", identity) is None
        assert not endpoint.exists()
        assert not control.exists()
    finally:
        if process.verified(state_dir, "network-process.json", identity) is not None:
            network.stop(state_dir, identity)
        for child in sock_dir.iterdir():
            child.unlink(missing_ok=True)
        sock_dir.rmdir()
