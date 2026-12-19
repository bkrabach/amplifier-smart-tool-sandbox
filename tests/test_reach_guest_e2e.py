"""End-to-end unmocked tests for the host<->guest Reach-in-Sandbox virtio-serial bridge."""

import ast
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

import pytest

from sandbox_computer.engines import reach_bridge, reach_guest
from sandbox_computer.runtime.models import ManagedInstance

_POSIX_ONLY = pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX AF_UNIX transport tests")


class _UnixHTTPConnection(HTTPConnection):
    """HTTP/1.1 client over a host-private AF_UNIX socket, matching amplifier_reach's unix:// transport."""

    def __init__(self, socket_path: Path, target_port: int, *, timeout: float = 5.0) -> None:
        super().__init__("127.0.0.1", target_port, timeout=timeout)
        self._socket_path = str(socket_path)

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


@contextmanager
def _private_socket_dir() -> Iterator[Path]:
    """Create a short mode-0700 directory safe for macOS's 104-byte AF_UNIX path limit and always remove it."""
    base = "/tmp" if Path("/tmp").is_dir() else None
    with tempfile.TemporaryDirectory(prefix="sc-rg-", dir=base) as raw:
        directory = Path(raw)
        directory.chmod(0o700)
        yield directory


@contextmanager
def _local_reach_server(token: str) -> Iterator[tuple[ThreadingHTTPServer, int]]:
    """Run a real HTTP server on 127.0.0.1:<ephemeral> enforcing Host: 127.0.0.1:<port> and Bearer auth."""
    expected_host_holder: list[str] = [""]

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:
            return

        def _send_json(self, status: int, body: dict[str, object]) -> None:
            encoded = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(encoded)

        def _check_host(self) -> bool:
            host_header = self.headers.get("Host", "")
            if host_header != expected_host_holder[0]:
                self._send_json(403, {"error": "host_rejected", "observed_host": host_header})
                return False
            return True

        def do_GET(self) -> None:
            if not self._check_host():
                return
            if self.path == "/health":
                self._send_json(200, {"ok": True, "service": "reach-guest-fixture"})
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            if not self._check_host():
                return
            if self.path != "/call":
                self._send_json(404, {"error": "not_found"})
                return
            if self.headers.get("Authorization") != f"Bearer {token}":
                self._send_json(401, {"error": "unauthorized"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            payload = json.loads(raw.decode("utf-8"))
            self._send_json(200, {"ok": True, "echo": payload})

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = int(server.server_address[1])
    expected_host_holder[0] = f"127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield server, port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def _unix_request(
    local_sock: Path,
    target_port: int,
    method: str,
    path: str,
    *,
    host_override: str | None = None,
    token: str | None = None,
    body: dict[str, object] | None = None,
) -> tuple[int, dict[str, object]]:
    conn = _UnixHTTPConnection(local_sock, target_port, timeout=5.0)
    try:
        headers: dict[str, str] = {"Connection": "close"}
        if host_override is not None:
            headers["Host"] = host_override
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        encoded: bytes | None = None
        if body is not None:
            encoded = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(encoded))
        conn.putrequest(method, path, skip_host=host_override is not None)
        for key, value in headers.items():
            conn.putheader(key, value)
        conn.endheaders(encoded)
        response = conn.getresponse()
        raw = response.read()
        return response.status, json.loads(raw.decode("utf-8"))
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Cross-platform unit tests (validate fail-closed rules & systemd unit helpers)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_host",
    [
        "",
        "localhost",
        "::1",
        "0.0.0.0",
        "127.0.0.2",
        "10.0.0.1",
        "169.254.169.254",
        "192.168.1.1",
        "evil.example",
        "127.0.0.1 ",
    ],
)
def test_guest_acceptor_rejects_non_loopback_hosts_fail_closed(bad_host: str) -> None:
    with pytest.raises(ValueError, match=r"127\.0\.0\.1"):
        reach_guest.validate_target(bad_host, 7331)
    with pytest.raises(ValueError, match=r"127\.0\.0\.1"):
        reach_guest.ReachGuestAcceptor(target_host=bad_host, target_port=7331)


@pytest.mark.parametrize("bad_port", [0, -1, 65536, True, False, "7331"])
def test_guest_acceptor_rejects_invalid_ports(bad_port: object) -> None:
    with pytest.raises(ValueError, match=r"1\.\.65535"):
        reach_guest.validate_target("127.0.0.1", bad_port)  # type: ignore[arg-type]


def test_guest_acceptor_script_is_stdlib_only_and_honors_configured_port() -> None:
    script = reach_guest.guest_acceptor_script(port=8444, port_name="org.amplifier.reach")
    tree = ast.parse(script)
    assert "DEFAULT_TARGET_PORT = 8444" in script
    assert 'REACH_PORT_NAME = "org.amplifier.reach"' in script

    stdlib = sys.stdlib_module_names
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imported_roots.add(node.module.split(".")[0])
    # Only stdlib imports + optional guarded sandbox_computer import are permitted.
    assert imported_roots - stdlib <= {"sandbox_computer"}

    with pytest.raises(ValueError, match=r"1\.\.65535"):
        reach_guest.guest_acceptor_script(port=0)
    with pytest.raises(ValueError, match="Invalid virtio-serial port name"):
        reach_guest.guest_acceptor_script(port=7331, port_name="../escape")


def test_systemd_units_enforce_policy_proxy_split_and_keep_schema_unchanged() -> None:
    clean_room = reach_bridge.reach_systemd_unit(policy="none", port=7331)
    assert "AMPLIFIER_REACH_PROXY" not in clean_room
    assert "AMPLIFIER_REACH_PROXY_RESOLVE" not in clean_room
    assert "ExecStart=/usr/local/bin/amplifier-reach serve --host 127.0.0.1 --port 7331" in clean_room
    assert "User=sandbox" in clean_room

    internet_only = reach_bridge.reach_systemd_unit(policy="internet-only", port=7331)
    assert "Environment=AMPLIFIER_REACH_PROXY=http://127.0.0.1:1080" in internet_only
    assert "Environment=AMPLIFIER_REACH_PROXY_RESOLVE=remote" in internet_only
    assert "ExecStart=/usr/local/bin/amplifier-reach serve --host 127.0.0.1 --port 7331" in internet_only

    bridge_unit = reach_bridge.bridge_systemd_unit(port=7331)
    assert (
        "ExecStart=/usr/bin/python3 -I /usr/local/lib/sandbox-computer/reach_guest.py "
        "--port 7331 --port-name org.amplifier.reach" in bridge_unit
    )
    assert "ProtectSystem=strict" in bridge_unit
    assert "User=" not in bridge_unit

    bridge_unit_with_user = reach_bridge.bridge_systemd_unit(port=7331, user="sandbox")
    assert "User=sandbox" in bridge_unit_with_user
    assert "Group=sandbox" in bridge_unit_with_user

    bundle = reach_bridge.guest_reach_units(policy="internet-only", port=7444)
    assert set(bundle) == {
        "/usr/local/lib/sandbox-computer/network_stream.py",
        "/usr/local/lib/sandbox-computer/reach_guest.py",
        "/etc/systemd/system/amplifier-reach.service",
        "/etc/systemd/system/amplifier-reach-bridge.service",
    }
    assert "DEFAULT_TARGET_PORT = 7444" in bundle["/usr/local/lib/sandbox-computer/reach_guest.py"]
    assert (
        "Environment=AMPLIFIER_REACH_PROXY=http://127.0.0.1:1080"
        in bundle["/etc/systemd/system/amplifier-reach.service"]
    )
    assert "--port 7444" in bundle["/etc/systemd/system/amplifier-reach-bridge.service"]

    with pytest.raises(ValueError, match="policy"):
        reach_bridge.reach_systemd_unit(policy="unrestricted")
    with pytest.raises(ValueError, match=r"127\.0\.0\.1"):
        reach_bridge.reach_systemd_unit(policy="internet-only", proxy_url="http://user:pass@127.0.0.1:1080")
    with pytest.raises(ValueError, match=r"127\.0\.0\.1"):
        reach_bridge.reach_systemd_unit(policy="internet-only", proxy_url="http://10.0.0.1:1080")
    with pytest.raises(ValueError, match="Invalid"):
        reach_bridge.bridge_systemd_unit(script_path="/tmp/bad\nExecStart=/bin/sh")

    # Persisted ManagedInstance schema remains untouched (v0.20 compatibility).
    assert "reach_channel" not in ManagedInstance.model_fields


# ---------------------------------------------------------------------------
# Real End-to-End Unmocked Pipeline Tests (POSIX AF_UNIX + Multiplexer)
# ---------------------------------------------------------------------------


@_POSIX_ONLY
def test_e2e_host_bridge_to_guest_acceptor_http_health_auth_host_check_and_concurrency() -> None:
    token = "reach-e2e-bearer-token-9f8e7d"
    with _local_reach_server(token) as (_server, target_port), _private_socket_dir() as sock_dir:
        local_sock = sock_dir / "reach.sock"
        host_chan, guest_chan = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)

        with (
            reach_guest.ReachGuestAcceptor(target_port=target_port, channel=guest_chan, connect_timeout=3.0) as guest,
            reach_bridge.ReachBridge(None, local_sock, vm_channel=host_chan, connect_timeout=3.0) as bridge,
        ):
            assert local_sock.is_socket()
            assert (local_sock.stat().st_mode & 0o777) == 0o600
            assert bridge.wait_ready(timeout=3.0)
            assert guest.wait_ready(timeout=3.0)

            # (a) /health and Bearer-authenticated /call succeed through full Host->Bridge->Mux->Guest->HTTP pipeline.
            status, body = _unix_request(local_sock, target_port, "GET", "/health")
            assert status == 200
            assert body == {"ok": True, "service": "reach-guest-fixture"}

            status, body = _unix_request(
                local_sock,
                target_port,
                "POST",
                "/call",
                token=token,
                body={"method": "browser.status", "seq": 1},
            )
            assert status == 200
            assert body == {"ok": True, "echo": {"method": "browser.status", "seq": 1}}

            # Strict Host DNS-rebinding defense and Bearer auth are preserved end-to-end.
            status, body = _unix_request(
                local_sock,
                target_port,
                "GET",
                "/health",
                host_override="evil.example",
            )
            assert status == 403
            assert body["error"] == "host_rejected"

            status, body = _unix_request(
                local_sock,
                target_port,
                "POST",
                "/call",
                token="wrong-token",
                body={"method": "browser.status"},
            )
            assert status == 401
            assert body == {"error": "unauthorized"}

            # (b) 16 concurrent multi-stream requests succeed without deadlock or cross-stream corruption.
            def _call_one(idx: int) -> tuple[int, dict[str, object]]:
                payload = {"seq": idx, "marker": f"stream-{idx}-" + ("x" * (64 + idx * 17))}
                return _unix_request(local_sock, target_port, "POST", "/call", token=token, body=payload)

            with ThreadPoolExecutor(max_workers=16) as pool:
                results = list(pool.map(_call_one, range(16)))
            for idx, (call_status, call_body) in enumerate(results):
                assert call_status == 200
                assert call_body == {
                    "ok": True,
                    "echo": {"seq": idx, "marker": f"stream-{idx}-" + ("x" * (64 + idx * 17))},
                }

        # (e) Clean shutdown closes and unlinks the owned host Unix socket.
        assert not local_sock.exists()


@_POSIX_ONLY
def test_e2e_rogue_guest_open_frame_is_rejected_immediately_by_reach_bridge() -> None:
    token = "reach-e2e-rogue-token"
    with _local_reach_server(token) as (_server, target_port), _private_socket_dir() as sock_dir:
        local_sock = sock_dir / "reach.sock"
        host_chan, guest_chan = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)

        with (
            reach_guest.ReachGuestAcceptor(target_port=target_port, channel=guest_chan, connect_timeout=3.0) as guest,
            reach_bridge.ReachBridge(None, local_sock, vm_channel=host_chan, connect_timeout=3.0) as bridge,
        ):
            assert bridge.wait_ready(timeout=3.0)
            assert guest.wait_ready(timeout=3.0)

            # Confirm normal host-initiated traffic works first.
            status, _ = _unix_request(local_sock, target_port, "GET", "/health")
            assert status == 200

            # (c) A compromised guest sending kind=1 (OPEN) toward the host must be killed immediately.
            guest_mux = guest._mux
            assert guest_mux is not None
            guest_mux.send(1, 777)

            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and not guest_mux.closed.is_set():
                time.sleep(0.02)
            assert guest_mux.closed.is_set(), "ReachBridge must reject guest-initiated OPEN frames immediately"
            assert not bridge.wait_ready(timeout=0.1)

        assert not local_sock.exists()


@_POSIX_ONLY
def test_e2e_clean_shutdown_preserves_inode_safety_when_another_owner_replaces_socket() -> None:
    with _private_socket_dir() as sock_dir:
        local_sock = sock_dir / "reach.sock"
        host_chan, guest_chan = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)

        guest = reach_guest.ReachGuestAcceptor(target_port=7331, channel=guest_chan, connect_timeout=2.0)
        bridge = reach_bridge.ReachBridge(None, local_sock, vm_channel=host_chan, connect_timeout=2.0)
        guest.start()
        bridge.start()
        try:
            assert bridge.wait_ready(timeout=3.0)
            assert guest.wait_ready(timeout=3.0)
            original_ino = local_sock.lstat().st_ino

            # Replace path with a different owner's live socket.
            local_sock.unlink()
            other_listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            other_listener.bind(str(local_sock))
            other_listener.listen(1)
            try:
                other_ino = local_sock.lstat().st_ino
                assert other_ino != original_ino
                bridge.close()
                guest.close()
                # Bridge close MUST NOT unlink another owner's socket inode.
                assert local_sock.is_socket()
                assert local_sock.lstat().st_ino == other_ino
            finally:
                other_listener.close()
                local_sock.unlink(missing_ok=True)
        finally:
            bridge.close()
            guest.close()


@_POSIX_ONLY
def test_e2e_standalone_guest_script_under_python_isolated_mode_and_sigterm() -> None:
    """Verify the generated guest_acceptor_script runs standalone under ``python3 -I`` alongside network_stream.py."""
    token = "reach-standalone-token"
    with _local_reach_server(token) as (_server, target_port), _private_socket_dir() as sock_dir:
        guest_lib = sock_dir / "guest-lib"
        guest_lib.mkdir(mode=0o700)
        files = reach_bridge.guest_reach_units(
            policy="none", port=target_port, lib_dir="/usr/local/lib/sandbox-computer"
        )
        (guest_lib / "network_stream.py").write_text(
            files["/usr/local/lib/sandbox-computer/network_stream.py"], encoding="utf-8"
        )
        script_path = guest_lib / "reach_guest.py"
        script_path.write_text(files["/usr/local/lib/sandbox-computer/reach_guest.py"], encoding="utf-8")

        # Verify CLI rejects non-loopback host fail-closed before touching any device.
        rejected = subprocess.run(
            [sys.executable, "-I", str(script_path), "--host", "10.0.0.1", "--port", str(target_port)],
            capture_output=True,
            text=True,
            timeout=10,
            env={"PATH": os.environ.get("PATH", "")},
            check=False,
        )
        assert rejected.returncode == 2
        assert "127.0.0.1" in rejected.stderr

        # Emulate QEMU's virtio-serial server Unix socket and connect both ReachBridge and standalone guest process.
        vm_sock = sock_dir / "vm.sock"
        local_sock = sock_dir / "reach.sock"
        vm_listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        vm_listener.bind(str(vm_sock))
        vm_listener.listen(1)
        vm_listener.settimeout(5.0)
        accepted_holder: list[socket.socket | None] = [None]

        def _accept_guest_proc() -> None:
            try:
                conn, _ = vm_listener.accept()
            except OSError:
                return
            accepted_holder[0] = conn

        accept_thread = threading.Thread(target=_accept_guest_proc, daemon=True)
        accept_thread.start()

        proc = subprocess.Popen(
            [sys.executable, "-I", str(script_path), "--device", str(vm_sock)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env={"PATH": os.environ.get("PATH", "")},
        )
        try:
            accept_thread.join(timeout=5.0)
            guest_conn = accepted_holder[0]
            assert guest_conn is not None, f"Standalone guest script failed to connect: {proc.poll()}"

            with reach_bridge.ReachBridge(None, local_sock, vm_channel=guest_conn, connect_timeout=3.0) as bridge:
                assert bridge.wait_ready(timeout=3.0)
                status, body = _unix_request(local_sock, target_port, "GET", "/health")
                assert status == 200
                assert body == {"ok": True, "service": "reach-guest-fixture"}

                status, body = _unix_request(
                    local_sock,
                    target_port,
                    "POST",
                    "/call",
                    token=token,
                    body={"standalone": True},
                )
                assert status == 200
                assert body == {"ok": True, "echo": {"standalone": True}}

            # Graceful shutdown on SIGTERM exits cleanly with return code 0.
            proc.send_signal(signal.SIGTERM)
            stdout, stderr = proc.communicate(timeout=5.0)
            assert proc.returncode == 0, f"Expected clean SIGTERM exit 0, got {proc.returncode}: {stderr!r} {stdout!r}"
            assert not local_sock.exists()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2.0)
            vm_listener.close()
            if accepted_holder[0] is not None:
                accepted_holder[0].close()
