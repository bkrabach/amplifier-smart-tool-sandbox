"""Live unmocked tests for nested NoCloud Reach ISO building, path guards, and Reach health readiness."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager, suppress
import copy
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from typing import Any

import pytest

from sandbox_computer.capabilities.sources import ubuntu_command, ubuntu_reach
from sandbox_computer.engines import qemu_tools, reach_bridge, reach_guest
from sandbox_computer.runtime.models import BootSpec
from sandbox_computer.schemas import SandboxComputerError

_POSIX_ONLY = pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX AF_UNIX transport tests")
_VALID_SHA256 = "b" * 64


def _synthetic_ubuntu_recipe() -> tuple[dict[str, Any], list[bytes]]:
    lock = copy.deepcopy(ubuntu_command.locked_inputs()[0])
    recipe = lock["architectures"]["arm64"]
    packages: list[bytes] = []
    for index, item in enumerate(recipe["packages"]):
        raw = f"synthetic-ubuntu-pkg-{index}".encode()
        item["sha256"] = hashlib.sha256(raw).hexdigest()
        item["bytes"] = len(raw)
        packages.append(raw)
    return recipe, packages


def _write_reach_tar_gz(path: Path, payload: bytes = b"#!/bin/sh\necho reach-live\n") -> tuple[str, int]:
    with tarfile.open(path, "w:gz") as archive:
        info = tarfile.TarInfo(name="amplifier-reach/amplifier-reach")
        info.type = tarfile.REGTYPE
        info.size = len(payload)
        info.mode = 0o755
        archive.addfile(info, io.BytesIO(payload))
    raw = path.read_bytes()
    return hashlib.sha256(raw).hexdigest(), len(raw)


def _find_real_xorriso() -> Path | None:
    found = shutil.which("xorriso")
    if found:
        return Path(found).resolve()
    prefix = os.environ.get(qemu_tools.PREFIX_ENV)
    if prefix:
        candidate = Path(prefix) / "bin" / "xorriso"
        if candidate.is_file():
            return candidate.resolve()
    return None


@contextmanager
def _private_socket_dir() -> Generator[Path]:
    base = "/tmp" if Path("/tmp").is_dir() else None
    with tempfile.TemporaryDirectory(prefix="sc-rh-", dir=base) as raw:
        directory = Path(raw)
        directory.chmod(0o700)
        yield directory


def _reserve_ephemeral_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _reach_health_payload(
    *,
    version: str = "0.6.10",
    device_id: str = "0123456789abcdef0123456789abcdef",
    **extra: Any,
) -> dict[str, Any]:
    """Return a payload matching real Amplifier Reach ``GET /health`` (``system.info``)."""
    payload: dict[str, Any] = {
        "name": "Amplifier Reach",
        "access_mode": "full-computer",
        "version": version,
        "protocol": {
            "name": "amplifier-reach",
            "version": 1,
            "features": ["scoped-links", "boot-identity"],
        },
        "device_id": device_id,
        "boot_id": "fedcba9876543210",
        "helper_started": "2026-12-19T00:00:00Z",
        "platform": "Linux",
        "architecture": "aarch64",
        "hostname": "sandbox",
        "build": {"source_install": True},
    }
    payload.update(extra)
    return payload


def _start_health_server(
    port: int,
    *,
    fail_first: int = 0,
    response_status: int = 200,
    response_body: bytes | None = None,
    observed_hosts: list[str] | None = None,
) -> tuple[ThreadingHTTPServer, threading.Thread]:
    expected_host = f"127.0.0.1:{port}"
    lock = threading.Lock()
    state = {"calls": 0}

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            host_header = self.headers.get("Host", "")
            if observed_hosts is not None:
                with lock:
                    observed_hosts.append(host_header)
            if host_header != expected_host:
                body = json.dumps({"error": "host_rejected", "observed": host_header}).encode("utf-8")
                self._write(403, body)
                return
            if self.path != "/health":
                self._write(404, b'{"error":"not_found"}')
                return
            with lock:
                state["calls"] += 1
                call_num = state["calls"]
            if call_num <= fail_first:
                self._write(503, b'{"ok":false,"status":"starting"}')
                return
            body = (
                response_body
                if response_body is not None
                else json.dumps(_reach_health_payload(attempt=call_num)).encode("utf-8")
            )
            self._write(response_status, body)

        def _write(self, status: int, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

    class _ReuseHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = True

    server = _ReuseHTTPServer(("127.0.0.1", port), _Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    return server, thread


@contextmanager
def _slow_trickle_tcp_server(*, mode: str) -> Generator[int]:
    """Raw loopback TCP server that trickles bytes continuously faster than per-chunk timeouts."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    listener.settimeout(0.05)
    port = int(listener.getsockname()[1])
    stop = threading.Event()
    workers: list[threading.Thread] = []

    def _serve_client(conn: socket.socket) -> None:
        with conn:
            conn.settimeout(1.0)
            with suppress(OSError):
                # Drain initial HTTP request bytes so client advances to reading the response.
                conn.recv(4096)
                if mode == "body":
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: application/json\r\n"
                        b"Content-Length: 4096\r\n"
                        b"Connection: close\r\n\r\n"
                        b"{"
                    )
                    chunk = b" "
                else:
                    conn.sendall(b"HTTP/1.1 200 OK\r\n")
                    chunk = b"X-Pad: a\r\n"
                while not stop.is_set():
                    conn.sendall(chunk)
                    if stop.wait(0.04):
                        break

    def _accept_loop() -> None:
        while not stop.is_set():
            try:
                client, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            worker = threading.Thread(target=_serve_client, args=(client,), daemon=True)
            workers.append(worker)
            worker.start()

    accept_thread = threading.Thread(target=_accept_loop, daemon=True)
    accept_thread.start()
    try:
        yield port
    finally:
        stop.set()
        with suppress(OSError):
            listener.close()
        accept_thread.join(timeout=2.0)
        for worker in workers:
            worker.join(timeout=2.0)


# ---------------------------------------------------------------------------
# 1. Disk-backed staging & tighter caller-mistake guards
# ---------------------------------------------------------------------------


def test_disk_backed_stage_dir_and_caller_mistake_guards() -> None:
    assert ubuntu_reach.DEFAULT_STAGE_DIR == "/var/lib/amplifier-reach-stage"
    spec = ubuntu_reach.ReachArchiveSpec.for_architecture("arm64", _VALID_SHA256)
    script = ubuntu_reach.reach_archive_install_script(spec, seed_relpath=ubuntu_reach.seed_archive_key(spec))
    assert "stage_dir=/var/lib/amplifier-reach-stage" in script
    assert "mkdir -p /var/lib" in script
    assert 'mkdir -m 0700 "$stage_dir"' in script
    assert "/run/amplifier-reach-install" not in script

    # Reject install_dir equal to or beneath Sandbox's default helper directory or bin/sbin.
    for bad_install in (
        "/usr/local/lib/sandbox-computer",
        "/usr/local/lib/sandbox-computer/reach",
        "/usr/local/lib/sandbox-computer/nested/dir",
        "/usr/local/bin/reach",
        "/usr/local/sbin/reach",
    ):
        with pytest.raises(ValueError, match="install_dir"):
            ubuntu_reach.ReachArchiveSpec(
                archive_path="/var/lib/sandbox-computer/reach.tar.gz",
                sha256=_VALID_SHA256,
                install_dir=bad_install,
            )

    # Reject symlink_path targeting reserved system binaries.
    for bad_symlink in (
        "/usr/local/bin/python3",
        "/usr/local/bin/python3.13",
        "/usr/local/bin/python",
        "/usr/local/bin/sh",
        "/usr/local/bin/bash",
        "/usr/local/bin/systemctl",
        "/usr/local/bin/tar",
        "/opt/bin/python3",
    ):
        with pytest.raises(ValueError, match="symlink_path"):
            ubuntu_reach.ReachArchiveSpec(
                archive_path="/var/lib/sandbox-computer/reach.tar.gz",
                sha256=_VALID_SHA256,
                symlink_path=bad_symlink,
            )

    # Reject custom lib_dir overlapping install_dir and state_dir overlapping stage dir.
    custom_spec = ubuntu_reach.ReachArchiveSpec(
        archive_path="/var/lib/sandbox-computer/reach.tar.gz",
        sha256=_VALID_SHA256,
        install_dir="/opt/custom-reach",
    )
    with pytest.raises(ValueError, match="lib_dir"):
        ubuntu_reach.reach_write_files(lib_dir="/opt/custom-reach/helpers", reach_archive=custom_spec)
    with pytest.raises(ValueError, match="state_dir"):
        ubuntu_reach.reach_write_files(state_dir="/var/lib/amplifier-reach-stage")


# ---------------------------------------------------------------------------
# 2. Nested-directory NoCloud seed staging safety & digest sensitivity
# ---------------------------------------------------------------------------


def test_stage_seed_tree_supports_nested_paths_and_rejects_unsafe_inputs(tmp_path: Path) -> None:
    content = tmp_path / "good"
    content.mkdir(mode=0o700)
    files = {
        "meta-data": b"m\n",
        "network-config": b"n\n",
        "user-data": b"u\n",
        "reach/amplifier-reach-linux-aarch64.tar.gz": b"tar-bytes",
        "reach/nested/extra.txt": b"nested-bytes",
    }
    ubuntu_command.stage_seed_tree(content, files)
    for rel, expected in files.items():
        assert (content / rel).read_bytes() == expected

    # Reject unsafe relative paths.
    for bad_rel in (
        "",
        "/etc/passwd",
        "../escape",
        "reach/../escape",
        "./meta-data",
        "reach/./file",
        "reach//file",
        "reach/",
        "reach\\archive.tar.gz",
        "C:/archive.tar.gz",
        "reach/bad\x00name",
        "reach/bad\nname",
    ):
        bad_dir = tmp_path / f"bad-{abs(hash(bad_rel))}"
        bad_dir.mkdir(exist_ok=True)
        with pytest.raises(ValueError, match="Invalid seed relative path"):
            ubuntu_command.stage_seed_tree(bad_dir, {bad_rel: b"x"})

    # Reject parent/file collisions and case-insensitive duplicates.
    with pytest.raises(ValueError, match="collides with parent directory"):
        ubuntu_command.stage_seed_tree(
            tmp_path / "collision" if (tmp_path / "collision").mkdir() is None else tmp_path,
            {"reach": b"file", "reach/archive.tar.gz": b"nested"},
        )
    case_dir = tmp_path / "case-collision"
    case_dir.mkdir()
    with pytest.raises(ValueError, match="Duplicate or case-colliding"):
        ubuntu_command.stage_seed_tree(case_dir, {"Reach/a.bin": b"1", "reach/a.bin": b"2"})

    # Reject symlinks inside staging directory on POSIX.
    if sys.platform != "win32":
        outside = tmp_path / "outside"
        outside.mkdir()
        sym_stage = tmp_path / "sym-stage"
        sym_stage.mkdir()
        (sym_stage / "reach").symlink_to(outside)
        with pytest.raises(SandboxComputerError) as failed:
            ubuntu_command.stage_seed_tree(sym_stage, {"reach/archive.tar.gz": b"data"})
        assert failed.value.code == "unsafe-seed-path"
        assert list(outside.iterdir()) == []


def test_seed_recipe_digest_tracks_policy_archive_units_and_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    recipe, _ = _synthetic_ubuntu_recipe()
    spec_a = ubuntu_reach.ReachArchiveSpec.for_architecture("arm64", "a" * 64, expected_bytes=128)
    spec_b = ubuntu_reach.ReachArchiveSpec.for_architecture("arm64", "b" * 64, expected_bytes=128)
    tool_1 = {"path": "/usr/bin/xorriso", "sha256": "1" * 64, "version": "1.5.6"}
    tool_2 = {"path": "/usr/bin/xorriso", "sha256": "2" * 64, "version": "1.5.6"}

    base = ubuntu_reach.seed_recipe_digest(recipe, policy="none", reach_archive=spec_a, seed_tool=tool_1)
    assert base == ubuntu_reach.seed_recipe_digest(recipe, policy="none", reach_archive=spec_a, seed_tool=tool_1)

    assert (
        ubuntu_reach.seed_recipe_digest(recipe, policy="internet-only", reach_archive=spec_a, seed_tool=tool_1) != base
    )
    assert ubuntu_reach.seed_recipe_digest(recipe, policy="none", reach_archive=spec_b, seed_tool=tool_1) != base
    assert ubuntu_reach.seed_recipe_digest(recipe, policy="none", reach_archive=None, seed_tool=tool_1) != base
    assert (
        ubuntu_reach.seed_recipe_digest(recipe, policy="none", reach_archive=spec_a, port=7444, seed_tool=tool_1)
        != base
    )
    assert ubuntu_reach.seed_recipe_digest(recipe, policy="none", reach_archive=spec_a, seed_tool=tool_2) != base

    # Changing a generated guest unit script must change the seed digest.
    orig_guest_units = reach_bridge.guest_reach_units

    def _tweaked_units(**kwargs: Any) -> dict[str, str]:
        units = orig_guest_units(**kwargs)
        units["/usr/local/lib/sandbox-computer/reach_guest.py"] += "\n# updated-unit\n"
        return units

    monkeypatch.setattr(reach_bridge, "guest_reach_units", _tweaked_units)
    assert ubuntu_reach.seed_recipe_digest(recipe, policy="none", reach_archive=spec_a, seed_tool=tool_1) != base


# ---------------------------------------------------------------------------
# 3. Real xorriso CIDATA nested-directory ISO roundtrip
# ---------------------------------------------------------------------------


def test_real_xorriso_build_reach_seed_iso_preserves_nested_archive_and_is_repeatable(tmp_path: Path) -> None:
    real_xorriso = _find_real_xorriso()
    if real_xorriso is None:
        pytest.skip("Real xorriso not found on PATH or SANDBOX_COMPUTER_ENGINE_PREFIX")

    recipe, packages = _synthetic_ubuntu_recipe()
    archive_path = tmp_path / "amplifier-reach-linux-aarch64.tar.gz"
    archive_payload = b"#!/bin/sh\necho reach-in-cidata-iso\n" + (b"x" * 2048)
    sha, size = _write_reach_tar_gz(archive_path, archive_payload)
    spec = ubuntu_reach.ReachArchiveSpec.for_architecture("arm64", sha, expected_bytes=size)
    seed_key = ubuntu_reach.seed_archive_key(spec)
    assert seed_key == "reach/amplifier-reach-linux-aarch64.tar.gz"

    iso_1 = tmp_path / "reach-seed-1.iso"
    iso_2 = tmp_path / "reach-seed-2.iso"
    res_1 = ubuntu_reach.build_reach_seed_iso(
        recipe,
        packages,
        iso_1,
        policy="internet-only",
        reach_archive=spec,
        archive_source=archive_path,
    )
    res_2 = ubuntu_reach.build_reach_seed_iso(
        recipe,
        packages,
        iso_2,
        policy="internet-only",
        reach_archive=spec,
        archive_source=archive_path,
    )
    assert res_1["iso_sha256"] == res_2["iso_sha256"]
    assert res_1["seed_recipe_sha256"] == res_2["seed_recipe_sha256"]
    assert res_1["files"] == ["meta-data", "network-config", seed_key, "user-data"]
    assert iso_1.is_file()

    # Re-building onto the identical cached ISO succeeds cleanly.
    res_repeat = ubuntu_reach.build_reach_seed_iso(
        recipe,
        packages,
        iso_1,
        policy="internet-only",
        reach_archive=spec,
        archive_source=archive_path,
    )
    assert res_repeat["iso_sha256"] == res_1["iso_sha256"]

    # Verify CIDATA volume label via xorriso PVD inspection.
    pvd = subprocess.run(
        [str(real_xorriso), "-indev", str(iso_1), "-pvd_info"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "CIDATA" in pvd.stdout + pvd.stderr

    # Extract entire ISO and verify flat + nested files match byte-for-byte.
    extracted = tmp_path / "extracted"
    subprocess.run(
        [str(real_xorriso), "-osirrox", "on", "-indev", str(iso_1), "-extract", "/", str(extracted)],
        check=True,
        capture_output=True,
    )
    expected = ubuntu_reach.seed_files(
        recipe,
        packages,
        policy="internet-only",
        reach_archive=spec,
        archive_source=archive_path,
    )
    observed: dict[str, bytes] = {}
    for entry in sorted(extracted.rglob("*")):
        if entry.is_file():
            observed[entry.relative_to(extracted).as_posix()] = entry.read_bytes()
    assert observed == expected

    # Tampered cached ISO refuses without overwriting.
    iso_1.write_bytes(b"tampered-iso")
    with pytest.raises(SandboxComputerError) as changed:
        ubuntu_reach.build_reach_seed_iso(
            recipe,
            packages,
            iso_1,
            policy="internet-only",
            reach_archive=spec,
            archive_source=archive_path,
        )
    assert changed.value.code == "cached-seed-changed"
    assert iso_1.read_bytes() == b"tampered-iso"

    # Symlink output path fails closed without writing through symlink.
    if sys.platform != "win32":
        sym_out = tmp_path / "symlink-seed.iso"
        sym_out.symlink_to(tmp_path / "never-written.iso")
        with pytest.raises(SandboxComputerError) as sym_out_err:
            ubuntu_reach.build_reach_seed_iso(
                recipe,
                packages,
                sym_out,
                policy="none",
            )
        assert sym_out_err.value.code == "unsafe-seed-path"
        assert not (tmp_path / "never-written.iso").exists()

    # Default flat ubuntu_command ISO matches direct flat xorriso invocation byte-for-byte.
    flat_files = ubuntu_command.seed_files(recipe, packages)
    flat_iso = tmp_path / "flat-via-helper.iso"
    flat_sha = ubuntu_command.build_seed_iso(real_xorriso, flat_files, flat_iso)
    raw_dir = tmp_path / "flat-raw-content"
    raw_dir.mkdir(mode=0o700)
    for name, raw in flat_files.items():
        (raw_dir / name).write_bytes(raw)
    raw_iso = tmp_path / "flat-raw.iso"
    subprocess.run(
        [str(real_xorriso), *ubuntu_command.BUILD_OPTIONS, "-o", str(raw_iso), str(raw_dir)],
        check=True,
        capture_output=True,
    )
    assert flat_iso.read_bytes() == raw_iso.read_bytes()
    assert flat_sha == hashlib.sha256(raw_iso.read_bytes()).hexdigest()

    # boot_spec attaches answer_iso without mutating base.
    base_spec = BootSpec(
        guest_os="linux",
        architecture="arm64",
        release="24.04",
        build="20261017",
        fidelity="prepared",
        source_url="https://cloud-images.ubuntu.com/server/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-arm64.img",
        distribution="ubuntu",
        guest_agent=True,
        guest_python=True,
        accelerator="hvf",
    )
    wired = ubuntu_reach.boot_spec(base_spec, policy="internet-only", reach_archive=spec, answer_iso=iso_2)
    assert wired.answer_iso == iso_2
    assert wired.network_proxy is True
    assert base_spec.answer_iso is None


# ---------------------------------------------------------------------------
# 4. Live unmocked wait_for_reach_health() over ReachBridge -> Mux -> Acceptor
# ---------------------------------------------------------------------------


@_POSIX_ONLY
def test_wait_for_reach_health_polls_until_delayed_server_becomes_healthy() -> None:
    target_port = _reserve_ephemeral_port()
    observed_hosts: list[str] = []
    server_holder: list[tuple[ThreadingHTTPServer, threading.Thread]] = []
    start_delay = 0.25

    def _delayed_start() -> None:
        time.sleep(start_delay)
        server_holder.append(
            _start_health_server(
                target_port,
                fail_first=2,
                observed_hosts=observed_hosts,
            )
        )

    starter = threading.Thread(target=_delayed_start, daemon=True)
    starter.start()
    try:
        with _private_socket_dir() as sock_dir:
            local_sock = sock_dir / "reach.sock"
            host_chan, guest_chan = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            with (
                reach_guest.ReachGuestAcceptor(
                    target_port=target_port, channel=guest_chan, connect_timeout=2.0
                ) as guest,
                reach_bridge.ReachBridge(None, local_sock, vm_channel=host_chan, connect_timeout=2.0) as bridge,
            ):
                assert bridge.wait_ready(timeout=3.0)
                assert guest.wait_ready(timeout=3.0)

                payload = reach_bridge.ReachBridge.wait_for_reach_health(
                    local_sock,
                    target_port=target_port,
                    timeout=5.0,
                    poll_interval=0.05,
                )
                assert payload == _reach_health_payload(attempt=3)
                assert observed_hosts
                assert all(host == f"127.0.0.1:{target_port}" for host in observed_hosts)

                # Instance convenience method also succeeds once healthy.
                second = bridge.wait_health(target_port=target_port, timeout=2.0, poll_interval=0.05)
                assert second["name"] == "Amplifier Reach"
                assert second["protocol"]["name"] == "amplifier-reach"
                assert second["attempt"] == 4
    finally:
        starter.join(timeout=2.0)
        for server, thread in server_holder:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)


@_POSIX_ONLY
def test_wait_for_reach_health_times_out_cleanly_with_last_error_detail() -> None:
    unused_port = _reserve_ephemeral_port()
    with _private_socket_dir() as sock_dir:
        local_sock = sock_dir / "reach.sock"
        host_chan, guest_chan = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with (
            reach_guest.ReachGuestAcceptor(target_port=unused_port, channel=guest_chan, connect_timeout=1.0) as guest,
            reach_bridge.ReachBridge(None, local_sock, vm_channel=host_chan, connect_timeout=1.0) as bridge,
        ):
            assert bridge.wait_ready(timeout=3.0)
            assert guest.wait_ready(timeout=3.0)
            started = time.monotonic()
            with pytest.raises(SandboxComputerError) as failed:
                reach_bridge.wait_for_reach_health(
                    local_sock,
                    target_port=unused_port,
                    timeout=0.3,
                    poll_interval=0.05,
                )
            elapsed = time.monotonic() - started
            assert failed.value.code == "reach-readiness-timeout"
            assert failed.value.details.get("target_port") == unused_port
            attempts = failed.value.details.get("attempts")
            assert isinstance(attempts, int)
            assert not isinstance(attempts, bool)
            assert attempts >= 2
            last_error = failed.value.details.get("last_error")
            assert isinstance(last_error, str)
            assert last_error
            assert elapsed < 2.0

        # Absent socket also times out cleanly with FileNotFoundError recorded.
        with pytest.raises(SandboxComputerError) as missing:
            reach_bridge.wait_for_reach_health(
                sock_dir / "never-created.sock",
                target_port=7331,
                timeout=0.15,
                poll_interval=0.05,
            )
        assert missing.value.code == "reach-readiness-timeout"
        assert "FileNotFoundError" in str(missing.value.details.get("last_error"))


@_POSIX_ONLY
def test_wait_for_reach_health_rejects_symlink_and_unhealthy_or_oversized_responses() -> None:
    with _private_socket_dir() as sock_dir:
        real_target = sock_dir / "real.sock"
        sym_sock = sock_dir / "link.sock"
        sym_sock.symlink_to(real_target)
        with pytest.raises(SandboxComputerError) as sym_err:
            reach_bridge.wait_for_reach_health(sym_sock, timeout=1.0, poll_interval=0.05)
        assert sym_err.value.code == "unsafe-control-path"

        bad_bodies: tuple[tuple[str, bytes], ...] = (
            ("non-json", b"<html>not-json</html>"),
            ("empty-object", b"{}"),
            ("status-starting", b'{"status":"starting"}'),
            ("ok-false", b'{"ok":false}'),
            ("ok-true-non-reach", b'{"ok":true}'),
            ("status-ok-non-reach", b'{"status":"ok"}'),
            ("partial-reach-name-only", b'{"name":"Amplifier Reach"}'),
            ("reach-status-starting", json.dumps(_reach_health_payload(status="starting")).encode("utf-8")),
            ("reach-ok-false", json.dumps(_reach_health_payload(ok=False)).encode("utf-8")),
            ("reach-error", json.dumps(_reach_health_payload(error={"code": "starting"})).encode("utf-8")),
            (
                "reach-bool-proto-ver",
                json.dumps(
                    {**_reach_health_payload(), "protocol": {"name": "amplifier-reach", "version": True}}
                ).encode("utf-8"),
            ),
            ("oversized", b"{" + (b"a" * (reach_bridge.MAX_HEALTH_RESPONSE_BYTES + 128)) + b"}"),
        )
        for label, body in bad_bodies:
            port = _reserve_ephemeral_port()
            server, thread = _start_health_server(port, response_status=200, response_body=body)
            try:
                local_sock = sock_dir / f"{label}.sock"
                host_chan, guest_chan = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                with (
                    reach_guest.ReachGuestAcceptor(target_port=port, channel=guest_chan, connect_timeout=1.0) as guest,
                    reach_bridge.ReachBridge(None, local_sock, vm_channel=host_chan, connect_timeout=1.0) as bridge,
                ):
                    assert bridge.wait_ready(timeout=3.0)
                    assert guest.wait_ready(timeout=3.0)
                    with pytest.raises(SandboxComputerError) as bad:
                        reach_bridge.wait_for_reach_health(
                            local_sock,
                            target_port=port,
                            timeout=0.15,
                            poll_interval=0.04,
                        )
                    assert bad.value.code == "reach-readiness-timeout", label
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2.0)


@_POSIX_ONLY
@pytest.mark.parametrize("trickle_mode", ["body", "headers"])
def test_wait_for_reach_health_enforces_overall_deadline_on_slow_trickle(trickle_mode: str) -> None:
    with _slow_trickle_tcp_server(mode=trickle_mode) as port, _private_socket_dir() as sock_dir:
        local_sock = sock_dir / f"trickle-{trickle_mode}.sock"
        host_chan, guest_chan = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with (
            reach_guest.ReachGuestAcceptor(target_port=port, channel=guest_chan, connect_timeout=1.0) as guest,
            reach_bridge.ReachBridge(None, local_sock, vm_channel=host_chan, connect_timeout=1.0) as bridge,
        ):
            assert bridge.wait_ready(timeout=3.0)
            assert guest.wait_ready(timeout=3.0)
            started = time.monotonic()
            with pytest.raises(SandboxComputerError) as timed_out:
                reach_bridge.wait_for_reach_health(
                    local_sock,
                    target_port=port,
                    timeout=0.35,
                    poll_interval=0.05,
                )
            elapsed = time.monotonic() - started
            assert timed_out.value.code == "reach-readiness-timeout"
            assert elapsed < 1.2, f"slow-trickle {trickle_mode} exceeded overall deadline ({elapsed:.3f}s)"
            last_error = timed_out.value.details.get("last_error")
            assert isinstance(last_error, str)
            assert "TimeoutError" in last_error


def test_wait_for_reach_health_validates_arguments_fail_closed(tmp_path: Path) -> None:
    sock = tmp_path / "reach.sock"
    with pytest.raises(ValueError, match="socket_path"):
        reach_bridge.wait_for_reach_health("")
    with pytest.raises(ValueError, match=r"1\.\.65535"):
        reach_bridge.wait_for_reach_health(sock, target_port=0)
    with pytest.raises(ValueError, match="timeout"):
        reach_bridge.wait_for_reach_health(sock, timeout=0)
    with pytest.raises(ValueError, match="timeout"):
        reach_bridge.wait_for_reach_health(sock, timeout=float("nan"))
    with pytest.raises(ValueError, match="poll_interval"):
        reach_bridge.wait_for_reach_health(sock, poll_interval=-0.5)
    with pytest.raises(ValueError, match="poll_interval"):
        reach_bridge.wait_for_reach_health(sock, poll_interval=True)
