"""Unit and unmocked bridge tests for opt-in DTU-in-Guest Ubuntu 24.04 provisioning."""

from __future__ import annotations

import ast
import base64
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import copy
import hashlib
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from sandbox_computer.capabilities.sources import ubuntu_command, ubuntu_dtu, ubuntu_reach
from sandbox_computer.engines import network, qemu, qemu_tools, reach_bridge, reach_guest, saved_state
from sandbox_computer.runtime.models import BootSpec, ManagedInstance
from sandbox_computer.schemas import SandboxComputerError

_POSIX_ONLY = pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX AF_UNIX transport tests")
_POSIX_SH = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("sh") is None,
    reason="POSIX sh execution verification",
)


def _synthetic_ubuntu_recipe() -> tuple[dict[str, Any], list[bytes]]:
    lock = copy.deepcopy(ubuntu_command.locked_inputs()[0])
    recipe = lock["architectures"]["arm64"]
    packages: list[bytes] = []
    for index, item in enumerate(recipe["packages"]):
        raw = f"synthetic-ubuntu-package-{index}".encode()
        item["sha256"] = hashlib.sha256(raw).hexdigest()
        item["bytes"] = len(raw)
        packages.append(raw)
    return recipe, packages


def _synthetic_boot_spec() -> BootSpec:
    return BootSpec(
        guest_os="linux",
        architecture="arm64",
        release="24.04",
        build="20261017",
        fidelity="prepared",
        source_url="https://cloud-images.ubuntu.com/server/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-arm64.img",
        distribution="ubuntu",
        guest_agent=True,
        guest_python=True,
        network_proxy=False,
        accelerator="hvf",
        deviations=["Pinned Ubuntu cloud-server image."],
    )


def _decode_write_files(config: dict[str, Any]) -> dict[str, tuple[dict[str, Any], str]]:
    result: dict[str, tuple[dict[str, Any], str]] = {}
    for entry in config["write_files"]:
        raw = base64.b64decode(entry["content"], validate=True)
        result[entry["path"]] = (entry, raw.decode("utf-8", errors="replace"))
    return result


class _UnixHTTPConnection(HTTPConnection):
    """HTTP/1.1 client over a host-private AF_UNIX socket."""

    def __init__(self, socket_path: Path, target_port: int, *, timeout: float = 5.0) -> None:
        super().__init__("127.0.0.1", target_port, timeout=timeout)
        self._socket_path = str(socket_path)

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


@contextmanager
def _private_socket_dir() -> Generator[Path]:
    """Create a short mode-0700 directory safe for macOS's 104-byte AF_UNIX path limit."""
    base = "/tmp" if Path("/tmp").is_dir() else None
    with tempfile.TemporaryDirectory(prefix="sc-dtu-", dir=base) as raw:
        directory = Path(raw)
        directory.chmod(0o700)
        yield directory


@contextmanager
def _local_dtu_preview_server() -> Generator[tuple[ThreadingHTTPServer, int]]:
    """Run a real loopback HTTP server simulating a DTU web app preview inside the guest."""

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:
            return

        def _send(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/":
                self._send(200, "text/html; charset=utf-8", b"<html><body><h1>DTU Preview Ready</h1></body></html>")
                return
            if self.path.startswith("/api/status"):
                payload = json.dumps({"ok": True, "service": "dtu-preview", "path": self.path}).encode("utf-8")
                self._send(200, "application/json", payload)
                return
            self._send(404, "application/json", b'{"error":"not_found"}')

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield server, port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def _unix_get(local_sock: Path, target_port: int, path: str) -> tuple[int, bytes]:
    conn = _UnixHTTPConnection(local_sock, target_port, timeout=5.0)
    try:
        conn.request("GET", path, headers={"Connection": "close"})
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def test_ubuntu_dtu_module_is_stdlib_only() -> None:
    dtu_file = ubuntu_dtu.__file__
    assert dtu_file is not None
    source = Path(dtu_file).read_text(encoding="utf-8")
    tree = ast.parse(source)
    stdlib = sys.stdlib_module_names
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imported_roots.add(node.module.split(".")[0])
    assert imported_roots - stdlib <= {"sandbox_computer"}


def test_default_ubuntu_command_and_v020_schema_remain_unchanged() -> None:
    recipe, packages = _synthetic_ubuntu_recipe()
    files = ubuntu_command.seed_files(recipe, packages)
    assert set(files) == {"meta-data", "network-config", "user-data"}
    user_data = files["user-data"].decode("utf-8")
    assert "docker" not in user_data
    assert "sandbox-preview-bridge" not in user_data
    assert "org.amplifier.preview" not in user_data
    assert "HTTP_PROXY" not in user_data
    assert "reach_channel" not in ManagedInstance.model_fields
    assert "preview_channel" not in ManagedInstance.model_fields


def test_docker_daemon_config_valid_json_loopback_only_and_no_tcp_socket() -> None:
    raw = ubuntu_dtu.docker_daemon_config()
    parsed = json.loads(raw)
    assert parsed == {
        "ip": "127.0.0.1",
        "default-network-opts": {
            "bridge": {
                "com.docker.network.bridge.host_binding_ipv4": "127.0.0.1",
            }
        },
        "log-driver": "json-file",
        "log-opts": {
            "max-size": "10m",
            "max-file": "3",
        },
    }
    assert parsed["default-network-opts"]["bridge"]["com.docker.network.bridge.host_binding_ipv4"] == "127.0.0.1"
    assert "hosts" not in parsed
    assert "tcp://" not in raw
    assert "0.0.0.0" not in raw


def test_docker_proxy_dropin_strictly_internet_only_and_zero_proxy_for_none() -> None:
    assert ubuntu_dtu.docker_proxy_dropin(policy="none") is None
    dropin = ubuntu_dtu.docker_proxy_dropin(policy="internet-only")
    assert dropin == (
        "[Service]\n"
        "Environment=HTTP_PROXY=http://127.0.0.1:1080\n"
        "Environment=HTTPS_PROXY=http://127.0.0.1:1080\n"
        "Environment=NO_PROXY=127.0.0.1,localhost\n"
    )


@pytest.mark.parametrize("policy", ["none", "internet-only"])
def test_standalone_dtu_cloud_config_valid_yaml_policy_split_and_exact_permissions(policy: str) -> None:
    cloud_config = ubuntu_dtu.render_dtu_cloud_config(policy=policy, preview_port=8080)
    assert cloud_config.startswith("#cloud-config\n")
    parsed = yaml.safe_load(cloud_config)

    expected_files = ubuntu_dtu.dtu_guest_files(policy=policy, preview_port=8080)
    files_by_path = _decode_write_files(parsed)
    assert set(files_by_path) == set(expected_files)

    expected_paths = {
        "/etc/docker/daemon.json",
        "/usr/local/lib/sandbox-computer/network_stream.py",
        "/usr/local/lib/sandbox-computer/reach_guest.py",
        "/etc/systemd/system/sandbox-preview-bridge.service",
    }
    if policy == "internet-only":
        expected_paths.add("/etc/systemd/system/docker.service.d/sandbox-proxy.conf")
    assert set(files_by_path) == expected_paths

    for path, (entry, decoded) in files_by_path.items():
        assert entry["owner"] == "root:root"
        assert entry["encoding"] == "b64"
        assert entry["permissions"] == ("0755" if path.endswith(".py") else "0644")
        assert decoded == expected_files[path]

    _, daemon_raw = files_by_path["/etc/docker/daemon.json"]
    daemon = json.loads(daemon_raw)
    assert daemon["ip"] == "127.0.0.1"
    assert daemon["default-network-opts"]["bridge"]["com.docker.network.bridge.host_binding_ipv4"] == "127.0.0.1"
    assert daemon["log-opts"] == {"max-size": "10m", "max-file": "3"}
    assert "hosts" not in daemon
    assert "tcp://" not in daemon_raw

    if policy == "internet-only":
        _, dropin = files_by_path["/etc/systemd/system/docker.service.d/sandbox-proxy.conf"]
        assert "Environment=HTTP_PROXY=http://127.0.0.1:1080" in dropin
        assert "Environment=HTTPS_PROXY=http://127.0.0.1:1080" in dropin
        assert "Environment=NO_PROXY=127.0.0.1,localhost" in dropin
    else:
        assert "/etc/systemd/system/docker.service.d/sandbox-proxy.conf" not in files_by_path
        assert "HTTP_PROXY" not in cloud_config
        assert "HTTPS_PROXY" not in cloud_config

    _, preview_unit = files_by_path["/etc/systemd/system/sandbox-preview-bridge.service"]
    assert (
        "ExecStart=/usr/bin/python3 -I /usr/local/lib/sandbox-computer/reach_guest.py "
        "--host 127.0.0.1 --port 8080 --port-name org.amplifier.preview" in preview_unit
    )
    assert "NoNewPrivileges=yes" in preview_unit
    assert "PrivateTmp=yes" in preview_unit
    assert "ProtectSystem=strict" in preview_unit
    assert "ProtectHome=yes" in preview_unit

    assert len(parsed["runcmd"]) == 1
    assert parsed["runcmd"][0][:3] == ["sh", "-eu", "-c"]
    script = parsed["runcmd"][0][3]
    assert "systemctl daemon-reload" in script
    assert "systemctl enable sandbox-preview-bridge.service" in script
    assert all(term not in script for term in ("curl", "wget", "apt ", "pip ", "http://", "https://"))
    if policy == "none":
        assert "rm -f /etc/systemd/system/docker.service.d/sandbox-proxy.conf" in script
    else:
        assert "rm -f /etc/systemd/system/docker.service.d/sandbox-proxy.conf" not in script


def test_composable_with_ubuntu_reach_write_files_and_seed_files() -> None:
    reach_entries = ubuntu_reach.reach_write_files(policy="internet-only")
    dtu_entries = ubuntu_dtu.dtu_write_files(policy="internet-only", preview_port=8080, include_bridge_scripts=False)
    merged = ubuntu_dtu.compose_write_files(reach_entries, dtu_entries)
    assert [item["path"] for item in merged] == [
        "/usr/local/lib/sandbox-computer/network_stream.py",
        "/usr/local/lib/sandbox-computer/reach_guest.py",
        "/etc/systemd/system/amplifier-reach.service",
        "/etc/systemd/system/amplifier-reach-bridge.service",
        "/etc/docker/daemon.json",
        "/etc/systemd/system/docker.service.d/sandbox-proxy.conf",
        "/etc/systemd/system/sandbox-preview-bridge.service",
    ]
    # Re-merging identical entries deduplicates cleanly; conflicting entries fail closed.
    assert ubuntu_dtu.compose_write_files(merged, dtu_entries) == merged
    conflicting_dtu = ubuntu_dtu.dtu_write_files(policy="internet-only", preview_port=8080, include_bridge_scripts=True)
    with pytest.raises(ValueError, match="Conflicting cloud-init write_files entry"):
        ubuntu_dtu.compose_write_files(reach_entries, conflicting_dtu)

    recipe, packages = _synthetic_ubuntu_recipe()
    base_files = ubuntu_command.seed_files(recipe, packages)

    # Standalone DTU seed on top of ubuntu_command includes bridge scripts and orders before QGA.
    dtu_only_seed = ubuntu_dtu.seed_files(
        recipe, packages, policy="internet-only", preview_port=8080, start_services=True
    )
    assert set(dtu_only_seed) == {"meta-data", "network-config", "user-data"}
    assert dtu_only_seed["meta-data"] == base_files["meta-data"]
    assert dtu_only_seed["network-config"] == base_files["network-config"]
    dtu_only_parsed = yaml.safe_load(dtu_only_seed["user-data"].decode("utf-8"))
    assert len(dtu_only_parsed["write_files"]) == len(packages) + 5
    dtu_only_script = dtu_only_parsed["runcmd"][0][3]
    assert dtu_only_script.index("dpkg --install") < dtu_only_script.index(
        "systemctl enable sandbox-preview-bridge.service"
    )
    assert dtu_only_script.index("systemctl start sandbox-preview-bridge.service") < dtu_only_script.index(
        "systemctl start qemu-guest-agent.service"
    )

    # Composing DTU onto ubuntu_reach.seed_files reuses Reach's bridge scripts with zero duplicate paths.
    reach_seed = ubuntu_reach.seed_files(recipe, packages, policy="internet-only")
    composed = ubuntu_dtu.compose_seed_files(reach_seed, policy="internet-only", preview_port=8080, start_services=True)
    parsed = yaml.safe_load(composed["user-data"].decode("utf-8"))
    paths = [entry["path"] for entry in parsed["write_files"]]
    assert len(paths) == len(set(paths)) == len(packages) + 7
    script = parsed["runcmd"][0][3]
    assert script.index("systemctl enable amplifier-reach.service amplifier-reach-bridge.service") < script.index(
        "systemctl enable sandbox-preview-bridge.service"
    )
    assert script.index("systemctl start sandbox-preview-bridge.service") < script.index(
        "systemctl start qemu-guest-agent.service"
    )

    # Policy mismatch between existing Reach seed and DTU fails closed.
    reach_offline = ubuntu_reach.seed_files(recipe, packages, policy="none")
    with pytest.raises(ValueError, match="Network policy mismatch"):
        ubuntu_dtu.compose_seed_files(reach_offline, policy="internet-only", preview_port=8080)
    with pytest.raises(ValueError, match="Network policy mismatch"):
        ubuntu_dtu.compose_seed_files(reach_seed, policy="none", preview_port=8080)

    # Exact port-name collision fails closed; non-colliding shared prefix succeeds.
    reach_custom_port = ubuntu_reach.seed_files(
        recipe, packages, policy="internet-only", port=7444, port_name="org.amplifier.preview.v2"
    )
    with pytest.raises(ValueError, match="collides"):
        ubuntu_dtu.compose_seed_files(
            reach_custom_port, policy="internet-only", preview_port=8080, port_name="org.amplifier.preview.v2"
        )
    with pytest.raises(ValueError, match="collides"):
        ubuntu_dtu.compose_seed_files(
            reach_custom_port, policy="internet-only", preview_port=7444, port_name="org.amplifier.preview"
        )
    prefix_ok = ubuntu_dtu.compose_seed_files(
        reach_custom_port, policy="internet-only", preview_port=8080, port_name="org.amplifier.preview"
    )
    assert yaml.safe_load(prefix_ok["user-data"].decode("utf-8"))["write_files"]

    # Tampered .deb package still fails closed via ubuntu_command.seed_files.
    with pytest.raises(SandboxComputerError) as failed:
        ubuntu_dtu.seed_files(recipe, [b"tampered", packages[1]], policy="none")
    assert failed.value.code == "source-hash-mismatch"


def test_boot_spec_sets_network_proxy_only_for_internet_only_without_mutating_base() -> None:
    base = _synthetic_boot_spec()
    original_deviations = list(base.deviations)

    offline = ubuntu_dtu.boot_spec(base, policy="none", preview_port=8080)
    assert offline.network_proxy is False
    assert any(
        "offline dockerd" in item
        and "Compose bridges" in item
        and "preinstalled" in item
        and "preview_channel=True" in item
        and "org.amplifier.preview -> 127.0.0.1:8080" in item
        for item in offline.deviations
    )

    online = ubuntu_dtu.boot_spec(base, policy="internet-only", preview_port=3000)
    assert online.network_proxy is True
    assert any(
        "http://127.0.0.1:1080" in item
        and "container build/runtime egress" in item
        and "Compose bridges" in item
        and "preinstalled" in item
        and "preview_channel=True" in item
        and "org.amplifier.preview -> 127.0.0.1:3000" in item
        for item in online.deviations
    )
    assert base.network_proxy is False
    assert base.deviations == original_deviations


@pytest.mark.parametrize("bad_policy", ["", "unrestricted", "nat", "NONE", "internet", None, 1])
def test_rejects_invalid_policies_fail_closed(bad_policy: Any) -> None:
    with pytest.raises(ValueError, match="policy"):
        ubuntu_dtu.docker_proxy_dropin(policy=bad_policy)
    with pytest.raises(ValueError, match="policy"):
        ubuntu_dtu.render_dtu_cloud_config(policy=bad_policy)
    with pytest.raises(ValueError, match="policy"):
        ubuntu_dtu.boot_spec(_synthetic_boot_spec(), policy=bad_policy)


@pytest.mark.parametrize("bad_port", [0, -1, 65536, True, False, "8080", None])
def test_rejects_invalid_preview_ports_fail_closed(bad_port: Any) -> None:
    with pytest.raises(ValueError, match=r"1\.\.65535"):
        ubuntu_dtu.dtu_guest_files(policy="internet-only", preview_port=bad_port)
    with pytest.raises(ValueError, match=r"1\.\.65535"):
        ubuntu_dtu.render_dtu_cloud_config(policy="internet-only", preview_port=bad_port)
    with pytest.raises(ValueError, match=r"1\.\.65535"):
        ubuntu_dtu.boot_spec(_synthetic_boot_spec(), policy="internet-only", preview_port=bad_port)


@pytest.mark.parametrize("reserved_port", [1080, 7331])
def test_rejects_reserved_guest_preview_ports_fail_closed(reserved_port: int) -> None:
    with pytest.raises(ValueError, match="reserved"):
        ubuntu_dtu.preview_bridge_systemd_unit(preview_port=reserved_port)
    with pytest.raises(ValueError, match="reserved"):
        ubuntu_dtu.dtu_guest_files(policy="none", preview_port=reserved_port)
    with pytest.raises(ValueError, match="reserved"):
        ubuntu_dtu.render_dtu_cloud_config(policy="internet-only", preview_port=reserved_port)
    with pytest.raises(ValueError, match="reserved"):
        ubuntu_dtu.boot_spec(_synthetic_boot_spec(), policy="internet-only", preview_port=reserved_port)
    recipe, packages = _synthetic_ubuntu_recipe()
    base_seed = ubuntu_command.seed_files(recipe, packages)
    with pytest.raises(ValueError, match="reserved"):
        ubuntu_dtu.compose_seed_files(base_seed, policy="none", preview_port=reserved_port)


def test_rejects_preview_port_conflicting_with_custom_proxy_port() -> None:
    with pytest.raises(ValueError, match="conflicts with guest Docker proxy port"):
        ubuntu_dtu.dtu_guest_files(
            policy="internet-only",
            preview_port=2080,
            proxy_url="http://127.0.0.1:2080",
        )
    with pytest.raises(ValueError, match="conflicts with guest Docker proxy port"):
        ubuntu_dtu.boot_spec(
            _synthetic_boot_spec(),
            policy="internet-only",
            preview_port=2080,
            proxy_url="http://127.0.0.1:2080",
        )


@pytest.mark.parametrize(
    "bad_proxy",
    [
        "",
        None,
        "http://user:pass@127.0.0.1:1080",
        "http://10.0.0.1:1080",
        "http://0.0.0.0:1080",
        "http://localhost:1080",
        "https://127.0.0.1:1080",
        "socks5h://127.0.0.1:1080",
        "http://127.0.0.1:0",
        "http://127.0.0.1:70000",
        "http://127.0.0.1:1080/path",
        "http://127.0.0.1:1080\nEnvironment=EVIL=1",
        "http://127.0.0.1:1080;id",
    ],
)
def test_rejects_non_loopback_credentialed_or_injected_proxies_even_for_none(bad_proxy: Any) -> None:
    with pytest.raises(ValueError, match="proxy URL"):
        ubuntu_dtu.docker_proxy_dropin(policy="none", proxy_url=bad_proxy)
    with pytest.raises(ValueError, match="proxy URL"):
        ubuntu_dtu.render_dtu_cloud_config(policy="internet-only", proxy_url=bad_proxy)


@pytest.mark.parametrize(
    "bad_no_proxy",
    [
        "",
        None,
        "*",
        "10.0.0.0/8",
        "127.0.0.1,evil.example",
        "127.0.0.1,127.0.0.1",
        "127.0.0.1, localhost",
        "127.0.0.1\nEnvironment=EVIL=1",
        "127.0.0.1;id",
    ],
)
def test_rejects_unsafe_no_proxy_values_fail_closed(bad_no_proxy: Any) -> None:
    with pytest.raises(ValueError, match="NO_PROXY"):
        ubuntu_dtu.docker_proxy_dropin(policy="none", no_proxy=bad_no_proxy)
    with pytest.raises(ValueError, match="NO_PROXY"):
        ubuntu_dtu.render_dtu_cloud_config(policy="internet-only", no_proxy=bad_no_proxy)


def test_rejects_reserved_port_names_injection_and_unsafe_docker_settings_fail_closed() -> None:
    for reserved in ("org.sandbox-computer.network", "org.qemu.guest_agent.0", "org.amplifier.reach"):
        with pytest.raises(ValueError, match="reserved channel"):
            ubuntu_dtu.dtu_guest_files(policy="internet-only", port_name=reserved)

    for bad_port_name in ("", "../escape", "org.amplifier.preview;id", "org.amplifier.preview\nExecStart=/bin/sh"):
        with pytest.raises(ValueError, match="port name"):
            ubuntu_dtu.dtu_guest_files(policy="internet-only", port_name=bad_port_name)

    for bad_ip in ("", "0.0.0.0", "10.0.0.1", "localhost", "::", "127.0.0.2"):
        with pytest.raises(ValueError, match=r"127\.0\.0\.1"):
            ubuntu_dtu.docker_daemon_config(bind_ip=bad_ip)

    for bad_size in ("", "0m", "10x", "10m\n", "10M"):
        with pytest.raises(ValueError, match="max-size"):
            ubuntu_dtu.docker_daemon_config(log_max_size=bad_size)

    bad_files_cases: list[Any] = [0, -1, 21, True, False, "3"]
    for bad_files in bad_files_cases:
        with pytest.raises(ValueError, match="max-file"):
            ubuntu_dtu.docker_daemon_config(log_max_file=bad_files)

    for bad_path in (
        "relative/dir",
        "/",
        "/usr/local/lib/sandbox;id",
        "/usr/local/lib/sandbox\nExecStart=/bin/sh",
        "/usr/local/lib/../etc",
    ):
        with pytest.raises(ValueError, match="Invalid"):
            ubuntu_dtu.render_dtu_cloud_config(lib_dir=bad_path)
        with pytest.raises(ValueError, match="Invalid"):
            ubuntu_dtu.preview_bridge_systemd_unit(script_path=bad_path)
        with pytest.raises(ValueError, match="Invalid"):
            ubuntu_dtu.preview_bridge_systemd_unit(python_executable=bad_path)

    with pytest.raises(ValueError, match="user"):
        ubuntu_dtu.render_dtu_cloud_config(bridge_user="sandbox\nExecStart=/bin/sh")

    invalid_bool: Any = "yes"
    with pytest.raises(ValueError, match="include_bridge_scripts"):
        ubuntu_dtu.dtu_guest_files(include_bridge_scripts=invalid_bool)
    with pytest.raises(ValueError, match="start_services"):
        ubuntu_dtu.dtu_provision_script(start_services=invalid_bool)
    with pytest.raises(ValueError, match="require_docker"):
        ubuntu_dtu.dtu_provision_script(require_docker=invalid_bool)


def _make_stub_systemctl(tmp_path: Path, *, docker_installed: bool) -> tuple[Path, Path]:
    stub_bin = tmp_path / "stub_bin"
    stub_bin.mkdir(exist_ok=True)
    log_file = tmp_path / "systemctl.log"
    docker_rc = 0 if docker_installed else 1
    systemctl = stub_bin / "systemctl"
    systemctl.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$*" >> "{log_file}"\n'
        'if [ "$1" = "cat" ] && [ "$2" = "docker.service" ]; then\n'
        f"  exit {docker_rc}\n"
        "fi\n"
        "exit 0\n",
        encoding="utf-8",
    )
    systemctl.chmod(0o755)
    return stub_bin, log_file


@_POSIX_SH
def test_provision_script_passes_sh_syntax_and_executes_fail_fast(tmp_path: Path) -> None:
    for policy in ("none", "internet-only"):
        for start_services in (False, True):
            for require_docker in (False, True):
                script = ubuntu_dtu.dtu_provision_script(
                    policy=policy,
                    start_services=start_services,
                    require_docker=require_docker,
                )
                subprocess.run(["sh", "-n"], input=script, text=True, check=True)

    # Docker installed + internet-only + start_services: enables & restarts docker.service and starts preview bridge.
    case_a = tmp_path / "docker-present"
    case_a.mkdir()
    stub_bin, log_file = _make_stub_systemctl(case_a, docker_installed=True)
    env = dict(os.environ)
    env["PATH"] = f"{stub_bin}{os.pathsep}{env.get('PATH', '/usr/bin:/bin:/sbin')}"
    script = ubuntu_dtu.dtu_provision_script(policy="internet-only", start_services=True, require_docker=False)
    res = subprocess.run(["sh", "-eu", "-c", script], env=env, text=True, capture_output=True, check=False)
    assert res.returncode == 0, res.stderr
    assert log_file.read_text(encoding="utf-8").splitlines() == [
        "daemon-reload",
        "enable sandbox-preview-bridge.service",
        "start sandbox-preview-bridge.service",
        "cat docker.service",
        "enable docker.service",
        "restart docker.service",
    ]

    # Docker absent + require_docker=False: skips docker.service cleanly.
    case_b = tmp_path / "docker-absent-optional"
    case_b.mkdir()
    stub_bin_b, log_file_b = _make_stub_systemctl(case_b, docker_installed=False)
    env_b = dict(os.environ)
    env_b["PATH"] = f"{stub_bin_b}{os.pathsep}{env_b.get('PATH', '/usr/bin:/bin:/sbin')}"
    res_b = subprocess.run(["sh", "-eu", "-c", script], env=env_b, text=True, capture_output=True, check=False)
    assert res_b.returncode == 0, res_b.stderr
    assert log_file_b.read_text(encoding="utf-8").splitlines() == [
        "daemon-reload",
        "enable sandbox-preview-bridge.service",
        "start sandbox-preview-bridge.service",
        "cat docker.service",
    ]

    # Docker absent + require_docker=True: halts fail-fast before QGA startup.
    case_c = tmp_path / "docker-absent-required"
    case_c.mkdir()
    stub_bin_c, log_file_c = _make_stub_systemctl(case_c, docker_installed=False)
    env_c = dict(os.environ)
    env_c["PATH"] = f"{stub_bin_c}{os.pathsep}{env_c.get('PATH', '/usr/bin:/bin:/sbin')}"
    req_script = (
        ubuntu_dtu.dtu_provision_script(policy="internet-only", start_services=True, require_docker=True)
        + "systemctl start qemu-guest-agent.service\n"
    )
    res_c = subprocess.run(["sh", "-eu", "-c", req_script], env=env_c, text=True, capture_output=True, check=False)
    assert res_c.returncode != 0
    logged_c = log_file_c.read_text(encoding="utf-8").splitlines()
    assert "start qemu-guest-agent.service" not in logged_c
    assert "enable docker.service" not in logged_c

    # Offline policy removes stale proxy drop-in cleanly.
    case_d = tmp_path / "offline-dropin-cleanup"
    case_d.mkdir()
    stale = case_d / "etc/systemd/system/docker.service.d/sandbox-proxy.conf"
    stale.parent.mkdir(parents=True)
    stale.write_text("[Service]\nEnvironment=HTTP_PROXY=http://127.0.0.1:1080\n", encoding="utf-8")
    stub_bin_d, _ = _make_stub_systemctl(case_d, docker_installed=False)
    env_d = dict(os.environ)
    env_d["PATH"] = f"{stub_bin_d}{os.pathsep}{env_d.get('PATH', '/usr/bin:/bin:/sbin')}"
    offline_script = ubuntu_dtu.dtu_provision_script(policy="none").replace(
        ubuntu_dtu.DOCKER_PROXY_DROPIN_PATH, str(stale)
    )
    res_d = subprocess.run(["sh", "-eu", "-c", offline_script], env=env_d, text=True, capture_output=True, check=False)
    assert res_d.returncode == 0, res_d.stderr
    assert not stale.exists()


@_POSIX_ONLY
def test_e2e_dtu_preview_bridge_forwards_http_and_rejects_rogue_guest_open() -> None:
    """Real unmocked bridge test: ReachBridge -> Multiplexer -> ReachGuestAcceptor -> guest preview HTTP server."""
    with _local_dtu_preview_server() as (_server, preview_port), _private_socket_dir() as sock_dir:
        local_sock = sock_dir / "preview.sock"
        host_chan, guest_chan = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)

        with (
            reach_guest.ReachGuestAcceptor(
                target_port=preview_port,
                port_name=ubuntu_dtu.PREVIEW_PORT_NAME,
                channel=guest_chan,
                connect_timeout=3.0,
            ) as guest,
            reach_bridge.ReachBridge(None, local_sock, vm_channel=host_chan, connect_timeout=3.0) as bridge,
        ):
            assert local_sock.is_socket()
            assert (local_sock.stat().st_mode & 0o777) == 0o600
            assert bridge.wait_ready(timeout=3.0)
            assert guest.wait_ready(timeout=3.0)

            # Single HTML preview and JSON status requests succeed with 200 OK.
            status, html = _unix_get(local_sock, preview_port, "/")
            assert status == 200
            assert b"DTU Preview Ready" in html

            status, raw_json = _unix_get(local_sock, preview_port, "/api/status")
            assert status == 200
            assert json.loads(raw_json.decode("utf-8")) == {
                "ok": True,
                "service": "dtu-preview",
                "path": "/api/status",
            }

            # Concurrent preview asset/API requests multiplex cleanly without corruption.
            def _fetch(idx: int) -> tuple[int, dict[str, Any]]:
                code, payload = _unix_get(local_sock, preview_port, f"/api/status?n={idx}")
                return code, json.loads(payload.decode("utf-8"))

            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(_fetch, range(8)))
            for idx, (code, body) in enumerate(results):
                assert code == 200
                assert body == {"ok": True, "service": "dtu-preview", "path": f"/api/status?n={idx}"}

            # Rogue guest sending kind=1 (OPEN) frame toward host is rejected immediately.
            guest_mux = guest._mux
            assert guest_mux is not None
            guest_mux.send(1, 999)

            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and not guest_mux.closed.is_set():
                time.sleep(0.02)
            assert guest_mux.closed.is_set(), "Preview bridge must reject guest-initiated OPEN frames immediately"
            assert not bridge.wait_ready(timeout=0.1)

        assert not local_sock.exists()


@_POSIX_ONLY
def test_e2e_dtu_generated_preview_script_under_python_isolated_mode() -> None:
    """Verify files generated by dtu_guest_files() run standalone under python3 -I and forward HTTP 200 OK."""
    with _local_dtu_preview_server() as (_server, preview_port), _private_socket_dir() as sock_dir:
        guest_lib = sock_dir / "guest-lib"
        guest_lib.mkdir(mode=0o700)
        files = ubuntu_dtu.dtu_guest_files(policy="internet-only", preview_port=preview_port)
        (guest_lib / "network_stream.py").write_text(
            files["/usr/local/lib/sandbox-computer/network_stream.py"], encoding="utf-8"
        )
        script_path = guest_lib / "reach_guest.py"
        script_path.write_text(files["/usr/local/lib/sandbox-computer/reach_guest.py"], encoding="utf-8")

        # Parse the exact ExecStart flags generated in sandbox-preview-bridge.service.
        unit = files[ubuntu_dtu.PREVIEW_BRIDGE_UNIT_PATH]
        exec_line = next(line for line in unit.splitlines() if line.startswith("ExecStart="))
        exec_argv = shlex.split(exec_line.removeprefix("ExecStart="))
        assert exec_argv[0:3] == ["/usr/bin/python3", "-I", "/usr/local/lib/sandbox-computer/reach_guest.py"]
        cli_flags = exec_argv[3:]
        assert cli_flags == ["--host", "127.0.0.1", "--port", str(preview_port), "--port-name", "org.amplifier.preview"]

        vm_sock = sock_dir / "vm-preview.sock"
        local_sock = sock_dir / "preview.sock"
        vm_listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        vm_listener.bind(str(vm_sock))
        vm_listener.listen(1)
        vm_listener.settimeout(5.0)
        accepted: list[socket.socket | None] = [None]

        def _accept_guest() -> None:
            try:
                conn, _ = vm_listener.accept()
            except OSError:
                return
            accepted[0] = conn

        accept_thread = threading.Thread(target=_accept_guest, daemon=True)
        accept_thread.start()

        proc = subprocess.Popen(
            [sys.executable, "-I", str(script_path), *cli_flags, "--device", str(vm_sock)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env={"PATH": os.environ.get("PATH", "")},
        )
        try:
            accept_thread.join(timeout=5.0)
            guest_conn = accepted[0]
            assert guest_conn is not None, f"Generated preview bridge script failed to connect: {proc.poll()}"

            with reach_bridge.ReachBridge(None, local_sock, vm_channel=guest_conn, connect_timeout=3.0) as bridge:
                assert bridge.wait_ready(timeout=3.0)
                status, html = _unix_get(local_sock, preview_port, "/")
                assert status == 200
                assert b"DTU Preview Ready" in html

            proc.send_signal(signal.SIGTERM)
            stdout, stderr = proc.communicate(timeout=5.0)
            assert proc.returncode == 0, f"Expected clean SIGTERM exit 0, got {proc.returncode}: {stderr!r} {stdout!r}"
            assert not local_sock.exists()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2.0)
            vm_listener.close()
            if accepted[0] is not None:
                accepted[0].close()


def _fake_qemu_toolset(tmp_path: Path, version: str = "11.1.4", architecture: str = "x86_64") -> qemu_tools.ToolSet:
    prefix = tmp_path / "tools"
    (prefix / "bin").mkdir(parents=True, exist_ok=True)
    (prefix / "share/qemu").mkdir(parents=True, exist_ok=True)
    sys_name = "qemu-system-aarch64" if architecture == "arm64" else "qemu-system-x86_64"
    system_bin = prefix / "bin" / sys_name
    image_bin = prefix / "bin" / "qemu-img"
    system_bin.write_text(f"#!/bin/sh\necho 'QEMU emulator version {version}'\n", encoding="utf-8")
    image_bin.write_text(f"#!/bin/sh\necho 'qemu-img version {version}'\n", encoding="utf-8")
    system_bin.chmod(0o755)
    image_bin.chmod(0o755)
    return qemu_tools.ToolSet(
        architecture=architecture, system=system_bin, image=image_bin, version=version, prefix=prefix
    )


@_POSIX_ONLY
@pytest.mark.parametrize("policy", ["none", "internet-only"])
def test_qemu_start_emits_preview_channel_only_when_enabled_and_zero_default_argv_diff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, policy: str
) -> None:
    tools = _fake_qemu_toolset(tmp_path, architecture="x86_64")
    monkeypatch.setattr(qemu_tools, "resolve", lambda *_a, **_k: tools)
    monkeypatch.setattr(network, "supported", lambda: True)

    def fake_network_start(_id: str, _dir: Path, ep: Path, *, qemu_version: str | None = None) -> list[str]:
        return [
            "-chardev",
            f"socket,path={ep},id=restricted,{network._reconnect_option(qemu_version)}",
            "-device",
            "virtserialport,chardev=restricted,name=org.sandbox-computer.network",
        ]

    monkeypatch.setattr(network, "start", fake_network_start)

    directory = tmp_path / "guest"
    directory.mkdir()
    engine = qemu.QemuEngine(tmp_path / "state")
    launched: list[list[str]] = []
    recorded_extras: list[dict[str, object] | None] = []

    def fake_popen(argv: list[str], **_kwargs: Any) -> SimpleNamespace:
        launched.append(argv)
        engine.socket(directory.name, "qmp").touch()
        return SimpleNamespace(pid=1073741824, poll=lambda: None)

    class FakeQMP:
        def __init__(self, *_a: Any, **_k: Any) -> None:
            pass

        def __enter__(self) -> FakeQMP:
            return self

        def __exit__(self, *_a: Any) -> None:
            pass

        def call(self, *_a: Any, **_k: Any) -> dict[str, object]:
            return {}

    def fake_record(_dir: Path, _name: str, _identity: str, _pid: int, extra: dict[str, object] | None = None) -> None:
        recorded_extras.append(extra)

    monkeypatch.setattr(qemu.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(qemu, "QMP", FakeQMP)
    monkeypatch.setattr(qemu.process, "record", fake_record)

    spec = BootSpec(
        guest_os="linux",
        architecture="x86_64",
        release="test",
        fidelity="prepared",
        source_url="fixture",
        accelerator="tcg",
        guest_agent=(policy == "internet-only"),
        network_proxy=(policy == "internet-only"),
    )

    try:
        # Default invocation (preview_channel omitted vs preview_channel=False): 0 argv diff and no preview device.
        engine.start(directory.name, directory, spec, policy=policy)
        engine.socket(directory.name, "qmp").unlink(missing_ok=True)
        engine.start(directory.name, directory, spec, policy=policy, preview_channel=False)
        engine.socket(directory.name, "qmp").unlink(missing_ok=True)
        default_argv, explicit_false_argv = launched[0], launched[1]
        assert default_argv == explicit_false_argv
        assert not any(ubuntu_dtu.PREVIEW_PORT_NAME in item for item in default_argv)
        assert not any("preview-vm" in item for item in default_argv)
        extra_default = recorded_extras[0]
        assert extra_default is not None
        assert "preview_channel" not in extra_default
        assert recorded_extras[1] == extra_default

        # Opt-in preview_channel=True attaches org.amplifier.preview on preview-vm with a single virtio-serial-pci.
        engine.start(directory.name, directory, spec, policy=policy, preview_channel=True)
        engine.socket(directory.name, "qmp").unlink(missing_ok=True)
        preview_argv = launched[2]
        preview_vm = engine.socket(directory.name, "preview-vm")
        assert preview_argv.count("virtio-serial-pci") == 1
        assert f"virtserialport,chardev=preview,name={ubuntu_dtu.PREVIEW_PORT_NAME}" in preview_argv
        assert f"socket,path={preview_vm},server=on,wait=off,id=preview" in preview_argv
        assert not any(reach_bridge.REACH_PORT_NAME in item for item in preview_argv)
        extra_preview = recorded_extras[2]
        assert extra_preview is not None
        assert extra_preview.get("preview_channel") is True

        # Composing reach_channel=True + preview_channel=True still emits exactly one virtio-serial-pci.
        engine.start(directory.name, directory, spec, policy=policy, reach_channel=True, preview_channel=True)
        both_argv = launched[3]
        assert both_argv.count("virtio-serial-pci") == 1
        assert f"virtserialport,chardev=reach,name={reach_bridge.REACH_PORT_NAME}" in both_argv
        assert f"virtserialport,chardev=preview,name={ubuntu_dtu.PREVIEW_PORT_NAME}" in both_argv
        extra_both = recorded_extras[3]
        assert extra_both is not None
        assert extra_both.get("reach_channel") is True
        assert extra_both.get("preview_channel") is True
    finally:
        if engine.sockets.exists():
            for child in engine.sockets.iterdir():
                child.unlink(missing_ok=True)
            engine.sockets.rmdir()


@_POSIX_ONLY
def test_qemu_open_preview_bridge_e2e_and_saved_state_binding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Verify macOS AF_UNIX 104-byte socket path budget covers preview-vm and preview.
    deep_tmp = tmp_path / "var" / "folders" / "ab" / ("0123456789abcdef" * 2) / "T"
    deep_tmp.mkdir(parents=True)
    with monkeypatch.context() as mac_env:
        mac_env.setattr(qemu.platform, "system", lambda: "Darwin")
        mac_env.setattr(qemu.tempfile, "gettempdir", lambda: str(deep_tmp))
        mac_engine = qemu.QemuEngine(tmp_path / "deep-state")
        long_id = "inst-dtu-" + "x" * 70
        try:
            for sock_path in (mac_engine.socket(long_id, "preview-vm"), mac_engine.preview_socket(long_id)):
                assert len(str(sock_path).encode()) < 104
        finally:
            if mac_engine.sockets.exists():
                for child in mac_engine.sockets.iterdir():
                    child.unlink(missing_ok=True)
                mac_engine.sockets.rmdir()

    # End-to-end host QemuEngine.open_preview_bridge -> preview-vm -> ReachGuestAcceptor -> guest preview server.
    engine = qemu.QemuEngine(tmp_path / "state")
    identity = "inst-dtu-preview-host"
    vm_sock = engine.socket(identity, "preview-vm")
    local_sock = engine.preview_socket(identity)
    vm_listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    vm_listener.bind(str(vm_sock))
    vm_listener.listen(1)
    vm_listener.settimeout(5.0)
    accepted: list[socket.socket | None] = [None]

    def _accept() -> None:
        try:
            conn, _ = vm_listener.accept()
        except OSError:
            return
        accepted[0] = conn

    accept_thread = threading.Thread(target=_accept, daemon=True)
    accept_thread.start()
    try:
        with (
            _local_dtu_preview_server() as (_server, preview_port),
            engine.open_preview_bridge(identity, connect_timeout=3.0) as bridge,
        ):
            accept_thread.join(timeout=5.0)
            vm_conn = accepted[0]
            assert vm_conn is not None
            with reach_guest.ReachGuestAcceptor(
                target_port=preview_port,
                port_name=ubuntu_dtu.PREVIEW_PORT_NAME,
                channel=vm_conn,
                connect_timeout=3.0,
            ) as guest:
                assert local_sock.is_socket()
                assert (local_sock.stat().st_mode & 0o777) == 0o600
                assert bridge.wait_ready(timeout=3.0)
                assert guest.wait_ready(timeout=3.0)
                status, html = _unix_get(local_sock, preview_port, "/")
                assert status == 200
                assert b"DTU Preview Ready" in html
        assert not local_sock.exists()
    finally:
        vm_listener.close()
        if accepted[0] is not None:
            accepted[0].close()
        if engine.sockets.exists():
            for child in engine.sockets.iterdir():
                child.unlink(missing_ok=True)
            engine.sockets.rmdir()

    # Saved-state validation binds preview_channel fail-closed (both mismatch directions rejected).
    binary = tmp_path / "qemu-fixture"
    binary.write_bytes(b"qemu-preview-fixture")
    spec = _synthetic_boot_spec()
    session_dir = tmp_path / "saved-preview"
    session_dir.mkdir(mode=0o700)
    (session_dir / "session.partial").write_bytes(b"saved-ram-preview")
    saved_state.seal(session_dir, str(binary), spec, preview_channel=True)
    (session_dir / "session.partial").rename(session_dir / "session.bin")
    assert saved_state.validate(session_dir, str(binary), spec, preview_channel=True)["preview_channel"] is True
    with pytest.raises(SandboxComputerError) as mismatched:
        saved_state.validate(session_dir, str(binary), spec, preview_channel=False)
    assert mismatched.value.code == "saved-state-incompatible"

    # Unchanged default session receipt omits preview_channel and rejects preview_channel=True on resume.
    session_default = tmp_path / "saved-default"
    session_default.mkdir(mode=0o700)
    (session_default / "session.partial").write_bytes(b"saved-ram-default")
    saved_state.seal(session_default, str(binary), spec)
    (session_default / "session.partial").rename(session_default / "session.bin")
    receipt = json.loads((session_default / "session.json").read_text(encoding="utf-8"))
    assert "preview_channel" not in receipt
    assert platform.system() in ("Linux", "Darwin")
    with pytest.raises(SandboxComputerError) as mismatched_default:
        saved_state.validate(session_default, str(binary), spec, preview_channel=True)
    assert mismatched_default.value.code == "saved-state-incompatible"
