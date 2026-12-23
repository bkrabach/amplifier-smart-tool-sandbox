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
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from sandbox_computer import lib
from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.capabilities.recovery import recovery
from sandbox_computer.capabilities.sources import ubuntu_command, ubuntu_dtu, ubuntu_reach
from sandbox_computer.engines import network, qemu, qemu_tools, reach_bridge, reach_guest, saved_state
from sandbox_computer.runtime.models import BootSpec, ManagedInstance
from sandbox_computer.runtime.store import Store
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
        "bip": "172.30.0.1/24",
        "default-address-pools": [
            {
                "base": "172.30.0.0/16",
                "size": 24,
            }
        ],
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

    # Explicit None omits bip and default-address-pools cleanly.
    minimal = json.loads(ubuntu_dtu.docker_daemon_config(bridge_cidr=None, address_pool_base=None))
    assert "bip" not in minimal
    assert "default-address-pools" not in minimal

    for bad_cidr in (
        "",
        "172.30.0.1",
        "172.30.0.0/24",
        "172.30.0.255/24",
        "8.8.8.1/24",
        "127.0.0.1/24",
        "172.30.0.1/8",
    ):
        with pytest.raises(ValueError, match="bridge_cidr"):
            ubuntu_dtu.docker_daemon_config(bridge_cidr=bad_cidr)

    for bad_pool in ("", "172.30.0.0", "172.30.0.1/16", "8.8.0.0/16", "127.0.0.0/16", "172.30.0.0/24"):
        with pytest.raises(ValueError, match="address_pool_base"):
            ubuntu_dtu.docker_daemon_config(address_pool_base=bad_pool)


def test_docker_proxy_dropin_and_client_proxy_config_strictly_internet_only() -> None:
    assert ubuntu_dtu.docker_proxy_dropin(policy="none") is None
    dropin = ubuntu_dtu.docker_proxy_dropin(policy="internet-only")
    assert dropin == (
        "[Service]\n"
        "Environment=HTTP_PROXY=http://127.0.0.1:1080\n"
        "Environment=HTTPS_PROXY=http://127.0.0.1:1080\n"
        "Environment=NO_PROXY=127.0.0.1,localhost\n"
    )

    assert ubuntu_dtu.docker_client_proxy_config(policy="none") is None
    client_cfg_raw = ubuntu_dtu.docker_client_proxy_config(policy="internet-only")
    assert client_cfg_raw is not None
    assert json.loads(client_cfg_raw) == {
        "proxies": {
            "default": {
                "httpProxy": "http://172.30.0.1:1080",
                "httpsProxy": "http://172.30.0.1:1080",
                "noProxy": "127.0.0.1,localhost,172.30.0.0/16",
            }
        }
    }

    bad_container_proxies: tuple[Any, ...] = (
        "",
        None,
        "http://0.0.0.0:1080",
        "http://8.8.8.8:1080",
        "http://user:pass@172.30.0.1:1080",
        "https://172.30.0.1:1080",
        "socks5h://172.30.0.1:1080",
        "http://172.30.0.1:0",
        "http://172.30.0.1:65536",
        "http://172.30.0.1:1080/path",
    )
    for bad_proxy in bad_container_proxies:
        with pytest.raises(ValueError, match="container proxy URL"):
            ubuntu_dtu.docker_client_proxy_config(policy="none", container_proxy_url=bad_proxy)

    for bad_no_proxy in ("", "*", "8.8.8.0/24", "172.30.0.1/16", "127.0.0.1,127.0.0.1", "127.0.0.1;id"):
        with pytest.raises(ValueError, match="NO_PROXY"):
            ubuntu_dtu.docker_client_proxy_config(policy="none", no_proxy=bad_no_proxy)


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
        expected_paths.update(
            {
                "/etc/systemd/system/docker.service.d/sandbox-proxy.conf",
                "/etc/profile.d/sandbox-proxy.sh",
            }
        )
    assert set(files_by_path) == expected_paths
    # Regression guard: cloud-init write_files must never overwrite /root/.docker/config.json
    # or touch /home/sandbox (runcmd merges only the "proxies" key safely for both).
    assert not any(path.startswith("/home/sandbox") for path in files_by_path)
    for cfg_path in ubuntu_dtu.DOCKER_CLIENT_CONFIG_PATHS:
        assert cfg_path not in files_by_path

    for path, (entry, decoded) in files_by_path.items():
        assert entry["owner"] == "root:root"
        assert entry["encoding"] == "b64"
        assert entry["permissions"] == ("0755" if path.endswith(".py") else "0644")
        assert decoded == expected_files[path]

    _, daemon_raw = files_by_path["/etc/docker/daemon.json"]
    daemon = json.loads(daemon_raw)
    assert daemon["ip"] == "127.0.0.1"
    assert daemon["bip"] == "172.30.0.1/24"
    assert daemon["default-address-pools"] == [{"base": "172.30.0.0/16", "size": 24}]
    assert daemon["default-network-opts"]["bridge"]["com.docker.network.bridge.host_binding_ipv4"] == "127.0.0.1"
    assert daemon["log-opts"] == {"max-size": "10m", "max-file": "3"}
    assert "hosts" not in daemon
    assert "tcp://" not in daemon_raw

    if policy == "internet-only":
        _, dropin = files_by_path["/etc/systemd/system/docker.service.d/sandbox-proxy.conf"]
        assert "Environment=HTTP_PROXY=http://127.0.0.1:1080" in dropin
        assert "Environment=HTTPS_PROXY=http://127.0.0.1:1080" in dropin
        assert "Environment=NO_PROXY=127.0.0.1,localhost" in dropin
        _, profile_sh = files_by_path["/etc/profile.d/sandbox-proxy.sh"]
        assert "export HTTP_PROXY=http://127.0.0.1:1080" in profile_sh
        assert "export HTTPS_PROXY=http://127.0.0.1:1080" in profile_sh
        assert "export NO_PROXY=127.0.0.1,localhost" in profile_sh
    else:
        assert "/etc/systemd/system/docker.service.d/sandbox-proxy.conf" not in files_by_path
        assert "/etc/profile.d/sandbox-proxy.sh" not in files_by_path
        assert "HTTP_PROXY" not in cloud_config
        assert "HTTPS_PROXY" not in cloud_config
        assert "httpProxy" not in cloud_config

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
    assert all(term not in script for term in ("curl", "wget", "apt ", "pip ", "https://"))
    assert "/usr/bin/python3 -I -c" in script
    assert "/root/.docker/config.json" in script
    assert "/home/sandbox/.docker/config.json" in script
    if policy == "none":
        assert "http://" not in script
        assert "rm -f /etc/systemd/system/docker.service.d/sandbox-proxy.conf /etc/profile.d/sandbox-proxy.sh" in script
        assert "_sandbox_clear_docker_cfg /root/.docker/config.json" in script
        assert "_sandbox_clear_docker_cfg /home/sandbox/.docker/config.json" in script
    else:
        assert "rm -f /etc/systemd/system/docker.service.d/sandbox-proxy.conf" not in script
        assert "http://172.30.0.1:1080" in script
        assert "_sandbox_merge_docker_cfg /root/.docker/config.json root" in script
        assert "_sandbox_merge_docker_cfg /home/sandbox/.docker/config.json sandbox" in script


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
        "/etc/profile.d/sandbox-proxy.sh",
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
    assert len(dtu_only_parsed["write_files"]) == len(packages) + 6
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
    assert len(paths) == len(set(paths)) == len(packages) + 8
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

    def _retarget_provision(raw_script: str, root_dir: Path) -> str:
        root_home = root_dir / "root"
        root_home.mkdir(parents=True, exist_ok=True)
        user_home = root_dir / "home" / "sandbox"
        user_home.mkdir(parents=True, exist_ok=True)
        return (
            raw_script.replace("/usr/bin/python3", shlex.quote(sys.executable))
            .replace("/root/.docker/config.json", shlex.quote(str(root_home / ".docker" / "config.json")))
            .replace("/home/sandbox/.docker/config.json", shlex.quote(str(user_home / ".docker" / "config.json")))
        )

    # Docker installed + internet-only + start_services: enables & restarts docker.service and starts preview bridge.
    case_a = tmp_path / "docker-present"
    case_a.mkdir()
    stub_bin, log_file = _make_stub_systemctl(case_a, docker_installed=True)
    env = dict(os.environ)
    env["PATH"] = f"{stub_bin}{os.pathsep}{env.get('PATH', '/usr/bin:/bin:/sbin')}"
    script = _retarget_provision(
        ubuntu_dtu.dtu_provision_script(policy="internet-only", start_services=True, require_docker=False),
        case_a,
    )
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
    assert json.loads((case_a / "root" / ".docker" / "config.json").read_text(encoding="utf-8")) == {
        "proxies": {
            "default": {
                "httpProxy": ubuntu_dtu.DEFAULT_CONTAINER_PROXY_URL,
                "httpsProxy": ubuntu_dtu.DEFAULT_CONTAINER_PROXY_URL,
                "noProxy": ubuntu_dtu.DEFAULT_CONTAINER_NO_PROXY,
            }
        }
    }

    # Docker absent + require_docker=False: skips docker.service cleanly.
    case_b = tmp_path / "docker-absent-optional"
    case_b.mkdir()
    stub_bin_b, log_file_b = _make_stub_systemctl(case_b, docker_installed=False)
    env_b = dict(os.environ)
    env_b["PATH"] = f"{stub_bin_b}{os.pathsep}{env_b.get('PATH', '/usr/bin:/bin:/sbin')}"
    script_b = _retarget_provision(
        ubuntu_dtu.dtu_provision_script(policy="internet-only", start_services=True, require_docker=False),
        case_b,
    )
    res_b = subprocess.run(["sh", "-eu", "-c", script_b], env=env_b, text=True, capture_output=True, check=False)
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
        _retarget_provision(
            ubuntu_dtu.dtu_provision_script(policy="internet-only", start_services=True, require_docker=True),
            case_c,
        )
        + "systemctl start qemu-guest-agent.service\n"
    )
    res_c = subprocess.run(["sh", "-eu", "-c", req_script], env=env_c, text=True, capture_output=True, check=False)
    assert res_c.returncode != 0
    logged_c = log_file_c.read_text(encoding="utf-8").splitlines()
    assert "start qemu-guest-agent.service" not in logged_c
    assert "enable docker.service" not in logged_c

    # Offline policy removes stale proxy drop-in, login profile, and proxy-only Docker client configs cleanly.
    case_d = tmp_path / "offline-dropin-cleanup"
    case_d.mkdir()
    stale = case_d / "etc/systemd/system/docker.service.d/sandbox-proxy.conf"
    stale.parent.mkdir(parents=True)
    stale.write_text("[Service]\nEnvironment=HTTP_PROXY=http://127.0.0.1:1080\n", encoding="utf-8")
    stale_profile = case_d / "etc/profile.d/sandbox-proxy.sh"
    stale_profile.parent.mkdir(parents=True)
    stale_profile.write_text("export HTTP_PROXY=http://127.0.0.1:1080\n", encoding="utf-8")
    stale_root_cfg = case_d / "root/.docker/config.json"
    stale_root_cfg.parent.mkdir(parents=True)
    stale_root_cfg.write_text('{"proxies":{"default":{"httpProxy":"http://172.30.0.1:1080"}}}\n', encoding="utf-8")
    stale_user_cfg = case_d / "home/sandbox/.docker/config.json"
    stale_user_cfg.parent.mkdir(parents=True)
    stale_user_cfg.write_text('{"proxies":{"default":{"httpProxy":"http://172.30.0.1:1080"}}}\n', encoding="utf-8")
    stub_bin_d, _ = _make_stub_systemctl(case_d, docker_installed=False)
    env_d = dict(os.environ)
    env_d["PATH"] = f"{stub_bin_d}{os.pathsep}{env_d.get('PATH', '/usr/bin:/bin:/sbin')}"
    offline_script = (
        _retarget_provision(ubuntu_dtu.dtu_provision_script(policy="none"), case_d)
        .replace(ubuntu_dtu.DOCKER_PROXY_DROPIN_PATH, shlex.quote(str(stale)))
        .replace(ubuntu_dtu.GUEST_PROXY_PROFILE_PATH, shlex.quote(str(stale_profile)))
    )
    res_d = subprocess.run(["sh", "-eu", "-c", offline_script], env=env_d, text=True, capture_output=True, check=False)
    assert res_d.returncode == 0, res_d.stderr
    assert not stale.exists()
    assert not stale_profile.exists()
    assert not stale_root_cfg.exists()
    assert not stale_user_cfg.exists()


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


def test_boot_spec_preview_channel_v020_wire_bytes_and_ubuntu_dtu_options(tmp_path: Path) -> None:
    fixture = json.loads((Path(__file__).parent / "fixtures/v020-engine-compatibility.json").read_text())
    legacy = BootSpec.model_validate_json(json.dumps(fixture["boot_spec"]))
    assert legacy.preview_channel is False
    assert "preview_channel" not in legacy.model_dump()
    assert "preview_channel" not in legacy.model_dump(mode="json", by_alias=True)
    assert legacy.model_dump_json(by_alias=True) == json.dumps(fixture["boot_spec"], separators=(",", ":"))

    enabled = legacy.model_copy(update={"preview_channel": True})
    assert enabled.preview_channel is True
    assert json.loads(enabled.model_dump_json(by_alias=True))["preview_channel"] is True
    assert BootSpec.model_validate_json(enabled.model_dump_json(by_alias=True)).preview_channel is True

    base = _synthetic_boot_spec()
    seed_iso = tmp_path / "seed.iso"
    dtu_spec = ubuntu_dtu.boot_spec(
        base,
        policy="internet-only",
        memory_mb=4096,
        answer_iso=seed_iso,
        preview_channel=True,
    )
    assert dtu_spec.preview_channel is True
    assert dtu_spec.memory_mb == 4096
    assert dtu_spec.answer_iso == seed_iso
    assert dtu_spec.network_proxy is True
    assert base.preview_channel is False

    disabled = ubuntu_dtu.boot_spec(base, policy="none", preview_channel=False)
    assert disabled.preview_channel is False

    bad_mem_cases: tuple[Any, ...] = (True, False, 0, 511, 65537, "4096")
    for bad_mem in bad_mem_cases:
        with pytest.raises(ValueError, match="memory_mb"):
            ubuntu_dtu.boot_spec(base, memory_mb=bad_mem)

    bad_flags: tuple[Any, ...] = (1, 0, "true", None)
    for bad_flag in bad_flags:
        with pytest.raises(ValueError, match="preview_channel"):
            ubuntu_dtu.boot_spec(base, preview_channel=bad_flag)


@_POSIX_ONLY
def test_qemu_start_defaults_preview_channel_from_boot_spec_and_lifecycle_recovery_plumbing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tools = _fake_qemu_toolset(tmp_path, architecture="x86_64")
    monkeypatch.setattr(qemu_tools, "resolve", lambda *_a, **_k: tools)

    engine = qemu.QemuEngine(tmp_path / "qemu-state")
    directory = tmp_path / "guest-preview-spec"
    directory.mkdir()
    launched: list[list[str]] = []
    recorded_extras: list[dict[str, object] | None] = []

    def fake_popen(argv: list[str], **_kwargs: Any) -> SimpleNamespace:
        launched.append(argv)
        engine.socket(directory.name, "qmp").touch()
        return SimpleNamespace(pid=1073741825, poll=lambda: None)

    class FakeQMP:
        def __init__(self, *_a: Any, **_k: Any) -> None:
            pass

        def __enter__(self) -> FakeQMP:
            return self

        def __exit__(self, *_a: Any) -> None:
            pass

        def call(self, *_a: Any, **_k: Any) -> dict[str, object]:
            return {}

    monkeypatch.setattr(qemu.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(qemu, "QMP", FakeQMP)
    monkeypatch.setattr(qemu.process, "record", lambda _d, _n, _id, _p, extra=None: recorded_extras.append(extra))

    spec_preview = BootSpec(
        guest_os="linux",
        architecture="x86_64",
        release="24.04",
        fidelity="prepared",
        source_url="fixture",
        accelerator="tcg",
        preview_channel=True,
    )
    try:
        # Omitted preview_channel defaults to spec.preview_channel=True.
        engine.start(directory.name, directory, spec_preview)
        engine.socket(directory.name, "qmp").unlink(missing_ok=True)
        assert f"virtserialport,chardev=preview,name={ubuntu_dtu.PREVIEW_PORT_NAME}" in launched[0]
        assert recorded_extras[0] is not None
        assert recorded_extras[0].get("preview_channel") is True

        # Explicit preview_channel=False overrides spec.preview_channel=True.
        engine.start(directory.name, directory, spec_preview, preview_channel=False)
        engine.socket(directory.name, "qmp").unlink(missing_ok=True)
        assert not any(ubuntu_dtu.PREVIEW_PORT_NAME in item for item in launched[1])
        assert recorded_extras[1] is not None
        assert "preview_channel" not in recorded_extras[1]
    finally:
        if engine.sockets.exists():
            for child in engine.sockets.iterdir():
                child.unlink(missing_ok=True)
            engine.sockets.rmdir()

    # Lifecycle start/resume + prepare_guest extra_listen + recovery receipt-consistent preview_channel.
    state = tmp_path / "lifecycle-state"
    kernel = tmp_path / "vmlinuz"
    kernel.write_bytes(b"kernel")
    fake_bin = tmp_path / "qemu-bin"
    fake_bin.write_bytes(b"qemu-binary")

    start_calls: list[dict[str, Any]] = []
    prepare_calls: list[tuple[str, tuple[str, ...]]] = []
    engine_state = {"value": "stopped"}

    class FakeLifecycleEngine:
        def __init__(self, _root: Path) -> None:
            pass

        def clone(self, _src: Path | None, dst: Path, _size: int, *, architecture: str | None = None) -> None:
            dst.write_bytes(b"qcow2")

        def status(self, _identity: str) -> str:
            return engine_state["value"]

        def binary(self, _spec: BootSpec, _directory: Path | None = None) -> str:
            return str(fake_bin)

        def start(self, identity: str, _dir: Path, _spec: BootSpec, resume: bool = False, **options: Any) -> int:
            start_calls.append({"identity": identity, "resume": resume, "options": dict(options)})
            engine_state["value"] = "running"
            return 5151

        def wait_agent(self, _identity: str, timeout: float = 60) -> None:
            return None

        def suspend(self, _identity: str, directory_path: Path, _spec: BootSpec) -> None:
            (directory_path / "session.bin").write_bytes(b"saved-ram")
            engine_state["value"] = "suspended"

    def fake_prepare_guest(_engine: Any, identity: str, *, extra_listen: tuple[str, ...] = ()) -> dict[str, str]:
        prepare_calls.append((identity, extra_listen))
        return {
            "network_proxy_url": network.PROXY_URL,
            "network_http_proxy_url": network.HTTP_PROXY_URL,
            "network_transport": "disclosed-guest-helper-over-virtio-serial",
            "guest_proxy_pid": "42",
            "guest_proxy_start": "100",
        }

    monkeypatch.setattr(lifecycle, "QemuEngine", FakeLifecycleEngine)
    monkeypatch.setattr(lifecycle, "_process_identity", lambda pid: f"fake-{pid}")
    monkeypatch.setattr(lifecycle, "_process_alive", lambda *_a: False)
    monkeypatch.setattr(lifecycle.network_policy, "supported", lambda: True)
    monkeypatch.setattr(lifecycle.network_policy, "prepare_guest", fake_prepare_guest)
    monkeypatch.setattr(lifecycle.network_policy, "quiesce_guest", lambda *_a, **_k: None)
    monkeypatch.setattr(lifecycle.network_policy, "stop", lambda *_a, **_k: None)

    dtu_base = BootSpec(
        guest_os="linux",
        architecture="arm64",
        release="24.04",
        fidelity="prepared",
        source_url="test",
        kernel=kernel,
        guest_agent=True,
        network_proxy=True,
        preview_channel=True,
    )
    lib.baseline_import("dtu-base", dtu_base, state)
    inst = lib.acquire("dtu-base", "op-dtu", "owner", network="internet-only", state_root=state, start=True)
    assert start_calls[-1]["resume"] is False
    assert start_calls[-1]["options"] == {"policy": "internet-only", "preview_channel": True}
    assert prepare_calls[-1] == (inst.id, ("172.30.0.1:1080",))

    lib.lifecycle(inst.id, "suspend", "owner", state_root=state)
    lib.lifecycle(inst.id, "resume", "owner", state_root=state)
    assert start_calls[-1]["resume"] is True
    assert start_calls[-1]["options"] == {"policy": "internet-only", "preview_channel": True}
    assert prepare_calls[-1] == (inst.id, ("172.30.0.1:1080",))

    # Recovery reconciles & finalizes saved-state receipts carrying preview_channel=True even on a plain baseline.
    plain_base = dtu_base.model_copy(update={"preview_channel": False, "network_proxy": False})
    baseline_plain = lib.baseline_import("plain-preview-rec", plain_base, state)
    engine_state["value"] = "unreachable"
    inst_rec = lib.acquire("plain-preview-rec", "op-rec-prev", "owner", state_root=state, start=False)
    store = Store(state)
    dir_rec = store.directory(inst_rec.id)
    (dir_rec / "session.partial").write_bytes(b"saved-ram-preview-rec")
    saved_state.seal(dir_rec, str(fake_bin), baseline_plain.spec, preview_channel=True)
    (dir_rec / "session.json").replace(dir_rec / "session.json.new")
    report = recovery.recover(
        inst_rec.id, "owner", generation=inst_rec.generation, resolution="finalize-suspend", state_root=state
    )
    assert report.instance.state == "suspended"

    report_reconcile = recovery.recover(
        inst_rec.id, "owner", generation=report.instance.generation, resolution="reconcile", state_root=state
    )
    assert report_reconcile.instance.state == "suspended"


def test_dtu_install_script_generation_validation_and_shell_syntax() -> None:
    script = ubuntu_dtu.dtu_install_script()
    assert script.startswith("#!/bin/sh\nset -eu\n")
    assert ubuntu_dtu._DTU_OWNER_MARKER in script
    assert "must not be a symlink" in script
    assert "refusing to modify pre-existing unowned install_dir" in script
    assert 'apt_proxy_conf="/etc/apt/apt.conf.d/99sandbox-dtu-proxy"' in script
    assert "trap cleanup EXIT" in script
    assert "docker.io docker-compose-v2 docker-buildx" in script
    assert "usermod -aG docker sandbox" in script
    assert 'UV_PYTHON_INSTALL_DIR="$install_dir/python"' in script
    assert 'UV_CACHE_DIR="$install_dir/.uv-cache"' in script
    assert "chmod -R -- a+rX" in script
    assert "apt-get clean" in script
    assert "systemctl restart docker.service" in script
    assert "sandbox-preview-bridge.service" in script
    assert "docker compose version" in script
    assert "docker buildx version" in script
    assert '"$symlink_path" check' in script
    assert "http://172.30.0.1:1080" in script
    assert "/etc/profile.d/sandbox-proxy.sh" in script
    assert "/usr/bin/python3 -I -c" in script
    assert "_sandbox_merge_docker_cfg /root/.docker/config.json root" in script
    assert "_sandbox_merge_docker_cfg /home/sandbox/.docker/config.json sandbox" in script

    # guest_proxy_profile_script fails closed on bad inputs even under policy="none".
    assert ubuntu_dtu.guest_proxy_profile_script(policy="none") is None
    profile_script = ubuntu_dtu.guest_proxy_profile_script(policy="internet-only")
    assert profile_script is not None
    assert "export HTTP_PROXY=http://127.0.0.1:1080" in profile_script
    assert "export HTTPS_PROXY=http://127.0.0.1:1080" in profile_script
    assert "export NO_PROXY=127.0.0.1,localhost" in profile_script
    with pytest.raises(ValueError, match="HTTP proxy URL"):
        ubuntu_dtu.guest_proxy_profile_script(policy="none", proxy_url="http://10.0.0.1:1080")
    with pytest.raises(ValueError, match="NO_PROXY"):
        ubuntu_dtu.guest_proxy_profile_script(policy="none", no_proxy="example.com")

    script_local = ubuntu_dtu.dtu_install_script(
        dtu_source="/workspace/dtu-src",
        container_proxy_url=None,
        python_version="3.13.3",
    )
    assert "/workspace/dtu-src" in script_local
    assert "http://172.30.0.1:1080" not in script_local

    sh_bin = shutil.which("sh")
    if sh_bin is not None:
        for candidate in (script, script_local):
            checked = subprocess.run([sh_bin, "-n"], input=candidate, text=True, capture_output=True, check=False)
            assert checked.returncode == 0, f"sh -n failed: {checked.stderr}"

    for bad_install in (
        "/tmp/dtu",
        "/opt",
        "/usr/local",
        "/usr/local/bin",
        "/usr/local/bin/dtu",
        "/usr/local/sbin",
        "/usr/local/lib/sandbox-computer",
        "/opt/amplifier-reach",
        "/opt/amplifier-reach/sub",
        "/opt/ms-playwright",
        "/var/lib/amplifier-reach",
        "/var/lib/sandbox-computer",
        "/opt/../etc",
    ):
        with pytest.raises(ValueError, match="install_dir"):
            ubuntu_dtu.dtu_install_script(install_dir=bad_install)

    for bad_symlink in (
        "/usr/bin/digital-twin-universe",
        "/opt/digital-twin-universe",
        "/usr/local/bin/docker",
        "/usr/local/bin/python3",
        "/usr/local/bin/sh",
        "/usr/local/bin/uv",
        "/usr/local/bin/sub/dtu",
    ):
        with pytest.raises(ValueError, match="symlink_path"):
            ubuntu_dtu.dtu_install_script(symlink_path=bad_symlink)

    for bad_source in (
        "",
        "http://github.com/org/repo.git",
        "git+https://user:pass@github.com/org/repo.git",
        "https://127.0.0.1/repo.whl",
        "https://localhost/repo.whl",
        "https://github.com/org/repo.git;id",
        "/tmp/dtu-src",
        "/etc/passwd",
        "/workspace/../etc/passwd",
    ):
        with pytest.raises(ValueError, match="dtu_source"):
            ubuntu_dtu.dtu_install_script(dtu_source=bad_source)

    for bad_py in ("", "3.12", "2.7", "3.13;id", "latest"):
        with pytest.raises(ValueError, match="python_version"):
            ubuntu_dtu.dtu_install_script(python_version=bad_py)

    with pytest.raises(ValueError, match="proxy URL"):
        ubuntu_dtu.dtu_install_script(proxy_url="http://10.0.0.1:1080")
    with pytest.raises(ValueError, match="container proxy URL"):
        ubuntu_dtu.dtu_install_script(container_proxy_url="http://8.8.8.8:1080")


@_POSIX_SH
def test_dtu_install_script_ownership_guard_execution(tmp_path: Path) -> None:
    sh_bin = shutil.which("sh")
    assert sh_bin is not None
    marker_name = ubuntu_dtu._DTU_OWNER_MARKER
    base_script = ubuntu_dtu.dtu_install_script()
    assert f"install_dir={ubuntu_dtu.DEFAULT_DTU_INSTALL_DIR}\n" in base_script

    def _retarget(target_install: Path, target_symlink: Path) -> str:
        return base_script.replace(
            f"install_dir={ubuntu_dtu.DEFAULT_DTU_INSTALL_DIR}\n",
            f"install_dir={shlex.quote(str(target_install))}\n",
            1,
        ).replace(
            f"symlink_path={ubuntu_dtu.DEFAULT_DTU_SYMLINK}\n",
            f"symlink_path={shlex.quote(str(target_symlink))}\n",
            1,
        )

    def _run_sh(script_text: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([sh_bin, "-eu"], input=script_text, text=True, capture_output=True, check=False)

    dummy_link = tmp_path / "bin" / "digital-twin-universe"

    # 1. Pre-existing unmarked directory refuses before modifying 0600 file or creating marker.
    unowned = tmp_path / "unowned"
    unowned.mkdir(mode=0o700)
    secret = unowned / "secret.key"
    secret.write_text("secret", encoding="utf-8")
    secret.chmod(0o600)
    res_unowned = _run_sh(_retarget(unowned, dummy_link))
    assert res_unowned.returncode != 0
    assert "refusing to modify pre-existing unowned install_dir" in res_unowned.stderr
    assert stat.S_IMODE(secret.stat().st_mode) == 0o600
    assert not (unowned / marker_name).exists()

    # 2. Pre-existing directory with symlink marker refuses and preserves 0600.
    sym_marker_dir = tmp_path / "sym-marker"
    sym_marker_dir.mkdir(mode=0o700)
    sym_secret = sym_marker_dir / "secret.key"
    sym_secret.write_text("secret", encoding="utf-8")
    sym_secret.chmod(0o600)
    decoy = tmp_path / "decoy"
    decoy.write_text("sandbox-computer-dtu\n", encoding="utf-8")
    (sym_marker_dir / marker_name).symlink_to(decoy)
    res_sym_marker = _run_sh(_retarget(sym_marker_dir, dummy_link))
    assert res_sym_marker.returncode != 0
    assert "refusing to modify pre-existing unowned install_dir" in res_sym_marker.stderr
    assert stat.S_IMODE(sym_secret.stat().st_mode) == 0o600

    # 3. Pre-existing directory with directory marker refuses and preserves 0600.
    dir_marker_dir = tmp_path / "dir-marker"
    dir_marker_dir.mkdir(mode=0o700)
    dir_secret = dir_marker_dir / "secret.key"
    dir_secret.write_text("secret", encoding="utf-8")
    dir_secret.chmod(0o600)
    (dir_marker_dir / marker_name).mkdir()
    res_dir_marker = _run_sh(_retarget(dir_marker_dir, dummy_link))
    assert res_dir_marker.returncode != 0
    assert "refusing to modify pre-existing unowned install_dir" in res_dir_marker.stderr
    assert stat.S_IMODE(dir_secret.stat().st_mode) == 0o600

    # 4. Symlink install_dir pointing to marked dir refuses and preserves 0600.
    marked_target = tmp_path / "marked-target"
    marked_target.mkdir(mode=0o700)
    (marked_target / marker_name).write_text("sandbox-computer-dtu\n", encoding="utf-8")
    marked_secret = marked_target / "secret.key"
    marked_secret.write_text("secret", encoding="utf-8")
    marked_secret.chmod(0o600)
    sym_install = tmp_path / "install-link"
    sym_install.symlink_to(marked_target)
    res_sym = _run_sh(_retarget(sym_install, dummy_link))
    assert res_sym.returncode != 0
    assert "must not be a symlink" in res_sym.stderr
    assert stat.S_IMODE(marked_secret.stat().st_mode) == 0o600

    # 5. Dangling symlink install_dir refuses.
    dangling = tmp_path / "dangling-install"
    dangling.symlink_to(tmp_path / "nonexistent")
    res_dangling = _run_sh(_retarget(dangling, dummy_link))
    assert res_dangling.returncode != 0
    assert "must not be a symlink" in res_dangling.stderr

    # 6. Pre-existing regular file at install_dir refuses and preserves 0600.
    reg_file = tmp_path / "regular-file"
    reg_file.write_text("not-a-dir", encoding="utf-8")
    reg_file.chmod(0o600)
    res_file = _run_sh(_retarget(reg_file, dummy_link))
    assert res_file.returncode != 0
    assert "refusing to modify pre-existing unowned install_dir" in res_file.stderr
    assert stat.S_IMODE(reg_file.stat().st_mode) == 0o600

    # 7. Fresh directory creates marker, symlinks CLI, applies chmod -R a+rX, and reruns idempotently.
    prelude, _ = base_script.split('apt_proxy_conf="/etc/apt/apt.conf.d/99sandbox-dtu-proxy"\n', 1)
    _, after_pip = base_script.split('rm -rf "$install_dir/.uv-cache"\n', 1)
    link_and_chmod, _ = after_pip.split("apt-get clean\n", 1)

    def _harness(target_install: Path, target_symlink: Path) -> str:
        retargeted_prelude = prelude.replace(
            f"install_dir={ubuntu_dtu.DEFAULT_DTU_INSTALL_DIR}\n",
            f"install_dir={shlex.quote(str(target_install))}\n",
            1,
        ).replace(
            f"symlink_path={ubuntu_dtu.DEFAULT_DTU_SYMLINK}\n",
            f"symlink_path={shlex.quote(str(target_symlink))}\n",
            1,
        )
        fake_venv = (
            'mkdir -p -- "$install_dir/.venv/bin"\n'
            'printf "#!/bin/sh\\nexit 0\\n" > "$install_dir/.venv/bin/digital-twin-universe"\n'
            'chmod 0700 "$install_dir/.venv/bin/digital-twin-universe"\n'
        )
        return f"{retargeted_prelude}{fake_venv}{link_and_chmod}"

    fresh_dir = tmp_path / "fresh-dtu"
    fresh_link = tmp_path / "local-bin" / "digital-twin-universe"
    res_fresh = _run_sh(_harness(fresh_dir, fresh_link))
    assert res_fresh.returncode == 0, f"fresh run failed: {res_fresh.stderr}"
    marker_file = fresh_dir / marker_name
    assert marker_file.is_file()
    assert not marker_file.is_symlink()
    assert marker_file.read_text(encoding="utf-8") == "sandbox-computer-dtu\n"
    assert fresh_link.is_symlink()
    cli_bin = fresh_dir / ".venv" / "bin" / "digital-twin-universe"
    assert stat.S_IMODE(cli_bin.stat().st_mode) & 0o555 == 0o555

    # Idempotent rerun on already-marked directory succeeds cleanly.
    res_rerun = _run_sh(_harness(fresh_dir, fresh_link))
    assert res_rerun.returncode == 0, f"idempotent rerun failed: {res_rerun.stderr}"
    assert marker_file.is_file()
    assert not marker_file.is_symlink()


def test_container_proxy_and_bridge_cidr_consistency_fails_closed() -> None:
    assert ubuntu_dtu.DEFAULT_CONTAINER_PROXY_LISTEN == "172.30.0.1:1080"
    assert f"http://{ubuntu_dtu.DEFAULT_CONTAINER_PROXY_LISTEN}" == ubuntu_dtu.DEFAULT_CONTAINER_PROXY_URL

    recipe, packages = _synthetic_ubuntu_recipe()
    base_seed = ubuntu_command.seed_files(recipe, packages)
    base_spec = _synthetic_boot_spec()

    mismatched_cases: list[dict[str, Any]] = [
        {"bridge_cidr": "172.31.0.1/24", "container_proxy_url": "http://172.30.0.1:1080"},
        {"bridge_cidr": "172.30.0.1/24", "container_proxy_url": "http://172.31.0.1:1080"},
        {"bridge_cidr": "172.30.0.1/24", "container_proxy_url": "http://127.0.0.1:1080"},
        {"bridge_cidr": "172.30.0.1/24", "container_proxy_url": "http://172.30.0.1:2080"},
        {
            "bridge_cidr": "172.30.0.1/24",
            "proxy_url": "http://127.0.0.1:2080",
            "container_proxy_url": "http://172.30.0.1:1080",
        },
        {
            "bridge_cidr": "172.30.0.1/24",
            "proxy_url": "http://127.0.0.1:2080",
            "container_proxy_url": "http://172.30.0.1:2080",
        },
        {"bridge_cidr": None, "container_proxy_url": "http://172.30.0.1:1080"},
    ]

    for kwargs in mismatched_cases:
        for fn in (
            lambda kw=kwargs: ubuntu_dtu.dtu_guest_files(policy="internet-only", **kw),
            lambda kw=kwargs: ubuntu_dtu.dtu_write_files(policy="internet-only", **kw),
            lambda kw=kwargs: ubuntu_dtu.dtu_provision_script(policy="internet-only", **kw),
            lambda kw=kwargs: ubuntu_dtu.render_dtu_cloud_config(policy="internet-only", **kw),
            lambda kw=kwargs: ubuntu_dtu.compose_seed_files(base_seed, policy="internet-only", **kw),
            lambda kw=kwargs: ubuntu_dtu.seed_files(recipe, packages, policy="internet-only", **kw),
            lambda kw=kwargs: ubuntu_dtu.dtu_install_script(**kw),
            lambda kw=kwargs: ubuntu_dtu.boot_spec(base_spec, policy="internet-only", **kw),
        ):
            with pytest.raises(SandboxComputerError) as failed:
                fn()
            assert failed.value.code == "invalid-dtu-config"

    # Mismatched bridge_cidr vs container_proxy_url also fails closed under policy="none".
    with pytest.raises(SandboxComputerError) as offline_mismatch:
        ubuntu_dtu.dtu_guest_files(
            policy="none", bridge_cidr="172.31.0.1/24", container_proxy_url="http://172.30.0.1:1080"
        )
    assert offline_mismatch.value.code == "invalid-dtu-config"

    # Consistent custom RFC 1918 bridge_cidr + container_proxy_url succeeds for direct guest helpers...
    custom_cloud = ubuntu_dtu.render_dtu_cloud_config(
        policy="internet-only",
        bridge_cidr="172.31.0.1/24",
        container_proxy_url="http://172.31.0.1:1080",
    )
    assert "http://172.31.0.1:1080" in custom_cloud
    custom_install = ubuntu_dtu.dtu_install_script(
        bridge_cidr="172.31.0.1/24",
        container_proxy_url="http://172.31.0.1:1080",
    )
    assert "http://172.31.0.1:1080" in custom_install

    # ...but boot_spec() rejects non-default container proxy listeners because lifecycle binds
    # DEFAULT_CONTAINER_PROXY_LISTEN (172.30.0.1:1080).
    for policy in ("none", "internet-only"):
        with pytest.raises(SandboxComputerError) as lifecycle_mismatch:
            ubuntu_dtu.boot_spec(
                base_spec,
                policy=policy,
                bridge_cidr="172.31.0.1/24",
                container_proxy_url="http://172.31.0.1:1080",
            )
        assert lifecycle_mismatch.value.code == "invalid-dtu-config"


@_POSIX_SH
def test_docker_client_config_json_merge_preserves_unrelated_keys_and_refuses_symlinks(tmp_path: Path) -> None:
    sh_bin = shutil.which("sh")
    assert sh_bin is not None

    def _make_env(case_dir: Path) -> dict[str, str]:
        stub_bin, _ = _make_stub_systemctl(case_dir, docker_installed=False)
        # Provide a deterministic `id` stub that succeeds for `sandbox` so both root and sandbox paths execute.
        id_stub = stub_bin / "id"
        id_stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        id_stub.chmod(0o755)
        env = dict(os.environ)
        env["PATH"] = f"{stub_bin}{os.pathsep}{env.get('PATH', '/usr/bin:/bin:/sbin')}"
        return env

    def _retarget(script_text: str, case_dir: Path) -> str:
        dropin = case_dir / "etc/systemd/system/docker.service.d/sandbox-proxy.conf"
        profile = case_dir / "etc/profile.d/sandbox-proxy.sh"
        return (
            script_text.replace("/usr/bin/python3", shlex.quote(sys.executable))
            .replace(ubuntu_dtu.DOCKER_PROXY_DROPIN_PATH, shlex.quote(str(dropin)))
            .replace(ubuntu_dtu.GUEST_PROXY_PROFILE_PATH, shlex.quote(str(profile)))
            .replace(
                ubuntu_dtu.DOCKER_ROOT_CLIENT_CONFIG_PATH,
                shlex.quote(str(case_dir / "root" / ".docker" / "config.json")),
            )
            .replace(
                ubuntu_dtu.DOCKER_SANDBOX_CLIENT_CONFIG_PATH,
                shlex.quote(str(case_dir / "home" / "sandbox" / ".docker" / "config.json")),
            )
        )

    # 1. Pre-existing unrelated keys in both root and sandbox config.json are preserved across
    #    policy="internet-only" (adds proxies) AND policy="none" (removes ONLY proxies).
    preserve_dir = tmp_path / "preserve"
    preserve_dir.mkdir()
    env = _make_env(preserve_dir)
    existing_payload = {"auths": {"ghcr.io": {}}, "credsStore": "pass"}
    root_cfg = preserve_dir / "root" / ".docker" / "config.json"
    user_cfg = preserve_dir / "home" / "sandbox" / ".docker" / "config.json"
    for cfg in (root_cfg, user_cfg):
        cfg.parent.mkdir(parents=True, mode=0o700)
        cfg.write_text(json.dumps(existing_payload) + "\n", encoding="utf-8")
        cfg.chmod(0o600)

    online_script = _retarget(ubuntu_dtu.dtu_provision_script(policy="internet-only"), preserve_dir)
    res_online = subprocess.run([sh_bin, "-eu", "-c", online_script], env=env, text=True, capture_output=True)
    assert res_online.returncode == 0, res_online.stderr
    expected_online = {
        **existing_payload,
        "proxies": {
            "default": {
                "httpProxy": ubuntu_dtu.DEFAULT_CONTAINER_PROXY_URL,
                "httpsProxy": ubuntu_dtu.DEFAULT_CONTAINER_PROXY_URL,
                "noProxy": ubuntu_dtu.DEFAULT_CONTAINER_NO_PROXY,
            }
        },
    }
    for cfg in (root_cfg, user_cfg):
        assert json.loads(cfg.read_text(encoding="utf-8")) == expected_online
        assert stat.S_IMODE(cfg.stat().st_mode) == 0o600

    offline_script = _retarget(ubuntu_dtu.dtu_provision_script(policy="none"), preserve_dir)
    res_offline = subprocess.run([sh_bin, "-eu", "-c", offline_script], env=env, text=True, capture_output=True)
    assert res_offline.returncode == 0, res_offline.stderr
    for cfg in (root_cfg, user_cfg):
        assert cfg.is_file()
        assert json.loads(cfg.read_text(encoding="utf-8")) == existing_payload
        assert stat.S_IMODE(cfg.stat().st_mode) == 0o600

    # 2. Proxy-only config.json is removed cleanly under policy="none".
    proxy_only_dir = tmp_path / "proxy-only"
    proxy_only_dir.mkdir()
    env_proxy_only = _make_env(proxy_only_dir)
    po_root = proxy_only_dir / "root" / ".docker" / "config.json"
    po_root.parent.mkdir(parents=True, mode=0o700)
    po_root.write_text(json.dumps({"proxies": {"default": {"httpProxy": "http://172.30.0.1:1080"}}}), encoding="utf-8")
    res_po = subprocess.run(
        [sh_bin, "-eu", "-c", _retarget(ubuntu_dtu.dtu_provision_script(policy="none"), proxy_only_dir)],
        env=env_proxy_only,
        text=True,
        capture_output=True,
    )
    assert res_po.returncode == 0, res_po.stderr
    assert not po_root.exists()

    # 3. Symlinks (config.json file symlink, .docker directory symlink, home directory symlink)
    #    are refused fail-closed under BOTH policy="internet-only" and policy="none".
    for policy in ("internet-only", "none"):
        # 3a. Symlinked config.json
        case_file_link = tmp_path / f"sym-file-{policy}"
        case_file_link.mkdir()
        decoy = case_file_link / "decoy.json"
        decoy.write_text('{"secret":"untouched"}\n', encoding="utf-8")
        link_cfg = case_file_link / "root" / ".docker" / "config.json"
        link_cfg.parent.mkdir(parents=True)
        link_cfg.symlink_to(decoy)
        res_file_link = subprocess.run(
            [sh_bin, "-eu", "-c", _retarget(ubuntu_dtu.dtu_provision_script(policy=policy), case_file_link)],
            env=_make_env(case_file_link),
            text=True,
            capture_output=True,
        )
        assert res_file_link.returncode != 0
        assert "symlink" in res_file_link.stderr
        assert decoy.read_text(encoding="utf-8") == '{"secret":"untouched"}\n'

        # 3b. Symlinked .docker directory
        case_dir_link = tmp_path / f"sym-dir-{policy}"
        case_dir_link.mkdir()
        target_dir = case_dir_link / "target-dir"
        target_dir.mkdir()
        target_cfg = target_dir / "config.json"
        target_cfg.write_text('{"proxies":{"default":{"httpProxy":"http://172.30.0.1:1080"}}}\n', encoding="utf-8")
        (case_dir_link / "root").mkdir()
        (case_dir_link / "root" / ".docker").symlink_to(target_dir)
        res_dir_link = subprocess.run(
            [sh_bin, "-eu", "-c", _retarget(ubuntu_dtu.dtu_provision_script(policy=policy), case_dir_link)],
            env=_make_env(case_dir_link),
            text=True,
            capture_output=True,
        )
        assert res_dir_link.returncode != 0
        assert "symlink" in res_dir_link.stderr
        assert "httpProxy" in target_cfg.read_text(encoding="utf-8")

        # 3c. Symlinked home directory (/root)
        case_home_link = tmp_path / f"sym-home-{policy}"
        case_home_link.mkdir()
        real_home = case_home_link / "real-home"
        (real_home / ".docker").mkdir(parents=True)
        (real_home / ".docker" / "config.json").write_text('{"auths":{"example.com":{}}}\n', encoding="utf-8")
        (case_home_link / "root").symlink_to(real_home)
        res_home_link = subprocess.run(
            [sh_bin, "-eu", "-c", _retarget(ubuntu_dtu.dtu_provision_script(policy=policy), case_home_link)],
            env=_make_env(case_home_link),
            text=True,
            capture_output=True,
        )
        assert res_home_link.returncode != 0
        assert "symlink" in res_home_link.stderr
        assert json.loads((real_home / ".docker" / "config.json").read_text(encoding="utf-8")) == {
            "auths": {"example.com": {}}
        }

    # 4. dtu_install_script() merge section also preserves unrelated keys in config.json.
    install_dir = tmp_path / "install-preserve"
    install_dir.mkdir()
    inst_root = install_dir / "root" / ".docker" / "config.json"
    inst_user = install_dir / "home" / "sandbox" / ".docker" / "config.json"
    for cfg in (inst_root, inst_user):
        cfg.parent.mkdir(parents=True, mode=0o700)
        cfg.write_text(json.dumps(existing_payload) + "\n", encoding="utf-8")
    install_script = ubuntu_dtu.dtu_install_script()
    _, after_profile = install_script.split(f"chmod 0644 {ubuntu_dtu.GUEST_PROXY_PROFILE_PATH}\n", 1)
    merge_section, _ = after_profile.split('export UV_INSTALL_DIR="$install_dir/bin"\n', 1)
    res_inst = subprocess.run(
        [sh_bin, "-eu", "-c", _retarget(merge_section, install_dir)],
        env=_make_env(install_dir),
        text=True,
        capture_output=True,
    )
    assert res_inst.returncode == 0, res_inst.stderr
    for cfg in (inst_root, inst_user):
        assert json.loads(cfg.read_text(encoding="utf-8")) == expected_online


def test_default_dtu_source_is_pinned_to_commit_sha() -> None:
    assert ubuntu_dtu.DEFAULT_DTU_VERSION == "0.8.6"
    assert ubuntu_dtu.DEFAULT_DTU_COMMIT == "63c1b17638222b83750ec6b08596c8d38389f285"
    assert len(ubuntu_dtu.DEFAULT_DTU_COMMIT) == 40
    assert ubuntu_dtu.DEFAULT_DTU_SOURCE == (
        "git+https://github.com/microsoft/amplifier-smart-tool-digital-twin-universe.git@"
        "63c1b17638222b83750ec6b08596c8d38389f285"
    )
    assert "@main" not in ubuntu_dtu.DEFAULT_DTU_SOURCE
    script = ubuntu_dtu.dtu_install_script()
    assert ubuntu_dtu.DEFAULT_DTU_SOURCE in script
