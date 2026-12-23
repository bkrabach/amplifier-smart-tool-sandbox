"""Opt-in cloud-init and package provisioning helpers for DTU-in-Guest Ubuntu 24.04 sandboxes.

Standard library only (plus internal sandbox_computer helpers). Keeps the default
``ubuntu_command`` baseline preparation and persisted ``v0.20`` schemas untouched
while providing fail-closed cloud-init ``write_files`` / ``runcmd`` generation and
online baseline provisioning helpers for:

- Guest-local ``dockerd`` configuration (``/etc/docker/daemon.json``) with
  loopback-only container port binding for both the default bridge (``ip``) and
  Docker Compose user-defined bridge networks
  (``default-network-opts.bridge["com.docker.network.bridge.host_binding_ipv4"]``),
  deterministic RFC 1918 bridge/pool addressing (``bip: "172.30.0.1/24"``,
  ``default-address-pools: [{"base": "172.30.0.0/16", "size": 24}]``), bounded
  log rotation, and no TCP daemon socket exposure.
- A ``docker.service`` proxy drop-in (``/etc/systemd/system/docker.service.d/sandbox-proxy.conf``)
  and Docker client proxy configs (``/root/.docker/config.json`` and
  ``/home/sandbox/.docker/config.json``) configured strictly when
  ``policy="internet-only"`` (routing daemon pulls via ``http://127.0.0.1:1080``
  and container build/runtime egress via ``http://172.30.0.1:1080`` through
  Sandbox's fail-closed host gateway) and omitted/removed when ``policy="none"``.
- A host-initiator-only virtio-serial preview port forwarder
  (``sandbox-preview-bridge.service``) reusing ``reach_guest.py`` on
  ``org.amplifier.preview`` -> guest ``127.0.0.1:<preview_port>``. The matching
  opt-in host transport is wired via ``BootSpec.preview_channel=True``,
  ``QemuEngine.start(..., preview_channel=True)``, and
  ``QemuEngine.open_preview_bridge(identity)``.
- ``dtu_install_script()`` for provisioning ``docker.io``, ``docker-compose-v2``,
  ``docker-buildx``, and Python 3.13 + ``digital-twin-universe`` into a prep
  guest with fail-closed ownership-marker protection before baseline capture.
"""

from __future__ import annotations

import base64
import ipaddress
import json
from pathlib import Path, PurePosixPath
import re
import shlex
from typing import Any

from sandbox_computer.capabilities.sources import ubuntu_command, ubuntu_reach
from sandbox_computer.engines import network, network_stream, reach_bridge, reach_guest
from sandbox_computer.runtime.models import BootSpec
from sandbox_computer.schemas import SandboxComputerError

PREVIEW_PORT_NAME = reach_bridge.PREVIEW_PORT_NAME
DEFAULT_PREVIEW_PORT = 8080
GUEST_PROXY_PORT = 1080
RESERVED_PREVIEW_PORTS = frozenset({GUEST_PROXY_PORT, reach_guest.DEFAULT_TARGET_PORT})
DEFAULT_DOCKER_HTTP_PROXY_URL = network.HTTP_PROXY_URL
DEFAULT_DOCKER_NO_PROXY = "127.0.0.1,localhost"
DEFAULT_DOCKER_BIND_IP = "127.0.0.1"
DEFAULT_DOCKER_BRIDGE_CIDR = "172.30.0.1/24"
DEFAULT_DOCKER_BRIDGE_IP = "172.30.0.1"
DEFAULT_DOCKER_POOL_BASE = "172.30.0.0/16"
DEFAULT_CONTAINER_PROXY_LISTEN = f"{DEFAULT_DOCKER_BRIDGE_IP}:{GUEST_PROXY_PORT}"
DEFAULT_CONTAINER_PROXY_URL = f"http://{DEFAULT_CONTAINER_PROXY_LISTEN}"
DEFAULT_CONTAINER_NO_PROXY = f"127.0.0.1,localhost,{DEFAULT_DOCKER_POOL_BASE}"
DEFAULT_DTU_INSTALL_DIR = "/opt/digital-twin-universe"
DEFAULT_DTU_SYMLINK = "/usr/local/bin/digital-twin-universe"
DEFAULT_DTU_VERSION = "0.8.6"
DEFAULT_DTU_COMMIT = "63c1b17638222b83750ec6b08596c8d38389f285"
DEFAULT_DTU_SOURCE = (
    f"git+https://github.com/microsoft/amplifier-smart-tool-digital-twin-universe.git@{DEFAULT_DTU_COMMIT}"
)
DEFAULT_DTU_PYTHON_VERSION = "3.13"
_DTU_OWNER_MARKER = ".sandbox-computer-dtu"
DEFAULT_LOG_MAX_SIZE = "10m"
DEFAULT_LOG_MAX_FILE = 3
_MIN_MEMORY_MB = 512
_MAX_MEMORY_MB = 65536

DOCKER_DAEMON_CONFIG_PATH = "/etc/docker/daemon.json"
DOCKER_PROXY_DROPIN_PATH = "/etc/systemd/system/docker.service.d/sandbox-proxy.conf"
GUEST_PROXY_PROFILE_PATH = "/etc/profile.d/sandbox-proxy.sh"
DOCKER_ROOT_CLIENT_CONFIG_PATH = "/root/.docker/config.json"
DOCKER_SANDBOX_CLIENT_CONFIG_PATH = "/home/sandbox/.docker/config.json"
DOCKER_CLIENT_CONFIG_PATHS: tuple[str, str] = (
    DOCKER_ROOT_CLIENT_CONFIG_PATH,
    DOCKER_SANDBOX_CLIENT_CONFIG_PATH,
)
PREVIEW_BRIDGE_UNIT_PATH = "/etc/systemd/system/sandbox-preview-bridge.service"
PREVIEW_BRIDGE_SERVICE = "sandbox-preview-bridge.service"
DOCKER_SERVICE = "docker.service"

SCRIPT_PERMISSIONS = ubuntu_reach.SCRIPT_PERMISSIONS
CONFIG_PERMISSIONS = ubuntu_reach.UNIT_PERMISSIONS
UNIT_PERMISSIONS = ubuntu_reach.UNIT_PERMISSIONS
FILE_OWNER = ubuntu_reach.FILE_OWNER

_HTTP_LOOPBACK_PROXY_RE = re.compile(r"^http://127\.0\.0\.1:([1-9][0-9]{0,4})$")
_HTTP_IPV4_PROXY_RE = re.compile(r"^http://([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+):([1-9][0-9]{0,4})$")
_LOG_MAX_SIZE_RE = re.compile(r"^[1-9][0-9]{0,3}[kmg]$")
_PYTHON_VERSION_RE = re.compile(r"^3\.(1[3-9]|[2-9][0-9])(?:\.[0-9]{1,2})?$")
_URL_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")
_URL_PATH_RE = re.compile(r"^[A-Za-z0-9._/@%+#-]+$")
_DISALLOWED_SOURCE_CHARS = frozenset(";&|$`'\"\\()<>*?[]{}~!")
_ALLOWED_NO_PROXY_TOKENS = frozenset({"127.0.0.1", "localhost", "::1"})
_RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_DTU_LOCAL_SOURCE_ROOTS = (
    PurePosixPath("/var/lib/sandbox-computer"),
    PurePosixPath("/workspace"),
)
_DTU_EXTRA_RESERVED_SYMLINK_NAMES = frozenset(
    {
        "amplifier-reach",
        "containerd",
        "docker",
        "dockerd",
        "runc",
        "uv",
        "uvx",
    }
)
_DTU_EXTRA_RESERVED_INSTALL_DIRS: tuple[str, ...] = (
    ubuntu_reach.DEFAULT_INSTALL_DIR,
    f"{ubuntu_reach.DEFAULT_INSTALL_DIR}.staging",
    ubuntu_reach.DEFAULT_PLAYWRIGHT_BROWSERS_PATH,
    ubuntu_reach.DEFAULT_STAGE_DIR,
    ubuntu_reach.DEFAULT_ARCHIVE_DIR,
    reach_bridge.DEFAULT_REACH_STATE_DIR,
)
_RESERVED_PREVIEW_PORT_NAMES = frozenset(
    {
        network_stream.PORT_NAME,
        "org.qemu.guest_agent.0",
        reach_bridge.REACH_PORT_NAME,
    }
)

__all__ = [
    "CONFIG_PERMISSIONS",
    "DEFAULT_CONTAINER_NO_PROXY",
    "DEFAULT_CONTAINER_PROXY_LISTEN",
    "DEFAULT_CONTAINER_PROXY_URL",
    "DEFAULT_DOCKER_BIND_IP",
    "DEFAULT_DOCKER_BRIDGE_CIDR",
    "DEFAULT_DOCKER_BRIDGE_IP",
    "DEFAULT_DOCKER_HTTP_PROXY_URL",
    "DEFAULT_DOCKER_NO_PROXY",
    "DEFAULT_DOCKER_POOL_BASE",
    "DEFAULT_DTU_COMMIT",
    "DEFAULT_DTU_INSTALL_DIR",
    "DEFAULT_DTU_PYTHON_VERSION",
    "DEFAULT_DTU_SOURCE",
    "DEFAULT_DTU_SYMLINK",
    "DEFAULT_DTU_VERSION",
    "DEFAULT_LOG_MAX_FILE",
    "DEFAULT_LOG_MAX_SIZE",
    "DEFAULT_PREVIEW_PORT",
    "DOCKER_CLIENT_CONFIG_PATHS",
    "DOCKER_DAEMON_CONFIG_PATH",
    "DOCKER_PROXY_DROPIN_PATH",
    "DOCKER_ROOT_CLIENT_CONFIG_PATH",
    "DOCKER_SANDBOX_CLIENT_CONFIG_PATH",
    "DOCKER_SERVICE",
    "FILE_OWNER",
    "GUEST_PROXY_PORT",
    "GUEST_PROXY_PROFILE_PATH",
    "PREVIEW_BRIDGE_SERVICE",
    "PREVIEW_BRIDGE_UNIT_PATH",
    "PREVIEW_PORT_NAME",
    "RESERVED_PREVIEW_PORTS",
    "SCRIPT_PERMISSIONS",
    "UNIT_PERMISSIONS",
    "boot_spec",
    "compose_seed_files",
    "compose_write_files",
    "docker_client_proxy_config",
    "docker_daemon_config",
    "docker_proxy_dropin",
    "dtu_guest_files",
    "dtu_install_script",
    "dtu_provision_script",
    "dtu_runcmd",
    "dtu_write_files",
    "guest_proxy_profile_script",
    "preview_bridge_systemd_unit",
    "render_dtu_cloud_config",
    "seed_files",
]


def _validate_policy(policy: str) -> str:
    if not isinstance(policy, str) or policy not in reach_bridge.ALLOWED_POLICIES:
        raise ValueError(
            f"Unsupported guest DTU network policy: {policy!r} (expected one of {reach_bridge.ALLOWED_POLICIES})"
        )
    return policy


def _validate_http_proxy_url(proxy_url: str) -> str:
    if not isinstance(proxy_url, str):
        raise ValueError(f"Invalid guest Docker HTTP proxy URL: {proxy_url!r}")
    match = _HTTP_LOOPBACK_PROXY_RE.fullmatch(proxy_url)
    if not match or not (1 <= int(match.group(1)) <= 65535):
        raise ValueError(
            f"Guest Docker HTTP proxy URL must be a credential-free http://127.0.0.1:<port> URL; got {proxy_url!r}"
        )
    return proxy_url


def _proxy_port(validated_proxy_url: str) -> int:
    match = _HTTP_LOOPBACK_PROXY_RE.fullmatch(validated_proxy_url)
    assert match is not None
    return int(match.group(1))


def _validate_preview_port(preview_port: int, *, proxy_url: str | None = None) -> int:
    _, validated_port = reach_guest.validate_target(reach_guest.DEFAULT_TARGET_HOST, preview_port)
    if validated_port in RESERVED_PREVIEW_PORTS:
        raise ValueError(
            f"Preview port {validated_port} is reserved for internal guest proxy/Reach services "
            f"({sorted(RESERVED_PREVIEW_PORTS)})."
        )
    if proxy_url is not None:
        validated_proxy = _validate_http_proxy_url(proxy_url)
        if validated_port == _proxy_port(validated_proxy):
            raise ValueError(f"Preview port {validated_port} conflicts with guest Docker proxy port.")
    return validated_port


def _validate_no_proxy(no_proxy: str) -> str:
    if not isinstance(no_proxy, str) or not no_proxy:
        raise ValueError(f"Invalid guest Docker NO_PROXY value: {no_proxy!r}")
    if any(ord(ch) < 33 or ord(ch) == 127 or ch in ('"', "'", "\\", "$", "`", ";", "%") for ch in no_proxy):
        raise ValueError(f"Invalid guest Docker NO_PROXY value (disallowed characters): {no_proxy!r}")
    tokens = no_proxy.split(",")
    if not tokens or any(token not in _ALLOWED_NO_PROXY_TOKENS for token in tokens):
        raise ValueError(
            f"Guest Docker NO_PROXY may only contain loopback entries ({sorted(_ALLOWED_NO_PROXY_TOKENS)}); "
            f"got {no_proxy!r}"
        )
    if len(set(tokens)) != len(tokens):
        raise ValueError(f"Guest Docker NO_PROXY contains duplicate entries: {no_proxy!r}")
    return no_proxy


def _validate_preview_port_name(port_name: str) -> str:
    validated = reach_guest.validate_port_name(port_name)
    if validated in _RESERVED_PREVIEW_PORT_NAMES:
        raise ValueError(f"Preview virtio-serial port name conflicts with reserved channel: {validated!r}")
    return validated


def _validate_bind_ip(bind_ip: str) -> str:
    if not isinstance(bind_ip, str) or bind_ip != DEFAULT_DOCKER_BIND_IP:
        raise ValueError(f"Guest Docker container bind IP must be loopback {DEFAULT_DOCKER_BIND_IP}; got {bind_ip!r}")
    return bind_ip


def _validate_log_options(log_max_size: str, log_max_file: int) -> tuple[str, str]:
    if not isinstance(log_max_size, str) or not _LOG_MAX_SIZE_RE.fullmatch(log_max_size):
        raise ValueError(f"Invalid Docker log max-size (expected e.g. '10m', '512k', '1g'): {log_max_size!r}")
    if type(log_max_file) is not int or log_max_file < 1 or log_max_file > 20:
        raise ValueError(f"Invalid Docker log max-file (expected integer in 1..20): {log_max_file!r}")
    return log_max_size, str(log_max_file)


def _is_rfc1918_ip(ip: ipaddress.IPv4Address) -> bool:
    return any(ip in net for net in _RFC1918_NETWORKS)


def _is_rfc1918_network(net: ipaddress.IPv4Network) -> bool:
    return any(net.subnet_of(parent) for parent in _RFC1918_NETWORKS)


def _validate_bridge_cidr(bridge_cidr: str) -> str:
    if (
        not isinstance(bridge_cidr, str)
        or "/" not in bridge_cidr
        or any(ord(ch) < 33 or ord(ch) > 126 for ch in bridge_cidr)
    ):
        raise ValueError(f"Invalid guest Docker bridge_cidr: {bridge_cidr!r}")
    try:
        iface = ipaddress.IPv4Interface(bridge_cidr)
    except ValueError as error:
        raise ValueError(f"Invalid guest Docker bridge_cidr: {bridge_cidr!r}") from error
    if (
        str(iface) != bridge_cidr
        or not (16 <= iface.network.prefixlen <= 28)
        or not _is_rfc1918_network(iface.network)
        or iface.ip in (iface.network.network_address, iface.network.broadcast_address)
    ):
        raise ValueError(
            f"Guest Docker bridge_cidr must be a canonical RFC 1918 host CIDR (/16../28); got {bridge_cidr!r}"
        )
    return bridge_cidr


def _validate_address_pool_base(address_pool_base: str) -> str:
    if (
        not isinstance(address_pool_base, str)
        or "/" not in address_pool_base
        or any(ord(ch) < 33 or ord(ch) > 126 for ch in address_pool_base)
    ):
        raise ValueError(f"Invalid guest Docker address_pool_base: {address_pool_base!r}")
    try:
        pool = ipaddress.IPv4Network(address_pool_base, strict=True)
    except ValueError as error:
        raise ValueError(f"Invalid guest Docker address_pool_base: {address_pool_base!r}") from error
    if str(pool) != address_pool_base or not (8 <= pool.prefixlen <= 23) or not _is_rfc1918_network(pool):
        raise ValueError(
            f"Guest Docker address_pool_base must be a canonical strict RFC 1918 CIDR (/8../23); got {address_pool_base!r}"
        )
    return address_pool_base


def _validate_container_proxy_url(proxy_url: str) -> str:
    if not isinstance(proxy_url, str):
        raise ValueError(f"Invalid guest Docker container proxy URL: {proxy_url!r}")
    match = _HTTP_IPV4_PROXY_RE.fullmatch(proxy_url)
    if not match:
        raise ValueError(
            f"Guest Docker container proxy URL must be a credential-free http://<rfc1918-or-loopback-ip>:<port> URL; got {proxy_url!r}"
        )
    host_text, port_text = match.group(1), match.group(2)
    try:
        ip = ipaddress.IPv4Address(host_text)
    except ValueError as error:
        raise ValueError(f"Invalid guest Docker container proxy URL host: {proxy_url!r}") from error
    port = int(port_text)
    if (
        str(ip) != host_text
        or str(port) != port_text
        or not (1 <= port <= 65535)
        or (host_text != "127.0.0.1" and not _is_rfc1918_ip(ip))
    ):
        raise ValueError(
            f"Guest Docker container proxy URL must target 127.0.0.1 or an RFC 1918 IPv4 address with port 1..65535; got {proxy_url!r}"
        )
    return proxy_url


def _container_proxy_host_port(validated_proxy_url: str) -> tuple[str, int]:
    match = _HTTP_IPV4_PROXY_RE.fullmatch(validated_proxy_url)
    assert match is not None
    return match.group(1), int(match.group(2))


def _validate_container_proxy_consistency(
    *,
    bridge_cidr: str | None,
    container_proxy_url: str | None,
    proxy_url: str = DEFAULT_DOCKER_HTTP_PROXY_URL,
    policy: str = "internet-only",
    require_default_listen: bool = False,
) -> None:
    """Enforce single-source consistency between Docker ``bridge_cidr``, ``proxy_url``, and ``container_proxy_url``."""
    guest_proxy_port = _proxy_port(_validate_http_proxy_url(proxy_url))
    bridge_ip = str(ipaddress.IPv4Interface(_validate_bridge_cidr(bridge_cidr)).ip) if bridge_cidr is not None else None
    container_host, container_port = (
        _container_proxy_host_port(_validate_container_proxy_url(container_proxy_url))
        if container_proxy_url is not None
        else (None, None)
    )

    if container_port is not None:
        if container_port != guest_proxy_port or container_port != GUEST_PROXY_PORT:
            raise SandboxComputerError(
                "invalid-dtu-config",
                f"Container proxy port {container_port} must match guest proxy port "
                f"{guest_proxy_port} and GUEST_PROXY_PORT ({GUEST_PROXY_PORT}).",
                f"Use port {GUEST_PROXY_PORT} for both proxy_url and container_proxy_url.",
            )
        if bridge_ip is not None and container_host != bridge_ip:
            raise SandboxComputerError(
                "invalid-dtu-config",
                f"Container proxy host {container_host!r} does not match Docker bridge_cidr "
                f"interface IP {bridge_ip!r} ({bridge_cidr!r}).",
                "Set container_proxy_url to target the bridge_cidr interface IP.",
            )
        if bridge_ip is None and policy == "internet-only":
            raise SandboxComputerError(
                "invalid-dtu-config",
                "bridge_cidr must be set when container_proxy_url is enabled under policy='internet-only'.",
                f"Provide bridge_cidr matching {container_host!r} or disable container_proxy_url.",
            )

    if require_default_listen:
        _validate_lifecycle_default_listen(
            guest_proxy_port=guest_proxy_port,
            bridge_cidr=bridge_cidr,
            bridge_ip=bridge_ip,
            container_proxy_url=container_proxy_url,
            container_host=container_host,
            container_port=container_port,
        )


def _validate_lifecycle_default_listen(
    *,
    guest_proxy_port: int,
    bridge_cidr: str | None,
    bridge_ip: str | None,
    container_proxy_url: str | None,
    container_host: str | None,
    container_port: int | None,
) -> None:
    if guest_proxy_port != GUEST_PROXY_PORT:
        raise SandboxComputerError(
            "invalid-dtu-config",
            f"Guest proxy port {guest_proxy_port} disagrees with managed lifecycle proxy port {GUEST_PROXY_PORT}.",
            f"Use {DEFAULT_DOCKER_HTTP_PROXY_URL!r} when configuring BootSpec for managed lifecycle.",
        )
    if bridge_ip is not None and bridge_ip != DEFAULT_DOCKER_BRIDGE_IP:
        raise SandboxComputerError(
            "invalid-dtu-config",
            f"Docker bridge_cidr {bridge_cidr!r} (IP {bridge_ip!r}) disagrees with managed "
            f"lifecycle container proxy listener {DEFAULT_CONTAINER_PROXY_LISTEN!r}.",
            f"Use bridge_cidr with interface IP {DEFAULT_DOCKER_BRIDGE_IP!r} (e.g. {DEFAULT_DOCKER_BRIDGE_CIDR!r}).",
        )
    if (
        container_host is not None
        and container_port is not None
        and f"{container_host}:{container_port}" != DEFAULT_CONTAINER_PROXY_LISTEN
    ):
        raise SandboxComputerError(
            "invalid-dtu-config",
            f"container_proxy_url {container_proxy_url!r} disagrees with managed lifecycle "
            f"container proxy listener {DEFAULT_CONTAINER_PROXY_LISTEN!r}.",
            f"Use {DEFAULT_CONTAINER_PROXY_URL!r} when configuring BootSpec for managed lifecycle.",
        )


def _validate_container_no_proxy(no_proxy: str) -> str:
    if not isinstance(no_proxy, str) or not no_proxy:
        raise ValueError(f"Invalid guest Docker container NO_PROXY value: {no_proxy!r}")
    if any(ord(ch) < 33 or ord(ch) == 127 or ch in ('"', "'", "\\", "$", "`", ";", "%") for ch in no_proxy):
        raise ValueError(f"Invalid guest Docker container NO_PROXY value (disallowed characters): {no_proxy!r}")
    tokens = no_proxy.split(",")
    if not tokens or len(set(tokens)) != len(tokens):
        raise ValueError(f"Invalid or duplicate guest Docker container NO_PROXY entries: {no_proxy!r}")
    for token in tokens:
        if token in _ALLOWED_NO_PROXY_TOKENS:
            continue
        try:
            net = ipaddress.IPv4Network(token, strict=True)
        except ValueError as error:
            raise ValueError(
                f"Guest Docker container NO_PROXY entries must be loopback or strict RFC 1918 CIDRs; got {no_proxy!r}"
            ) from error
        if "/" not in token or str(net) != token or not _is_rfc1918_network(net):
            raise ValueError(
                f"Guest Docker container NO_PROXY entries must be loopback or strict RFC 1918 CIDRs; got {no_proxy!r}"
            )
    return no_proxy


def _validate_dtu_install_dir(value: str) -> str:
    install = ubuntu_reach._validate_install_dir(value)
    for reserved in _DTU_EXTRA_RESERVED_INSTALL_DIRS:
        if ubuntu_reach._paths_overlap(install, reserved) or ubuntu_reach._paths_overlap(reserved, install):
            raise ValueError(f"Invalid install_dir path (cannot overlap reserved directory {reserved!r}): {value!r}")
    return install


def _validate_dtu_symlink_path(value: str) -> str:
    symlink = ubuntu_reach.validate_guest_abs_path(value, "symlink_path", min_depth=3)
    target = PurePosixPath(symlink)
    if target.parent != PurePosixPath("/usr/local/bin"):
        raise ValueError(f"Invalid symlink_path path (must live directly under /usr/local/bin): {value!r}")
    name = target.name
    if (
        name in ubuntu_reach._RESERVED_SYMLINK_NAMES
        or name in _DTU_EXTRA_RESERVED_SYMLINK_NAMES
        or ubuntu_reach._VERSIONED_PYTHON_BIN_RE.fullmatch(name)
    ):
        raise ValueError(f"Invalid symlink_path path (cannot target reserved binary {name!r}): {value!r}")
    return symlink


def _validate_dtu_python_version(value: str) -> str:
    if not isinstance(value, str) or not _PYTHON_VERSION_RE.fullmatch(value):
        raise ValueError(f"Invalid python_version (expected Python >=3.13, e.g. '3.13'): {value!r}")
    return value


def _validate_dtu_source_url(value: str, rest: str) -> str:
    host, sep, path_part = rest.partition("/")
    if not sep or not host or not path_part or "@" in host or ":" in host:
        raise ValueError(f"Invalid dtu_source URL (must be credential-free HTTPS URL): {value!r}")
    lower_host = host.lower().rstrip(".")
    if (
        not _URL_HOST_RE.fullmatch(host)
        or "." not in lower_host
        or lower_host == "localhost"
        or lower_host.endswith((".local", ".internal", ".localhost"))
    ):
        raise ValueError(f"Invalid dtu_source host: {value!r}")
    try:
        ipaddress.ip_address(lower_host)
    except ValueError:
        pass
    else:
        raise ValueError(f"dtu_source URL must use a hostname, not a raw IP address: {value!r}")
    if ".." in path_part.split("/") or not _URL_PATH_RE.fullmatch(path_part):
        raise ValueError(f"Invalid dtu_source URL path: {value!r}")
    return value


def _validate_dtu_source(value: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 512
        or any(ord(ch) < 33 or ord(ch) > 126 or ch in _DISALLOWED_SOURCE_CHARS for ch in value)
    ):
        raise ValueError(f"Invalid dtu_source: {value!r}")
    for prefix in ("git+https://", "https://"):
        if value.startswith(prefix):
            return _validate_dtu_source_url(value, value[len(prefix) :])
    if value.startswith("/"):
        local_path = ubuntu_reach.validate_guest_abs_path(value, "dtu_source", min_depth=2)
        if not ubuntu_reach._is_strictly_beneath(local_path, _DTU_LOCAL_SOURCE_ROOTS):
            raise ValueError(
                f"Local dtu_source path must live strictly beneath /var/lib/sandbox-computer or /workspace: {value!r}"
            )
        return local_path
    raise ValueError(
        f"Invalid dtu_source (expected https://, git+https://, or local guest path under /var/lib/sandbox-computer or /workspace): {value!r}"
    )


def docker_daemon_config(
    *,
    bind_ip: str = DEFAULT_DOCKER_BIND_IP,
    log_max_size: str = DEFAULT_LOG_MAX_SIZE,
    log_max_file: int = DEFAULT_LOG_MAX_FILE,
    bridge_cidr: str | None = DEFAULT_DOCKER_BRIDGE_CIDR,
    address_pool_base: str | None = DEFAULT_DOCKER_POOL_BASE,
) -> str:
    """Return safe guest ``/etc/docker/daemon.json`` JSON text.

    Binds published container ports to loopback ``127.0.0.1`` by default for both
    the default bridge (``ip``) and Docker Compose user-defined bridge networks
    (``default-network-opts.bridge["com.docker.network.bridge.host_binding_ipv4"]``),
    assigns a deterministic RFC 1918 ``docker0`` bridge CIDR (``bip``) and Compose
    address pool (``default-address-pools``) when configured, bounds ``json-file``
    log growth, and intentionally omits ``hosts`` so Ubuntu's ``docker.service``
    ``-H fd://`` Unix-socket activation stays intact without exposing any TCP
    ``dockerd`` listener.
    """
    validated_ip = _validate_bind_ip(bind_ip)
    validated_size, validated_files = _validate_log_options(log_max_size, log_max_file)
    payload: dict[str, object] = {
        "ip": validated_ip,
    }
    if bridge_cidr is not None:
        payload["bip"] = _validate_bridge_cidr(bridge_cidr)
    if address_pool_base is not None:
        payload["default-address-pools"] = [
            {
                "base": _validate_address_pool_base(address_pool_base),
                "size": 24,
            }
        ]
    payload["default-network-opts"] = {
        "bridge": {
            "com.docker.network.bridge.host_binding_ipv4": validated_ip,
        }
    }
    payload["log-driver"] = "json-file"
    payload["log-opts"] = {
        "max-size": validated_size,
        "max-file": validated_files,
    }
    return json.dumps(payload, indent=2) + "\n"


def docker_client_proxy_config(
    *,
    policy: str = "none",
    container_proxy_url: str = DEFAULT_CONTAINER_PROXY_URL,
    no_proxy: str = DEFAULT_CONTAINER_NO_PROXY,
) -> str | None:
    """Return Docker CLI/Compose ``config.json`` proxy JSON strictly for ``policy="internet-only"``.

    Docker CLI and ``docker compose`` propagate ``proxies.default`` into both
    ``docker build`` (``HTTP_PROXY``/``HTTPS_PROXY``/``NO_PROXY``) and container
    runtime environments. Validates ``container_proxy_url`` and ``no_proxy``
    fail-closed even when ``policy="none"``, returning ``None`` for offline guests.
    """
    validated_policy = _validate_policy(policy)
    validated_proxy = _validate_container_proxy_url(container_proxy_url)
    validated_no_proxy = _validate_container_no_proxy(no_proxy)
    if validated_policy != "internet-only":
        return None
    payload = {
        "proxies": {
            "default": {
                "httpProxy": validated_proxy,
                "httpsProxy": validated_proxy,
                "noProxy": validated_no_proxy,
            }
        }
    }
    return json.dumps(payload, indent=2) + "\n"


def docker_proxy_dropin(
    *,
    policy: str = "none",
    proxy_url: str = DEFAULT_DOCKER_HTTP_PROXY_URL,
    no_proxy: str = DEFAULT_DOCKER_NO_PROXY,
) -> str | None:
    """Return the ``docker.service`` systemd proxy drop-in strictly for ``policy="internet-only"``.

    Proxies ``dockerd`` daemon operations (such as image pulls) through the host
    gateway HTTP proxy; container build-time and runtime egress is configured
    separately via ``docker_client_proxy_config()`` and ``--extra-listen``.
    Validates ``proxy_url`` and ``no_proxy`` fail-closed even when ``policy="none"``,
    returning ``None`` for ``policy="none"`` so offline guests receive zero proxy settings.
    """
    validated_policy = _validate_policy(policy)
    validated_proxy = _validate_http_proxy_url(proxy_url)
    validated_no_proxy = _validate_no_proxy(no_proxy)
    if validated_policy != "internet-only":
        return None
    lines = [
        "[Service]",
        f"Environment=HTTP_PROXY={validated_proxy}",
        f"Environment=HTTPS_PROXY={validated_proxy}",
        f"Environment=NO_PROXY={validated_no_proxy}",
        "",
    ]
    return "\n".join(lines)


def guest_proxy_profile_script(
    *,
    policy: str = "none",
    proxy_url: str = DEFAULT_DOCKER_HTTP_PROXY_URL,
    no_proxy: str = DEFAULT_DOCKER_NO_PROXY,
) -> str | None:
    """Return ``/etc/profile.d/sandbox-proxy.sh`` strictly for ``policy="internet-only"``.

    Exports loopback proxy environment variables for guest login shells (needed by
    client-side ``docker buildx`` / BuildKit registry token resolution, which does
    not inherit ``docker.service``'s systemd drop-in or ``~/.docker/config.json``).
    Validates ``proxy_url`` and ``no_proxy`` fail-closed even when ``policy="none"``,
    returning ``None`` for offline guests.
    """
    validated_policy = _validate_policy(policy)
    validated_proxy = _validate_http_proxy_url(proxy_url)
    validated_no_proxy = _validate_no_proxy(no_proxy)
    if validated_policy != "internet-only":
        return None
    proxy_q = shlex.quote(validated_proxy)
    no_proxy_q = shlex.quote(validated_no_proxy)
    lines = [
        f"export HTTP_PROXY={proxy_q}",
        f"export HTTPS_PROXY={proxy_q}",
        f"export http_proxy={proxy_q}",
        f"export https_proxy={proxy_q}",
        f"export NO_PROXY={no_proxy_q}",
        f"export no_proxy={no_proxy_q}",
        "",
    ]
    return "\n".join(lines)


def preview_bridge_systemd_unit(
    *,
    preview_port: int = DEFAULT_PREVIEW_PORT,
    port_name: str = PREVIEW_PORT_NAME,
    script_path: str = f"{reach_bridge.DEFAULT_GUEST_LIB_DIR}/reach_guest.py",
    python_executable: str = "/usr/bin/python3",
    user: str | None = None,
) -> str:
    """Return the hardened ``sandbox-preview-bridge.service`` systemd unit.

    Reuses ``reach_guest.py`` to accept host-initiated multiplexed streams over
    ``org.amplifier.preview`` and forward strictly to guest ``127.0.0.1:<preview_port>``.
    Rejects reserved internal guest ports (``1080``, ``7331``) fail-closed.
    """
    validated_port = _validate_preview_port(preview_port)
    validated_port_name = _validate_preview_port_name(port_name)
    validated_script = ubuntu_reach.validate_guest_abs_path(script_path, "script_path")
    validated_python = ubuntu_reach.validate_guest_abs_path(python_executable, "python_executable")
    user_lines: list[str] = []
    if user is not None:
        validated_user = reach_bridge._validate_user(user)
        user_lines.extend([f"User={validated_user}", f"Group={validated_user}"])
    lines = [
        "[Unit]",
        "Description=Sandbox host-to-guest DTU preview virtio-serial bridge",
        f"After=local-fs.target {DOCKER_SERVICE}",
        f"Wants={DOCKER_SERVICE}",
        "",
        "[Service]",
        "Type=simple",
        *user_lines,
        (
            f"ExecStart={validated_python} -I {validated_script} "
            f"--host {reach_guest.DEFAULT_TARGET_HOST} --port {validated_port} --port-name {validated_port_name}"
        ),
        "Restart=always",
        "RestartSec=1",
        "NoNewPrivileges=yes",
        "PrivateTmp=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        "",
    ]
    return "\n".join(lines)


def dtu_guest_files(
    *,
    policy: str = "none",
    preview_port: int = DEFAULT_PREVIEW_PORT,
    port_name: str = PREVIEW_PORT_NAME,
    lib_dir: str = reach_bridge.DEFAULT_GUEST_LIB_DIR,
    proxy_url: str = DEFAULT_DOCKER_HTTP_PROXY_URL,
    no_proxy: str = DEFAULT_DOCKER_NO_PROXY,
    container_proxy_url: str = DEFAULT_CONTAINER_PROXY_URL,
    container_no_proxy: str = DEFAULT_CONTAINER_NO_PROXY,
    bridge_user: str | None = None,
    include_bridge_scripts: bool = True,
    bind_ip: str = DEFAULT_DOCKER_BIND_IP,
    bridge_cidr: str | None = DEFAULT_DOCKER_BRIDGE_CIDR,
    address_pool_base: str | None = DEFAULT_DOCKER_POOL_BASE,
    log_max_size: str = DEFAULT_LOG_MAX_SIZE,
    log_max_file: int = DEFAULT_LOG_MAX_FILE,
) -> dict[str, str]:
    """Return guest file paths and contents for opt-in DTU-in-Guest provisioning."""
    if type(include_bridge_scripts) is not bool:
        raise ValueError(f"include_bridge_scripts must be a bool; got {include_bridge_scripts!r}")
    validated_policy = _validate_policy(policy)
    validated_port = _validate_preview_port(preview_port, proxy_url=proxy_url)
    validated_port_name = _validate_preview_port_name(port_name)
    validated_lib = ubuntu_reach.validate_guest_abs_path(lib_dir, "lib_dir")
    daemon_json = docker_daemon_config(
        bind_ip=bind_ip,
        log_max_size=log_max_size,
        log_max_file=log_max_file,
        bridge_cidr=bridge_cidr,
        address_pool_base=address_pool_base,
    )
    dropin = docker_proxy_dropin(policy=validated_policy, proxy_url=proxy_url, no_proxy=no_proxy)
    proxy_profile = guest_proxy_profile_script(policy=validated_policy, proxy_url=proxy_url, no_proxy=no_proxy)
    docker_client_proxy_config(
        policy=validated_policy,
        container_proxy_url=container_proxy_url,
        no_proxy=container_no_proxy,
    )
    _validate_container_proxy_consistency(
        bridge_cidr=bridge_cidr,
        container_proxy_url=container_proxy_url,
        proxy_url=proxy_url,
        policy=validated_policy,
    )
    script_path = f"{validated_lib}/reach_guest.py"
    preview_unit = preview_bridge_systemd_unit(
        preview_port=validated_port,
        port_name=validated_port_name,
        script_path=script_path,
        user=bridge_user,
    )

    files: dict[str, str] = {DOCKER_DAEMON_CONFIG_PATH: daemon_json}
    if dropin is not None:
        files[DOCKER_PROXY_DROPIN_PATH] = dropin
    if proxy_profile is not None:
        files[GUEST_PROXY_PROFILE_PATH] = proxy_profile
    # Never overwrite /root/.docker/config.json or /home/sandbox/.docker/config.json via
    # cloud-init write_files: write_files would clobber pre-existing Docker client settings
    # (e.g. auths/credsStore) and runs before users_groups creates /home/sandbox.
    # dtu_provision_script() merges only the "proxies" key safely in runcmd instead.
    if include_bridge_scripts:
        network_stream_file = network_stream.__file__
        if network_stream_file is None:
            raise RuntimeError("Unable to locate sandbox_computer.engines.network_stream source file")
        files[f"{validated_lib}/network_stream.py"] = Path(network_stream_file).read_text(encoding="utf-8")
        files[script_path] = reach_guest.guest_acceptor_script(port=validated_port, port_name=validated_port_name)
    files[PREVIEW_BRIDGE_UNIT_PATH] = preview_unit
    return files


def dtu_write_files(
    *,
    policy: str = "none",
    preview_port: int = DEFAULT_PREVIEW_PORT,
    port_name: str = PREVIEW_PORT_NAME,
    lib_dir: str = reach_bridge.DEFAULT_GUEST_LIB_DIR,
    proxy_url: str = DEFAULT_DOCKER_HTTP_PROXY_URL,
    no_proxy: str = DEFAULT_DOCKER_NO_PROXY,
    container_proxy_url: str = DEFAULT_CONTAINER_PROXY_URL,
    container_no_proxy: str = DEFAULT_CONTAINER_NO_PROXY,
    bridge_user: str | None = None,
    include_bridge_scripts: bool = True,
    bind_ip: str = DEFAULT_DOCKER_BIND_IP,
    bridge_cidr: str | None = DEFAULT_DOCKER_BRIDGE_CIDR,
    address_pool_base: str | None = DEFAULT_DOCKER_POOL_BASE,
    log_max_size: str = DEFAULT_LOG_MAX_SIZE,
    log_max_file: int = DEFAULT_LOG_MAX_FILE,
) -> list[dict[str, str]]:
    """Return cloud-init ``write_files`` entries for opt-in DTU-in-Guest provisioning."""
    files = dtu_guest_files(
        policy=policy,
        preview_port=preview_port,
        port_name=port_name,
        lib_dir=lib_dir,
        proxy_url=proxy_url,
        no_proxy=no_proxy,
        container_proxy_url=container_proxy_url,
        container_no_proxy=container_no_proxy,
        bridge_user=bridge_user,
        include_bridge_scripts=include_bridge_scripts,
        bind_ip=bind_ip,
        bridge_cidr=bridge_cidr,
        address_pool_base=address_pool_base,
        log_max_size=log_max_size,
        log_max_file=log_max_file,
    )
    entries: list[dict[str, str]] = []
    for path, content in files.items():
        permissions = SCRIPT_PERMISSIONS if path.endswith(".py") else CONFIG_PERMISSIONS
        encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
        entries.append(
            {
                "path": path,
                "owner": FILE_OWNER,
                "permissions": permissions,
                "encoding": "b64",
                "content": encoded,
            }
        )
    return entries


def compose_write_files(*groups: list[dict[str, str]]) -> list[dict[str, str]]:
    """Merge cloud-init ``write_files`` lists (e.g. ``ubuntu_reach`` + ``ubuntu_dtu``) fail-closed.

    Rejects duplicate paths with conflicting metadata or content; deduplicates byte-identical entries.
    """
    merged: list[dict[str, str]] = []
    by_path: dict[str, dict[str, str]] = {}
    for group in groups:
        for entry in group:
            if not isinstance(entry, dict):
                raise ValueError(f"Invalid write_files entry (expected dict): {entry!r}")
            path = entry.get("path")
            if not isinstance(path, str) or not path:
                raise ValueError(f"Invalid write_files entry missing path: {entry!r}")
            existing = by_path.get(path)
            if existing is not None:
                if existing != entry:
                    raise ValueError(
                        f"Conflicting cloud-init write_files entry for {path!r}; "
                        "pass include_bridge_scripts=False when composing DTU alongside ubuntu_reach."
                    )
                continue
            by_path[path] = entry
            merged.append(entry)
    return merged


_DOCKER_CONFIG_SET_PY = r"""
import json, os, pwd, secrets, stat, sys

target, owner, http_proxy, no_proxy = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
parent, name = os.path.dirname(target), os.path.basename(target)
home = os.path.dirname(parent)

if os.path.islink(home):
    raise SystemExit(f"sandbox-dtu: refusing symlink home directory: {home}")
if not os.path.isdir(home):
    raise SystemExit(f"sandbox-dtu: home directory missing: {home}")
if os.path.islink(parent):
    raise SystemExit(f"sandbox-dtu: refusing symlink directory: {parent}")

uid = gid = None
if owner and os.geteuid() == 0:
    pw = pwd.getpwnam(owner)
    uid, gid = pw.pw_uid, pw.pw_gid

created_parent = False
if not os.path.lexists(parent):
    try:
        os.mkdir(parent, 0o700)
        created_parent = True
    except FileExistsError:
        pass

dfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
try:
    if created_parent:
        if uid is not None and gid is not None:
            os.fchown(dfd, uid, gid)
        os.fchmod(dfd, 0o700)

    existing_stat = None
    data = {}
    try:
        st = os.lstat(name, dir_fd=dfd)
    except FileNotFoundError:
        pass
    else:
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise SystemExit(f"sandbox-dtu: refusing symlink or non-regular Docker config: {target}")
        rfd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
        with os.fdopen(rfd, "rb") as stream:
            rst = os.fstat(stream.fileno())
            if not stat.S_ISREG(rst.st_mode):
                raise SystemExit(f"sandbox-dtu: refusing non-regular Docker config: {target}")
            raw = stream.read(1048577)
        if len(raw) > 1048576:
            raise SystemExit(f"sandbox-dtu: Docker config exceeds 1 MiB limit: {target}")
        existing_stat = rst
        if raw.strip():
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise SystemExit(f"sandbox-dtu: Docker config must be a JSON object: {target}")
            data = parsed

    data["proxies"] = {
        "default": {
            "httpProxy": http_proxy,
            "httpsProxy": http_proxy,
            "noProxy": no_proxy,
        }
    }

    file_mode = stat.S_IMODE(existing_stat.st_mode) if existing_stat is not None else 0o600
    tmp_name = f".{name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    wfd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, file_mode, dir_fd=dfd)
    try:
        with os.fdopen(wfd, "wb") as out:
            out.write((json.dumps(data, indent=2) + "\n").encode("utf-8"))
            if uid is not None and gid is not None:
                os.fchown(out.fileno(), uid, gid)
            os.fchmod(out.fileno(), file_mode)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp_name, name, src_dir_fd=dfd, dst_dir_fd=dfd)
    except BaseException:
        try:
            os.unlink(tmp_name, dir_fd=dfd)
        except OSError:
            pass
        raise
finally:
    os.close(dfd)
""".strip()

_DOCKER_CONFIG_CLEAR_PY = r"""
import json, os, secrets, stat, sys

target = sys.argv[1]
parent, name = os.path.dirname(target), os.path.basename(target)
home = os.path.dirname(parent)

if os.path.islink(home):
    raise SystemExit(f"sandbox-dtu: refusing symlink home directory: {home}")
if os.path.islink(parent):
    raise SystemExit(f"sandbox-dtu: refusing symlink directory: {parent}")
if not os.path.lexists(parent):
    sys.exit(0)

dfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
try:
    try:
        st = os.lstat(name, dir_fd=dfd)
    except FileNotFoundError:
        sys.exit(0)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SystemExit(f"sandbox-dtu: refusing symlink or non-regular Docker config: {target}")
    rfd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    with os.fdopen(rfd, "rb") as stream:
        rst = os.fstat(stream.fileno())
        if not stat.S_ISREG(rst.st_mode):
            raise SystemExit(f"sandbox-dtu: refusing non-regular Docker config: {target}")
        raw = stream.read(1048577)
    if len(raw) > 1048576:
        raise SystemExit(f"sandbox-dtu: Docker config exceeds 1 MiB limit: {target}")
    if not raw.strip():
        os.unlink(name, dir_fd=dfd)
        sys.exit(0)
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise SystemExit(f"sandbox-dtu: Docker config must be a JSON object: {target}")
    had_proxies = "proxies" in data
    data.pop("proxies", None)
    if not data:
        os.unlink(name, dir_fd=dfd)
        sys.exit(0)
    if not had_proxies:
        sys.exit(0)
    file_mode = stat.S_IMODE(rst.st_mode)
    tmp_name = f".{name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    wfd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, file_mode, dir_fd=dfd)
    try:
        with os.fdopen(wfd, "wb") as out:
            out.write((json.dumps(data, indent=2) + "\n").encode("utf-8"))
            if os.geteuid() == 0:
                os.fchown(out.fileno(), rst.st_uid, rst.st_gid)
            os.fchmod(out.fileno(), file_mode)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp_name, name, src_dir_fd=dfd, dst_dir_fd=dfd)
    except BaseException:
        try:
            os.unlink(tmp_name, dir_fd=dfd)
        except OSError:
            pass
        raise
finally:
    os.close(dfd)
""".strip()


def _docker_client_config_clear_lines() -> list[str]:
    script_q = shlex.quote(_DOCKER_CONFIG_CLEAR_PY)
    return [
        "_sandbox_clear_docker_cfg() {",
        f'  /usr/bin/python3 -I -c {script_q} "$1"',
        "}",
        f"_sandbox_clear_docker_cfg {shlex.quote(DOCKER_ROOT_CLIENT_CONFIG_PATH)}",
        f"_sandbox_clear_docker_cfg {shlex.quote(DOCKER_SANDBOX_CLIENT_CONFIG_PATH)}",
    ]


def _docker_client_config_set_lines(container_proxy_url: str, container_no_proxy: str) -> list[str]:
    script_q = shlex.quote(_DOCKER_CONFIG_SET_PY)
    proxy_q = shlex.quote(container_proxy_url)
    no_proxy_q = shlex.quote(container_no_proxy)
    return [
        "_sandbox_merge_docker_cfg() {",
        f'  /usr/bin/python3 -I -c {script_q} "$1" "$2" {proxy_q} {no_proxy_q}',
        "}",
        f"_sandbox_merge_docker_cfg {shlex.quote(DOCKER_ROOT_CLIENT_CONFIG_PATH)} root",
        "if id sandbox >/dev/null 2>&1; then",
        f"  _sandbox_merge_docker_cfg {shlex.quote(DOCKER_SANDBOX_CLIENT_CONFIG_PATH)} sandbox",
        "fi",
    ]


def dtu_provision_script(
    *,
    policy: str = "none",
    start_services: bool = False,
    require_docker: bool = False,
    proxy_url: str = DEFAULT_DOCKER_HTTP_PROXY_URL,
    container_proxy_url: str = DEFAULT_CONTAINER_PROXY_URL,
    container_no_proxy: str = DEFAULT_CONTAINER_NO_PROXY,
    bridge_cidr: str | None = DEFAULT_DOCKER_BRIDGE_CIDR,
) -> str:
    """Return a single fail-fast POSIX ``sh -eu`` script for DTU guest systemd activation.

    Does not install ``docker.io`` or ``digital-twin-universe`` packages; expects a
    guest image with Docker preinstalled. Merges only the ``proxies`` key in
    Docker client ``config.json`` files (preserving unrelated keys and refusing
    symlinks fail-closed). When ``require_docker=True``, fails loudly via
    ``systemctl cat docker.service`` if ``docker.service`` is absent.
    """
    validated_policy = _validate_policy(policy)
    if type(start_services) is not bool:
        raise ValueError(f"start_services must be a bool; got {start_services!r}")
    if type(require_docker) is not bool:
        raise ValueError(f"require_docker must be a bool; got {require_docker!r}")
    validated_container_proxy = _validate_container_proxy_url(container_proxy_url)
    validated_container_no_proxy = _validate_container_no_proxy(container_no_proxy)
    _validate_container_proxy_consistency(
        bridge_cidr=bridge_cidr,
        container_proxy_url=validated_container_proxy,
        proxy_url=proxy_url,
        policy=validated_policy,
    )

    parts: list[str] = []
    if validated_policy == "none":
        parts.append(f"rm -f {DOCKER_PROXY_DROPIN_PATH} {GUEST_PROXY_PROFILE_PATH}")
        parts.extend(_docker_client_config_clear_lines())
    else:
        parts.extend(_docker_client_config_set_lines(validated_container_proxy, validated_container_no_proxy))
    parts.append("systemctl daemon-reload")
    parts.append(f"systemctl enable {PREVIEW_BRIDGE_SERVICE}")
    if start_services:
        parts.append(f"systemctl start {PREVIEW_BRIDGE_SERVICE}")
    if require_docker:
        parts.append(f"systemctl cat {DOCKER_SERVICE} >/dev/null")
        parts.append(f"systemctl enable {DOCKER_SERVICE}")
        if start_services:
            parts.append(f"systemctl restart {DOCKER_SERVICE}")
    else:
        parts.append(f"if systemctl cat {DOCKER_SERVICE} >/dev/null 2>&1; then")
        parts.append(f"  systemctl enable {DOCKER_SERVICE}")
        if start_services:
            parts.append(f"  systemctl restart {DOCKER_SERVICE}")
        parts.append("fi")
    return "\n".join(parts) + "\n"


def dtu_runcmd(
    *,
    policy: str = "none",
    start_services: bool = False,
    require_docker: bool = False,
    proxy_url: str = DEFAULT_DOCKER_HTTP_PROXY_URL,
    container_proxy_url: str = DEFAULT_CONTAINER_PROXY_URL,
    container_no_proxy: str = DEFAULT_CONTAINER_NO_PROXY,
    bridge_cidr: str | None = DEFAULT_DOCKER_BRIDGE_CIDR,
) -> list[list[str]]:
    """Return a single fail-fast cloud-init ``runcmd`` entry for DTU guest activation."""
    script = dtu_provision_script(
        policy=policy,
        start_services=start_services,
        require_docker=require_docker,
        proxy_url=proxy_url,
        container_proxy_url=container_proxy_url,
        container_no_proxy=container_no_proxy,
        bridge_cidr=bridge_cidr,
    )
    return [["sh", "-eu", "-c", script]]


def _render_write_files_yaml(entries: list[dict[str, str]]) -> str:
    blocks = [
        (
            f"  - path: {item['path']}\n"
            f"    owner: {item['owner']}\n"
            f"    permissions: '{item['permissions']}'\n"
            f"    encoding: {item['encoding']}\n"
            f"    content: {item['content']}"
        )
        for item in entries
    ]
    return "\n".join(blocks)


def _render_runcmd_yaml(commands: list[list[str]]) -> str:
    lines = ["  - [" + ", ".join(json.dumps(arg) for arg in argv) + "]" for argv in commands]
    return "\n".join(lines)


def render_dtu_cloud_config(
    *,
    policy: str = "none",
    preview_port: int = DEFAULT_PREVIEW_PORT,
    port_name: str = PREVIEW_PORT_NAME,
    lib_dir: str = reach_bridge.DEFAULT_GUEST_LIB_DIR,
    proxy_url: str = DEFAULT_DOCKER_HTTP_PROXY_URL,
    no_proxy: str = DEFAULT_DOCKER_NO_PROXY,
    container_proxy_url: str = DEFAULT_CONTAINER_PROXY_URL,
    container_no_proxy: str = DEFAULT_CONTAINER_NO_PROXY,
    bridge_user: str | None = None,
    include_bridge_scripts: bool = True,
    start_services: bool = False,
    require_docker: bool = False,
    bind_ip: str = DEFAULT_DOCKER_BIND_IP,
    bridge_cidr: str | None = DEFAULT_DOCKER_BRIDGE_CIDR,
    address_pool_base: str | None = DEFAULT_DOCKER_POOL_BASE,
    log_max_size: str = DEFAULT_LOG_MAX_SIZE,
    log_max_file: int = DEFAULT_LOG_MAX_FILE,
) -> str:
    """Render a standalone ``#cloud-config`` YAML document for DTU-in-Guest provisioning."""
    files_yaml = _render_write_files_yaml(
        dtu_write_files(
            policy=policy,
            preview_port=preview_port,
            port_name=port_name,
            lib_dir=lib_dir,
            proxy_url=proxy_url,
            no_proxy=no_proxy,
            container_proxy_url=container_proxy_url,
            container_no_proxy=container_no_proxy,
            bridge_user=bridge_user,
            include_bridge_scripts=include_bridge_scripts,
            bind_ip=bind_ip,
            bridge_cidr=bridge_cidr,
            address_pool_base=address_pool_base,
            log_max_size=log_max_size,
            log_max_file=log_max_file,
        )
    )
    runcmd_yaml = _render_runcmd_yaml(
        dtu_runcmd(
            policy=policy,
            start_services=start_services,
            require_docker=require_docker,
            proxy_url=proxy_url,
            container_proxy_url=container_proxy_url,
            container_no_proxy=container_no_proxy,
            bridge_cidr=bridge_cidr,
        )
    )
    return f"#cloud-config\nwrite_files:\n{files_yaml}\nruncmd:\n{runcmd_yaml}\n"


def _extract_existing_write_files(before_bootcmd: str) -> dict[str, str]:
    """Extract ``{path: b64_content}`` pairs from the cloud-init ``write_files:`` block."""
    marker = "\nwrite_files:\n"
    if marker not in before_bootcmd:
        return {}
    section = before_bootcmd.split(marker, 1)[1]
    result: dict[str, str] = {}
    current_path: str | None = None
    for line in section.splitlines():
        if line.startswith("  - path: "):
            current_path = line.removeprefix("  - path: ").strip()
            result[current_path] = ""
        elif current_path is not None and line.startswith("    content: "):
            result[current_path] = line.removeprefix("    content: ").strip()
    return result


def _parse_base_runcmd_script(runcmd_body: str) -> str:
    runcmd_line = runcmd_body.strip()
    unquoted_prefix = "- [sh, -eu, -c, "
    try:
        if runcmd_line.startswith(unquoted_prefix) and runcmd_line.endswith("]"):
            parsed = json.loads(runcmd_line[len(unquoted_prefix) : -1])
            if isinstance(parsed, str):
                return parsed
        elif runcmd_line.startswith("- [") and runcmd_line.endswith("]"):
            argv = json.loads(runcmd_line[2:])
            if (
                isinstance(argv, list)
                and len(argv) == 4
                and argv[:3] == ["sh", "-eu", "-c"]
                and isinstance(argv[3], str)
            ):
                return argv[3]
    except ValueError as error:
        raise SandboxComputerError(
            "source-seed-failed",
            "Base Ubuntu cloud-init user-data has an unparseable runcmd entry.",
            "Inspect ubuntu_command.USER_DATA before composing DTU guest units.",
        ) from error
    raise SandboxComputerError(
        "source-seed-failed",
        "Base Ubuntu cloud-init user-data has an unexpected runcmd structure.",
        "Inspect ubuntu_command.USER_DATA before composing DTU guest units.",
    )


def _extract_exec_flag(unit_text: str, flag: str) -> str | None:
    prefix = f"{flag}="
    for line in unit_text.splitlines():
        if line.startswith("ExecStart="):
            argv = shlex.split(line.removeprefix("ExecStart="))
            for idx, token in enumerate(argv):
                if token == flag and idx + 1 < len(argv):
                    return argv[idx + 1]
                if token.startswith(prefix):
                    return token.removeprefix(prefix)
    return None


def _verify_existing_seed_compatibility(
    existing_files: dict[str, str],
    validated_policy: str,
    validated_port: int,
    validated_port_name: str,
    validated_lib: str,
) -> bool:
    """Validate policy/channel compatibility against an existing seed and return whether bridge scripts are needed."""
    reach_unit_b64 = existing_files.get("/etc/systemd/system/amplifier-reach.service")
    if reach_unit_b64:
        reach_unit = base64.b64decode(reach_unit_b64, validate=True).decode("utf-8")
        reach_has_proxy = "AMPLIFIER_REACH_PROXY=" in reach_unit
        if reach_has_proxy != (validated_policy == "internet-only"):
            reach_policy = "internet-only" if reach_has_proxy else "none"
            raise ValueError(
                f"Network policy mismatch between existing Reach unit ({reach_policy!r}) "
                f"and DTU policy ({validated_policy!r})."
            )
    reach_bridge_b64 = existing_files.get("/etc/systemd/system/amplifier-reach-bridge.service")
    if reach_bridge_b64:
        reach_bridge_unit = base64.b64decode(reach_bridge_b64, validate=True).decode("utf-8")
        if _extract_exec_flag(reach_bridge_unit, "--port-name") == validated_port_name:
            raise ValueError(
                f"Preview port_name {validated_port_name!r} collides with existing Reach bridge port name."
            )
        reach_port = _extract_exec_flag(reach_bridge_unit, "--port")
        if reach_port is not None and reach_port.isdigit() and int(reach_port) == validated_port:
            raise ValueError(f"Preview port {validated_port} collides with existing Reach bridge target port.")

    has_net_stream = f"{validated_lib}/network_stream.py" in existing_files
    has_reach_guest = f"{validated_lib}/reach_guest.py" in existing_files
    if has_net_stream != has_reach_guest:
        raise ValueError(
            f"Base seed has partial bridge scripts under {validated_lib!r}; expected both or neither of "
            "network_stream.py and reach_guest.py."
        )
    return not (has_net_stream and has_reach_guest)


def compose_seed_files(
    base_seed: dict[str, bytes],
    *,
    policy: str = "none",
    preview_port: int = DEFAULT_PREVIEW_PORT,
    port_name: str = PREVIEW_PORT_NAME,
    lib_dir: str = reach_bridge.DEFAULT_GUEST_LIB_DIR,
    proxy_url: str = DEFAULT_DOCKER_HTTP_PROXY_URL,
    no_proxy: str = DEFAULT_DOCKER_NO_PROXY,
    container_proxy_url: str = DEFAULT_CONTAINER_PROXY_URL,
    container_no_proxy: str = DEFAULT_CONTAINER_NO_PROXY,
    bridge_user: str | None = None,
    start_services: bool = False,
    require_docker: bool = False,
    bind_ip: str = DEFAULT_DOCKER_BIND_IP,
    bridge_cidr: str | None = DEFAULT_DOCKER_BRIDGE_CIDR,
    address_pool_base: str | None = DEFAULT_DOCKER_POOL_BASE,
    log_max_size: str = DEFAULT_LOG_MAX_SIZE,
    log_max_file: int = DEFAULT_LOG_MAX_FILE,
) -> dict[str, bytes]:
    """Compose opt-in DTU-in-Guest provisioning onto an ``ubuntu_command`` or ``ubuntu_reach`` seed.

    Automatically reuses existing ``network_stream.py`` + ``reach_guest.py`` when composing
    onto an ``ubuntu_reach.seed_files`` seed, enforces policy/port/channel consistency
    fail-closed, and orders DTU activation strictly before ``qemu-guest-agent.service``
    readiness.
    """
    validated_policy = _validate_policy(policy)
    validated_port = _validate_preview_port(preview_port, proxy_url=proxy_url)
    validated_lib = ubuntu_reach.validate_guest_abs_path(lib_dir, "lib_dir")
    validated_port_name = _validate_preview_port_name(port_name)
    dtu_script = dtu_provision_script(
        policy=validated_policy,
        start_services=start_services,
        require_docker=require_docker,
        proxy_url=proxy_url,
        container_proxy_url=container_proxy_url,
        container_no_proxy=container_no_proxy,
        bridge_cidr=bridge_cidr,
    )
    if not isinstance(base_seed, dict) or "user-data" not in base_seed or not isinstance(base_seed["user-data"], bytes):
        raise ValueError("base_seed must be a seed dictionary containing bytes 'user-data'")

    base_user_data = base_seed["user-data"].decode("utf-8")
    bootcmd_marker = "\nbootcmd:\n"
    runcmd_marker = "\nruncmd:\n"
    if bootcmd_marker not in base_user_data or runcmd_marker not in base_user_data:
        raise SandboxComputerError(
            "source-seed-failed",
            "Base Ubuntu cloud-init user-data is missing the expected bootcmd/runcmd sections.",
            "Inspect ubuntu_command.USER_DATA before composing DTU guest units.",
        )

    before_bootcmd, rest = base_user_data.split(bootcmd_marker, 1)
    bootcmd_body, runcmd_body = rest.split(runcmd_marker, 1)
    existing_files = _extract_existing_write_files(before_bootcmd)
    include_scripts = _verify_existing_seed_compatibility(
        existing_files,
        validated_policy,
        validated_port,
        validated_port_name,
        validated_lib,
    )
    new_entries = dtu_write_files(
        policy=validated_policy,
        preview_port=validated_port,
        port_name=validated_port_name,
        lib_dir=validated_lib,
        proxy_url=proxy_url,
        no_proxy=no_proxy,
        container_proxy_url=container_proxy_url,
        container_no_proxy=container_no_proxy,
        bridge_user=bridge_user,
        include_bridge_scripts=include_scripts,
        bind_ip=bind_ip,
        bridge_cidr=bridge_cidr,
        address_pool_base=address_pool_base,
        log_max_size=log_max_size,
        log_max_file=log_max_file,
    )
    for entry in new_entries:
        if entry["path"] in existing_files:
            raise ValueError(f"Base seed already contains conflicting write_files path: {entry['path']!r}")

    base_install_script = _parse_base_runcmd_script(runcmd_body)
    qga_start = "systemctl start qemu-guest-agent.service"
    if qga_start not in base_install_script:
        raise SandboxComputerError(
            "source-seed-failed",
            "Base Ubuntu install script is missing qemu-guest-agent startup.",
            "Inspect ubuntu_command.INSTALL before composing DTU guest units.",
        )
    before_qga, after_qga = base_install_script.split(qga_start, 1)
    combined_install_script = f"{before_qga.rstrip()}\n{dtu_script.rstrip()}\n{qga_start}{after_qga}"
    files_yaml = _render_write_files_yaml(new_entries)
    runcmd_yaml = _render_runcmd_yaml([["sh", "-eu", "-c", combined_install_script]])
    combined = f"{before_bootcmd}\n{files_yaml}{bootcmd_marker}{bootcmd_body}{runcmd_marker}{runcmd_yaml}\n"

    result = dict(base_seed)
    result["user-data"] = combined.encode("utf-8")
    return result


def seed_files(
    recipe: dict,
    packages: list[bytes],
    *,
    policy: str = "none",
    preview_port: int = DEFAULT_PREVIEW_PORT,
    port_name: str = PREVIEW_PORT_NAME,
    lib_dir: str = reach_bridge.DEFAULT_GUEST_LIB_DIR,
    proxy_url: str = DEFAULT_DOCKER_HTTP_PROXY_URL,
    no_proxy: str = DEFAULT_DOCKER_NO_PROXY,
    container_proxy_url: str = DEFAULT_CONTAINER_PROXY_URL,
    container_no_proxy: str = DEFAULT_CONTAINER_NO_PROXY,
    bridge_user: str | None = None,
    start_services: bool = False,
    require_docker: bool = False,
    bind_ip: str = DEFAULT_DOCKER_BIND_IP,
    bridge_cidr: str | None = DEFAULT_DOCKER_BRIDGE_CIDR,
    address_pool_base: str | None = DEFAULT_DOCKER_POOL_BASE,
    log_max_size: str = DEFAULT_LOG_MAX_SIZE,
    log_max_file: int = DEFAULT_LOG_MAX_FILE,
) -> dict[str, bytes]:
    """Compose opt-in DTU-in-Guest provisioning onto the offline ``ubuntu_command`` NoCloud seed."""
    # Validate all DTU inputs fail-closed before touching package seed rendering.
    dtu_write_files(
        policy=policy,
        preview_port=preview_port,
        port_name=port_name,
        lib_dir=lib_dir,
        proxy_url=proxy_url,
        no_proxy=no_proxy,
        container_proxy_url=container_proxy_url,
        container_no_proxy=container_no_proxy,
        bridge_user=bridge_user,
        include_bridge_scripts=True,
        bind_ip=bind_ip,
        bridge_cidr=bridge_cidr,
        address_pool_base=address_pool_base,
        log_max_size=log_max_size,
        log_max_file=log_max_file,
    )
    dtu_provision_script(
        policy=policy,
        start_services=start_services,
        require_docker=require_docker,
        proxy_url=proxy_url,
        container_proxy_url=container_proxy_url,
        container_no_proxy=container_no_proxy,
        bridge_cidr=bridge_cidr,
    )
    base = ubuntu_command.seed_files(recipe, packages)
    return compose_seed_files(
        base,
        policy=policy,
        preview_port=preview_port,
        port_name=port_name,
        lib_dir=lib_dir,
        proxy_url=proxy_url,
        no_proxy=no_proxy,
        container_proxy_url=container_proxy_url,
        container_no_proxy=container_no_proxy,
        bridge_user=bridge_user,
        start_services=start_services,
        require_docker=require_docker,
        bind_ip=bind_ip,
        bridge_cidr=bridge_cidr,
        address_pool_base=address_pool_base,
        log_max_size=log_max_size,
        log_max_file=log_max_file,
    )


def dtu_install_script(
    *,
    install_dir: str = DEFAULT_DTU_INSTALL_DIR,
    symlink_path: str = DEFAULT_DTU_SYMLINK,
    dtu_source: str = DEFAULT_DTU_SOURCE,
    proxy_url: str = DEFAULT_DOCKER_HTTP_PROXY_URL,
    container_proxy_url: str | None = DEFAULT_CONTAINER_PROXY_URL,
    container_no_proxy: str = DEFAULT_CONTAINER_NO_PROXY,
    bridge_cidr: str | None = DEFAULT_DOCKER_BRIDGE_CIDR,
    python_version: str = DEFAULT_DTU_PYTHON_VERSION,
) -> str:
    """Return a fail-fast POSIX ``sh -eu`` script installing Docker + DTU into a prep guest.

    Protects ``install_dir`` with an ownership marker (``.sandbox-computer-dtu``)
    checked before any side effects and re-verified before ``chmod -R -- a+rX``,
    configures temporary apt proxy settings cleaned on ``EXIT``, installs
    ``docker.io``, ``docker-compose-v2``, ``docker-buildx``, standalone ``uv``,
    and a Python 3.13+ ``digital-twin-universe`` venv, merges only the ``proxies``
    key in Docker client ``config.json`` files (preserving unrelated keys and
    refusing symlinks fail-closed), symlinks the CLI to ``symlink_path``, verifies
    ``docker compose version``, ``docker buildx version``, and
    ``digital-twin-universe check``, and restarts ``docker.service`` and
    ``sandbox-preview-bridge.service``.
    """
    validated_install = _validate_dtu_install_dir(install_dir)
    validated_symlink = _validate_dtu_symlink_path(symlink_path)
    if ubuntu_reach._paths_overlap(validated_symlink, validated_install) or ubuntu_reach._paths_overlap(
        validated_install, validated_symlink
    ):
        raise ValueError(f"symlink_path {validated_symlink!r} cannot overlap install_dir {validated_install!r}")
    validated_source = _validate_dtu_source(dtu_source)
    validated_proxy = _validate_http_proxy_url(proxy_url)
    validated_container_proxy = (
        _validate_container_proxy_url(container_proxy_url) if container_proxy_url is not None else None
    )
    validated_container_no_proxy = _validate_container_no_proxy(container_no_proxy)
    _validate_container_proxy_consistency(
        bridge_cidr=bridge_cidr,
        container_proxy_url=validated_container_proxy,
        proxy_url=validated_proxy,
        policy="internet-only",
    )
    validated_python = _validate_dtu_python_version(python_version)

    proxy_port = _proxy_port(validated_proxy)
    apt_proxy_url = f"socks5h://127.0.0.1:{proxy_port}"

    install_q = shlex.quote(validated_install)
    symlink_q = shlex.quote(validated_symlink)
    source_q = shlex.quote(validated_source)
    proxy_q = shlex.quote(validated_proxy)
    apt_proxy_q = shlex.quote(apt_proxy_url)
    python_q = shlex.quote(validated_python)
    apt_proxy_opts = f"-o Acquire::http::Proxy={apt_proxy_q} -o Acquire::https::Proxy={apt_proxy_q}"

    lines = [
        "#!/bin/sh",
        "set -eu",
        "umask 022",
        f"install_dir={install_q}",
        f'install_marker="$install_dir/{_DTU_OWNER_MARKER}"',
        f"symlink_path={symlink_q}",
        'if [ -L "$install_dir" ]; then',
        "  printf 'sandbox-dtu: install_dir must not be a symlink: %s\\n' \"$install_dir\" >&2",
        "  exit 1",
        'elif [ -e "$install_dir" ]; then',
        '  if [ ! -d "$install_dir" ] || [ -L "$install_marker" ] || [ ! -f "$install_marker" ]; then',
        "    printf 'sandbox-dtu: refusing to modify pre-existing unowned install_dir: %s\\n' \"$install_dir\" >&2",
        "    exit 1",
        "  fi",
        "else",
        '  mkdir -p -- "$install_dir"',
        "  printf 'sandbox-computer-dtu\\n' > \"$install_marker\"",
        "fi",
        'apt_proxy_conf="/etc/apt/apt.conf.d/99sandbox-dtu-proxy"',
        'uv_installer="$install_dir/.uv-install.sh"',
        "cleanup() {",
        '  rm -f "$apt_proxy_conf" "$uv_installer"',
        "}",
        "trap cleanup EXIT",
        f'printf \'Acquire::http::Proxy "%s";\\nAcquire::https::Proxy "%s";\\n\' {apt_proxy_q} {apt_proxy_q} > "$apt_proxy_conf"',
        "export DEBIAN_FRONTEND=noninteractive",
        f"export HTTP_PROXY={proxy_q}",
        f"export HTTPS_PROXY={proxy_q}",
        f"export http_proxy={proxy_q}",
        f"export https_proxy={proxy_q}",
        "export NO_PROXY='127.0.0.1,localhost'",
        "export no_proxy='127.0.0.1,localhost'",
        f"apt-get {apt_proxy_opts} update",
        f"apt-get {apt_proxy_opts} install -y --no-install-recommends ca-certificates curl git docker.io docker-compose-v2 docker-buildx",
        "if id sandbox >/dev/null 2>&1; then",
        "  usermod -aG docker sandbox",
        "fi",
    ]
    proxy_profile_text = guest_proxy_profile_script(policy="internet-only", proxy_url=validated_proxy)
    assert proxy_profile_text is not None
    proxy_profile_q = shlex.quote(proxy_profile_text)
    lines.extend(
        [
            "mkdir -p /etc/profile.d",
            f"printf '%s' {proxy_profile_q} > {GUEST_PROXY_PROFILE_PATH}",
            f"chmod 0644 {GUEST_PROXY_PROFILE_PATH}",
        ]
    )
    if validated_container_proxy is not None:
        lines.extend(_docker_client_config_set_lines(validated_container_proxy, validated_container_no_proxy))
    lines.extend(
        [
            'export UV_INSTALL_DIR="$install_dir/bin"',
            "export UV_NO_MODIFY_PATH=1",
            'export UV_PYTHON_INSTALL_DIR="$install_dir/python"',
            'export UV_CACHE_DIR="$install_dir/.uv-cache"',
            'mkdir -p -- "$UV_INSTALL_DIR" "$UV_PYTHON_INSTALL_DIR"',
            'if [ ! -x "$install_dir/bin/uv" ]; then',
            '  curl -fsSL https://astral.sh/uv/install.sh -o "$uv_installer"',
            '  sh "$uv_installer"',
            '  rm -f "$uv_installer"',
            "fi",
            'uv_bin="$install_dir/bin/uv"',
            f'"$uv_bin" python install {python_q}',
            f'"$uv_bin" venv --clear --python {python_q} "$install_dir/.venv"',
            f'"$uv_bin" pip install --python "$install_dir/.venv/bin/python" {source_q}',
            'rm -rf "$install_dir/.uv-cache"',
            'if [ ! -x "$install_dir/.venv/bin/digital-twin-universe" ]; then',
            "  printf 'sandbox-dtu: installed venv missing digital-twin-universe executable\\n' >&2",
            "  exit 1",
            "fi",
            'mkdir -p -- "$(dirname "$symlink_path")"',
            'ln -sfn "$install_dir/.venv/bin/digital-twin-universe" "$symlink_path"',
            'if [ -L "$install_dir" ] || [ -L "$install_marker" ] || [ ! -f "$install_marker" ]; then',
            "  printf 'sandbox-dtu: install_dir ownership marker missing or invalid: %s\\n' \"$install_dir\" >&2",
            "  exit 1",
            "fi",
            'chmod -R -- a+rX "$install_dir"',
            "apt-get clean",
            "rm -rf /var/lib/apt/lists/*",
            "systemctl daemon-reload",
            f"systemctl enable {DOCKER_SERVICE}",
            f"systemctl restart {DOCKER_SERVICE}",
            f"if systemctl cat {PREVIEW_BRIDGE_SERVICE} >/dev/null 2>&1; then",
            f"  systemctl enable {PREVIEW_BRIDGE_SERVICE}",
            f"  systemctl restart {PREVIEW_BRIDGE_SERVICE}",
            "fi",
            "docker compose version",
            "docker buildx version",
            '"$symlink_path" check',
        ]
    )
    return "\n".join(lines) + "\n"


def boot_spec(
    base: BootSpec,
    *,
    policy: str = "none",
    preview_port: int = DEFAULT_PREVIEW_PORT,
    port_name: str = PREVIEW_PORT_NAME,
    proxy_url: str = DEFAULT_DOCKER_HTTP_PROXY_URL,
    container_proxy_url: str = DEFAULT_CONTAINER_PROXY_URL,
    bridge_cidr: str | None = DEFAULT_DOCKER_BRIDGE_CIDR,
    answer_iso: Path | None = None,
    memory_mb: int | None = None,
    preview_channel: bool = True,
) -> BootSpec:
    """Return a copy of ``base`` configured for opt-in DTU-in-Guest booting.

    Sets ``BootSpec.preview_channel`` (default ``True``) so ``QemuEngine.start``
    and ``lifecycle.mutate`` attach ``org.amplifier.preview`` automatically while
    keeping ``v0.20`` serialization byte-identical whenever ``preview_channel=False``.
    Enforces single-source consistency with ``DEFAULT_CONTAINER_PROXY_LISTEN``
    (bound by ``lifecycle.mutate`` on ``internet-only`` starts/resumes).
    """
    if not isinstance(base, BootSpec):
        raise ValueError(f"Expected a BootSpec instance; got {type(base).__name__}")
    validated_policy = _validate_policy(policy)
    validated_port = _validate_preview_port(preview_port, proxy_url=proxy_url)
    validated_port_name = _validate_preview_port_name(port_name)
    validated_proxy = _validate_http_proxy_url(proxy_url)
    validated_container_proxy = _validate_container_proxy_url(container_proxy_url)
    _validate_container_proxy_consistency(
        bridge_cidr=bridge_cidr,
        container_proxy_url=validated_container_proxy,
        proxy_url=validated_proxy,
        policy=validated_policy,
        require_default_listen=True,
    )
    if type(preview_channel) is not bool:
        raise ValueError(f"preview_channel must be a bool; got {preview_channel!r}")
    if memory_mb is not None and (type(memory_mb) is not int or not (_MIN_MEMORY_MB <= memory_mb <= _MAX_MEMORY_MB)):
        raise ValueError(
            f"memory_mb must be an integer between {_MIN_MEMORY_MB} and {_MAX_MEMORY_MB}; got {memory_mb!r}"
        )

    deviations = list(base.deviations)
    if validated_policy == "internet-only":
        deviations.append(
            f"Embedded opt-in DTU-in-Guest dockerd configuration (daemon image-pull proxy {validated_proxy} "
            f"via network_proxy=true; container build/runtime egress proxied via {validated_container_proxy}; "
            "loopback-only container port binding for default and Compose bridges; requires guest image with "
            "docker.io/digital-twin-universe preinstalled) and host-initiator preview bridge "
            f"({validated_port_name} -> 127.0.0.1:{validated_port}; preview_channel={preview_channel})."
        )
    else:
        deviations.append(
            "Embedded opt-in DTU-in-Guest offline dockerd configuration (zero proxy, loopback-only container "
            "port binding for default and Compose bridges; requires guest image with "
            "docker.io/digital-twin-universe preinstalled) and host-initiator preview bridge "
            f"({validated_port_name} -> 127.0.0.1:{validated_port}; preview_channel={preview_channel})."
        )
    updates: dict[str, Any] = {
        "network_proxy": validated_policy == "internet-only",
        "preview_channel": preview_channel,
        "deviations": deviations,
    }
    if memory_mb is not None:
        updates["memory_mb"] = memory_mb
    if answer_iso is not None:
        updates["answer_iso"] = Path(answer_iso)
    return base.model_copy(update=updates)
