"""Opt-in cloud-init provisioning helpers for DTU-in-Guest Ubuntu 24.04 sandboxes.

Standard library only (plus internal sandbox_computer helpers). Keeps the default
``ubuntu_command`` baseline preparation and persisted ``v0.20`` schemas untouched
while providing fail-closed cloud-init ``write_files`` / ``runcmd`` generation for:

- Guest-local ``dockerd`` configuration (``/etc/docker/daemon.json``) with
  loopback-only container port binding for both the default bridge (``ip``) and
  Docker Compose user-defined bridge networks
  (``default-network-opts.bridge["com.docker.network.bridge.host_binding_ipv4"]``),
  bounded log rotation, and no TCP daemon socket exposure.
- A ``docker.service`` proxy drop-in (``/etc/systemd/system/docker.service.d/sandbox-proxy.conf``)
  configured strictly when ``policy="internet-only"`` (routing ``dockerd`` daemon
  image pulls through Sandbox's fail-closed host gateway HTTP ``CONNECT`` proxy at
  ``http://127.0.0.1:1080``) and omitted/removed when ``policy="none"``. Container
  build-time and runtime egress is not automatically proxied by ``docker.service``
  and requires explicit guest-proxy configuration.
- A host-initiator-only virtio-serial preview port forwarder
  (``sandbox-preview-bridge.service``) reusing ``reach_guest.py`` on
  ``org.amplifier.preview`` -> guest ``127.0.0.1:<preview_port>``. The matching
  opt-in host transport is wired in ``QemuEngine.start(..., preview_channel=True)``
  and ``QemuEngine.open_preview_bridge(identity)``.

Scope note: this module configures guest ``dockerd``, its proxy drop-in, and the
preview bridge; it does not install ``docker.io`` or ``digital-twin-universe``
packages at boot. Use a guest image with ``docker.io`` and
``digital-twin-universe`` preinstalled, and pass ``require_docker=True`` to fail
cloud-init loudly before ``qemu-guest-agent.service`` readiness if
``docker.service`` is absent.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
import re
import shlex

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
DEFAULT_LOG_MAX_SIZE = "10m"
DEFAULT_LOG_MAX_FILE = 3

DOCKER_DAEMON_CONFIG_PATH = "/etc/docker/daemon.json"
DOCKER_PROXY_DROPIN_PATH = "/etc/systemd/system/docker.service.d/sandbox-proxy.conf"
PREVIEW_BRIDGE_UNIT_PATH = "/etc/systemd/system/sandbox-preview-bridge.service"
PREVIEW_BRIDGE_SERVICE = "sandbox-preview-bridge.service"
DOCKER_SERVICE = "docker.service"

SCRIPT_PERMISSIONS = ubuntu_reach.SCRIPT_PERMISSIONS
CONFIG_PERMISSIONS = ubuntu_reach.UNIT_PERMISSIONS
UNIT_PERMISSIONS = ubuntu_reach.UNIT_PERMISSIONS
FILE_OWNER = ubuntu_reach.FILE_OWNER

_HTTP_LOOPBACK_PROXY_RE = re.compile(r"^http://127\.0\.0\.1:([1-9][0-9]{0,4})$")
_LOG_MAX_SIZE_RE = re.compile(r"^[1-9][0-9]{0,3}[kmg]$")
_ALLOWED_NO_PROXY_TOKENS = frozenset({"127.0.0.1", "localhost", "::1"})
_RESERVED_PREVIEW_PORT_NAMES = frozenset(
    {
        network_stream.PORT_NAME,
        "org.qemu.guest_agent.0",
        reach_bridge.REACH_PORT_NAME,
    }
)

__all__ = [
    "CONFIG_PERMISSIONS",
    "DEFAULT_DOCKER_BIND_IP",
    "DEFAULT_DOCKER_HTTP_PROXY_URL",
    "DEFAULT_DOCKER_NO_PROXY",
    "DEFAULT_LOG_MAX_FILE",
    "DEFAULT_LOG_MAX_SIZE",
    "DEFAULT_PREVIEW_PORT",
    "DOCKER_DAEMON_CONFIG_PATH",
    "DOCKER_PROXY_DROPIN_PATH",
    "DOCKER_SERVICE",
    "FILE_OWNER",
    "GUEST_PROXY_PORT",
    "PREVIEW_BRIDGE_SERVICE",
    "PREVIEW_BRIDGE_UNIT_PATH",
    "PREVIEW_PORT_NAME",
    "RESERVED_PREVIEW_PORTS",
    "SCRIPT_PERMISSIONS",
    "UNIT_PERMISSIONS",
    "boot_spec",
    "compose_seed_files",
    "compose_write_files",
    "docker_daemon_config",
    "docker_proxy_dropin",
    "dtu_guest_files",
    "dtu_provision_script",
    "dtu_runcmd",
    "dtu_write_files",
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


def docker_daemon_config(
    *,
    bind_ip: str = DEFAULT_DOCKER_BIND_IP,
    log_max_size: str = DEFAULT_LOG_MAX_SIZE,
    log_max_file: int = DEFAULT_LOG_MAX_FILE,
) -> str:
    """Return safe guest ``/etc/docker/daemon.json`` JSON text.

    Binds published container ports to loopback ``127.0.0.1`` by default for both
    the default bridge (``ip``) and Docker Compose user-defined bridge networks
    (``default-network-opts.bridge["com.docker.network.bridge.host_binding_ipv4"]``),
    bounds ``json-file`` log growth, and intentionally omits ``hosts`` so Ubuntu's
    ``docker.service`` ``-H fd://`` Unix-socket activation stays intact without
    exposing any TCP ``dockerd`` listener.
    """
    validated_ip = _validate_bind_ip(bind_ip)
    validated_size, validated_files = _validate_log_options(log_max_size, log_max_file)
    payload: dict[str, object] = {
        "ip": validated_ip,
        "default-network-opts": {
            "bridge": {
                "com.docker.network.bridge.host_binding_ipv4": validated_ip,
            }
        },
        "log-driver": "json-file",
        "log-opts": {
            "max-size": validated_size,
            "max-file": validated_files,
        },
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
    gateway HTTP ``CONNECT`` proxy; container build-time and runtime egress is not
    automatically proxied by this drop-in and requires explicit guest-proxy
    configuration. Validates ``proxy_url`` and ``no_proxy`` fail-closed even when
    ``policy="none"``, returning ``None`` for ``policy="none"`` so offline guests
    receive zero proxy settings.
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
    bridge_user: str | None = None,
    include_bridge_scripts: bool = True,
    bind_ip: str = DEFAULT_DOCKER_BIND_IP,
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
    daemon_json = docker_daemon_config(bind_ip=bind_ip, log_max_size=log_max_size, log_max_file=log_max_file)
    dropin = docker_proxy_dropin(policy=validated_policy, proxy_url=proxy_url, no_proxy=no_proxy)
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
    bridge_user: str | None = None,
    include_bridge_scripts: bool = True,
    bind_ip: str = DEFAULT_DOCKER_BIND_IP,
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
        bridge_user=bridge_user,
        include_bridge_scripts=include_bridge_scripts,
        bind_ip=bind_ip,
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


def dtu_provision_script(
    *,
    policy: str = "none",
    start_services: bool = False,
    require_docker: bool = False,
) -> str:
    """Return a single fail-fast POSIX ``sh -eu`` script for DTU guest systemd activation.

    Does not install ``docker.io`` or ``digital-twin-universe`` packages; expects a
    guest image with Docker preinstalled. When ``require_docker=True``, fails loudly
    via ``systemctl cat docker.service`` if ``docker.service`` is absent.
    """
    validated_policy = _validate_policy(policy)
    if type(start_services) is not bool:
        raise ValueError(f"start_services must be a bool; got {start_services!r}")
    if type(require_docker) is not bool:
        raise ValueError(f"require_docker must be a bool; got {require_docker!r}")

    parts: list[str] = []
    if validated_policy == "none":
        parts.append(f"rm -f {DOCKER_PROXY_DROPIN_PATH}")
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
) -> list[list[str]]:
    """Return a single fail-fast cloud-init ``runcmd`` entry for DTU guest activation."""
    script = dtu_provision_script(
        policy=policy,
        start_services=start_services,
        require_docker=require_docker,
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
    bridge_user: str | None = None,
    include_bridge_scripts: bool = True,
    start_services: bool = False,
    require_docker: bool = False,
    bind_ip: str = DEFAULT_DOCKER_BIND_IP,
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
            bridge_user=bridge_user,
            include_bridge_scripts=include_bridge_scripts,
            bind_ip=bind_ip,
            log_max_size=log_max_size,
            log_max_file=log_max_file,
        )
    )
    runcmd_yaml = _render_runcmd_yaml(
        dtu_runcmd(policy=policy, start_services=start_services, require_docker=require_docker)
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
    bridge_user: str | None = None,
    start_services: bool = False,
    require_docker: bool = False,
    bind_ip: str = DEFAULT_DOCKER_BIND_IP,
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
        bridge_user=bridge_user,
        include_bridge_scripts=include_scripts,
        bind_ip=bind_ip,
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
    bridge_user: str | None = None,
    start_services: bool = False,
    require_docker: bool = False,
    bind_ip: str = DEFAULT_DOCKER_BIND_IP,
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
        bridge_user=bridge_user,
        include_bridge_scripts=True,
        bind_ip=bind_ip,
        log_max_size=log_max_size,
        log_max_file=log_max_file,
    )
    dtu_provision_script(policy=policy, start_services=start_services, require_docker=require_docker)
    base = ubuntu_command.seed_files(recipe, packages)
    return compose_seed_files(
        base,
        policy=policy,
        preview_port=preview_port,
        port_name=port_name,
        lib_dir=lib_dir,
        proxy_url=proxy_url,
        no_proxy=no_proxy,
        bridge_user=bridge_user,
        start_services=start_services,
        require_docker=require_docker,
        bind_ip=bind_ip,
        log_max_size=log_max_size,
        log_max_file=log_max_file,
    )


def boot_spec(
    base: BootSpec,
    *,
    policy: str = "none",
    preview_port: int = DEFAULT_PREVIEW_PORT,
    port_name: str = PREVIEW_PORT_NAME,
    proxy_url: str = DEFAULT_DOCKER_HTTP_PROXY_URL,
) -> BootSpec:
    """Return a copy of ``base`` configured for opt-in DTU-in-Guest booting.

    Note: the matching host-side virtio-serial channel is attached opt-in via
    ``QemuEngine.start(..., preview_channel=True)`` and bridged via
    ``QemuEngine.open_preview_bridge(identity)`` without modifying persisted
    ``v0.20`` ``BootSpec`` fields.
    """
    if not isinstance(base, BootSpec):
        raise ValueError(f"Expected a BootSpec instance; got {type(base).__name__}")
    validated_policy = _validate_policy(policy)
    validated_port = _validate_preview_port(preview_port, proxy_url=proxy_url)
    validated_port_name = _validate_preview_port_name(port_name)
    validated_proxy = _validate_http_proxy_url(proxy_url)

    deviations = list(base.deviations)
    if validated_policy == "internet-only":
        deviations.append(
            f"Embedded opt-in DTU-in-Guest dockerd configuration (daemon image-pull proxy {validated_proxy} "
            "via network_proxy=true; container build/runtime egress requires explicit guest-proxy configuration; "
            "loopback-only container port binding for default and Compose bridges; requires guest image with "
            "docker.io/digital-twin-universe preinstalled) and host-initiator preview bridge "
            f"({validated_port_name} -> 127.0.0.1:{validated_port}; host transport requires preview_channel=True)."
        )
    else:
        deviations.append(
            "Embedded opt-in DTU-in-Guest offline dockerd configuration (zero proxy, loopback-only container "
            "port binding for default and Compose bridges; requires guest image with "
            "docker.io/digital-twin-universe preinstalled) and host-initiator preview bridge "
            f"({validated_port_name} -> 127.0.0.1:{validated_port}; host transport requires preview_channel=True)."
        )
    return base.model_copy(
        update={
            "network_proxy": validated_policy == "internet-only",
            "deviations": deviations,
        }
    )
