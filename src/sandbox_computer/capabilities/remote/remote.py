"""Fixed versioned stdio over pinned SSH; domain behavior stays in adapter_call."""

import json
import os
from pathlib import Path
import shlex
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile

from pydantic import Field, field_validator

from sandbox_computer.capabilities.adapter.adapter import CALLS
from sandbox_computer.runtime.store import default_state_root
from sandbox_computer.schemas import DataModel, SandboxComputerError

PROTOCOL = "sandbox-remote/v1"
INPUT_LIMIT = 65536
OUTPUT_LIMIT = 4 * 1024 * 1024


class RemoteProfile(DataModel):
    label: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    hostname: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
    user: str = Field(pattern=r"^[A-Za-z_][A-Za-z0-9_-]{0,63}$")
    port: int = Field(default=22, ge=1, le=65535)
    known_hosts: Path
    identity_file: Path
    executable: str
    state_root: str
    expected_host_id: str = Field(pattern=r"^local-[a-f0-9]{32}$")

    @field_validator("executable", "state_root")
    @classmethod
    def remote_path(cls, value: str) -> str:
        if not value.startswith("/") or any(c in value for c in ("\x00", "\r", "\n")) or len(value) > 4096:
            raise ValueError("Use a bounded absolute POSIX remote path without control characters")
        return value


def _local_file(path):
    if not path.is_absolute() or path.is_symlink() or any(c.isspace() or c in '%"\\$~{}' for c in str(path)):
        raise SandboxComputerError(
            "remote-trust-invalid",
            "SSH trust/key paths must be literal absolute regular files.",
            "Use owned paths without symlinks, whitespace or SSH expansion tokens.",
        )
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError("Untrusted file ownership/mode")
    except (OSError, ValueError) as error:
        raise SandboxComputerError(
            "remote-trust-invalid",
            "SSH trust/key file is missing or writable by others.",
            "Use an owned non-writable-by-others regular file.",
        ) from error


def command(profile: RemoteProfile, owner: str) -> list[str]:
    if sys.platform not in ("linux", "darwin"):
        raise SandboxComputerError(
            "unsupported-host",
            "The trusted SSH client is qualified on POSIX hosts.",
            "Use a Linux/macOS caller; Windows managed transport is unavailable.",
        )
    if not isinstance(owner, str) or not owner.strip() or len(owner) > 128 or "\x00" in owner:
        raise SandboxComputerError(
            "adapter-owner-invalid", "A bounded explicit owner is required.", "Bind the current owner."
        )
    _local_file(profile.known_hosts)
    _local_file(profile.identity_file)
    ssh = shutil.which("ssh")
    if ssh is None:
        raise SandboxComputerError(
            "ssh-unavailable", "OpenSSH is not installed.", "Install/configure it explicitly first."
        )
    options = [
        "BatchMode=yes",
        "StrictHostKeyChecking=yes",
        "UpdateHostKeys=no",
        "ForwardAgent=no",
        "ClearAllForwardings=yes",
        "PermitLocalCommand=no",
        "ProxyCommand=none",
        "ProxyJump=none",
        "ControlMaster=no",
        "ControlPath=none",
        "IdentitiesOnly=yes",
        "AddKeysToAgent=no",
        "GlobalKnownHostsFile=/dev/null",
        "KnownHostsCommand=none",
        "ConnectTimeout=10",
        "ServerAliveInterval=10",
        "ServerAliveCountMax=2",
    ]
    # -F suppresses user/system config and its Match/ProxyCommand/local side effects.
    argv = [ssh, "-F", os.devnull, "-T", "-p", str(profile.port), "-i", str(profile.identity_file)]
    for option in options:
        argv.extend(["-o", option])
    # ssh_config parsing has its own quoting/token expansion; reject those path forms.
    trust = str(profile.known_hosts)
    if any(c.isspace() or c in '%"\\' for c in trust):
        raise SandboxComputerError(
            "remote-trust-invalid",
            "Known-hosts path has unsupported SSH quoting/tokens.",
            "Use a simple absolute path without whitespace, percent, quote or backslash.",
        )
    argv.extend(["-o", "UserKnownHostsFile=" + trust, profile.user + "@" + profile.hostname])
    argv.append(shlex.join([profile.executable, "remote-serve", "--owner", owner, "--state-root", profile.state_root]))
    return argv


def _exchange(argv, content, timeout):
    # Anonymous files bound memory use. Both peers are trusted account processes;
    # the remote server bounds its response before writing it.
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as diagnostics:
        try:
            with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=output, stderr=diagnostics) as process:
                try:
                    process.communicate(content, timeout=timeout)
                except subprocess.TimeoutExpired as error:
                    process.kill()
                    process.wait()
                    raise SandboxComputerError(
                        "remote-response-uncertain",
                        "SSH response timed out; remote effects may have completed.",
                        "Inspect the exact remote operation/instance; do not automatically replay.",
                    ) from error
                output.seek(0)
                diagnostics.seek(0)
                raw = output.read(OUTPUT_LIMIT + 1)
                detail = diagnostics.read(2048).decode(errors="replace")
                if process.returncode != 0:
                    raise SandboxComputerError(
                        "remote-transport-failed",
                        "The pinned SSH process failed.",
                        "Check trust, reachability and matching installation; inspect uncertain effects before retry.",
                        {"returncode": process.returncode, "stderr_excerpt": detail},
                    )
        except OSError as error:
            raise SandboxComputerError(
                "remote-transport-failed",
                "Cannot start SSH transport.",
                "Check the explicit local SSH executable/files.",
            ) from error
    if len(raw) > OUTPUT_LIMIT:
        raise SandboxComputerError(
            "remote-response-uncertain",
            "Remote output exceeded the protocol limit.",
            "Inspect retained remote effects; no call is automatically replayed.",
        )
    return raw


def call(profile: RemoteProfile, payload: dict, owner: str, timeout: float = 180) -> dict:
    from sandbox_computer import lib

    # Reuse the same strict library boundary before even connecting. Domain errors
    # on the remote host are returned unchanged, without substituting local work.
    try:
        checked = CALLS.validate_python(payload)
    except ValueError as error:
        raise SandboxComputerError(
            "adapter-input-invalid", "Invalid closed remote request.", "Use adapter_call's published schema."
        ) from error
    if type(timeout) not in (int, float) or not 0 < timeout <= 300:
        raise SandboxComputerError("invalid-timeout", "Use a timeout in (0,300].", "Keep remote calls bounded.")
    content = (
        json.dumps(
            {
                "protocol": PROTOCOL,
                "version": lib.version(),
                "expected_host_id": profile.expected_host_id,
                "request": checked.model_dump(mode="json"),
            }
        ).encode()
        + b"\n"
    )
    if len(content) > INPUT_LIMIT:
        raise SandboxComputerError(
            "remote-input-too-large", "Remote request exceeds64KiB.", "Use smaller explicit input."
        )
    raw = _exchange(command(profile, owner), content, timeout)
    try:
        reply = json.loads(raw)
        if (
            set(reply) != {"protocol", "version", "host_id", "response"}
            or reply["protocol"] != PROTOCOL
            or not isinstance(reply["response"], dict)
        ):
            raise ValueError("Unknown reply envelope")
    except (ValueError, TypeError) as error:
        raise SandboxComputerError(
            "remote-response-uncertain",
            "Remote response framing is invalid.",
            "Retain and independently inspect remote effects; never replay automatically.",
        ) from error
    if reply["version"] != lib.version():
        raise SandboxComputerError(
            "remote-version-mismatch",
            "Remote and caller releases differ.",
            "Install matching releases explicitly before dispatch.",
        )
    if reply["host_id"] != profile.expected_host_id:
        raise SandboxComputerError(
            "remote-host-mismatch",
            "Remote registry identity differs from the explicit pin.",
            "Verify the trusted host/state mapping; the server refuses mismatched pins before effects.",
        )
    response = reply["response"]
    if "error" in response:
        error = response["error"]
        if (
            set(response) != {"error"}
            or not isinstance(error, dict)
            or set(error) != {"code", "message", "remedy", "details"}
            or not all(isinstance(error[key], str) for key in ("code", "message", "remedy"))
            or not isinstance(error["details"], dict)
        ):
            raise SandboxComputerError(
                "remote-response-uncertain",
                "The remote error envelope is invalid.",
                "Independently inspect effects; no call is automatically replayed.",
            )
        raise SandboxComputerError(error["code"], error["message"], error["remedy"], error.get("details"))
    if set(response) != {"result"}:
        raise SandboxComputerError(
            "remote-response-uncertain",
            "The remote domain reply is incomplete.",
            "Inspect the remote operation; no local substitute or replay occurs.",
        )
    return {"profile": profile.label, "host_id": reply["host_id"], "version": reply["version"], **response}


def _host_identity(state_root):
    if sys.platform not in ("linux", "darwin"):
        raise SandboxComputerError(
            "unsupported-host", "Remote managed state requires Linux/macOS.", "Use a supported explicit remote account."
        )
    root = (state_root or default_state_root()).absolute()
    database = root / "registry.sqlite3"
    try:
        if (
            root.is_symlink()
            or database.is_symlink()
            or not database.is_file()
            or database.stat().st_uid != os.getuid()
            or database.stat().st_mode & 0o077
            or root.stat().st_uid != os.getuid()
            or root.stat().st_mode & 0o077
        ):
            raise ValueError("Private existing registry required")
        with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as connection:
            row = connection.execute("SELECT data FROM environment_metadata WHERE key='host-id'").fetchone()
        if row is None:
            raise ValueError("No persistent host identity")
        return row[0]
    except (OSError, ValueError, sqlite3.Error) as error:
        raise SandboxComputerError(
            "remote-state-uninitialized",
            "An existing private registry identity is required.",
            "Independently initialize/inspect inventory on the trusted host first; no state is created by handshake.",
        ) from error


def serve(owner: str, state_root: Path | None = None, source=None, destination=None) -> None:
    """One fixed protocol request, called only inside an authenticated SSH session."""
    from sandbox_computer import lib

    source = source if source is not None else sys.stdin.buffer
    destination = destination if destination is not None else sys.stdout.buffer
    host_id = None
    try:
        raw = source.readline(INPUT_LIMIT + 1)
        if len(raw) > INPUT_LIMIT or not raw.endswith(b"\n"):
            raise ValueError("Bounded newline-framed input required")
        request = json.loads(raw)
        if set(request) != {"protocol", "version", "expected_host_id", "request"} or request["protocol"] != PROTOCOL:
            raise ValueError("Closed protocol envelope required")
        if request["version"] != lib.version():
            raise SandboxComputerError(
                "remote-version-mismatch",
                "Caller and remote releases differ.",
                "Use matching installed releases; no operation was dispatched.",
            )
        # Read-only identity lookup precedes Store construction, migrations and
        # domain dispatch. A mismatched pin cannot create/upgrade a registry.
        host_id = _host_identity(state_root)
        if request["expected_host_id"] != host_id:
            raise SandboxComputerError(
                "remote-host-mismatch",
                "The requested registry identity is not this host/state.",
                "Independently verify the explicit host mapping; no operation was dispatched.",
            )
        response = lib.adapter_call(request["request"], owner, state_root)
    except (ValueError, TypeError) as error:
        response = {
            "error": {
                "code": "remote-input-invalid",
                "message": str(error),
                "remedy": "Use the bounded versioned protocol envelope.",
                "details": {},
            }
        }
    except SandboxComputerError as error:
        response = {
            "error": {"code": error.code, "message": error.message, "remedy": error.remedy, "details": error.details}
        }
    result = {"protocol": PROTOCOL, "version": lib.version(), "host_id": host_id, "response": response}
    content = json.dumps(result).encode() + b"\n"
    if len(content) > OUTPUT_LIMIT:
        result["response"] = {
            "error": {
                "code": "remote-response-uncertain",
                "message": "Response exceeds4MiB.",
                "remedy": "Inspect retained effects; no replay.",
                "details": {},
            }
        }
        content = json.dumps(result).encode() + b"\n"
    destination.write(content)
    destination.flush()
