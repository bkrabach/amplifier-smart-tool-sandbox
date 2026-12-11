"""Explicit, disposable Windows Sandbox sessions; no VM-image or snapshot claims."""

import base64
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import tempfile
import uuid
from xml.etree import ElementTree as ET

from sandbox_computer.runtime.models import EngineFacts
from sandbox_computer.schemas import SandboxComputerError


class WindowsSandboxEngine:
    def __init__(self) -> None:
        windows = platform.system() == "Windows"
        self.binary = shutil.which("wsb.exe") if windows else None
        self.edition = platform.win32_edition() if windows else None

    def _eligible_edition(self) -> bool:
        return bool(self.edition and self.edition.startswith(("Professional", "Enterprise", "Education")))

    def command(self, arguments: list[str], timeout: float = 45) -> dict:
        if not self.binary:
            raise SandboxComputerError(
                "missing-native-client",
                "The modern Windows Sandbox CLI is unavailable.",
                "Use Windows 11 with an enabled Windows Sandbox feature and installed client. Configuration generation works on any host; no feature or reboot is performed automatically.",
            )
        if not self._eligible_edition():
            raise SandboxComputerError(
                "unsupported-or-unverified-edition",
                "This Windows edition is unsupported or its native Sandbox eligibility is unverified.",
                "Use a documented eligible Pro, Enterprise or Education edition; Home and Windows Server are not supported. The tool does not bypass edition requirements.",
            )
        try:
            # GUI descendants can inherit stdio after the CLI itself exits.
            # File handles let us wait for the CLI acknowledgement without pipe EOF.
            with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
                result = subprocess.run(
                    [self.binary, *arguments, "--raw"],
                    stdin=subprocess.DEVNULL,
                    stdout=output,
                    stderr=errors,
                    timeout=timeout,
                    check=False,
                    env={
                        **{
                            k: v
                            for k, v in os.environ.items()
                            if k.upper()
                            in {
                                "PATH",
                                "SYSTEMROOT",
                                "WINDIR",
                                "USERPROFILE",
                                "LOCALAPPDATA",
                                "APPDATA",
                                "TEMP",
                                "TMP",
                                "COMSPEC",
                                "PROGRAMFILES",
                                "PROGRAMFILES(X86)",
                                "PROGRAMDATA",
                                "ALLUSERSPROFILE",
                                "SESSIONNAME",
                                "USERDOMAIN",
                                "USERNAME",
                            }
                        },
                        "NO_PROXY": "localhost,127.0.0.1,::1",
                    },
                )
                output.seek(0)
                errors.seek(0)
                raw_stdout = output.read(1024 * 1024 + 1)
                raw_stderr = errors.read(1024 * 1024 + 1)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise SandboxComputerError(
                "uncertain-native-effect",
                "The Windows Sandbox client did not return an acknowledgement.",
                "Inspect the reserved operation and client session before retrying.",
            ) from error
        if len(raw_stdout) > 1024 * 1024 or len(raw_stderr) > 1024 * 1024:
            raise SandboxComputerError(
                "native-response-unsupported",
                "The native client response exceeded the supported size.",
                "Inspect the reserved operation and client session before retrying.",
            )
        stdout = raw_stdout.decode("utf-8", errors="replace")
        stderr = raw_stderr.decode("utf-8", errors="replace")
        if result.returncode:
            raise SandboxComputerError(
                "native-client-failed",
                (stderr or stdout)[-2000:],
                "Check the installed feature, client version and pending restart. No automatic feature enablement or restart is attempted.",
            )
        try:
            if not stdout.strip() and arguments and arguments[0] in ("start", "stop", "connect"):
                # Current Store clients acknowledge some successful effects without JSON.
                # The caller still checks actual session presence/absence after start/stop.
                return {"acknowledged": True, "response": "empty-success"}
            value = json.loads(stdout)
            if not isinstance(value, dict):
                raise ValueError("Expected object")
            return value
        except ValueError as error:
            raise SandboxComputerError(
                "native-response-unsupported",
                "The installed client returned an unrecognized JSON response.",
                "Retain the operation and inspect this client version; no session action is replayed.",
            ) from error

    def sessions(self) -> set[str]:
        value = self.command(["list"])
        entries = value.get("WindowsSandboxEnvironments")
        if not isinstance(entries, list) or any(
            not isinstance(row, dict) or not isinstance(row.get("Id"), str) for row in entries
        ):
            raise SandboxComputerError(
                "native-response-unsupported",
                "The Windows Sandbox session list has an unknown shape.",
                "Inspect this client version before launching; existing sessions remain untouched.",
            )
        try:
            return {str(uuid.UUID(row["Id"])) for row in entries}
        except ValueError as error:
            raise SandboxComputerError(
                "native-response-unsupported",
                "The native client returned an invalid session UUID.",
                "Inspect this client version before any session mutation.",
            ) from error

    def facts(self) -> EngineFacts:
        compatible = platform.system() == "Windows"
        legacy = bool(shutil.which("WindowsSandbox.exe")) if compatible else False
        return EngineFacts(
            name="windows-sandbox",
            installed=bool(self.binary) or legacy,
            host_compatible=compatible and self._eligible_edition(),
            operations=["config", "native-start", "native-inspect", "native-connect", "native-destroy", "native-export"]
            if self.binary
            else ["config"],
            policies=["none"],
            limitations=[
                "Feature/client availability requires a Windows-host check; a launcher file alone does not establish enabled virtualization.",
                "Requires an eligible Windows edition; Home is unsupported. Enabling the feature can require administrator action and restart.",
                "Host-derived guest version; close discards the session. No captured baselines or durable suspend/resume are offered.",
                "Configuration is requested policy, not runtime attestation. Default sessions share nothing; explicit installer inputs and empty operation-owned outputs are a scoped exception, never user folders or credentials.",
                "Networking is disabled by default. An explicit native start can enable ordinary Windows Sandbox networking, which can reach the host and LAN; this is not internet-only isolation.",
                "Modern CLI behavior is version-dependent. Exec stdout is not exposed by the documented client, so this adapter does not offer the model agent.",
            ],
        )


def _networking(value: str, action: str = "config") -> str:
    if (
        type(value) is not str
        or value not in ("disable", "enable")
        or (value == "enable" and action not in ("config", "start"))
    ):
        raise SandboxComputerError(
            "invalid-networking",
            "Choose disable or enable for config/start; existing sessions keep their recorded networking.",
            "Enable is ordinary Windows networking, including possible host/LAN access, not internet-only isolation.",
        )
    return "Enable" if value == "enable" else "Disable"


def configuration(
    memory_mb: int = 4096,
    input_directory: Path | None = None,
    output_directory: Path | None = None,
    *,
    networking: str = "disable",
) -> str:
    network_value = _networking(networking)
    if isinstance(memory_mb, bool) or not isinstance(memory_mb, int) or not 2048 <= memory_mb <= 65536:
        raise SandboxComputerError(
            "invalid-memory",
            "Windows Sandbox memory must be between 2048 and 65536 MiB.",
            "Choose an explicit bounded guest allocation.",
        )
    root = ET.Element("Configuration")
    for tag, value in [
        ("vGPU", "Disable"),
        ("Networking", network_value),
        ("AudioInput", "Disable"),
        ("VideoInput", "Disable"),
        ("ProtectedClient", "Enable"),
        ("PrinterRedirection", "Disable"),
        ("ClipboardRedirection", "Disable"),
        ("MemoryInMB", str(memory_mb)),
    ]:
        ET.SubElement(root, tag).text = value
    if input_directory or output_directory:
        folders = ET.SubElement(root, "MappedFolders")
        for path, guest, readonly in ((input_directory, "input", "true"), (output_directory, "output", "false")):
            if path is not None:
                folder = ET.SubElement(folders, "MappedFolder")
                ET.SubElement(folder, "HostFolder").text = str(path)
                ET.SubElement(folder, "SandboxFolder").text = "C:\\sandbox\\" + guest
                ET.SubElement(folder, "ReadOnly").text = readonly
    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="unicode") + "\n"


def _root(path: Path | None) -> Path:
    if platform.system() != "Windows":
        raise SandboxComputerError(
            "unsupported-host",
            "Native Windows Sandbox sessions require a Windows host.",
            "Generate a .wsb configuration here or use a suitable Windows computer.",
        )
    value = (
        path or Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local")) / "sandbox-computer" / "native"
    ).absolute()
    if value.is_symlink() or value.is_junction():
        raise SandboxComputerError(
            "unsafe-state-root", "Native state cannot use a linked directory.", "Choose a real private state directory."
        )
    # CPython 3.13+ applies a user/administrator-only ACL for mkdir(mode=0700).
    value.mkdir(parents=True, exist_ok=True, mode=0o700)
    quoted = "'" + str(value).replace("'", "''") + "'"
    script = (
        "$ErrorActionPreference='Stop';"
        # A helper launched from PowerShell 7 can inherit incompatible module paths.
        # Load the security module belonging to this Windows PowerShell process.
        "Import-Module (Join-Path $PSHOME 'Modules/Microsoft.PowerShell.Security/Microsoft.PowerShell.Security.psd1') -Force;"
        "$acl=Microsoft.PowerShell.Security\\Get-Acl -LiteralPath " + quoted + ";"
        "$me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;"
        "$allow=@($acl.Access|Where-Object {$_.AccessControlType -eq 'Allow'}|ForEach-Object {"
        "$_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value});"
        "@{user=$me;owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value;allow=$allow}|ConvertTo-Json -Compress"
    )
    shell = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    try:
        result = subprocess.run(
            [
                str(shell),
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                base64.b64encode(script.encode("utf-16le")).decode(),
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
            stdin=subprocess.DEVNULL,
        )
        if result.returncode or not _private_acl(json.loads(result.stdout)):
            raise ValueError("ACL is not private")
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        raise SandboxComputerError(
            "unsafe-state-root",
            "Native registry ACL privacy could not be established.",
            "Use a directory restricted to your Windows account, SYSTEM and Administrators.",
        ) from error
    return value


def _private_acl(value: object) -> bool:
    if not isinstance(value, dict) or not isinstance(value.get("user"), str) or not isinstance(value.get("owner"), str):
        return False
    owners = {value["user"], "S-1-5-18", "S-1-5-32-544"}
    allow = value.get("allow")
    # OWNER RIGHTS represents the current owner, which must independently be private.
    # https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers
    return (
        value.get("owner") in owners
        and isinstance(allow, list)
        and bool(allow)
        and all(isinstance(sid, str) and sid in owners | {"S-1-3-4"} for sid in allow)
    )


def _read(path: Path) -> dict:
    try:
        if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode):
            raise ValueError("Unsafe record")
        value = json.loads(path.read_text())
        if not isinstance(value, dict):
            raise ValueError("Expected object")
        return value
    except (OSError, ValueError) as error:
        raise SandboxComputerError(
            "native-state-unreadable",
            "Cannot establish ownership from the native session record.",
            "Inspect the retained private registry; no existing session is adopted or stopped.",
        ) from error


@contextmanager
def _lock(root: Path):
    path = root / "mutation.lock"
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as error:
        raise SandboxComputerError(
            "operation-busy",
            "A native Windows Sandbox operation is active or was interrupted.",
            "Inspect the retained lock and actual sessions before explicit recovery; no effect is replayed.",
        ) from error
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(str(os.getpid()))
        yield
    finally:
        path.unlink(missing_ok=True)


def native_session(
    action: str,
    owner: str,
    operation_id: str | None = None,
    session_id: str | None = None,
    memory_mb: int = 4096,
    state_root: Path | None = None,
    input_files: list[Path] | None = None,
    allow_output: bool = False,
    output_name: str | None = None,
    *,
    networking: str = "disable",
) -> dict:
    from sandbox_computer.capabilities.windows_sandbox import installer_io

    if not owner.strip():
        raise SandboxComputerError(
            "invalid-owner", "A work owner is required.", "Name this experiment owner explicitly."
        )
    if action not in ("start", "inspect", "connect", "destroy", "export"):
        raise SandboxComputerError(
            "unsupported-operation",
            "Windows Sandbox offers disposable sessions, without capture or durable suspend/resume.",
            "Use start, inspect, connect, destroy or post-disposal export; choose another engine for session continuity.",
        )
    if (action != "start" and (input_files or allow_output)) or (action != "export" and output_name is not None):
        raise SandboxComputerError(
            "invalid-installer-io",
            "Installer files/output permission belong to start; a result name belongs to export.",
            "Keep the operation's original inputs and permissions.",
        )
    _networking(networking, action)
    files = installer_io.inputs(input_files or [])
    xml = configuration(memory_mb, networking=networking)
    root = _root(state_root)
    engine = WindowsSandboxEngine()
    if action == "start" or (action == "inspect" and session_id is None and operation_id):
        if not operation_id:
            raise SandboxComputerError(
                "invalid-operation",
                "Native start needs a stable operation id.",
                "Persist a unique operation identity before launching.",
            )
        identity = str(uuid.uuid5(uuid.NAMESPACE_URL, "sandbox-computer-native:" + operation_id))
    else:
        try:
            identity = str(uuid.UUID(session_id or ""))
        except ValueError as error:
            raise SandboxComputerError(
                "invalid-identity",
                "A native session UUID is required.",
                "Use the identity returned by this tool's native start.",
            ) from error
    record = root / (identity + ".json")
    with _lock(root):
        actual = engine.sessions()
        fingerprint_inputs: list[object] = [operation_id, owner, memory_mb]
        if files or allow_output:
            fingerprint_inputs.extend([[str(p) for p in files], allow_output])
        # Keep both existing offline identities unchanged, including their JSON bytes.
        if networking == "enable":
            fingerprint_inputs.append({"networking": networking})
        fingerprint = hashlib.sha256(json.dumps(fingerprint_inputs).encode()).hexdigest()
        if action == "start" and not record.exists():
            if actual:
                raise SandboxComputerError(
                    "provider-busy",
                    "A Windows Sandbox session is already present.",
                    "Leave unrelated sessions untouched. Start this experiment after they have been closed by their owner.",
                )
            value = {
                "id": identity,
                "owner": owner,
                "operation_id": operation_id,
                "fingerprint": fingerprint,
                "state": "starting",
                "configuration": xml,
                "readiness": "not-observed",
                "lifecycle": "disposable; no capture or durable suspend",
            }
            with record.open("x") as output:
                json.dump(value, output)
            if files or allow_output:
                value["state"] = "preparing-inputs"
                record.write_text(json.dumps(value, indent=2))
                value["installer_io"] = installer_io.prepare(root, identity, files, allow_output)
                xml = configuration(
                    memory_mb,
                    root / (identity + ".inputs") if files else None,
                    root / (identity + ".outputs") if allow_output else None,
                    networking=networking,
                )
                value["configuration"] = xml
                value["state"] = "starting"
                record.write_text(json.dumps(value, indent=2))
            engine.command(["start", "--id", identity, "--config", xml], timeout=120)
            if identity not in engine.sessions():
                raise SandboxComputerError(
                    "native-start-unconfirmed",
                    "The requested native session is not present after start.",
                    "Inspect the reserved operation; do not create another identity automatically.",
                )
            value["state"] = "present"
            value["readiness"] = "client-session-present; desktop-not-observed"
            record.write_text(json.dumps(value, indent=2))
            return value
        value = _read(record)
        if value.get("owner") != owner or value.get("id") != identity:
            raise SandboxComputerError(
                "ownership-conflict",
                "This work owner does not hold the native session.",
                "Use only a session created and recorded for this work owner.",
            )
        if operation_id is not None and value.get("operation_id") != operation_id:
            raise SandboxComputerError(
                "operation-conflict",
                "The native session belongs to a different operation.",
                "Inspect the original operation or use its returned session identity.",
            )
        if action == "start" and value.get("fingerprint") != fingerprint:
            raise SandboxComputerError(
                "operation-conflict",
                "The native operation id has different inputs.",
                "Resume the original experiment or use a new operation id.",
            )
        if action == "start":
            if value.get("installer_io"):
                installer_io.verify_sources(value["installer_io"], files)
            return {**value, "state": "present" if identity in actual else "absent", "replayed": False}
        if action == "export":
            if actual or value.get("state") != "destroyed":
                raise SandboxComputerError(
                    "guest-not-disposed",
                    "Output export requires confirmed disposal and an idle native engine.",
                    "Finish observation, destroy only the owned session, then export selected result files.",
                )
            return installer_io.export(root, identity, value.get("installer_io", {}), output_name)
        if action == "connect":
            if identity not in actual:
                raise SandboxComputerError(
                    "invalid-state",
                    "The native session is absent.",
                    "A closed Windows Sandbox cannot be resumed; start a new operation.",
                )
            engine.command(["connect", "--id", identity])
        elif action == "destroy":
            if identity in actual:
                engine.command(["stop", "--id", identity])
            if identity in engine.sessions():
                raise SandboxComputerError(
                    "destroy-incomplete",
                    "The native session remains present.",
                    "Inspect it before claiming resource release.",
                )
            value["state"] = "destroyed"
            record.write_text(json.dumps(value, indent=2))
            return value
        return {**value, "state": "present" if identity in actual else "absent"}


def run(
    action: str = "config",
    owner: str = "",
    operation_id: str | None = None,
    session_id: str | None = None,
    memory_mb: int = 4096,
    state_root: Path | None = None,
    input_files: list[Path] | None = None,
    allow_output: bool = False,
    output_name: str | None = None,
    *,
    networking: str = "disable",
) -> dict:
    _networking(networking, action)
    if type(allow_output) is not bool or (input_files is not None and not isinstance(input_files, list)):
        raise SandboxComputerError(
            "invalid-installer-io",
            "Supply an explicit file list and a boolean output permission.",
            "Do not coerce permissions or input collections.",
        )
    if action in ("config", "discover") and (input_files or allow_output or output_name is not None):
        raise SandboxComputerError(
            "invalid-installer-io",
            "Installer I/O is configured only for an explicitly owned start.",
            "Default configuration and discovery do not stage or share files.",
        )
    if action == "config":
        return {
            "configuration": configuration(memory_mb, networking=networking),
            "evidence": "requested-policy-only",
            "lifecycle": "disposable; closing discards state; no durable suspend or captured baseline",
        }
    if action == "discover":
        engine = WindowsSandboxEngine()
        result = {
            "engine": engine.facts().model_dump(mode="json"),
            "feature_state": "not-established; client presence is not feature readiness",
        }
        if engine.binary:
            result["existing_session_count"] = len(engine.sessions())
        return result
    return native_session(
        action,
        owner,
        operation_id,
        session_id,
        memory_mb,
        state_root,
        input_files,
        allow_output,
        output_name,
        networking=networking,
    )


# Legacy Python import alias; new integrations use WindowsSandboxEngine.
WindowsSandboxProvider = WindowsSandboxEngine
