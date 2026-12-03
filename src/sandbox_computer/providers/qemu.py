"""Standalone QEMU with offline guests, private control sockets and real saved state."""

import base64
from contextlib import suppress
import hashlib
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import subprocess
import tempfile
import time
import uuid

from sandbox_computer.providers import network, saved_state
from sandbox_computer.providers.qmp import QMP
from sandbox_computer.runtime import process
from sandbox_computer.runtime.models import BootSpec, ExecutionResult, ProviderFacts
from sandbox_computer.runtime.store import digest
from sandbox_computer.schemas import SandboxComputerError


class QemuProvider:
    name = "qemu"

    def __init__(self, state_root: Path) -> None:
        label = hashlib.sha256(str(state_root).encode()).hexdigest()[:12]
        self.sockets = Path(tempfile.gettempdir()) / f"sc-{os.getuid()}-{label}"
        if self.sockets.is_symlink():
            raise SandboxComputerError(
                "unsafe-socket-root", "Control directory is a symlink.", "Restore an owned private socket directory."
            )
        self.sockets.mkdir(mode=0o700, exist_ok=True)
        info = self.sockets.stat()
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise SandboxComputerError(
                "unsafe-socket-root", "Control directory is not private.", "Restore an owned mode-0700 directory."
            )

    def socket(self, identity: str, name: str) -> Path:
        return self.sockets / f"{identity}-{name}"

    def binary(self, spec: BootSpec) -> str:
        name = "qemu-system-aarch64" if spec.architecture == "arm64" else "qemu-system-x86_64"
        found = shutil.which(name)
        if not found:
            raise SandboxComputerError(
                "missing-prerequisite",
                f"{name} is not installed.",
                "Install the QEMU system emulator for the requested architecture; see docs/providers.md.",
            )
        return found

    def facts(self) -> ProviderFacts:
        binary = shutil.which(
            "qemu-system-aarch64" if platform.machine().lower() in ("aarch64", "arm64") else "qemu-system-x86_64"
        )
        version = (
            subprocess.run(
                [binary, "--version"], capture_output=True, text=True, timeout=5, check=False
            ).stdout.splitlines()[0]
            if binary
            else None
        )
        return ProviderFacts(
            name=self.name,
            installed=bool(binary),
            version=version,
            host_compatible=platform.system() in ("Linux", "Darwin"),
            accelerator_accessible=os.access("/dev/kvm", os.R_OK | os.W_OK),
            operations=["clone", "start", "inspect", "stop", "suspend", "resume", "desktop", "destroy"],
            policies=["none", *(["internet-only"] if network.supported() else [])],
            limitations=[
                "Restricted Internet requires an explicitly prepared Linux Python3/QGA proxy baseline on a Linux host; other guests stay offline.",
                "Exec/transfer require a disclosed QEMU guest agent; VNC is a connection, not OS readiness evidence.",
            ],
        )

    def clone(self, source: Path | None, destination: Path, size_gb: int = 16) -> None:
        if not shutil.which("qemu-img"):
            raise SandboxComputerError(
                "missing-prerequisite",
                "qemu-img is not installed.",
                "Install qemu-utils before importing or cloning a disk baseline.",
            )
        command = ["qemu-img", "create", "-f", "qcow2"]
        command += ["-F", "qcow2", "-b", str(source), str(destination)] if source else [str(destination), f"{size_gb}G"]
        _run(command)

    def start(self, identity: str, directory: Path, spec: BootSpec, resume: bool = False, policy: str = "none") -> int:
        if policy not in ("none", "internet-only") or (
            policy == "internet-only"
            and (spec.guest_os != "linux" or not spec.guest_agent or not spec.network_proxy or not network.supported())
        ):
            raise SandboxComputerError(
                "unsupported-policy",
                "This guest/provider cannot enforce the requested network policy.",
                "Use a qualified Linux QEMU guest for restricted Internet or explicitly request offline networking.",
            )
        binary = self.binary(spec)
        if resume:
            saved_state.validate(directory, binary, spec)
        if any(
            process.verified(directory, name, identity)
            for name in ("provider-process.json", "tpm-process.json", "network-process.json")
        ):
            raise SandboxComputerError(
                "operation-recovery-required",
                "An owned provider or helper process is still alive.",
                "Reconcile the existing process before starting another one.",
            )
        host_arch = {"aarch64": "arm64", "amd64": "x86_64"}.get(platform.machine().lower(), platform.machine().lower())
        if spec.accelerator == "kvm" and (
            spec.architecture != host_arch or not os.access("/dev/kvm", os.R_OK | os.W_OK)
        ):
            raise SandboxComputerError(
                "accelerator-unavailable",
                "Requested native KVM execution is unavailable for this host/guest pair.",
                "Use suitable KVM hardware or explicitly choose tcg emulation; there is no implicit fallback.",
            )
        if spec.accelerator == "hvf" and (platform.system() != "Darwin" or spec.architecture != host_arch):
            raise SandboxComputerError(
                "accelerator-unavailable",
                "Requested HVF execution is unavailable.",
                "Choose compatible macOS hardware or explicit emulation.",
            )
        windows_arm = spec.guest_os == "windows" and spec.architecture == "arm64"
        if windows_arm and (not spec.firmware or not spec.firmware_vars):
            raise SandboxComputerError(
                "missing-prerequisite",
                "Windows ARM requires UEFI code and a private VARS template.",
                "Supply matching ARM UEFI code and VARS files; no legacy firmware fallback is used.",
            )
        if spec.tpm and (
            (spec.architecture != "x86_64" and not windows_arm) or not spec.firmware_vars or not shutil.which("swtpm")
        ):
            raise SandboxComputerError(
                "missing-prerequisite",
                "TPM requires supported UEFI with a private VARS template and swtpm.",
                "Install swtpm and supply matching UEFI code and VARS files.",
            )
        if windows_arm:
            _require_windows_arm_qemu(binary, spec.tpm)
        for name in ("qmp", "agent", "vnc", "serial", "tpm"):
            path = self.socket(identity, name)
            if path.exists():
                if not path.is_socket():
                    raise SandboxComputerError(
                        "unsafe-control-path",
                        "Control path is not a Unix socket.",
                        "Inspect the owned state before retrying.",
                    )
                path.unlink()
        args = [
            binary,
            "-name",
            identity,
            "-uuid",
            str(uuid.uuid5(uuid.NAMESPACE_URL, identity)),
            "-nodefaults",
            "-no-user-config",
            "-m",
            str(spec.memory_mb),
            "-smp",
            str(spec.cpus),
            "-accel",
            spec.accelerator,
            "-nic",
            "none",
            "-display",
            "none",
            "-S",
            "-qmp",
            f"unix:{self.socket(identity, 'qmp')},server=on,wait=off",
            "-chardev",
            "ringbuf,id=serial,size=1048576",
            "-serial",
            "chardev:serial",
        ]
        if platform.system() == "Linux":
            args += ["-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"]
        if spec.architecture == "arm64":
            args += [
                "-machine",
                "virt-11.1,gic-version=3"
                if windows_arm
                else "virt,gic-version=host"
                if spec.accelerator == "kvm"
                else "virt",
                "-cpu",
                "host" if spec.accelerator != "tcg" else "cortex-a72",
            ]
        else:
            args += ["-machine", "q35", "-cpu", "host" if spec.accelerator != "tcg" else "max"]
        if spec.disk_bus == "sata":
            args += [
                "-device",
                "ich9-ahci,id=ahci",
                "-drive",
                f"file={directory / 'disk.qcow2'},format=qcow2,if=none,id=osdisk",
                "-device",
                "ide-hd,drive=osdisk,bus=ahci.0",
            ]
        elif spec.disk_bus == "nvme":
            args += [
                "-drive",
                f"file={directory / 'disk.qcow2'},format=qcow2,if=none,id=osdisk",
                "-device",
                f"nvme,drive=osdisk,serial={hashlib.sha256(identity.encode()).hexdigest()[:20]}",
            ]
        else:
            args += ["-drive", f"file={directory / 'disk.qcow2'},format=qcow2,if=virtio"]
        if spec.kernel:
            args += ["-kernel", str(spec.kernel), "-append", spec.kernel_args]
        if spec.initrd:
            args += ["-initrd", str(spec.initrd)]
        if spec.firmware and spec.firmware_vars:
            args += [
                "-drive",
                f"if=pflash,format=raw,unit=0,readonly=on,file={spec.firmware}",
                "-drive",
                f"if=pflash,format=raw,unit=1,file={directory / 'firmware-vars'}",
            ]
        elif spec.firmware:
            args += ["-bios", str(spec.firmware)]
        if spec.cdrom and not windows_arm:
            args += ["-drive", f"file={spec.cdrom},media=cdrom,readonly=on"]
        if spec.answer_iso and not windows_arm:
            args += ["-drive", f"file={spec.answer_iso},media=cdrom,readonly=on"]
        args += ["-device", "qemu-xhci,id=usb", "-device", "usb-kbd,bus=usb.0", "-device", "usb-tablet,bus=usb.0"]
        if windows_arm:
            for name, media in (("cdrom", spec.cdrom), ("answer", spec.answer_iso)):
                if media:
                    args += [
                        "-drive",
                        f"file={media},format=raw,if=none,media=cdrom,readonly=on,id={name}",
                        "-device",
                        f"usb-storage,bus=usb.0,drive={name}",
                    ]
        helper = None
        if spec.tpm:
            tpm_root = directory / "tpm"
            tpm_root.mkdir(mode=0o700, exist_ok=True)
            with (directory / "tpm.log").open("ab") as tpm_log:
                helper = subprocess.Popen(
                    [
                        "swtpm",
                        "socket",
                        "--tpm2",
                        "--tpmstate",
                        f"dir={tpm_root}",
                        "--ctrl",
                        f"type=unixio,path={self.socket(identity, 'tpm')}",
                        "--terminate",
                        "--log",
                        "level=1",
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=tpm_log,
                    stderr=tpm_log,
                    start_new_session=True,
                    env={
                        key: value for key, value in os.environ.items() if key in ("PATH", "LANG", "LC_ALL", "TMPDIR")
                    },
                )
            process.record(directory, "tpm-process.json", identity, helper.pid)
            deadline = time.monotonic() + 10
            while not self.socket(identity, "tpm").exists():
                if helper.poll() is not None or time.monotonic() >= deadline:
                    if helper.poll() is None:
                        helper.terminate()
                    raise SandboxComputerError(
                        "tpm-start-failed",
                        "Private software TPM did not start.",
                        "Inspect the owned TPM log; no host TPM is used.",
                    )
                time.sleep(0.05)
            args += [
                "-chardev",
                f"socket,id=chrtpm,path={self.socket(identity, 'tpm')}",
                "-tpmdev",
                "emulator,id=tpm0,chardev=chrtpm",
                "-device",
                "tpm-tis-device,tpmdev=tpm0,ppi=on" if windows_arm else "tpm-tis,tpmdev=tpm0",
            ]
        if spec.desktop:
            args += [
                "-device",
                "ramfb" if windows_arm else "virtio-gpu-pci" if spec.architecture == "arm64" else "VGA",
                "-vnc",
                f"unix:{self.socket(identity, 'vnc')}",
            ]
        if spec.guest_agent:
            args += [
                "-device",
                "virtio-serial-pci",
                "-chardev",
                f"socket,path={self.socket(identity, 'agent')},server=on,wait=off,id=ga",
                "-device",
                "virtserialport,chardev=ga,name=org.qemu.guest_agent.0",
            ]
        if resume:
            args += ["-incoming", "defer"]
        if policy == "internet-only":
            # -nic none disables implicit NICs; this is the sole explicit NIC.
            args += network.start(identity, directory, self.socket(identity, "network"))
        log = (directory / "provider.log").open("ab")
        try:
            child = subprocess.Popen(
                args,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=log,
                start_new_session=True,
                env={key: value for key, value in os.environ.items() if key in ("PATH", "LANG", "LC_ALL", "TMPDIR")},
            )
        finally:
            log.close()
        if child.poll() is not None:
            raise SandboxComputerError(
                "provider-start-failed",
                (directory / "provider.log").read_text(errors="replace")[-3000:],
                "Inspect the owned provider log/options and recover retained helpers; no replacement VM is started.",
            )
        executable = Path(f"/proc/{child.pid}/exe")
        runtime = saved_state.signature(
            binary, spec, executable_digest=digest(executable) if executable.exists() else None
        )
        process.record(directory, "provider-process.json", identity, child.pid, {"runtime_signature": runtime})
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if child.poll() is not None:
                if helper is not None and helper.poll() is None:
                    helper.terminate()
                raise SandboxComputerError(
                    "provider-start-failed",
                    (directory / "provider.log").read_text(errors="replace")[-3000:],
                    "Inspect the owned provider log and prerequisites; the instance is retained.",
                )
            if self.socket(identity, "qmp").exists():
                break
            time.sleep(0.1)
        with QMP(self.socket(identity, "qmp")) as qmp:
            if resume:
                with (directory / "session.bin").open("rb") as stream:
                    qmp.call("getfd", {"fdname": "saved"}, fd=stream.fileno())
                    qmp.call("migrate-incoming", {"uri": "fd:saved"})
                _wait_migration(qmp, 180, incoming=True)
            else:
                qmp.call("cont")
        return child.pid

    def status(self, identity: str) -> str:
        if not self.socket(identity, "qmp").exists():
            return "unreachable"
        try:
            with QMP(self.socket(identity, "qmp"), timeout=2) as qmp:
                return qmp.call("query-status")["status"]
        except SandboxComputerError:
            return "unreachable"

    def stop(self, identity: str, force: bool = False, timeout: float = 30) -> None:
        with QMP(self.socket(identity, "qmp")) as control:
            info = control.call("query-name")
            if not isinstance(info, dict) or info.get("name") != identity:
                raise SandboxComputerError(
                    "provider-identity-mismatch",
                    "Control channel does not identify this owned VM.",
                    "Inspect retained control/process state; no stop request was sent.",
                )
        if force:
            with QMP(self.socket(identity, "qmp")) as qmp:
                qmp.call("quit")
            return
        if self.socket(identity, "agent").exists():
            with QMP(self.socket(identity, "agent"), guest_agent=True) as agent:
                agent.call("guest-ping")
                # guest-shutdown deliberately has no QGA response; completion is observed below.
                agent.socket.sendall(b'{"execute":"guest-shutdown","arguments":{"mode":"powerdown"}}\n')
        else:
            with QMP(self.socket(identity, "qmp")) as qmp:
                qmp.call("system_powerdown")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.status(identity) == "unreachable":
                return
            time.sleep(0.2)
        raise SandboxComputerError(
            "shutdown-timeout",
            "The guest did not complete a graceful shutdown.",
            "Inspect the guest. An explicit force stop is available; shutdown never silently becomes power loss.",
        )

    def suspend(self, identity: str, directory: Path, spec: BootSpec) -> None:
        receipt = process.verified(directory, "provider-process.json", identity)
        if receipt is None or not isinstance(receipt.get("runtime_signature"), str):
            raise SandboxComputerError(
                "runtime-unverified",
                "The running provider has no verified startup compatibility receipt.",
                "Keep the guest running; inspect it before using the new saved-state format. No shutdown is substituted.",
            )
        required = spec.memory_mb * 1024 * 1024 + 1024 * 1024 * 1024
        if shutil.disk_usage(directory).free < required:
            raise SandboxComputerError(
                "insufficient-storage",
                "Not enough free space to save guest memory safely.",
                "Free managed storage before suspension; the guest remains running.",
            )
        temporary = directory / "session.partial"
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with QMP(self.socket(identity, "qmp")) as qmp:
                qmp.call("getfd", {"fdname": "saved"}, fd=fd)
                qmp.call("migrate", {"uri": "fd:saved"})
                _wait_migration(qmp, 180)
                os.fsync(fd)
                saved_state.seal(directory, "", spec, runtime_signature=receipt["runtime_signature"])
                qmp.call("quit")
            os.fsync(fd)
            temporary.replace(directory / "session.bin")
            process.sync_directory(directory)
        finally:
            os.close(fd)

    def execute(
        self, identity: str, argv: list[str], timeout: float, input_data: bytes | None = None
    ) -> ExecutionResult:
        if input_data is not None and len(input_data) > 5 * 1024 * 1024:
            raise SandboxComputerError(
                "guest-input-too-large",
                "Guest command input exceeds5MiB.",
                "Use bounded file staging or explicit read-only media.",
            )
        with QMP(self.socket(identity, "agent"), timeout=3, guest_agent=True) as agent:
            arguments = {"path": argv[0], "arg": argv[1:], "capture-output": True}
            if input_data is not None:
                arguments["input-data"] = base64.b64encode(input_data).decode()
            result = agent.call("guest-exec", arguments)
            pid = result["pid"]
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                status = agent.call("guest-exec-status", {"pid": pid})
                if status.get("exited"):
                    return ExecutionResult(
                        instance_id=identity,
                        exit_code=status.get("exitcode", 128 + status.get("signal", 0)),
                        stdout=base64.b64decode(status.get("out-data", "")).decode(errors="replace"),
                        stderr=base64.b64decode(status.get("err-data", "")).decode(errors="replace"),
                    )
                time.sleep(0.1)
        raise SandboxComputerError(
            "guest-command-timeout",
            f"Guest process {pid} did not finish in {timeout} seconds.",
            "Inspect the still-running guest process; its command is not automatically replayed.",
            details={"guest_pid": pid, "instance_id": identity},
        )

    def wait_agent(self, identity: str, timeout: float = 60) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                with QMP(self.socket(identity, "agent"), timeout=1, guest_agent=True) as agent:
                    agent.call("guest-ping")
                return
            except SandboxComputerError:
                time.sleep(0.3)
        raise SandboxComputerError(
            "readiness-timeout",
            "The disclosed guest agent is not ready.",
            "Inspect the retained instance and its console; no second instance will be created.",
        )

    def desktop(self, identity: str) -> dict[str, str]:
        path = self.socket(identity, "vnc")
        try:
            with socket.socket(socket.AF_UNIX) as channel:
                channel.settimeout(3)
                channel.connect(str(path))
                if not channel.recv(12).startswith(b"RFB "):
                    raise OSError("Not an RFB display")
        except OSError as error:
            raise SandboxComputerError(
                "desktop-unavailable",
                f"The guest display is not ready: {error}",
                "Inspect startup and verify that the baseline supports a graphical display.",
            ) from error
        return {"protocol": "vnc-unix", "socket": str(path), "readiness": "display-channel-only"}


def _require_windows_arm_qemu(binary: str, tpm: bool) -> None:
    """Check the fixed Windows ARM layout before helper or guest effects."""
    requirements = [(["-machine", "help"], r"(?m)^\s*virt-11\.1(?:\s|$)", "the ARM virt-11.1 machine")]
    if tpm:
        requirements.append(
            (["-device", "tpm-tis-device,help"], r"(?m)^\s*ppi=<bool>(?:\s|$)", "ARM TPM Physical Presence support")
        )
    for arguments, pattern, requirement in requirements:
        try:
            result = _run([binary, *arguments], timeout=5)
            output = result.stdout + result.stderr
            if len(output) <= 65536 and re.search(pattern, output):
                continue
        except SandboxComputerError:
            pass
        raise SandboxComputerError(
            "missing-prerequisite",
            f"The installed QEMU does not report {requirement}.",
            "Use a QEMU build with the ARM virt-11.1 machine and TPM PPI support; no machine or TPM fallback is used.",
        )


def _run(argv: list[str], timeout: float = 120) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={key: value for key, value in os.environ.items() if key in ("PATH", "LANG", "LC_ALL", "TMPDIR")},
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SandboxComputerError(
            "provider-command-failed",
            f"{argv[0]}: {error}",
            "Inspect the provider and retained operation before retrying.",
        ) from error
    if result.returncode:
        raise SandboxComputerError(
            "provider-command-failed",
            f"{argv[0]}: {result.stderr[-3000:]}",
            "Inspect the prerequisite or input image; no fallback provider was selected.",
        )
    return result


def _wait_migration(qmp: QMP, timeout: float, incoming: bool = False) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if incoming:
            status = qmp.call("query-status")["status"]
            if status == "running":
                return
            if status in ("paused", "prelaunch"):
                with suppress(SandboxComputerError):
                    qmp.call("cont")
        else:
            status = qmp.call("query-migrate")
            if status.get("status") == "completed":
                return
            if status.get("status") in ("failed", "cancelled"):
                raise SandboxComputerError(
                    "suspend-failed",
                    str(status),
                    "Inspect the live guest; shutdown was not substituted for suspension.",
                )
        time.sleep(0.2)
    raise SandboxComputerError(
        "continuity-timeout",
        "Saved-state transfer did not finish in time.",
        "Inspect the operation; saved state and running state are not assumed to be complete.",
    )
