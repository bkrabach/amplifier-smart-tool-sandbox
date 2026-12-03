"""Provider argument/admission checks; no test here establishes a live Windows boot."""

import hashlib
import json
import platform
import subprocess
import sys
from types import SimpleNamespace

import pytest

from sandbox_computer.providers import qemu, saved_state
from sandbox_computer.runtime.models import BootSpec
from sandbox_computer.schemas import SandboxComputerError

pytestmark = pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="QEMU provider requires POSIX")


@pytest.fixture
def provider_run(tmp_path, monkeypatch):
    provider = qemu.QemuProvider(tmp_path / "state")
    directory = tmp_path / "instance"
    directory.mkdir()
    identity = "arm-provider-test"
    calls = []
    probes = []
    records = []
    control = []
    capabilities = SimpleNamespace(
        machines="Supported machines are:\nvirt-11.1  QEMU 11.1 ARM Virtual Machine\n",
        stdout="tpm-tis-device options:\n  ppi=<bool> - on/off (default: true)\n",
        stderr="",
        returncode=0,
    )
    monkeypatch.setattr(qemu.platform, "system", lambda: "Linux")
    monkeypatch.setattr(qemu.platform, "machine", lambda: "aarch64")
    monkeypatch.setattr(qemu.os, "access", lambda *_: True)
    monkeypatch.setattr(qemu.shutil, "which", lambda name: f"/checked/{name}")
    monkeypatch.setattr(qemu.process, "verified", lambda *_: None)
    monkeypatch.setattr(qemu.process, "record", lambda *args: records.append(args))
    monkeypatch.setattr(qemu.saved_state, "signature", lambda *_args, **_kwargs: "runtime-signature")

    def run(argv, **kwargs):
        probes.append((argv, kwargs))
        return subprocess.CompletedProcess(
            argv,
            capabilities.returncode,
            capabilities.machines if argv[1] == "-machine" else capabilities.stdout,
            capabilities.stderr,
        )

    def popen(argv, **kwargs):
        calls.append((argv, kwargs))
        # Fake subprocess endpoints; QMP is stubbed below and no guest/helper runs.
        provider.socket(identity, "tpm" if argv[0] == "swtpm" else "qmp").touch()
        return SimpleNamespace(pid=2_000_000_000 + len(calls), poll=lambda: None)

    class Control:
        def __init__(self, *_args, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def call(self, name, args=None):
            control.append((name, args))

    monkeypatch.setattr(qemu.subprocess, "run", run)
    monkeypatch.setattr(qemu.subprocess, "Popen", popen)
    monkeypatch.setattr(qemu, "QMP", Control)
    spec = BootSpec(
        guest_os="windows",
        architecture="arm64",
        release="11",
        fidelity="first-boot",
        source_url="https://example.test/explicit-media",
        firmware=tmp_path / "uefi-code",
        firmware_vars=tmp_path / "uefi-vars",
        cdrom=tmp_path / "install.iso",
        answer_iso=tmp_path / "answer.iso",
        disk_bus="nvme",
        disk_size_gb=64,
        memory_mb=8192,
        tpm=True,
        desktop=True,
    )
    yield SimpleNamespace(
        provider=provider,
        directory=directory,
        identity=identity,
        spec=spec,
        calls=calls,
        probes=probes,
        records=records,
        control=control,
        capabilities=capabilities,
    )
    for path in provider.sockets.iterdir():
        path.unlink()
    provider.sockets.rmdir()


def values(argv, option):
    return [argv[index + 1] for index, value in enumerate(argv[:-1]) if value == option]


def test_windows_arm_uses_inbox_devices_and_keeps_offline_boundaries(provider_run):
    run = provider_run
    run.provider.start(run.identity, run.directory, run.spec)
    assert len(run.calls) == 2
    helper, guest = run.calls
    assert helper[0][0:3] == ["swtpm", "socket", "--tpm2"]
    assert str(run.directory / "tpm") in helper[0][4]
    argv, options = guest
    assert argv[0] == "/checked/qemu-system-aarch64"
    assert values(argv, "-machine") == ["virt-11.1,gic-version=3"]
    assert values(argv, "-cpu") == ["host"]
    assert values(argv, "-accel") == ["kvm"]
    assert values(argv, "-nic") == ["none"]
    assert not any(value in argv for value in ("-netdev", "-virtfs", "-fsdev"))
    assert values(argv, "-sandbox") == ["on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"]
    devices = values(argv, "-device")
    assert "tpm-tis-device,tpmdev=tpm0,ppi=on" in devices
    assert "ramfb" in devices
    assert not any(value.startswith(("virtio-", "VGA", "tpm-tis,")) for value in devices)
    assert f"nvme,drive=osdisk,serial={hashlib.sha256(run.identity.encode()).hexdigest()[:20]}" in devices
    assert "qemu-xhci,id=usb" in devices
    assert "usb-kbd,bus=usb.0" in devices
    assert "usb-tablet,bus=usb.0" in devices
    assert devices.index("qemu-xhci,id=usb") < devices.index("usb-storage,bus=usb.0,drive=cdrom")
    drives = values(argv, "-drive")
    assert f"file={run.directory / 'disk.qcow2'},format=qcow2,if=none,id=osdisk" in drives
    assert f"if=pflash,format=raw,unit=0,readonly=on,file={run.spec.firmware}" in drives
    assert f"if=pflash,format=raw,unit=1,file={run.directory / 'firmware-vars'}" in drives
    for name, media in (("cdrom", run.spec.cdrom), ("answer", run.spec.answer_iso)):
        assert f"file={media},format=raw,if=none,media=cdrom,readonly=on,id={name}" in drives
        assert f"usb-storage,bus=usb.0,drive={name}" in devices
    assert [probe[0] for probe in run.probes] == [
        [argv[0], "-machine", "help"],
        [argv[0], "-device", "tpm-tis-device,help"],
    ]
    assert run.probes[0][1]["timeout"] == 5
    assert run.probes[0][1]["stdin"] == subprocess.DEVNULL
    assert options["start_new_session"] is True
    assert set(options["env"]) <= {"PATH", "LANG", "LC_ALL", "TMPDIR"}
    assert [record[1] for record in run.records] == ["tpm-process.json", "provider-process.json"]
    assert run.control == [("cont", None)]


@pytest.mark.parametrize("firmware_field", ["firmware", "firmware_vars"])
def test_windows_arm_requires_both_uefi_inputs_before_effects(provider_run, firmware_field):
    run = provider_run
    with pytest.raises(SandboxComputerError) as failed:
        run.provider.start(run.identity, run.directory, run.spec.model_copy(update={firmware_field: None}))
    assert failed.value.code == "missing-prerequisite"
    assert not run.calls
    assert not run.probes
    assert not run.records
    assert list(run.directory.iterdir()) == []


@pytest.mark.parametrize(
    "output",
    [
        "tpm-tis-device options:\n  irq=<uint32>\n  tpmdev=<link<tpm-backend>>\n",
        "  ppi=<str>\n",
        "  unrelated-ppi=<bool>\n",
        "Windows ppi=<bool> support\n",
        "x" * 65536 + "\n  ppi=<bool>\n",
    ],
)
def test_unqualified_arm_tpm_fails_before_removing_controls_or_starting_helpers(provider_run, output):
    run = provider_run
    run.capabilities.stdout = output
    retained = run.provider.socket(run.identity, "qmp")
    retained.write_bytes(b"retained control witness")
    with pytest.raises(SandboxComputerError) as failed:
        run.provider.start(run.identity, run.directory, run.spec)
    assert failed.value.code == "missing-prerequisite"
    assert retained.read_bytes() == b"retained control witness"
    assert not run.calls
    assert not run.records
    assert list(run.directory.iterdir()) == []


@pytest.mark.parametrize("error", [OSError("provider unavailable"), subprocess.TimeoutExpired("provider", 5)])
def test_arm_tpm_probe_failure_has_no_fallback_or_guest_effects(provider_run, monkeypatch, error):
    run = provider_run

    def failed_probe(*_args, **_kwargs):
        raise error

    monkeypatch.setattr(qemu.subprocess, "run", failed_probe)
    with pytest.raises(SandboxComputerError) as failed:
        run.provider.start(run.identity, run.directory, run.spec)
    assert failed.value.code == "missing-prerequisite"
    assert not run.calls
    assert not run.records
    assert list(run.directory.iterdir()) == []


def test_missing_swtpm_is_refused_before_arm_probe(provider_run, monkeypatch):
    run = provider_run
    monkeypatch.setattr(qemu.shutil, "which", lambda name: None if name == "swtpm" else f"/checked/{name}")
    with pytest.raises(SandboxComputerError) as failed:
        run.provider.start(run.identity, run.directory, run.spec)
    assert failed.value.code == "missing-prerequisite"
    assert not run.calls
    assert not run.probes
    assert not run.records


def test_missing_windows_arm_machine_is_refused_before_effects(provider_run):
    run = provider_run
    run.capabilities.machines = "virt  Latest ARM machine\nvirt-8.2  QEMU 8.2 ARM Virtual Machine\n"
    with pytest.raises(SandboxComputerError) as failed:
        run.provider.start(run.identity, run.directory, run.spec)
    assert failed.value.code == "missing-prerequisite"
    assert "virt-11.1" in failed.value.message
    assert len(run.probes) == 1
    assert not run.calls
    assert not run.records
    assert list(run.directory.iterdir()) == []


def test_nonzero_capability_probe_cannot_admit_guest_even_with_matching_output(provider_run):
    run = provider_run
    run.capabilities.returncode = 1
    with pytest.raises(SandboxComputerError) as failed:
        run.provider.start(run.identity, run.directory, run.spec)
    assert failed.value.code == "missing-prerequisite"
    assert not run.calls
    assert not run.records


def test_windows_arm_stays_ineligible_for_network_before_effects(provider_run):
    run = provider_run
    prepared = run.spec.model_copy(update={"guest_agent": True, "network_proxy": True, "guest_python": True})
    with pytest.raises(SandboxComputerError) as failed:
        run.provider.start(run.identity, run.directory, prepared, policy="internet-only")
    assert failed.value.code == "unsupported-policy"
    assert not run.calls
    assert not run.probes
    assert not run.records


@pytest.mark.parametrize(
    ("guest_os", "architecture", "disk_bus", "gpu"),
    [("linux", "arm64", "virtio", "virtio-gpu-pci"), ("windows", "x86_64", "sata", "VGA")],
)
def test_existing_linux_arm_and_windows_x64_devices_are_preserved(
    provider_run, monkeypatch, guest_os, architecture, disk_bus, gpu
):
    run = provider_run
    monkeypatch.setattr(qemu.platform, "machine", lambda: architecture)
    spec = run.spec.model_copy(
        update={
            "guest_os": guest_os,
            "architecture": architecture,
            "disk_bus": disk_bus,
            "tpm": architecture == "x86_64",
        }
    )
    run.provider.start(run.identity, run.directory, spec)
    assert not run.probes
    argv = run.calls[-1][0]
    devices = values(argv, "-device")
    assert gpu in devices
    assert "ramfb" not in devices
    assert f"file={spec.cdrom},media=cdrom,readonly=on" in values(argv, "-drive")
    assert f"file={spec.answer_iso},media=cdrom,readonly=on" in values(argv, "-drive")
    assert not any(value.startswith("usb-storage") for value in devices)
    if architecture == "x86_64":
        assert "tpm-tis,tpmdev=tpm0" in devices
        assert "ich9-ahci,id=ahci" in devices
        assert "ide-hd,drive=osdisk,bus=ahci.0" in devices
    else:
        assert f"file={run.directory / 'disk.qcow2'},format=qcow2,if=virtio" in values(argv, "-drive")


def test_explicit_nvme_choice_round_trips_without_changing_old_spec_defaults():
    value = {
        "guest_os": "linux",
        "architecture": "arm64",
        "release": "test",
        "fidelity": "prepared",
        "source_url": "fixture",
    }
    old = BootSpec.model_validate(value)
    assert old.disk_bus == "virtio"
    assert BootSpec.model_validate_json(old.model_dump_json()) == old
    selected = BootSpec.model_validate({**value, "disk_bus": "nvme"})
    assert BootSpec.model_validate_json(selected.model_dump_json()).disk_bus == "nvme"


def test_nvme_selection_changes_saved_runtime_identity(tmp_path):
    binary = tmp_path / "provider"
    binary.write_bytes(b"same provider identity")
    old = BootSpec(guest_os="windows", architecture="arm64", release="11", fidelity="first-boot", source_url="fixture")
    assert saved_state.signature(str(binary), old) != saved_state.signature(
        str(binary), old.model_copy(update={"disk_bus": "nvme"})
    )


@pytest.mark.parametrize(
    ("guest_os", "architecture", "historical_signature"),
    [
        ("linux", "arm64", "550b534753d557eb2b1755cdf70bcaabfc598cb9c12c4c8d4391789f4abb1c5b"),
        ("windows", "x86_64", "4f043a30222379ddf337841384e26003093f83751d88e7928423e57c633b6d18"),
    ],
)
def test_other_guest_saved_signatures_remain_unchanged(
    tmp_path, monkeypatch, guest_os, architecture, historical_signature
):
    # Golden signatures produced by the original 546fe4 signature owner.
    monkeypatch.setattr(platform, "machine", lambda: "fixture-host")
    monkeypatch.setattr(platform, "release", lambda: "fixture-kernel")
    binary = tmp_path / "provider"
    binary.write_bytes(b"fixture-provider")
    spec = BootSpec(
        guest_os=guest_os,
        architecture=architecture,
        release="fixture",
        fidelity="first-boot",
        source_url="https://example.test/fixture",
    )
    assert saved_state.signature(str(binary), spec) == historical_signature


def test_old_unqualified_windows_arm_save_is_preserved_and_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(platform, "machine", lambda: "fixture-host")
    monkeypatch.setattr(platform, "release", lambda: "fixture-kernel")
    binary = tmp_path / "provider"
    binary.write_bytes(b"fixture-provider")
    spec = BootSpec(
        guest_os="windows",
        architecture="arm64",
        release="fixture",
        fidelity="first-boot",
        source_url="https://example.test/fixture",
    )
    saved = tmp_path / "session.bin"
    saved.write_bytes(b"old guest memory")
    receipt = tmp_path / "session.json"
    receipt.write_text(
        json.dumps(
            {
                "complete": True,
                "bytes": saved.stat().st_size,
                "sha256": hashlib.sha256(saved.read_bytes()).hexdigest(),
                # Exact original 546fe4 layout signature with the SAME provider binary/spec.
                "signature": "1155ce26558b2b2d37a33ddd204325264f98502bac22e70df069910db9d4361e",
            }
        )
    )
    before = (saved.read_bytes(), receipt.read_bytes())
    with pytest.raises(SandboxComputerError) as failed:
        saved_state.validate(tmp_path, str(binary), spec)
    assert failed.value.code == "saved-state-incompatible"
    assert (saved.read_bytes(), receipt.read_bytes()) == before
