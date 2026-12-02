"""Read-only input contracts with fake images; live Mac qualification is separate."""

from pathlib import Path
import shutil
import sys

import pytest

from sandbox_computer import lib
from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.providers.tart import input_media_arguments
from sandbox_computer.runtime.models import BootSpec
from sandbox_computer.runtime.store import Store, digest
from sandbox_computer.schemas import SandboxComputerError

pytestmark = pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="Managed registry requires POSIX")


@pytest.fixture
def tart_media(tmp_path, monkeypatch):
    images = tmp_path / "fake-images"
    source = images / "source"
    source.mkdir(parents=True)
    for name in ("config.json", "disk.img", "nvram.bin"):
        (source / name).write_text("test-only-" + name)
    calls = []

    class Provider:
        def __init__(self, root):
            pass

        def clone_image(self, source, target):
            calls.append((source, target))
            shutil.copytree(images / source, images / target)

        def artifacts(self, identity):
            return {p.name: p for p in (images / identity).iterdir()}

    monkeypatch.setattr(lifecycle, "TartProvider", Provider)
    media = tmp_path / "input.iso"
    media.write_bytes(b"test-only-installer-input")
    spec = BootSpec(
        guest_os="macos",
        architecture="arm64",
        release="fixture",
        fidelity="minimally-onboarded",
        source_url="test-only",
        provider="tart",
        provider_image="source",
        answer_iso=media,
        desktop=True,
        accelerator="hvf",
    )
    return tmp_path / "state", spec, media, calls


def test_tart_inputs_are_copied_hashed_and_passed_only_as_read_only_disks(tart_media):
    root, spec, media, _ = tart_media
    baseline = lib.baseline_import("mac-with-input", spec, root)
    stored = baseline.spec.answer_iso
    assert stored is not None
    assert stored != media
    assert stored.read_bytes() == media.read_bytes()
    assert digest(stored) == baseline.sha256["answer_iso"]
    assert stored.stat().st_mode & 0o222 == 0
    media.write_bytes(b"changed-source")
    assert stored.read_bytes() != media.read_bytes()
    assert input_media_arguments(baseline.spec) == [f"--disk={stored}:ro"]


def test_changed_protected_tart_input_is_rejected_before_clone(tart_media):
    root, spec, _, calls = tart_media
    baseline = lib.baseline_import("mac-with-input", spec, root)
    assert baseline.spec.answer_iso is not None
    baseline.spec.answer_iso.chmod(0o600)
    baseline.spec.answer_iso.write_bytes(b"tampered")
    with pytest.raises(SandboxComputerError) as error:
        lib.acquire(baseline.id, "must-not-clone", "alice", start=False, state_root=root)
    assert error.value.code == "baseline-changed"
    assert len(calls) == 1


def test_tart_input_rejects_devices_directories_links_and_option_delimiters(tart_media, tmp_path):
    _, spec, media, _ = tart_media
    link = tmp_path / "linked.iso"
    link.symlink_to(media)
    ambiguous = tmp_path / "image:rw"
    ambiguous.write_bytes(b"not-an-option")
    for path in (tmp_path, Path("/dev/null"), link, ambiguous):
        with pytest.raises(SandboxComputerError) as error:
            input_media_arguments(spec.model_copy(update={"answer_iso": path}))
        assert error.value.code == "unsafe-input-media-path"


def test_tart_capture_drops_source_installer_media(tart_media, monkeypatch):
    root, spec, _, _ = tart_media
    baseline = lib.baseline_import("mac-with-input", spec, root)
    from sandbox_computer.runtime.models import ManagedInstance
    from sandbox_computer.runtime.store import now

    store = Store(root)
    value = ManagedInstance(
        id="stopped-mac",
        operation_id="test",
        baseline_id=baseline.id,
        baseline_revision=baseline.revision,
        owner="alice",
        state="stopped",
        created_at=now(),
        updated_at=now(),
    )
    # The test provider has no mutable guest disk; only capture's import contract matters.
    observed = []
    monkeypatch.setattr(
        lifecycle, "import_baseline", lambda name, captured_spec, *a, **k: observed.append(captured_spec) or baseline
    )
    lifecycle._capture_baseline(store, value, "prepared", "prepared", "capture-test")
    assert observed[0].cdrom is None
    assert observed[0].answer_iso is None
