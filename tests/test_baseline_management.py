"""Maintenance scope, reference races and identifier privacy; fake guest observations."""

import json
import os
import sys

import pytest

from sandbox_computer import lib
from sandbox_computer.capabilities.baselines import baselines, observe
from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.runtime.models import BootSpec, ExecutionResult, ManagedInstance
from sandbox_computer.runtime.store import Store, now
from sandbox_computer.schemas import EnvironmentRequest, Inventory, SandboxComputerError

pytestmark = pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX managed baseline store")


@pytest.fixture
def baseline(tmp_path):
    root = tmp_path / "state"
    kernel = tmp_path / "kernel"
    initrd = tmp_path / "initrd"
    kernel.write_bytes(b"protected-kernel")
    initrd.write_bytes(b"protected-initrd")
    spec = BootSpec(
        guest_os="linux",
        architecture="arm64",
        release="26.04.1",
        distribution="ubuntu",
        fidelity="prepared",
        source_url="test-declaration",
        kernel=kernel,
        initrd=initrd,
        guest_agent=True,
        guest_python=True,
    )
    value = lib.baseline_import("image", spec, root)
    return root, Store(root), value, kernel, initrd


def manage(root, action="show", **kwargs):
    return lib.baseline_manage("image", 1, action, state_root=root, **kwargs)


def removable(root):
    manage(root, "retire", reason="Temporary test revision")
    return manage(root, "unprotect", reason="Explicit private cleanup fixture")["state_token"]


def test_default_protection_and_stale_tokens_do_not_delete_sources(baseline):
    root, store, value, kernel, initrd = baseline
    report = manage(root)
    assert report["baseline"]["protected"]
    with pytest.raises(SandboxComputerError) as missing:
        manage(root, "purge", reason="test")
    assert missing.value.code == "stale-baseline-state"
    with pytest.raises(SandboxComputerError) as protected:
        manage(root, "purge", reason="test", expected_token=report["state_token"])
    assert protected.value.code == "baseline-protected"
    state = removable(root)
    result = manage(root, "purge", reason="Remove exact unused test image", expected_token=state)
    assert result["baseline"]["purged"]
    assert result["baseline"]["sha256"] == value.sha256
    assert not (store.root / "baselines/image-r1").exists()
    assert kernel.read_bytes() == b"protected-kernel"
    assert initrd.read_bytes() == b"protected-initrd"
    assert store.baseline("image", 1).provenance["kind"] == "operator-import"


def test_retained_instance_and_reserved_launch_protect_a_revision(baseline):
    root, store, value, _, _ = baseline
    state = removable(root)
    instance = ManagedInstance(
        id="retained",
        operation_id="op",
        baseline_id=value.id,
        baseline_revision=1,
        owner="alice",
        state="suspended",
        created_at=now(),
        updated_at=now(),
    )
    store.save_instance(instance, "fixture")
    with pytest.raises(SandboxComputerError) as pinned:
        manage(root, "purge", reason="test", expected_token=state)
    assert pinned.value.code == "baseline-in-use"
    store.save_instance(instance.model_copy(update={"state": "destroyed"}))
    with store.connection() as db:
        db.execute("CREATE TABLE launch_requests (operation_id TEXT, selection TEXT)")
        db.execute(
            "INSERT INTO launch_requests VALUES (?,?)",
            ("not-created", json.dumps({"candidate": {"baseline": {"id": "image", "revision": 1}}})),
        )
    with pytest.raises(SandboxComputerError) as reserved:
        manage(root, "purge", reason="test", expected_token=state)
    assert reserved.value.code == "baseline-in-use"
    assert any(row["kind"] == "reserved-launch" for row in manage(root)["references"])


def test_partial_cleanup_is_explicitly_resumed_under_same_directory(baseline, monkeypatch):
    root, _store, _value, kernel, initrd = baseline
    expected = removable(root)
    original = os.unlink
    calls = []

    def interrupted(path, *args, **kwargs):
        if path in ("kernel", "initrd") and kwargs.get("dir_fd") is not None:
            calls.append(path)
            if len(calls) == 2:
                raise OSError("Injected cleanup interruption")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(baselines.os, "unlink", interrupted)
    with pytest.raises(SandboxComputerError) as failed:
        manage(root, "purge", reason="Private cleanup test", expected_token=expected)
    assert failed.value.code == "baseline-cleanup-uncertain"
    current = manage(root)
    assert current["baseline"]["purge_pending"]
    assert not current["baseline"]["purged"]
    monkeypatch.setattr(baselines.os, "unlink", original)
    result = manage(
        root, "purge", reason="Explicitly finish recorded partial cleanup", expected_token=current["state_token"]
    )
    assert result["baseline"]["purged"]
    assert result["baseline"]["purge_pending"] == {}
    assert kernel.exists()
    assert initrd.exists()


def test_cleanup_refuses_unrecorded_data_and_replaced_directory(baseline):
    root, store, _value, _, _ = baseline
    expected = removable(root)
    directory = store.root / "baselines/image-r1"
    extra = directory / "keep.txt"
    extra.write_text("unrecorded")
    with pytest.raises(SandboxComputerError) as foreign:
        manage(root, "purge", reason="test", expected_token=expected)
    assert foreign.value.code == "baseline-cleanup-unrecorded-data"
    assert extra.read_text() == "unrecorded"
    extra.unlink()
    info = directory.stat()
    current = baselines.update(
        store,
        store.baseline("image", 1),
        "test-interruption",
        {"purge_pending": {"device": str(info.st_dev), "inode": str(info.st_ino), "nonce": "test"}},
    )
    directory.rename(store.root / "baselines/parked-original")
    directory.mkdir(mode=0o700)
    (directory / "foreign").write_text("keep")
    with pytest.raises(SandboxComputerError) as replaced:
        manage(root, "purge", reason="test", expected_token=baselines.token(current))
    assert replaced.value.code == "baseline-ownership-mismatch"
    assert (directory / "foreign").read_text() == "keep"


def test_retirement_and_shared_lock_prevent_new_clone_effects(baseline):
    root, store, _value, _, _ = baseline
    with store.lock("baseline-image"):
        with pytest.raises(SandboxComputerError) as busy:
            lib.acquire("image", "must-not-create", "alice", state_root=root)
        assert busy.value.code == "operation-busy"
    manage(root, "retire", reason="Retirement check")
    with pytest.raises(SandboxComputerError) as retired:
        lib.acquire("image", "must-not-create", "alice", state_root=root)
    assert retired.value.code == "baseline-unavailable"
    assert store.instances() == []
    assert any(
        x["baseline"] == "image-r1" and "retired" in x["reason"] for x in lib.inventory(root).unavailable_baselines
    )


def test_observations_are_scoped_and_raw_identifiers_never_persist(baseline, monkeypatch):
    root, store, _value, _, _ = baseline
    instance = ManagedInstance(
        id="sample",
        operation_id="sample-op",
        baseline_id="image",
        baseline_revision=1,
        owner="alice",
        state="running",
        created_at=now(),
        updated_at=now(),
    )
    store.save_instance(instance, "fixture")
    store.create_directory(instance.id)
    monkeypatch.setattr(lifecycle, "_inspect", lambda store, value: value)
    raw_machine = "1" * 32
    raw_firmware = "11111111-2222-3333-4444-555555555555"
    captured = []

    class Provider:
        def __init__(self, root):
            pass

        def execute(self, identity, argv, timeout, input_data=None):
            captured.append(input_data)
            result = {
                "protocol": "sandbox-baseline-observation/v1",
                "kernel_system": "Linux",
                "architecture": "aarch64",
                "kernel_release": "test",
                "python_version": "3.14.0",
                "os_release": {"ID": "ubuntu", "VERSION_ID": "26.04", "VERSION": "26.04.1 LTS"},
                "machine_id": raw_machine,
                "firmware_uuid": raw_firmware,
                "programs": [],
                "packages": {},
                "package_method": "not-requested",
            }
            return ExecutionResult(instance_id=identity, exit_code=0, stdout=json.dumps(result), stderr="")

    monkeypatch.setattr(observe, "QemuProvider", Provider)
    result = lib.baseline_observe(instance.id, "alice", state_root=root)
    assert result["status"] == "matched-instance"
    assert result["declared_identity_checks"]["release"] == "matched"
    assert result["identifier_hmacs"]["machine_id"] != raw_machine
    text = json.dumps(manage(root))
    assert raw_machine not in text
    assert raw_firmware not in text
    assert store.baseline("image", 1).verification == "observed"
    assert store.baseline("image", 1).quarantine is None
    key = store.root / "identity-hmac.key"
    assert key.stat().st_mode & 0o777 == 0o600
    assert len(key.read_bytes()) == 32
    assert captured == [b'{"paths": [], "packages": []}']


def test_stronger_unique_os_claim_is_not_inferred_from_a_hardware_uuid():
    with pytest.raises(SandboxComputerError) as unavailable:
        lib.validate_request(
            EnvironmentRequest(guest_os="linux", clone_identity="unique-os"), Inventory(kind="test", candidates=[])
        )
    assert unavailable.value.code == "unsupported-clone-identity"


@pytest.mark.parametrize("kind", ["short", "public", "symlink", "creation-failure"])
def test_private_comparison_key_never_silently_rotates(baseline, monkeypatch, kind):
    _root, store, _value, _kernel, _initrd = baseline
    path = store.root / "identity-hmac.key"
    if kind == "creation-failure":
        original = os.open

        def denied(name, flags, *args, **kwargs):
            if name == path:
                raise PermissionError("Injected private key creation failure")
            return original(name, flags, *args, **kwargs)

        monkeypatch.setattr(observe.os, "open", denied)
    elif kind == "symlink":
        source = store.root / "preserve-key"
        source.write_bytes(b"k" * 32)
        path.symlink_to(source)
    else:
        path.write_bytes(b"k" * (1 if kind == "short" else 32))
        path.chmod(0o644 if kind == "public" else 0o600)
    with pytest.raises(SandboxComputerError) as invalid:
        observe._key(store)
    assert invalid.value.code == "identity-key-invalid"
    if kind != "creation-failure":
        assert path.read_bytes() == b"k" * (1 if kind == "short" else 32)
