"""Source binding, durable imports and explicit historical identity; fake engine."""

import hashlib
import json
import os
from pathlib import Path
import sys

import pytest

from sandbox_computer import lib
from sandbox_computer.capabilities.baselines import baselines
from sandbox_computer.capabilities.sources import onboarding, sources
from sandbox_computer.runtime.models import BootSpec, ManagedBaseline, ManagedInstance
from sandbox_computer.runtime.store import Store, digest, now
from sandbox_computer.schemas import EnvironmentRequest, Inventory, SandboxComputerError

pytestmark = pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="POSIX private source store")


@pytest.fixture
def source(tmp_path, monkeypatch):
    root = tmp_path / "state"
    store = Store(root)
    cache = root / "sources"
    cache.mkdir(mode=0o700)
    media = b"explicitly synthetic cloud disk fixture"
    media_hash = hashlib.sha256(media).hexdigest()
    raw = json.dumps(
        {
            "products": {
                "ubuntu": {
                    "arch": "arm64",
                    "version": "26.04",
                    "supported": True,
                    "versions": {
                        "build1": {
                            "items": {
                                "disk1.img": {"path": "server/fixture.img", "sha256": media_hash, "size": len(media)}
                            }
                        }
                    },
                }
            }
        }
    ).encode()
    record = sources.SourceRecord(
        os="ubuntu",
        architecture="arm64",
        release="26.04",
        build="build1",
        selector="latest-lts",
        catalog_url=sources.UBUNTU,
        catalog_sha256=hashlib.sha256(raw).hexdigest(),
        retrieved_at=now(),
        media_url="https://cloud-images.ubuntu.com/server/fixture.img",
        expected_sha256=media_hash,
        media_bytes=len(media),
    )
    label = hashlib.sha256(record.model_dump_json().encode()).hexdigest()
    (cache / (label + ".json")).write_text(record.model_dump_json())
    (cache / (record.catalog_sha256 + ".catalog")).write_bytes(raw)
    path = cache / (media_hash + ".img")
    path.write_bytes(media)
    assert record.media_url is not None
    spec = BootSpec(
        guest_os="linux",
        architecture="arm64",
        release=record.release,
        build=record.build,
        source_url=record.media_url,
        fidelity="prepared",
        distribution="ubuntu",
    )
    calls = []

    def fetch(record, state_root):
        calls.append("fetch")
        return {"path": str(path), "sha256": media_hash, "cached": True}

    def import_baseline(identity, spec, state_root, source_provenance, *, engine_tools=None):
        calls.append("import")
        state = Store(state_root)
        directory = state.root / "baselines" / (identity + "-r1")
        directory.mkdir(mode=0o700)
        disk = directory / "disk.qcow2"
        disk.write_bytes(Path(spec.disk).read_bytes())
        value = ManagedBaseline(
            id=identity,
            revision=1,
            spec=spec.model_copy(update={"disk": disk}),
            sha256={"disk.qcow2": digest(disk)},
            created_at=now(),
            provenance=source_provenance,
        )
        state.save_baseline(value)
        return value

    monkeypatch.setattr(sources, "fetch_source", fetch)
    monkeypatch.setattr(onboarding.lifecycle, "import_baseline", import_baseline)
    return root, store, record, spec, calls


def run(source, action="apply", *, license_eligible=True, rationale="Explicit synthetic private-use fixture"):
    root, _store, record, spec, _calls = source
    return lib.source_onboard(
        record,
        "cloud",
        "source-op",
        spec,
        license_eligible=license_eligible,
        no_charge=True,
        rationale=rationale,
        action=action,
        state_root=root,
    )


def test_plan_and_license_refusal_precede_media_and_engine_effects(source):
    assert run(source, "plan")["effects"]
    assert source[-1] == []
    with pytest.raises(SandboxComputerError) as denied:
        run(source, license_eligible=False)
    assert denied.value.code == "onboarding-license-required"
    assert source[-1] == []


def test_completed_import_is_pinned_and_idempotent_until_explicit_unpin(source):
    root, store, _record, _spec, calls = source
    result = run(source)
    assert result["stage"] == "imported-unobserved"
    assert run(source) == result
    assert calls == ["fetch", "import"]
    baseline = store.baseline("cloud", 1)
    assert baseline.protected
    assert baseline.provenance["source_identity"] == "not-observed"
    assert baselines.references(store, baseline)[0]["kind"] == "explicit-pin"
    for action in ["retire", "unprotect"]:
        lib.baseline_manage("cloud", 1, action, reason="Synthetic cleanup fixture", state_root=root)
    report = lib.baseline_manage("cloud", 1, state_root=root)
    with pytest.raises(SandboxComputerError) as pinned:
        lib.baseline_manage(
            "cloud", 1, "purge", reason="must refuse pin", expected_token=report["state_token"], state_root=root
        )
    assert pinned.value.code == "baseline-in-use"
    assert run(source, "unpin")["stage"] == "unlinked"
    assert not baselines.references(store, store.baseline("cloud", 1))
    assert run(source)["stage"] == "unlinked"
    assert calls == ["fetch", "import"]


def test_lost_import_ack_recovers_committed_provenance_without_reimport(source, monkeypatch):
    root, store, _record, _spec, calls = source
    original = onboarding.lifecycle.import_baseline

    def lost(*args, **kwargs):
        original(*args, **kwargs)
        raise RuntimeError("Injected acknowledgement loss after commit")

    monkeypatch.setattr(onboarding.lifecycle, "import_baseline", lost)
    with pytest.raises(RuntimeError):
        run(source)
    baseline = store.baseline("cloud", 1)
    assert baselines.references(store, baseline)[0]["kind"] == "pending-source-import"
    assert run(source, "reconcile")["revision"] == 1
    assert calls == ["fetch", "import"]
    assert len(lib.baselines(root)) == 1


def test_uncommitted_import_does_not_replay_or_delete_partial_effects(source, monkeypatch):
    root, _store, _record, _spec, calls = source

    def interrupted(*args, **kwargs):
        directory = root / "baselines/cloud-r1"
        directory.mkdir(mode=0o700)
        (directory / "preserve").write_text("partial owned effect")
        raise RuntimeError("Injected engine interruption")

    monkeypatch.setattr(onboarding.lifecycle, "import_baseline", interrupted)
    with pytest.raises(RuntimeError):
        run(source)
    for action in ["apply", "reconcile"]:
        with pytest.raises(SandboxComputerError) as pending:
            run(source, action)
        assert pending.value.code == "onboarding-recovery-required"
    assert (root / "baselines/cloud-r1/preserve").read_text() == "partial owned effect"
    assert calls == ["fetch"]


def test_retained_catalog_and_changed_declarations_are_not_trusted_silently(source):
    root, _store, record, _spec, calls = source
    run(source)
    with pytest.raises(SandboxComputerError) as conflict:
        run(source, rationale="Changed original use")
    assert conflict.value.code == "operation-conflict"
    path = root / "sources" / (record.catalog_sha256 + ".catalog")
    path.write_text("{}")
    with pytest.raises(SandboxComputerError) as invalid:
        run(source)
    assert invalid.value.code == "source-provenance-invalid"
    assert calls == ["fetch", "import"]


def test_helper_declaration_requires_explicit_seed_and_disclosure(source):
    root, _store, record, spec, calls = source
    with pytest.raises(SandboxComputerError) as preparation:
        lib.source_onboard(
            record,
            "cloud",
            "prepare",
            spec.model_copy(update={"guest_agent": True}),
            action="apply",
            license_eligible=True,
            no_charge=True,
            rationale="test",
            state_root=root,
        )
    assert preparation.value.code == "source-preparation-required"
    assert calls == []


def test_qualification_preserves_lineage_and_adds_only_historical_evidence(source, monkeypatch):
    from sandbox_computer.capabilities.baselines import observe

    root, store, _record, _spec, _calls = source
    run(source)
    value = ManagedInstance(
        id="guest",
        operation_id="guest-op",
        baseline_id="cloud",
        baseline_revision=1,
        owner="alice",
        state="running",
        created_at=now(),
        updated_at=now(),
    )
    store.save_instance(value, "fixture")
    invocations = []

    def observation(identity, owner, generation, state_root):
        invocations.append((identity, owner, generation))
        return {
            "id": "obs-fixture",
            "status": "matched-instance",
            "observed_at": now(),
            "declared_identity_checks": {"release": "matched"},
        }

    monkeypatch.setattr(observe, "observe", observation)
    result = lib.source_qualify("source-op", value.id, "alice", generation=7, state_root=root)
    assert result["stage"] == "observed-instance"
    assert "Historical" in result["observation_scope"]
    assert store.baseline("cloud", 1).provenance["source_identity"] == "matched-instance"
    assert invocations == [("guest", "alice", 7)]
    store.save_instance(value.model_copy(update={"baseline_revision": 2}))
    with pytest.raises(SandboxComputerError) as wrong:
        lib.source_qualify("source-op", value.id, "alice", state_root=root)
    assert wrong.value.code == "source-lineage-mismatch"
    assert len(invocations) == 1


def test_observed_source_requirement_rejects_plain_operator_declaration():
    from sandbox_computer.schemas import Baseline, Candidate

    candidate = Candidate(
        id="plain",
        host_id="host",
        host_os="linux",
        host_architecture="arm64",
        engine="qemu",
        guest_os="linux",
        guest_architecture="arm64",
        guest_release="26.04",
        execution_mode="native",
        baseline=Baseline(id="plain", revision=1, fidelity="prepared"),
        isolation="vm",
        no_charge=True,
        license_eligible=True,
        restrictions=[
            "no-host-mounts",
            "no-host-credentials",
            "no-host-privileged-interfaces",
            "deny-host-lan",
            "deny-network",
        ],
    )
    request = EnvironmentRequest(guest_os="linux", source_identity="observed-instance")
    with pytest.raises(SandboxComputerError) as unobserved:
        lib.validate_request(request, Inventory(kind="test", candidates=[candidate]))
    assert "source-identity-unobserved" in str(unobserved.value.details)
    report = lib.validate_request(
        request, Inventory(kind="test", candidates=[candidate.model_copy(update={"source_identity_observed": True})])
    )
    assert report.eligible[0].id == "plain"


@pytest.mark.parametrize("kind", ["link", "fifo", "oversized"])
def test_catalog_special_files_and_oversize_fail_without_blocking(source, kind):
    root, _store, record, _spec, calls = source
    path = root / "sources" / (record.catalog_sha256 + ".catalog")
    original = path.read_bytes()
    path.unlink()
    if kind == "link":
        saved = path.with_suffix(".saved")
        saved.write_bytes(original)
        path.symlink_to(saved)
    elif kind == "fifo":
        os.mkfifo(path)
    else:
        with path.open("wb") as stream:
            stream.truncate(32 * 1024**2 + 1)
    with pytest.raises(SandboxComputerError) as unsafe:
        run(source, "plan")
    assert unsafe.value.code == "source-provenance-invalid"
    assert not calls


@pytest.mark.parametrize("declaration", ["false", 1])
def test_license_declarations_require_actual_booleans(source, declaration):
    with pytest.raises(SandboxComputerError) as license_error:
        run(source, license_eligible=declaration)
    assert license_error.value.code == "onboarding-license-required"
    assert not source[-1]


def test_changed_explicit_seed_cannot_reuse_an_operation(source):
    root, _store, record, spec, calls = source
    seed = root / "private-seed.iso"
    seed.write_bytes(b"explicit fixture seed version one")
    prepared = spec.model_copy(update={"answer_iso": seed, "deviations": ["Explicit synthetic seed fixture"]})

    def invoke():
        return lib.source_onboard(
            record, "cloud", "seed-op", prepared, True, True, "Synthetic private use", "apply", root
        )

    invoke()
    seed.write_bytes(b"changed explicit seed")
    with pytest.raises(SandboxComputerError) as changed:
        invoke()
    assert changed.value.code == "operation-conflict"
    assert calls == ["fetch", "import"]
