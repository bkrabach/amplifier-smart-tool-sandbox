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


@pytest.mark.parametrize("input_name", ["catalog", "firmware", "firmware_vars", "answer_iso"])
@pytest.mark.parametrize("change", ["changed", "removed"])
def test_unpin_uses_completed_identity_after_creation_inputs_change(source, input_name, change):
    root, store, record, spec, calls = source
    if input_name == "catalog":
        path = root / "sources" / (record.catalog_sha256 + ".catalog")
    else:
        path = root / input_name
        path.write_bytes(b"synthetic preparation input")
        spec = spec.model_copy(update={input_name: path})
        source = root, store, record, spec, calls
    original = run(source)
    fingerprint = onboarding._read(store, "source-op")[0]
    baseline = store.baseline("cloud", 1)
    if change == "changed":
        path.write_bytes(b"changed preparation input")
    else:
        path.unlink()

    result = run(source, "unpin")

    assert result == {**original, "stage": "unlinked", "unlinked_at": result["unlinked_at"]}
    assert onboarding._read(store, "source-op")[0] == fingerprint
    assert store.baseline("cloud", 1) == baseline
    assert not baselines.references(store, baseline)
    assert calls == ["fetch", "import"]
    assert lib.source_onboard(name="cloud", operation_id="source-op", action="unpin", state_root=root) == result
    with pytest.raises(SandboxComputerError):
        run(source, "apply")
    assert calls == ["fetch", "import"]


@pytest.mark.parametrize(
    "mismatch",
    ["name", "operation", "importing", "completion", "provenance", "missing-pin", "pin-baseline", "pin-revision"],
)
def test_unpin_refuses_unmatched_recorded_authority_without_changes(source, mismatch):
    root, store, _record, _spec, calls = source
    original = run(source)
    fingerprint, data = onboarding._read(store, "source-op")
    name = "other" if mismatch == "name" else "cloud"
    if mismatch in {"operation", "importing", "completion"}:
        data = dict(data)
        if mismatch == "operation":
            data["operation_id"] = "another-operation"
        elif mismatch == "importing":
            data["stage"] = "importing"
        else:
            data.pop("completed_at")
        onboarding._save(store, "source-op", fingerprint, data)
    elif mismatch == "provenance":
        baseline = store.baseline("cloud", 1)
        baselines.update(store, baseline, "synthetic-mismatch", {"provenance": {"onboarding_token": "other"}})
    elif mismatch in {"missing-pin", "pin-baseline", "pin-revision"}:
        with store.connection() as db:
            if mismatch == "missing-pin":
                db.execute("DELETE FROM baseline_pins WHERE id=?", (original["token"],))
            elif mismatch == "pin-baseline":
                db.execute("UPDATE baseline_pins SET baseline_id='other' WHERE id=?", (original["token"],))
            else:
                db.execute("UPDATE baseline_pins SET revision=2 WHERE id=?", (original["token"],))
    before = onboarding._read(store, "source-op")
    baseline = store.baseline("cloud", 1)
    with store.connection() as db:
        pins = db.execute("SELECT * FROM baseline_pins").fetchall()

    with pytest.raises(SandboxComputerError) as refused:
        lib.source_onboard(name=name, operation_id="source-op", action="unpin", state_root=root)

    expected = "operation-conflict" if mismatch in {"name", "operation"} else "source-lineage-mismatch"
    if mismatch in {"importing", "completion"}:
        expected = "onboarding-recovery-required"
    assert refused.value.code == expected
    assert onboarding._read(store, "source-op") == before
    assert store.baseline("cloud", 1) == baseline
    with store.connection() as db:
        assert db.execute("SELECT * FROM baseline_pins").fetchall() == pins
    assert calls == ["fetch", "import"]


def test_unpin_repeat_preserves_result_and_other_pins_after_purge(source):
    root, store, _record, _spec, calls = source
    run(source)
    result = lib.source_onboard(name="cloud", operation_id="source-op", action="unpin", state_root=root)
    assert lib.source_onboard(name="cloud", operation_id="source-op", action="unpin", state_root=root) == result
    assert store.baseline("cloud", 1).protected
    current = lib.baseline_manage("cloud", 1, state_root=root)
    with pytest.raises(SandboxComputerError) as protected:
        lib.baseline_manage(
            "cloud",
            1,
            "purge",
            reason="Unpin does not authorize deletion",
            expected_token=current["state_token"],
            state_root=root,
        )
    assert protected.value.code == "baseline-protected"
    with store.connection() as db:
        db.execute("INSERT INTO baseline_pins VALUES ('another-pin','cloud',1)")
    assert lib.source_onboard(name="cloud", operation_id="source-op", action="unpin", state_root=root) == result
    assert baselines.references(store, store.baseline("cloud", 1)) == [{"kind": "explicit-pin", "id": "another-pin"}]
    with store.connection() as db:
        db.execute("DELETE FROM baseline_pins WHERE id='another-pin'")
    for action in ("retire", "unprotect"):
        lib.baseline_manage("cloud", 1, action, reason="Synthetic completed test", state_root=root)
    current = lib.baseline_manage("cloud", 1, state_root=root)
    lib.baseline_manage(
        "cloud", 1, "purge", reason="Synthetic completed test", expected_token=current["state_token"], state_root=root
    )
    assert lib.source_onboard(name="cloud", operation_id="source-op", action="unpin", state_root=root) == result
    assert store.baseline("cloud", 1).purged
    assert calls == ["fetch", "import"]


def test_unpin_does_not_remove_a_pin_reintroduced_after_unlink(source):
    root, store, _record, _spec, _calls = source
    original = run(source)
    result = run(source, "unpin")
    with store.connection() as db:
        db.execute("INSERT INTO baseline_pins VALUES (?,?,?)", (original["token"], "cloud", 1))
    with pytest.raises(SandboxComputerError):
        lib.source_onboard(name="cloud", operation_id="source-op", action="unpin", state_root=root)
    assert onboarding._read(store, "source-op")[1] == result
    assert baselines.references(store, store.baseline("cloud", 1)) == [
        {"kind": "explicit-pin", "id": original["token"]}
    ]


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


def test_explicit_onboarding_still_rejects_network_proxy(source):
    root, _store, record, spec, calls = source
    with pytest.raises(SandboxComputerError) as mismatched:
        lib.source_onboard(
            record,
            "cloud",
            "proxy-op",
            spec.model_copy(update={"network_proxy": True}),
            True,
            True,
            "Synthetic private use",
            "plan",
            root,
        )
    assert mismatched.value.code == "source-boot-mismatch"
    assert calls == []


def test_reach_archive_hosts_and_redirect_allowlist(tmp_path, monkeypatch):
    import io
    import urllib.request

    from sandbox_computer.capabilities.sources import ubuntu_reach

    assert ubuntu_reach.REACH_RELEASE_VERSION == "0.6.10"
    assert set(ubuntu_reach.REACH_ARCHIVE_HOSTS) == {
        "github.com",
        "release-assets.githubusercontent.com",
        "objects.githubusercontent.com",
    }
    for arch in ("arm64", "x86_64"):
        entry = ubuntu_reach.PINNED_REACH_ARCHIVES[arch]
        assert entry["version"] == "0.6.10"
        assert str(entry["url"]).startswith(
            "https://github.com/bkrabach/amplifier-smart-tool-reach/releases/download/v0.6.10/"
        )
        assert len(str(entry["sha256"])) == 64
        assert isinstance(entry["bytes"], int)
        assert entry["bytes"] > 0

    payload = b"synthetic verified reach release archive"
    payload_sha = hashlib.sha256(payload).hexdigest()
    allowed_hosts = set(ubuntu_reach.REACH_ARCHIVE_HOSTS)

    # Allowed GitHub -> release-assets redirect succeeds and verifies checksum + byte length.
    class AllowedRedirectResponse(io.BytesIO):
        url = "https://release-assets.githubusercontent.com/github-production-release-asset/reach.tar.gz"

    monkeypatch.setattr(sources, "_open", lambda _url, _timeout, _allowed: AllowedRedirectResponse(payload))
    fetched = sources._fetch_verified(
        str(ubuntu_reach.PINNED_REACH_ARCHIVES["arm64"]["url"]),
        payload_sha,
        tmp_path / "state-ok",
        len(payload),
        allowed_hosts,
        suffix=".tar.gz",
        expected_bytes=len(payload),
    )
    assert fetched["sha256"] == payload_sha
    assert Path(str(fetched["path"])).name.endswith(".tar.gz")

    # Redirect outside REACH_ARCHIVE_HOSTS fails closed with untrusted-redirect.
    class DisallowedRedirectResponse(io.BytesIO):
        url = "https://evil.example.com/reach.tar.gz"

    monkeypatch.setattr(sources, "_open", lambda _url, _timeout, _allowed: DisallowedRedirectResponse(payload))
    with pytest.raises(SandboxComputerError) as untrusted:
        sources._fetch_verified(
            str(ubuntu_reach.PINNED_REACH_ARCHIVES["arm64"]["url"]),
            payload_sha,
            tmp_path / "state-bad",
            len(payload),
            allowed_hosts,
            suffix=".tar.gz",
            expected_bytes=len(payload),
        )
    assert untrusted.value.code == "untrusted-redirect"

    # Also verify OfficialRedirect inside sources._open rejects unapproved redirect hops before contact.
    opener_seen: list[object] = []
    real_build_opener = urllib.request.build_opener

    def capture_opener(*handlers):
        opener_seen.extend(handlers)

        class FakeOpener:
            def open(self, *_a, **_k):
                req = urllib.request.Request(
                    "https://github.com/bkrabach/amplifier-smart-tool-reach/releases/download/v0.6.10/a.tar.gz"
                )
                handler = handlers[0]
                # Approved hop succeeds.
                approved = handler.redirect_request(
                    req, None, 302, "Found", {}, "https://objects.githubusercontent.com/a.tar.gz"
                )
                assert approved.full_url == "https://objects.githubusercontent.com/a.tar.gz"
                # Disapproved hop raises untrusted-redirect.
                handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example.com/a.tar.gz")
                return AllowedRedirectResponse(payload)

        return FakeOpener()

    monkeypatch.undo()
    monkeypatch.setattr(urllib.request, "build_opener", capture_opener)
    with pytest.raises(SandboxComputerError) as hop_rejected:
        sources._open(
            str(ubuntu_reach.PINNED_REACH_ARCHIVES["arm64"]["url"]),
            5,
            allowed_hosts,
        )
    assert hop_rejected.value.code == "untrusted-redirect"
    assert opener_seen
    assert real_build_opener is not None


def _setup_reach_dtu_bake_harness(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Minimal fake runtime for testing ubuntu-reach-dtu durable bake ownership & teardown."""
    import copy
    import shutil
    import subprocess
    from typing import Any

    from sandbox_computer.capabilities.sources import ubuntu_command, ubuntu_reach
    from sandbox_computer.engines import qemu_tools
    from sandbox_computer.runtime.models import ExecutionResult

    root = tmp_path / "state"
    lock = copy.deepcopy(ubuntu_command.locked_inputs()[0])
    disk = tmp_path / "base.qcow2"
    disk.write_bytes(b"synthetic base ubuntu cloud disk")
    for recipe in lock["architectures"].values():
        recipe["image"].update(sha256=digest(disk), bytes=disk.stat().st_size)
        for index, item in enumerate(recipe["packages"]):
            raw = f"pkg-{index}".encode()
            item.update(sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw))
    monkeypatch.setattr(
        ubuntu_command, "locked_inputs", lambda: (lock, hashlib.sha256(json.dumps(lock).encode()).hexdigest())
    )
    monkeypatch.setattr(ubuntu_command.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(ubuntu_command.platform, "system", lambda: "Linux")
    monkeypatch.setattr(ubuntu_command.os, "access", lambda *_args: True)

    system = tmp_path / "qemu-system"
    image = tmp_path / "qemu-img"
    seed_tool = tmp_path / "xorriso"
    for tool_path in (system, image, seed_tool):
        tool_path.write_bytes(b"synthetic tool")
        tool_path.chmod(0o755)
    monkeypatch.setattr(
        qemu_tools,
        "resolve",
        lambda arch, *, seed=False, firmware=False: qemu_tools.ToolSet(
            arch, system, image, "11.1.4", xorriso=seed_tool, xorriso_version="1.5.6"
        ),
    )

    archive_path = tmp_path / "reach.tar.gz"
    archive_path.write_bytes(b"synthetic reach archive")
    archive_sha = digest(archive_path)
    archive_bytes = archive_path.stat().st_size
    monkeypatch.setitem(
        ubuntu_reach.PINNED_REACH_ARCHIVES,
        "x86_64",
        {**ubuntu_reach.PINNED_REACH_ARCHIVES["x86_64"], "sha256": archive_sha, "bytes": archive_bytes},
    )
    monkeypatch.setattr(
        sources,
        "_fetch_verified",
        lambda *_args, **_kwargs: {"path": str(archive_path), "sha256": archive_sha, "cached": True},
    )
    monkeypatch.setattr(sources, "fetch_source", lambda *_args, **_kwargs: {"path": str(disk), "sha256": digest(disk)})

    def materialize(_store, spec, _selection, *, build_files=ubuntu_command.seed_files):
        _ = build_files
        spec.answer_iso.parent.mkdir(parents=True, exist_ok=True)
        spec.answer_iso.write_bytes(b"synthetic seed")
        return digest(spec.answer_iso)

    monkeypatch.setattr(ubuntu_command, "materialize_seed", materialize)
    monkeypatch.setattr(onboarding.network, "supported", lambda: True)

    state: dict[str, Any] = {
        "running_vms": set(),
        "events": [],
        "fail_chromium": False,
        "stop_raises": False,
        "vm_stays_running": False,
        "gateway_stop_fails": False,
        "bridge_close_fails": False,
        "on_start": None,
        "on_import": None,
    }

    def fake_run(argv, timeout=120):
        state["events"].append(("qemu_img", list(argv)))
        if len(argv) >= 2 and argv[1] == "create":
            Path(argv[-1]).write_bytes(b"prep overlay disk")
        elif len(argv) >= 2 and argv[1] == "convert":
            Path(argv[-1]).write_bytes(b"flattened baked disk")
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(onboarding, "_run", fake_run)

    class FakeBridge:
        def __init__(self, sock: Path):
            self.local_socket = sock

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            if state["bridge_close_fails"]:
                raise OSError("bridge close failed")

    class FakeQemuEngine:
        def __init__(self, state_root: Path):
            self.state_root = state_root

        def socket(self, identity: str, name: str) -> Path:
            return tmp_path / f"{identity}-{name}.sock"

        def start(self, identity, directory, spec, *, policy="none", reach_channel=None, preview_channel=None):
            if state["on_start"] is not None:
                state["on_start"](identity, directory)
            state["running_vms"].add(identity)
            self.socket(identity, "qmp").write_bytes(b"sock")
            state["events"].append(("start", identity, directory))
            return 999999

        def wait_agent(self, identity, timeout=60):
            return None

        def execute(self, identity, argv, timeout=60, input_data=None):
            if state["fail_chromium"] and len(argv) >= 4 and "PLAYWRIGHT_BROWSERS_PATH" in argv[3]:
                return ExecutionResult(instance_id=identity, exit_code=1, stdout="", stderr="chromium failed")
            return ExecutionResult(instance_id=identity, exit_code=0, stdout="ok", stderr="")

        def open_reach_bridge(self, identity, *, connect_timeout=5.0):
            return FakeBridge(self.socket(identity, "reach"))

        def status(self, identity):
            return "running" if identity in state["running_vms"] else "unreachable"

        def stop(self, identity, force=False, timeout=30):
            state["events"].append(("stop", identity, force))
            if state["stop_raises"]:
                raise RuntimeError("qmp stop failed")
            if not state["vm_stays_running"]:
                state["running_vms"].discard(identity)

    monkeypatch.setattr(onboarding, "QemuEngine", FakeQemuEngine)
    monkeypatch.setattr(onboarding.network, "prepare_guest", lambda *_args, **_kwargs: {"guest_proxy_pid": "100"})

    def fake_network_stop(directory, identity):
        state["events"].append(("network_stop", directory, identity))
        if state["gateway_stop_fails"]:
            raise SandboxComputerError("resource-release-unverified", "gateway refused to stop", "inspect gateway")

    monkeypatch.setattr(onboarding.network, "stop", fake_network_stop)
    monkeypatch.setattr(
        ubuntu_reach,
        "wait_for_reach_health",
        lambda *_args, **_kwargs: {"name": "Amplifier Reach", "version": ubuntu_reach.REACH_RELEASE_VERSION},
    )

    def fake_import(identity, spec, state_root, source_provenance, *, engine_tools=None):
        if state["on_import"] is not None:
            state["on_import"](spec)
        store = Store(state_root)
        directory = store.root / "baselines" / (identity + "-r1")
        directory.mkdir(parents=True, exist_ok=True)
        target = directory / "disk.qcow2"
        shutil.copyfile(spec.disk, target)
        baseline = ManagedBaseline(
            id=identity,
            revision=1,
            spec=spec.model_copy(update={"disk": target}),
            sha256={"disk.qcow2": digest(target)},
            created_at=now(),
            provenance=source_provenance,
        )
        store.save_baseline(baseline)
        return baseline

    monkeypatch.setattr(onboarding.lifecycle, "import_baseline", fake_import)
    return root, state, FakeQemuEngine


def test_reach_dtu_bake_persists_baking_before_start_and_unlinks_prep_disk_before_import(tmp_path, monkeypatch):
    root, state, _engine_cls = _setup_reach_dtu_bake_harness(tmp_path, monkeypatch)
    observed_before_start: list[dict] = []
    observed_at_import: list[tuple[bool, bool]] = []

    def check_before_start(identity: str, directory: Path) -> None:
        saved = onboarding._read(Store(root), "op-bake-order")
        assert saved is not None
        observed_before_start.append(saved[1])
        assert saved[1]["stage"] == "baking"
        assert saved[1]["bake_id"] == identity
        assert saved[1]["bake_staging_dir"] == str(directory)
        assert saved[1]["reach_channel"] is True
        assert saved[1]["preview_channel"] is True
        assert saved[1]["policy"] == "internet-only"

    def check_at_import(spec: BootSpec) -> None:
        assert spec.disk is not None
        prep_dir = spec.disk.parent
        # prep_disk was unlinked immediately after qemu-img convert, before import_baseline started.
        observed_at_import.append(((prep_dir / "disk.qcow2").exists(), spec.disk.exists()))

    state["on_start"] = check_before_start
    state["on_import"] = check_at_import

    result = lib.source_onboard(
        name="ubuntu-reach-dtu",
        operation_id="op-bake-order",
        preset="ubuntu-reach-dtu",
        action="apply",
        state_root=root,
    )
    assert result["stage"] == "imported-unobserved"
    assert len(observed_before_start) == 1
    assert observed_at_import == [(False, True)]
    assert list((root / "staging").iterdir()) == []


@pytest.mark.parametrize(
    "failure_mode",
    ["stop-raises", "vm-stays-running", "gateway-stop-fails", "bridge-close-fails"],
)
def test_reach_dtu_bake_unconfirmed_teardown_retains_staging_and_baking_record(tmp_path, monkeypatch, failure_mode):
    root, state, engine_cls = _setup_reach_dtu_bake_harness(tmp_path, monkeypatch)
    if failure_mode == "bridge-close-fails":
        state["bridge_close_fails"] = True
    else:
        state["fail_chromium"] = True
        if failure_mode == "stop-raises":
            state["stop_raises"] = True
        elif failure_mode == "vm-stays-running":
            state["vm_stays_running"] = True
        elif failure_mode == "gateway-stop-fails":
            state["gateway_stop_fails"] = True

    with pytest.raises(SandboxComputerError) as err:
        lib.source_onboard(
            name="ubuntu-reach-dtu",
            operation_id=f"op-retain-{failure_mode}",
            preset="ubuntu-reach-dtu",
            action="apply",
            state_root=root,
        )
    assert err.value.code == "bake-cleanup-unresolved"
    assert err.value.details is not None
    assert err.value.details["teardown_errors"]
    assert err.value.details["primary_error_code"] == "reach-dtu-bake-failed"

    saved = onboarding._read(Store(root), f"op-retain-{failure_mode}")
    assert saved is not None
    record = saved[1]
    assert record["stage"] == "baking"
    prep_dir = Path(record["bake_staging_dir"])
    bake_id = record["bake_id"]
    # Staging dir, sockets, and durable "baking" record are retained on disk.
    assert prep_dir.exists()
    assert (prep_dir / "disk.qcow2").exists()
    assert engine_cls(root).socket(bake_id, "qmp").exists()


def test_reach_dtu_reconcile_interrupted_baking_cleans_confirmed_and_allows_retry(tmp_path, monkeypatch):
    root, state, engine_cls = _setup_reach_dtu_bake_harness(tmp_path, monkeypatch)
    # Simulate an interrupted bake whose process died while the VM and staging remained.
    state["fail_chromium"] = True
    state["stop_raises"] = True
    with pytest.raises(SandboxComputerError) as initial:
        lib.source_onboard(
            name="ubuntu-reach-dtu",
            operation_id="op-interrupted-ok",
            preset="ubuntu-reach-dtu",
            action="apply",
            state_root=root,
        )
    assert initial.value.code == "bake-cleanup-unresolved"
    saved = onboarding._read(Store(root), "op-interrupted-ok")
    assert saved is not None
    bake_id = saved[1]["bake_id"]
    prep_dir = Path(saved[1]["bake_staging_dir"])
    assert prep_dir.exists()
    assert engine_cls(root).socket(bake_id, "qmp").exists()

    # Now teardown can succeed: reconcile stops bake_id, removes staging, and records "abandoned".
    state["stop_raises"] = False
    state["fail_chromium"] = False
    state["events"].clear()

    reconciled = lib.source_onboard(
        name="ubuntu-reach-dtu",
        operation_id="op-interrupted-ok",
        preset="ubuntu-reach-dtu",
        action="reconcile",
        state_root=root,
    )
    assert reconciled["stage"] == "abandoned"
    assert reconciled["abandoned_at"]
    assert any(ev == ("stop", bake_id, True) for ev in state["events"])
    assert any(ev == ("network_stop", prep_dir, bake_id) for ev in state["events"])
    assert not any(ev[0] == "start" for ev in state["events"])
    assert not prep_dir.exists()
    assert not engine_cls(root).socket(bake_id, "qmp").exists()

    # Repeated reconcile is idempotent.
    assert (
        lib.source_onboard(
            name="ubuntu-reach-dtu",
            operation_id="op-interrupted-ok",
            preset="ubuntu-reach-dtu",
            action="reconcile",
            state_root=root,
        )
        == reconciled
    )

    # Subsequent apply retries cleanly and completes import.
    retried = lib.source_onboard(
        name="ubuntu-reach-dtu",
        operation_id="op-interrupted-ok",
        preset="ubuntu-reach-dtu",
        action="apply",
        state_root=root,
    )
    assert retried["stage"] == "imported-unobserved"
    assert Store(root).baseline("ubuntu-reach-dtu", 1).protected


def test_reach_dtu_interrupted_baking_unconfirmed_teardown_fails_closed_for_reconcile_and_apply(tmp_path, monkeypatch):
    root, state, engine_cls = _setup_reach_dtu_bake_harness(tmp_path, monkeypatch)
    state["fail_chromium"] = True
    state["vm_stays_running"] = True
    with pytest.raises(SandboxComputerError) as initial:
        lib.source_onboard(
            name="ubuntu-reach-dtu",
            operation_id="op-interrupted-stuck",
            preset="ubuntu-reach-dtu",
            action="apply",
            state_root=root,
        )
    assert initial.value.code == "bake-cleanup-unresolved"
    saved_before = onboarding._read(Store(root), "op-interrupted-stuck")
    assert saved_before is not None
    bake_id = saved_before[1]["bake_id"]
    prep_dir = Path(saved_before[1]["bake_staging_dir"])

    state["fail_chromium"] = False
    state["events"].clear()

    # Both reconcile and apply fail closed without deleting staging or spawning a second prep VM.
    for action in ("reconcile", "apply"):
        with pytest.raises(SandboxComputerError) as stuck:
            lib.source_onboard(
                name="ubuntu-reach-dtu",
                operation_id="op-interrupted-stuck",
                preset="ubuntu-reach-dtu",
                action=action,
                state_root=root,
            )
        assert stuck.value.code == "bake-cleanup-unresolved"
        assert prep_dir.exists()
        assert engine_cls(root).socket(bake_id, "qmp").exists()
        saved_after = onboarding._read(Store(root), "op-interrupted-stuck")
        assert saved_after is not None
        assert saved_after[1]["stage"] == "baking"
        assert saved_after[1]["bake_id"] == bake_id

    assert not any(ev[0] == "start" for ev in state["events"])


def test_wait_prep_stopped_retries_transient_process_identity_unverified(tmp_path, monkeypatch):
    attempts = 0
    sleeps: list[float] = []
    clock = iter([0.0, 0.1, 0.2, 0.3])

    def flaky_verified(directory: Path, name: str, instance_id: str):
        nonlocal attempts
        attempts += 1
        assert directory == tmp_path
        assert name == "provider-process.json"
        assert instance_id == "prep-race"
        if attempts < 3:
            raise SandboxComputerError(
                "process-identity-unverified",
                "Cannot establish the recorded engine process identity.",
                "No process is adopted or killed; inspect retained state.",
            )
        return None

    monkeypatch.setattr(onboarding.process, "verified", flaky_verified)
    monkeypatch.setattr(onboarding.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(onboarding.time, "sleep", sleeps.append)

    onboarding._wait_prep_stopped(tmp_path, "prep-race", None, timeout=5.0)
    assert attempts == 3
    assert sleeps == [0.1, 0.1]


def test_wait_prep_stopped_fails_closed_when_process_identity_unverified_persists(tmp_path, monkeypatch):
    attempts = 0
    sleeps: list[float] = []
    clock = iter([0.0, 0.1, 0.2, 5.0])

    def always_unverified(directory: Path, name: str, instance_id: str):
        nonlocal attempts
        attempts += 1
        raise SandboxComputerError(
            "process-identity-unverified",
            "Cannot establish the recorded engine process identity.",
            "No process is adopted or killed; inspect retained state.",
        )

    monkeypatch.setattr(onboarding.process, "verified", always_unverified)
    monkeypatch.setattr(onboarding.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(onboarding.time, "sleep", sleeps.append)

    with pytest.raises(SandboxComputerError) as error:
        onboarding._wait_prep_stopped(tmp_path, "prep-stuck", None, timeout=5.0)
    assert error.value.code == "process-identity-unverified"
    assert attempts == 3
    assert sleeps == [0.1, 0.1]
