"""Cross-version contracts captured from the published 0.20 wheel, not live VM claims."""

import json
import os
from pathlib import Path

from pydantic import ValidationError
import pytest
from typer.testing import CliRunner

from sandbox_computer import lib
from sandbox_computer.capabilities.environments.environments import _request_data
from sandbox_computer.cli import app
from sandbox_computer.engines import saved_state
from sandbox_computer.runtime.models import BootSpec
from sandbox_computer.schemas import EnvironmentRequest

FIXTURE = json.loads((Path(__file__).parent / "fixtures/v020-engine-compatibility.json").read_text())


def test_old_input_new_output_and_exact_legacy_wire_bytes():
    spec = BootSpec.model_validate_json(json.dumps(FIXTURE["boot_spec"]))
    request = EnvironmentRequest.model_validate(FIXTURE["request"])
    assert spec.engine == spec.provider == "qemu"
    assert request.preferred_engines == request.preferred_providers == ["qemu", "tart"]
    assert "provider" not in spec.model_dump()
    assert "engine" in spec.model_json_schema()["properties"]
    assert spec.model_dump(mode="json", by_alias=True) == FIXTURE["boot_spec"]
    assert request.model_dump(mode="json", by_alias=True) == FIXTURE["request"]
    # Registry approval hashes depend on compact JSON field order as well as values.
    expected = json.dumps(FIXTURE["boot_spec"], separators=(",", ":"))
    assert spec.model_dump_json(by_alias=True) == expected
    expected_request = dict(FIXTURE["request"])
    for key in ("profile", "clone_identity", "source_identity"):
        expected_request.pop(key)
    assert _request_data(request) == expected_request


def test_old_saved_session_signature_survives_name_change(monkeypatch):
    spec = BootSpec.model_validate_json(json.dumps(FIXTURE["boot_spec"]))
    monkeypatch.setattr(saved_state.platform, "machine", lambda: "compat-arch")
    monkeypatch.setattr(saved_state.platform, "release", lambda: "compat-kernel")
    assert saved_state.signature("unused", spec, "fixture-digest") == FIXTURE["offline_signature"]
    # A real configuration change must still refuse the previous signature.
    assert (
        saved_state.signature("unused", spec.model_copy(update={"memory_mb": 2048}), "fixture-digest")
        != FIXTURE["offline_signature"]
    )
    # Attaching optional virtio-serial channels changes the device tree and therefore the signature.
    assert saved_state.signature("unused", spec, "fixture-digest", reach_channel=True) != FIXTURE["offline_signature"]
    assert saved_state.signature("unused", spec, "fixture-digest", preview_channel=True) != FIXTURE["offline_signature"]


def test_duplicate_old_and_new_input_names_are_rejected():
    with pytest.raises(ValidationError):
        EnvironmentRequest.model_validate({**FIXTURE["request"], "preferred_engines": ["qemu"]})
    with pytest.raises(ValidationError):
        BootSpec.model_validate_json(json.dumps({**FIXTURE["boot_spec"], "engine": "qemu"}))


def test_legacy_imports_resolve_to_same_engine_classes_and_modules():
    from sandbox_computer.engines import network_stream, qemu, tart
    from sandbox_computer.providers import network_stream as old_stream
    from sandbox_computer.providers import qemu as old_qemu
    from sandbox_computer.providers import tart as old_tart
    from sandbox_computer.runtime.models import EngineFacts, ProviderFacts

    assert old_qemu is qemu
    assert old_tart is tart
    assert old_stream is network_stream
    assert old_qemu.QemuProvider is qemu.QemuEngine
    assert old_tart.TartProvider is tart.TartEngine
    assert ProviderFacts is EngineFacts
    assert lib.providers is lib.engines


def test_old_discovery_command_is_hidden_but_help_still_works():
    runner = CliRunner()
    assert runner.invoke(app, ["providers", "--help"]).stdout.strip() == lib.skill("engines")
    assert "providers" not in lib.skill()
    assert "engines" in runner.invoke(app, ["-h"]).stdout


def test_v020_network_saved_session_remains_resumable_and_bound(monkeypatch):
    spec = BootSpec.model_validate_json(json.dumps(FIXTURE["boot_spec"])).model_copy(update={"network_proxy": True})
    monkeypatch.setattr(saved_state.platform, "machine", lambda: "compat-arch")
    monkeypatch.setattr(saved_state.platform, "release", lambda: "compat-kernel")
    current = saved_state.signature("unused", spec, "fixture-digest")
    accepted = saved_state.compatible_signatures("unused", spec, "fixture-digest")
    assert current in accepted
    # Published v0.20 internet-only saved states remain explicitly resumable.
    assert FIXTURE["network_signature"] in accepted
    # Any real boot configuration change or added device tree (reach_channel) must still reject v0.20.
    assert FIXTURE["network_signature"] not in saved_state.compatible_signatures(
        "unused", spec.model_copy(update={"memory_mb": 2048}), "fixture-digest"
    )
    assert FIXTURE["network_signature"] not in saved_state.compatible_signatures(
        "unused", spec, "fixture-digest", reach_channel=True
    )
    assert FIXTURE["network_signature"] not in saved_state.compatible_signatures(
        "unused", spec, "fixture-digest", preview_channel=True
    )

    # Current signature remains deterministic and sensitive to any change in the three signed network modules.
    assert saved_state.signature("unused", spec, "fixture-digest") == current
    original_digest = saved_state.digest
    for name in ("network.py", "network_stream.py", "gateway.py"):
        monkeypatch.setattr(
            saved_state,
            "digest",
            lambda path, target=name: "0" * 64 if path.name == target else original_digest(path),
        )
        assert saved_state.signature("unused", spec, "fixture-digest") != current


@pytest.mark.skipif(os.name != "posix", reason="POSIX O_NOFOLLOW saved-state validation")
def test_v020_network_saved_session_seal_and_validate(tmp_path, monkeypatch):
    spec = BootSpec.model_validate_json(json.dumps(FIXTURE["boot_spec"])).model_copy(update={"network_proxy": True})
    monkeypatch.setattr(saved_state.platform, "machine", lambda: "compat-arch")
    monkeypatch.setattr(saved_state.platform, "release", lambda: "compat-kernel")
    # End-to-end saved_state.validate check on a v0.20-sealed internet-only session receipt
    # and every subsequent wire-compatible prior runtime in COMPATIBLE_NETWORK_RUNTIMES.
    binary = tmp_path / "qemu-binary"
    binary.write_bytes(b"v020-qemu-fixture")
    bin_digest = saved_state.digest(binary)
    for idx, compat_runtime in enumerate(saved_state.COMPATIBLE_NETWORK_RUNTIMES):
        compat_sig = saved_state.signature(
            str(binary),
            spec,
            bin_digest,
            network_runtime=compat_runtime,
        )
        session_dir = tmp_path / f"inst-{idx}"
        session_dir.mkdir(mode=0o700)
        (session_dir / "session.partial").write_bytes(b"v020-saved-ram")
        saved_state.seal(session_dir, str(binary), spec, runtime_signature=compat_sig)
        (session_dir / "session.partial").rename(session_dir / "session.bin")
        validated = saved_state.validate(session_dir, str(binary), spec)
        assert validated["signature"] == compat_sig
        with pytest.raises(saved_state.SandboxComputerError) as mismatched:
            saved_state.validate(session_dir, str(binary), spec, reach_channel=True)
        assert mismatched.value.code == "saved-state-incompatible"
        with pytest.raises(saved_state.SandboxComputerError) as mismatched_preview:
            saved_state.validate(session_dir, str(binary), spec, preview_channel=True)
        assert mismatched_preview.value.code == "saved-state-incompatible"


@pytest.mark.skipif(os.name != "posix", reason="POSIX O_NOFOLLOW saved-state validation")
def test_7e5c16d_network_reach_saved_session_round_trips_and_rejects_mismatches(tmp_path, monkeypatch):
    spec = BootSpec.model_validate_json(json.dumps(FIXTURE["boot_spec"])).model_copy(
        update={"network_proxy": True, "reach_channel": True}
    )
    monkeypatch.setattr(saved_state.platform, "machine", lambda: "compat-arch")
    monkeypatch.setattr(saved_state.platform, "release", lambda: "compat-kernel")

    binary = tmp_path / "qemu-binary"
    binary.write_bytes(b"7e5c16d-qemu-fixture")
    bin_digest = saved_state.digest(binary)

    v020_runtime, reach_compat_runtime, _dtu_compat_runtime = saved_state.COMPATIBLE_NETWORK_RUNTIMES
    reach_sig = saved_state.signature(
        str(binary),
        spec,
        bin_digest,
        reach_channel=True,
        network_runtime=reach_compat_runtime,
    )
    plain_sig = saved_state.signature(
        str(binary),
        spec,
        bin_digest,
        reach_channel=False,
        network_runtime=reach_compat_runtime,
    )
    v020_reach_sig = saved_state.signature(
        str(binary),
        spec,
        bin_digest,
        reach_channel=True,
        network_runtime=v020_runtime,
    )

    accepted_reach = saved_state.compatible_signatures(str(binary), spec, bin_digest, reach_channel=True)
    assert reach_sig in accepted_reach
    assert plain_sig not in accepted_reach
    assert v020_reach_sig not in accepted_reach

    accepted_plain = saved_state.compatible_signatures(str(binary), spec, bin_digest, reach_channel=False)
    assert reach_sig not in accepted_plain

    accepted_preview = saved_state.compatible_signatures(
        str(binary), spec, bin_digest, reach_channel=True, preview_channel=True
    )
    assert reach_sig not in accepted_preview

    # End-to-end seal + validate round-trip for a 7e5c16d reach_channel=True internet-only saved state.
    session_dir = tmp_path / "inst-7e5c16d-reach"
    session_dir.mkdir(mode=0o700)
    (session_dir / "session.partial").write_bytes(b"7e5c16d-reach-ram")
    saved_state.seal(session_dir, str(binary), spec, runtime_signature=reach_sig, reach_channel=True)
    (session_dir / "session.partial").rename(session_dir / "session.bin")

    validated = saved_state.validate(session_dir, str(binary), spec, reach_channel=True)
    assert validated["signature"] == reach_sig
    assert validated["reach_channel"] is True

    with pytest.raises(saved_state.SandboxComputerError) as mismatched_reach:
        saved_state.validate(session_dir, str(binary), spec, reach_channel=False)
    assert mismatched_reach.value.code == "saved-state-incompatible"

    with pytest.raises(saved_state.SandboxComputerError) as mismatched_preview:
        saved_state.validate(session_dir, str(binary), spec, reach_channel=True, preview_channel=True)
    assert mismatched_preview.value.code == "saved-state-incompatible"

    # A hypothetical v0.20 receipt claiming reach_channel=True must still be rejected.
    v020_dir = tmp_path / "inst-v020-reach"
    v020_dir.mkdir(mode=0o700)
    (v020_dir / "session.partial").write_bytes(b"v020-bad-reach")
    saved_state.seal(v020_dir, str(binary), spec, runtime_signature=v020_reach_sig, reach_channel=True)
    (v020_dir / "session.partial").rename(v020_dir / "session.bin")
    with pytest.raises(saved_state.SandboxComputerError) as rejected_v020:
        saved_state.validate(v020_dir, str(binary), spec, reach_channel=True)
    assert rejected_v020.value.code == "saved-state-incompatible"


@pytest.mark.skipif(os.name != "posix", reason="POSIX O_NOFOLLOW saved-state validation")
@pytest.mark.parametrize(
    ("reach_channel", "preview_channel"),
    [(True, False), (False, True), (True, True)],
)
def test_51b6738_network_reach_and_preview_saved_session_round_trips_and_rejects_mismatches(
    tmp_path, monkeypatch, reach_channel, preview_channel
):
    spec = BootSpec.model_validate_json(json.dumps(FIXTURE["boot_spec"])).model_copy(
        update={
            "network_proxy": True,
            "reach_channel": reach_channel,
            "preview_channel": preview_channel,
        }
    )
    monkeypatch.setattr(saved_state.platform, "machine", lambda: "compat-arch")
    monkeypatch.setattr(saved_state.platform, "release", lambda: "compat-kernel")

    binary = tmp_path / "qemu-binary"
    binary.write_bytes(b"51b6738-qemu-fixture")
    bin_digest = saved_state.digest(binary)

    v020_runtime, reach_compat_runtime, dtu_compat_runtime = saved_state.COMPATIBLE_NETWORK_RUNTIMES
    compat_sig = saved_state.signature(
        str(binary),
        spec,
        bin_digest,
        reach_channel=reach_channel,
        preview_channel=preview_channel,
        network_runtime=dtu_compat_runtime,
    )
    accepted = saved_state.compatible_signatures(
        str(binary),
        spec,
        bin_digest,
        reach_channel=reach_channel,
        preview_channel=preview_channel,
    )
    assert compat_sig in accepted

    session_dir = tmp_path / f"inst-51b6738-r{int(reach_channel)}-p{int(preview_channel)}"
    session_dir.mkdir(mode=0o700)
    (session_dir / "session.partial").write_bytes(b"51b6738-saved-ram")
    saved_state.seal(
        session_dir,
        str(binary),
        spec,
        runtime_signature=compat_sig,
        reach_channel=reach_channel,
        preview_channel=preview_channel,
    )
    (session_dir / "session.partial").rename(session_dir / "session.bin")

    validated = saved_state.validate(
        session_dir,
        str(binary),
        spec,
        reach_channel=reach_channel,
        preview_channel=preview_channel,
    )
    assert validated["signature"] == compat_sig
    assert bool(validated.get("reach_channel", False)) is reach_channel
    assert bool(validated.get("preview_channel", False)) is preview_channel

    with pytest.raises(saved_state.SandboxComputerError) as mismatched_reach:
        saved_state.validate(
            session_dir,
            str(binary),
            spec,
            reach_channel=not reach_channel,
            preview_channel=preview_channel,
        )
    assert mismatched_reach.value.code == "saved-state-incompatible"

    with pytest.raises(saved_state.SandboxComputerError) as mismatched_preview:
        saved_state.validate(
            session_dir,
            str(binary),
            spec,
            reach_channel=reach_channel,
            preview_channel=not preview_channel,
        )
    assert mismatched_preview.value.code == "saved-state-incompatible"

    # Pre-preview runtimes (v0.20 and 7e5c16d) must still be rejected whenever preview_channel=True.
    if preview_channel:
        for label, prior_runtime in (("v020", v020_runtime), ("7e5c16d", reach_compat_runtime)):
            prior_sig = saved_state.signature(
                str(binary),
                spec,
                bin_digest,
                reach_channel=reach_channel,
                preview_channel=True,
                network_runtime=prior_runtime,
            )
            assert prior_sig not in accepted
            prior_dir = tmp_path / f"inst-{label}-bad-preview"
            prior_dir.mkdir(mode=0o700)
            (prior_dir / "session.partial").write_bytes(b"prior-bad-preview")
            saved_state.seal(
                prior_dir,
                str(binary),
                spec,
                runtime_signature=prior_sig,
                reach_channel=reach_channel,
                preview_channel=True,
            )
            (prior_dir / "session.partial").rename(prior_dir / "session.bin")
            with pytest.raises(saved_state.SandboxComputerError) as rejected:
                saved_state.validate(
                    prior_dir,
                    str(binary),
                    spec,
                    reach_channel=reach_channel,
                    preview_channel=True,
                )
            assert rejected.value.code == "saved-state-incompatible"
