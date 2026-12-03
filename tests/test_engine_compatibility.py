"""Cross-version contracts captured from the published 0.20 wheel, not live VM claims."""

import hashlib
import json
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


@pytest.mark.parametrize("network", [False, True])
def test_old_saved_session_signature_survives_name_change(monkeypatch, network):
    spec = BootSpec.model_validate_json(json.dumps(FIXTURE["boot_spec"]))
    monkeypatch.setattr(saved_state.platform, "machine", lambda: "compat-arch")
    monkeypatch.setattr(saved_state.platform, "release", lambda: "compat-kernel")
    spec = spec.model_copy(update={"network_proxy": network})
    assert (
        saved_state.signature("unused", spec, "fixture-digest")
        == FIXTURE["network_signature" if network else "offline_signature"]
    )
    # A real configuration change must still refuse the previous signature.
    assert (
        saved_state.signature("unused", spec.model_copy(update={"memory_mb": 2048}), "fixture-digest")
        != FIXTURE["network_signature" if network else "offline_signature"]
    )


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


def test_signed_network_sources_stay_byte_identical():
    for name, digest in {
        "network.py": "35c9c2a8b7ba274d88cc3138813fef437954b86886249cb67fe4c157f59cabe7",
        "network_stream.py": "400621301f34d45af3cafe5e9260e1dae639dae22c8ed461a6bf87b4e3fdf95b",
        "gateway.py": "cf6f16d04545add047365a6637ac129fd795f1ab74f70ea6d690cdec153c4f8c",
    }.items():
        assert hashlib.sha256(Path(saved_state.__file__).with_name(name).read_bytes()).hexdigest() == digest
