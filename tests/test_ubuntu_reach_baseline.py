"""Unit tests for opt-in Reach-in-Sandbox Ubuntu 24.04 cloud-init provisioning."""

from __future__ import annotations

import ast
import base64
import copy
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
from typing import Any

import pytest
import yaml

from sandbox_computer.capabilities.sources import ubuntu_command, ubuntu_reach
from sandbox_computer.engines import reach_bridge
from sandbox_computer.runtime.models import BootSpec
from sandbox_computer.schemas import SandboxComputerError

_VALID_SHA256 = "a" * 64


def _synthetic_ubuntu_recipe() -> tuple[dict[str, Any], list[bytes]]:
    lock = copy.deepcopy(ubuntu_command.locked_inputs()[0])
    recipe = lock["architectures"]["arm64"]
    packages: list[bytes] = []
    for index, item in enumerate(recipe["packages"]):
        raw = f"synthetic-ubuntu-package-{index}".encode()
        item["sha256"] = hashlib.sha256(raw).hexdigest()
        item["bytes"] = len(raw)
        packages.append(raw)
    return recipe, packages


def _synthetic_boot_spec() -> BootSpec:
    return BootSpec(
        guest_os="linux",
        architecture="arm64",
        release="24.04",
        build="20261017",
        fidelity="prepared",
        source_url="https://cloud-images.ubuntu.com/server/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-arm64.img",
        distribution="ubuntu",
        guest_agent=True,
        guest_python=True,
        network_proxy=False,
        accelerator="hvf",
        deviations=["Pinned Ubuntu cloud-server image."],
    )


def _write_tar_gz(path: Path, entries: list[tuple[str, bytes | tuple[str, str]]]) -> tuple[str, int]:
    """Create a real .tar.gz archive; tuple values represent ('sym'|'lnk'|'fifo', target)."""
    with tarfile.open(path, "w:gz") as archive:
        for name, payload in entries:
            info = tarfile.TarInfo(name=name)
            if isinstance(payload, bytes):
                info.type = tarfile.REGTYPE
                info.size = len(payload)
                info.mode = 0o755
                archive.addfile(info, io.BytesIO(payload))
            else:
                kind, target = payload
                if kind == "sym":
                    info.type = tarfile.SYMTYPE
                    info.linkname = target
                elif kind == "lnk":
                    info.type = tarfile.LNKTYPE
                    info.linkname = target
                elif kind == "fifo":
                    info.type = tarfile.FIFOTYPE
                else:
                    raise ValueError(f"Unknown fixture kind: {kind}")
                archive.addfile(info)
    raw = path.read_bytes()
    return hashlib.sha256(raw).hexdigest(), len(raw)


def _decode_write_files(config: dict[str, Any]) -> dict[str, tuple[dict[str, Any], str]]:
    result: dict[str, tuple[dict[str, Any], str]] = {}
    for entry in config["write_files"]:
        raw = base64.b64decode(entry["content"], validate=True)
        result[entry["path"]] = (entry, raw.decode("utf-8", errors="replace"))
    return result


def test_ubuntu_reach_module_is_stdlib_only() -> None:
    source = Path(ubuntu_reach.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    stdlib = sys.stdlib_module_names
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imported_roots.add(node.module.split(".")[0])
    assert imported_roots - stdlib <= {"sandbox_computer"}


def test_default_ubuntu_command_baseline_remains_completely_unchanged() -> None:
    recipe, packages = _synthetic_ubuntu_recipe()
    files = ubuntu_command.seed_files(recipe, packages)
    assert set(files) == {"meta-data", "network-config", "user-data"}
    user_data = files["user-data"].decode("utf-8")
    config = yaml.safe_load(user_data)

    # Zero Reach units, scripts, proxy env vars, or systemd enablement in default preset.
    assert "amplifier-reach" not in user_data
    assert "reach_guest" not in user_data
    assert "network_stream" not in user_data
    assert "AMPLIFIER_REACH_PROXY" not in user_data
    assert len(config["write_files"]) == len(packages)
    assert len(config["runcmd"]) == 1
    assert config["runcmd"][0][:3] == ["sh", "-eu", "-c"]


@pytest.mark.parametrize("policy", ["none", "internet-only"])
def test_standalone_cloud_config_embeds_four_files_with_exact_permissions_and_policy(policy: str) -> None:
    cloud_config = ubuntu_reach.render_reach_cloud_config(policy=policy)
    assert cloud_config.startswith("#cloud-config\n")
    parsed = yaml.safe_load(cloud_config)

    expected_units = reach_bridge.guest_reach_units(policy=policy)
    files_by_path = _decode_write_files(parsed)
    assert (
        set(files_by_path)
        == set(expected_units)
        == {
            "/usr/local/lib/sandbox-computer/network_stream.py",
            "/usr/local/lib/sandbox-computer/reach_guest.py",
            "/etc/systemd/system/amplifier-reach.service",
            "/etc/systemd/system/amplifier-reach-bridge.service",
        }
    )

    for script_path in (
        "/usr/local/lib/sandbox-computer/network_stream.py",
        "/usr/local/lib/sandbox-computer/reach_guest.py",
    ):
        entry, decoded = files_by_path[script_path]
        assert entry["permissions"] == "0755"
        assert entry["owner"] == "root:root"
        assert entry["encoding"] == "b64"
        assert decoded == expected_units[script_path]

    for unit_path in (
        "/etc/systemd/system/amplifier-reach.service",
        "/etc/systemd/system/amplifier-reach-bridge.service",
    ):
        entry, decoded = files_by_path[unit_path]
        assert entry["permissions"] == "0644"
        assert entry["owner"] == "root:root"
        assert entry["encoding"] == "b64"
        assert decoded == expected_units[unit_path]

    _, reach_unit = files_by_path["/etc/systemd/system/amplifier-reach.service"]
    assert "StateDirectory=amplifier-reach" in reach_unit
    assert "StateDirectoryMode=0700" in reach_unit
    if policy == "internet-only":
        assert "Environment=AMPLIFIER_REACH_PROXY=socks5h://127.0.0.1:1080" in reach_unit
        assert "Environment=AMPLIFIER_REACH_PROXY_RESOLVE=remote" in reach_unit
    else:
        assert "AMPLIFIER_REACH_PROXY" not in reach_unit
        assert "AMPLIFIER_REACH_PROXY_RESOLVE" not in reach_unit

    assert len(parsed["runcmd"]) == 1
    assert parsed["runcmd"][0][:3] == ["sh", "-eu", "-c"]
    assert parsed["runcmd"][0][3] == (
        "systemctl daemon-reload\nsystemctl enable amplifier-reach.service amplifier-reach-bridge.service\n"
    )


def test_composed_seed_files_preserve_ubuntu_command_and_stage_verified_archive_before_qga(tmp_path: Path) -> None:
    recipe, packages = _synthetic_ubuntu_recipe()
    base_files = ubuntu_command.seed_files(recipe, packages)
    archive_file = tmp_path / "amplifier-reach-linux-aarch64.tar.gz"
    sha, size = _write_tar_gz(
        archive_file,
        [("amplifier-reach/amplifier-reach", b"#!/bin/sh\necho reach\n")],
    )
    archive = ubuntu_reach.ReachArchiveSpec.for_architecture(
        "arm64",
        sha,
        expected_bytes=size,
    )
    assert archive.archive_path == "/var/lib/sandbox-computer/amplifier-reach-linux-aarch64.tar.gz"
    assert archive.install_dir == "/opt/amplifier-reach"
    assert archive.symlink_path == "/usr/local/bin/amplifier-reach"

    # Supplying reach_archive without archive_source fails closed.
    with pytest.raises(ValueError, match="archive_source"):
        ubuntu_reach.seed_files(recipe, packages, policy="internet-only", reach_archive=archive)
    # Supplying archive_source without reach_archive also fails closed.
    with pytest.raises(ValueError, match="archive_source"):
        ubuntu_reach.seed_files(recipe, packages, policy="none", archive_source=archive_file)

    composed = ubuntu_reach.seed_files(
        recipe,
        packages,
        policy="internet-only",
        reach_archive=archive,
        archive_source=archive_file,
    )
    seed_key = "reach/amplifier-reach-linux-aarch64.tar.gz"
    assert set(composed) == {"meta-data", "network-config", "user-data", seed_key}
    assert composed["meta-data"] == base_files["meta-data"]
    assert composed["network-config"] == base_files["network-config"]
    assert composed[seed_key] == archive_file.read_bytes()

    # Passing raw bytes produces identical staged output.
    composed_from_bytes = ubuntu_reach.seed_files(
        recipe,
        packages,
        policy="internet-only",
        reach_archive=archive,
        archive_source=archive_file.read_bytes(),
    )
    assert composed_from_bytes == composed

    # Tampered archive_source fails closed before producing any seed.
    with pytest.raises(SandboxComputerError) as bad_archive:
        ubuntu_reach.seed_files(
            recipe,
            packages,
            policy="internet-only",
            reach_archive=archive,
            archive_source=b"tampered" + archive_file.read_bytes()[8:],
        )
    assert bad_archive.value.code == "source-hash-mismatch"

    parsed = yaml.safe_load(composed["user-data"].decode("utf-8"))
    assert parsed["hostname"] == "sandbox-command"
    assert parsed["package_update"] is False
    assert parsed["package_upgrade"] is False
    assert parsed["ssh_pwauth"] is False
    assert parsed["disable_root"] is True
    assert parsed["bootcmd"] == [["systemctl", "mask", "--now", "systemd-networkd-wait-online.service"]]

    # Original .deb files remain intact with 0600 permissions, followed by the 4 Reach files.
    assert len(parsed["write_files"]) == len(packages) + 4
    for index, expected_pkg in enumerate(packages):
        item = parsed["write_files"][index]
        assert item["permissions"] == "0600"
        assert base64.b64decode(item["content"], validate=True) == expected_pkg

    files_by_path = _decode_write_files(parsed)
    _, reach_unit = files_by_path["/etc/systemd/system/amplifier-reach.service"]
    assert "StateDirectoryMode=0700" in reach_unit
    assert "Environment=AMPLIFIER_REACH_PROXY=socks5h://127.0.0.1:1080" in reach_unit
    assert "Environment=AMPLIFIER_REACH_PROXY_RESOLVE=remote" in reach_unit

    # Single fail-fast sh -eu -c runcmd: dpkg -> verified Reach install -> Reach systemd -> QGA ready.
    assert len(parsed["runcmd"]) == 1
    assert parsed["runcmd"][0][:3] == ["sh", "-eu", "-c"]
    combined_script = parsed["runcmd"][0][3]
    assert "dpkg --install" in combined_script
    assert sha in combined_script
    assert "/var/lib/sandbox-computer/amplifier-reach-linux-aarch64.tar.gz" in combined_script
    assert "/var/lib/cloud/seed/nocloud/reach/amplifier-reach-linux-aarch64.tar.gz" in combined_script
    assert "/var/lib/amplifier-reach-stage" in combined_script
    assert "/run/amplifier-reach-install" not in combined_script
    assert "/opt/amplifier-reach" in combined_script
    assert "/usr/local/bin/amplifier-reach" in combined_script
    assert f"-ne {size}" in combined_script
    assert "install -d" not in ubuntu_reach.reach_archive_install_script(archive, seed_relpath=seed_key)
    assert combined_script.index("dpkg --install") < combined_script.index('mkdir -m 0700 "$stage_dir"')
    assert combined_script.index('mkdir -m 0700 "$stage_dir"') < combined_script.index("sha256sum -c -")
    assert combined_script.index("sha256sum -c -") < combined_script.index('tar -xzf "$staged_archive"')
    assert combined_script.index('tar -xzf "$staged_archive"') < combined_script.index(
        "mv /opt/amplifier-reach.staging /opt/amplifier-reach"
    )
    assert combined_script.index("mv /opt/amplifier-reach.staging /opt/amplifier-reach") < combined_script.index(
        "systemctl daemon-reload"
    )
    assert combined_script.index("systemctl daemon-reload") < combined_script.index(
        "systemctl enable amplifier-reach.service amplifier-reach-bridge.service"
    )
    assert combined_script.index(
        "systemctl enable amplifier-reach.service amplifier-reach-bridge.service"
    ) < combined_script.index("systemctl start amplifier-reach.service amplifier-reach-bridge.service")
    assert combined_script.index(
        "systemctl start amplifier-reach.service amplifier-reach-bridge.service"
    ) < combined_script.index("systemctl start qemu-guest-agent.service")
    assert all(term not in combined_script for term in ("curl", "wget", "apt ", "pip ", "http://", "https://"))

    # Without reach_archive, Reach enablement still precedes qemu-guest-agent readiness.
    no_archive = ubuntu_reach.seed_files(recipe, packages, policy="none")
    assert set(no_archive) == {"meta-data", "network-config", "user-data"}
    no_archive_parsed = yaml.safe_load(no_archive["user-data"].decode("utf-8"))
    assert len(no_archive_parsed["runcmd"]) == 1
    no_archive_script = no_archive_parsed["runcmd"][0][3]
    assert no_archive_script.index(
        "systemctl enable amplifier-reach.service amplifier-reach-bridge.service"
    ) < no_archive_script.index("systemctl start qemu-guest-agent.service")

    # Tampered .deb package still fails closed via ubuntu_command.seed_files.
    with pytest.raises(SandboxComputerError) as failed:
        ubuntu_reach.seed_files(recipe, [b"tampered", packages[1]], policy="none")
    assert failed.value.code == "source-hash-mismatch"


@pytest.mark.skipif(shutil.which("sh") is None, reason="POSIX sh syntax verification")
def test_generated_archive_install_script_passes_posix_sh_syntax_check() -> None:
    for arch, symlink in (("arm64", "/usr/local/bin/amplifier-reach"), ("x86_64", None)):
        spec = ubuntu_reach.ReachArchiveSpec.for_architecture(
            arch,
            _VALID_SHA256,
            symlink_path=symlink,
            expected_bytes=42,
        )
        direct_script = ubuntu_reach.reach_archive_install_script(spec)
        seed_script = ubuntu_reach.reach_archive_install_script(spec, seed_relpath=ubuntu_reach.seed_archive_key(spec))
        provision_script = ubuntu_reach.reach_provision_script(
            reach_archive=spec,
            start_services=True,
            seed_relpath=ubuntu_reach.seed_archive_key(spec),
        )
        for script in (direct_script, seed_script, provision_script):
            assert "install -d" not in script
            subprocess.run(["sh", "-n"], input=script, text=True, check=True)
        if symlink is None:
            assert "ln -sfn" not in direct_script
            assert spec.resolved_executable == "/opt/amplifier-reach/amplifier-reach/amplifier-reach"


def test_reach_write_files_defaults_executable_to_archive_install_path_when_no_symlink() -> None:
    archive = ubuntu_reach.ReachArchiveSpec.for_architecture("x86_64", _VALID_SHA256, symlink_path=None)
    assert archive.archive_path == "/var/lib/sandbox-computer/amplifier-reach-linux-x86_64.tar.gz"
    parsed = yaml.safe_load(ubuntu_reach.render_reach_cloud_config(policy="none", reach_archive=archive))
    files_by_path = _decode_write_files(parsed)
    _, reach_unit = files_by_path["/etc/systemd/system/amplifier-reach.service"]
    assert (
        "ExecStart=/opt/amplifier-reach/amplifier-reach/amplifier-reach --state-dir /var/lib/amplifier-reach serve"
        in reach_unit
    )
    assert "AMPLIFIER_REACH_PROXY" not in reach_unit


def test_boot_spec_sets_network_proxy_only_for_internet_only_without_mutating_base() -> None:
    base = _synthetic_boot_spec()
    original_deviations = list(base.deviations)
    archive = ubuntu_reach.ReachArchiveSpec.for_architecture("arm64", _VALID_SHA256)

    clean_room = ubuntu_reach.boot_spec(base, policy="none")
    assert clean_room.network_proxy is False
    assert any("clean-room" in item for item in clean_room.deviations)

    own_computer = ubuntu_reach.boot_spec(base, policy="internet-only", reach_archive=archive)
    assert own_computer.network_proxy is True
    assert any("internet-only" in item and "socks5h://127.0.0.1:1080" in item for item in own_computer.deviations)
    assert any("/opt/amplifier-reach" in item and "SHA-256 pinned" in item for item in own_computer.deviations)

    # Base BootSpec remains untouched.
    assert base.network_proxy is False
    assert base.deviations == original_deviations


def test_verify_reach_archive_accepts_valid_archive_with_internal_symlink_and_rejects_tampering(tmp_path: Path) -> None:
    archive_path = tmp_path / "amplifier-reach-linux-aarch64.tar.gz"
    sha, size = _write_tar_gz(
        archive_path,
        [
            ("./amplifier-reach/amplifier-reach", b"#!/bin/sh\necho reach\n"),
            ("amplifier-reach/_internal/libdemo.so.1", b"ELF-stub"),
            ("amplifier-reach/_internal/libdemo.so", ("sym", "libdemo.so.1")),
        ],
    )
    assert ubuntu_reach.verify_reach_archive(archive_path, sha, expected_bytes=size) == sha

    # Wrong SHA-256 fails closed.
    with pytest.raises(SandboxComputerError) as bad_sha:
        ubuntu_reach.verify_reach_archive(archive_path, "0" * 64, expected_bytes=size)
    assert bad_sha.value.code == "source-hash-mismatch"

    # Wrong byte count fails closed.
    with pytest.raises(SandboxComputerError) as bad_size:
        ubuntu_reach.verify_reach_archive(archive_path, sha, expected_bytes=size + 1)
    assert bad_size.value.code == "source-hash-mismatch"

    # Missing file and directory fail closed.
    with pytest.raises(SandboxComputerError) as missing:
        ubuntu_reach.verify_reach_archive(tmp_path / "absent.tar.gz", sha)
    assert missing.value.code == "invalid-reach-archive"
    with pytest.raises(SandboxComputerError) as directory:
        ubuntu_reach.verify_reach_archive(tmp_path, sha)
    assert directory.value.code == "invalid-reach-archive"

    # Symlink to archive file fails closed (when platform supports symlinks).
    if sys.platform != "win32":
        symlink = tmp_path / "link.tar.gz"
        symlink.symlink_to(archive_path)
        with pytest.raises(SandboxComputerError) as sym_err:
            ubuntu_reach.verify_reach_archive(symlink, sha)
        assert sym_err.value.code == "invalid-reach-archive"


@pytest.mark.parametrize(
    ("name", "entries"),
    [
        ("missing-executable", [("amplifier-reach/other-file", b"hello")]),
        ("traversal-member", [("amplifier-reach/amplifier-reach", b"x"), ("../escape.txt", b"bad")]),
        ("absolute-member", [("amplifier-reach/amplifier-reach", b"x"), ("/etc/cron.d/pwn", b"bad")]),
        (
            "escaping-symlink",
            [("amplifier-reach/amplifier-reach", b"x"), ("amplifier-reach/bad", ("sym", "../../../etc/passwd"))],
        ),
        (
            "chained-symlink-escape",
            [
                ("amplifier-reach/amplifier-reach", b"x"),
                ("b", ("sym", ".")),
                ("sub/a", ("sym", "../b/..")),
            ],
        ),
        (
            "absolute-symlink",
            [("amplifier-reach/amplifier-reach", b"x"), ("amplifier-reach/bad", ("sym", "/etc/passwd"))],
        ),
        (
            "escaping-hardlink",
            [("amplifier-reach/amplifier-reach", b"x"), ("amplifier-reach/bad", ("lnk", "../outside"))],
        ),
        (
            "special-fifo",
            [("amplifier-reach/amplifier-reach", b"x"), ("amplifier-reach/pipe", ("fifo", ""))],
        ),
        (
            "executable-is-symlink",
            [("amplifier-reach/real", b"x"), ("amplifier-reach/amplifier-reach", ("sym", "real"))],
        ),
    ],
)
def test_verify_reach_archive_rejects_unsafe_tar_members(
    tmp_path: Path, name: str, entries: list[tuple[str, bytes | tuple[str, str]]]
) -> None:
    archive_path = tmp_path / f"{name}.tar.gz"
    sha, size = _write_tar_gz(archive_path, entries)
    with pytest.raises(SandboxComputerError) as failed:
        ubuntu_reach.verify_reach_archive(archive_path, sha, expected_bytes=size)
    assert failed.value.code == "invalid-reach-archive"


def test_verify_reach_archive_rejects_corrupt_gzip(tmp_path: Path) -> None:
    corrupt = tmp_path / "corrupt.tar.gz"
    corrupt.write_bytes(b"not a gzip archive")
    sha = hashlib.sha256(corrupt.read_bytes()).hexdigest()
    with pytest.raises(SandboxComputerError) as failed:
        ubuntu_reach.verify_reach_archive(corrupt, sha)
    assert failed.value.code == "invalid-reach-archive"


@pytest.mark.parametrize("bad_policy", ["", "unrestricted", "nat", "NONE", "internet", None, 1])
def test_rejects_invalid_policies_fail_closed(bad_policy: Any) -> None:
    with pytest.raises(ValueError, match="policy"):
        ubuntu_reach.render_reach_cloud_config(policy=bad_policy)
    with pytest.raises(ValueError, match="policy"):
        ubuntu_reach.boot_spec(_synthetic_boot_spec(), policy=bad_policy)


@pytest.mark.parametrize(
    "bad_sha",
    [
        "",
        None,
        "a" * 63,
        "a" * 65,
        "A" * 64,
        "g" * 64,
        f"sha256:{'a' * 64}",
        f"{'a' * 63}\n",
        f"{'a' * 63};",
    ],
)
def test_rejects_missing_or_malformed_sha256_fail_closed(bad_sha: Any) -> None:
    with pytest.raises(ValueError, match="sha256"):
        ubuntu_reach.ReachArchiveSpec(
            archive_path="/var/lib/sandbox-computer/amplifier-reach-linux-aarch64.tar.gz",
            sha256=bad_sha,
        )


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "relative/path",
        "./relative",
        "/",
        "/opt/../etc/reach",
        "/opt/./reach",
        "/opt//reach",
        "/opt/reach;id",
        "/opt/reach|sh",
        "/opt/reach$(id)",
        "/opt/reach`id`",
        "/opt/reach\nExecStart=/bin/sh",
        "/opt/reach\rInjected=1",
        "/opt/reach: injected",
        "/opt/reach #comment",
        "/opt/reach%n",
        "/opt/reach with space",
        "/opt/reach'quote",
        '/opt/reach"quote',
        "/opt/reach\x00null",
    ],
)
def test_rejects_non_absolute_traversal_and_injection_paths_fail_closed(bad_path: str) -> None:
    with pytest.raises(ValueError, match="Invalid"):
        ubuntu_reach.validate_guest_abs_path(bad_path, "test")
    with pytest.raises(ValueError, match="Invalid"):
        ubuntu_reach.render_reach_cloud_config(lib_dir=bad_path)
    with pytest.raises(ValueError, match="Invalid"):
        ubuntu_reach.render_reach_cloud_config(executable=bad_path)
    with pytest.raises(ValueError, match="Invalid"):
        ubuntu_reach.render_reach_cloud_config(state_dir=bad_path)


def test_rejects_unsafe_archive_spec_configurations_fail_closed() -> None:
    # install_dir must be strictly beneath /opt or /usr/local and never a reserved FHS dir.
    for disallowed_install in (
        "/opt",
        "/usr/local",
        "/usr/local/bin",
        "/usr/local/lib",
        "/usr/bin",
        "/usr/bin/reach",
        "/var/lib",
        "/var/lib/reach",
        "/etc",
        "/etc/reach",
        "/usr",
        "/var",
        "/tmp/reach",
    ):
        with pytest.raises(ValueError, match="install_dir"):
            ubuntu_reach.ReachArchiveSpec(
                archive_path="/var/lib/sandbox-computer/reach.tar.gz",
                sha256=_VALID_SHA256,
                install_dir=disallowed_install,
            )

    # Valid install_dir / symlink_path locations under /opt and /usr/local are accepted.
    usr_local_spec = ubuntu_reach.ReachArchiveSpec(
        archive_path="/var/lib/sandbox-computer/reach.tar.gz",
        sha256=_VALID_SHA256,
        install_dir="/usr/local/amplifier-reach",
        symlink_path="/opt/bin/amplifier-reach",
    )
    assert usr_local_spec.install_dir == "/usr/local/amplifier-reach"
    assert usr_local_spec.symlink_path == "/opt/bin/amplifier-reach"

    # symlink_path must be strictly beneath /usr/local/bin or /opt.
    for disallowed_symlink in (
        "/opt",
        "/usr/local/bin",
        "/usr/local/amplifier-reach-bin",
        "/usr/bin/amplifier-reach",
        "/var/lib/amplifier-reach",
    ):
        with pytest.raises(ValueError, match="symlink_path"):
            ubuntu_reach.ReachArchiveSpec(
                archive_path="/var/lib/sandbox-computer/reach.tar.gz",
                sha256=_VALID_SHA256,
                symlink_path=disallowed_symlink,
            )

    # Non-tarball suffix forbidden.
    with pytest.raises(ValueError, match=r"\.tar\.gz"):
        ubuntu_reach.ReachArchiveSpec(
            archive_path="/var/lib/sandbox-computer/reach.sh",
            sha256=_VALID_SHA256,
        )

    # archive_path overlapping install_dir, staging dir, or root-only stage dir forbidden.
    for overlapping_archive in (
        "/opt/amplifier-reach/reach.tar.gz",
        "/opt/amplifier-reach.staging/reach.tar.gz",
        "/var/lib/amplifier-reach-stage/reach.tar.gz",
    ):
        with pytest.raises(ValueError, match="archive_path"):
            ubuntu_reach.ReachArchiveSpec(
                archive_path=overlapping_archive,
                sha256=_VALID_SHA256,
                install_dir="/opt/amplifier-reach",
            )

    # Conflicting symlink_path forbidden.
    with pytest.raises(ValueError, match="symlink_path"):
        ubuntu_reach.ReachArchiveSpec(
            archive_path="/var/lib/sandbox-computer/reach.tar.gz",
            sha256=_VALID_SHA256,
            symlink_path="/opt/amplifier-reach/bin",
        )

    # Bad executable_relpath forbidden.
    for bad_rel in ("", "/abs/bin", "../escape", "a/../b", "a/b;id", "a/b\nc"):
        with pytest.raises(ValueError, match="executable_relpath"):
            ubuntu_reach.ReachArchiveSpec(
                archive_path="/var/lib/sandbox-computer/reach.tar.gz",
                sha256=_VALID_SHA256,
                executable_relpath=bad_rel,
            )

    # Invalid expected_bytes forbidden (including bool).
    bad_bytes_cases: list[Any] = [0, -5, True, False, "100"]
    for bad_bytes in bad_bytes_cases:
        with pytest.raises(ValueError, match="expected_bytes"):
            ubuntu_reach.ReachArchiveSpec(
                archive_path="/var/lib/sandbox-computer/reach.tar.gz",
                sha256=_VALID_SHA256,
                expected_bytes=bad_bytes,
            )

    # Unsupported architecture forbidden.
    with pytest.raises(ValueError, match="architecture"):
        ubuntu_reach.ReachArchiveSpec.for_architecture("riscv64", _VALID_SHA256)


def test_rejects_bad_proxy_port_user_and_type_arguments_fail_closed() -> None:
    # Bad proxy URL fails closed even when policy="none".
    for bad_proxy in (
        "http://user:pass@127.0.0.1:1080",
        "http://10.0.0.1:1080",
        "socks5h://127.0.0.1:1080\nEnvironment=EVIL=1",
    ):
        with pytest.raises(ValueError, match=r"127\.0\.0\.1"):
            ubuntu_reach.render_reach_cloud_config(policy="none", proxy_url=bad_proxy)

    with pytest.raises(ValueError, match="user"):
        ubuntu_reach.render_reach_cloud_config(user="sandbox\nExecStart=/bin/sh")
    with pytest.raises(ValueError, match=r"1\.\.65535"):
        ubuntu_reach.render_reach_cloud_config(port=0)
    with pytest.raises(ValueError, match="port name"):
        ubuntu_reach.render_reach_cloud_config(port_name="org.amplifier.reach;id")

    invalid_spec: Any = "not-a-spec"
    invalid_start: Any = "yes"
    invalid_boot: Any = "not-a-boot-spec"
    invalid_source: Any = 12345
    with pytest.raises(ValueError, match="ReachArchiveSpec"):
        ubuntu_reach.reach_runcmd(reach_archive=invalid_spec)
    with pytest.raises(ValueError, match="start_services"):
        ubuntu_reach.reach_runcmd(start_services=invalid_start)
    with pytest.raises(ValueError, match="BootSpec"):
        ubuntu_reach.boot_spec(invalid_boot)
    recipe, packages = _synthetic_ubuntu_recipe()
    spec = ubuntu_reach.ReachArchiveSpec.for_architecture("arm64", _VALID_SHA256)
    with pytest.raises(ValueError, match="archive_source"):
        ubuntu_reach.seed_files(recipe, packages, reach_archive=spec, archive_source=invalid_source)


def _remap_guest_paths(script: str, guest_root: Path) -> str:
    root_str = str(guest_root)
    return re.sub(
        r"(?<=[\s='\"])(/(?:run|var/lib|opt|usr/local|dev/disk)(?:/[^\s'\"\\)]*)?)",
        lambda match: f"{root_str}{match.group(1)}",
        script,
    )


def _make_stub_systemctl(tmp_path: Path) -> tuple[Path, Path]:
    stub_bin = tmp_path / "stub_bin"
    stub_bin.mkdir(exist_ok=True)
    log_file = tmp_path / "systemctl.log"
    systemctl = stub_bin / "systemctl"
    systemctl.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{log_file}"\n', encoding="utf-8")
    systemctl.chmod(0o755)
    return stub_bin, log_file


def _run_provision_script(script: str, tmp_path: Path) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    guest_root = tmp_path / "guest_root"
    guest_root.mkdir(exist_ok=True)
    stub_bin, log_file = _make_stub_systemctl(tmp_path)
    adapted = _remap_guest_paths(script, guest_root)
    env = dict(os.environ)
    env["PATH"] = f"{stub_bin}{os.pathsep}{env.get('PATH', '/usr/bin:/bin:/sbin')}"
    result = subprocess.run(["sh", "-eu", "-c", adapted], env=env, text=True, capture_output=True, check=False)
    return result, guest_root, log_file


_POSIX_EXEC = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("sh") is None or shutil.which("sha256sum") is None,
    reason="POSIX sh + sha256sum execution verification",
)


@_POSIX_EXEC
def test_fail_fast_provision_script_installs_and_activates_on_good_digest(tmp_path: Path) -> None:
    guest_root = tmp_path / "guest_root"
    archive_target = guest_root / "var/lib/sandbox-computer/amplifier-reach-linux-aarch64.tar.gz"
    archive_target.parent.mkdir(parents=True)
    binary_payload = b"#!/bin/sh\necho reach-ok\n"
    sha, size = _write_tar_gz(archive_target, [("amplifier-reach/amplifier-reach", binary_payload)])

    spec = ubuntu_reach.ReachArchiveSpec.for_architecture("arm64", sha, expected_bytes=size)
    runcmd = ubuntu_reach.reach_runcmd(reach_archive=spec, start_services=True)
    assert len(runcmd) == 1
    assert runcmd[0][:3] == ["sh", "-eu", "-c"]

    result, _, log_file = _run_provision_script(runcmd[0][3], tmp_path)
    assert result.returncode == 0, result.stderr

    installed_bin = guest_root / "opt/amplifier-reach/amplifier-reach/amplifier-reach"
    symlink = guest_root / "usr/local/bin/amplifier-reach"
    assert installed_bin.is_file()
    assert installed_bin.read_bytes() == binary_payload
    assert stat.S_IMODE(installed_bin.stat().st_mode) == 0o755
    assert symlink.is_symlink()
    assert symlink.readlink() == installed_bin
    assert not (guest_root / "var/lib/amplifier-reach-stage").exists()
    assert not (guest_root / "opt/amplifier-reach.staging").exists()
    assert log_file.read_text(encoding="utf-8").splitlines() == [
        "daemon-reload",
        "enable amplifier-reach.service amplifier-reach-bridge.service",
        "start amplifier-reach.service amplifier-reach-bridge.service",
    ]


@_POSIX_EXEC
def test_fail_fast_provision_script_stages_from_nocloud_seed_and_orders_before_qga(tmp_path: Path) -> None:
    recipe, packages = _synthetic_ubuntu_recipe()
    host_archive = tmp_path / "host-reach.tar.gz"
    sha, size = _write_tar_gz(host_archive, [("amplifier-reach/amplifier-reach", b"#!/bin/sh\necho seed-ok\n")])
    spec = ubuntu_reach.ReachArchiveSpec.for_architecture("arm64", sha, expected_bytes=size)

    composed = ubuntu_reach.seed_files(
        recipe,
        packages,
        policy="none",
        reach_archive=spec,
        archive_source=host_archive,
    )
    seed_key = ubuntu_reach.seed_archive_key(spec)
    guest_root = tmp_path / "guest_root"
    nocloud_archive = guest_root / "var/lib/cloud/seed/nocloud" / seed_key
    nocloud_archive.parent.mkdir(parents=True)
    nocloud_archive.write_bytes(composed[seed_key])

    parsed = yaml.safe_load(composed["user-data"].decode("utf-8"))
    full_script = parsed["runcmd"][0][3]
    # Execute the exact Reach-through-QGA tail of the composed seed script.
    reach_and_qga_tail = full_script[full_script.index("(\n  umask 022") :]

    result, _, log_file = _run_provision_script(reach_and_qga_tail, tmp_path)
    assert result.returncode == 0, result.stderr
    assert (guest_root / "usr/local/bin/amplifier-reach").is_symlink()
    assert log_file.read_text(encoding="utf-8").splitlines() == [
        "daemon-reload",
        "enable amplifier-reach.service amplifier-reach-bridge.service",
        "start amplifier-reach.service amplifier-reach-bridge.service",
        "start qemu-guest-agent.service",
    ]


@_POSIX_EXEC
@pytest.mark.parametrize("failure_mode", ["bad-digest", "bad-size", "missing", "symlink"])
def test_fail_fast_provision_script_halts_before_systemctl_and_qga_on_failure(
    tmp_path: Path, failure_mode: str
) -> None:
    recipe, packages = _synthetic_ubuntu_recipe()
    host_archive = tmp_path / "host-reach.tar.gz"
    sha, size = _write_tar_gz(host_archive, [("amplifier-reach/amplifier-reach", b"#!/bin/sh\necho ok\n")])
    spec = ubuntu_reach.ReachArchiveSpec.for_architecture("arm64", sha, expected_bytes=size)
    composed = ubuntu_reach.seed_files(
        recipe,
        packages,
        policy="none",
        reach_archive=spec,
        archive_source=host_archive,
    )
    seed_key = ubuntu_reach.seed_archive_key(spec)
    guest_root = tmp_path / "guest_root"
    archive_target = guest_root / "var/lib/sandbox-computer/amplifier-reach-linux-aarch64.tar.gz"

    if failure_mode == "bad-digest":
        archive_target.parent.mkdir(parents=True)
        # Same byte size, different content so SHA-256 fails.
        tampered = bytearray(composed[seed_key])
        tampered[-1] ^= 0xFF
        archive_target.write_bytes(bytes(tampered))
        expected_stderr = "SHA-256"
    elif failure_mode == "bad-size":
        archive_target.parent.mkdir(parents=True)
        archive_target.write_bytes(composed[seed_key] + b"extra")
        expected_stderr = "size mismatch"
    elif failure_mode == "missing":
        expected_stderr = "missing archive"
    else:
        archive_target.parent.mkdir(parents=True)
        real_copy = tmp_path / "real.tar.gz"
        real_copy.write_bytes(composed[seed_key])
        archive_target.symlink_to(real_copy)
        expected_stderr = "symlink"

    parsed = yaml.safe_load(composed["user-data"].decode("utf-8"))
    full_script = parsed["runcmd"][0][3]
    reach_and_qga_tail = full_script[full_script.index("(\n  umask 022") :]

    result, _, log_file = _run_provision_script(reach_and_qga_tail, tmp_path)
    assert result.returncode != 0
    assert "amplifier-reach:" in result.stderr
    assert expected_stderr in result.stderr
    assert not log_file.exists(), f"systemctl must never run on {failure_mode}; got {log_file.read_text()}"
    assert not (guest_root / "opt/amplifier-reach").exists()
    assert not (guest_root / "usr/local/bin/amplifier-reach").exists()
    assert not (guest_root / "var/lib/amplifier-reach-stage").exists()
