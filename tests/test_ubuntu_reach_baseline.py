"""Unit tests for opt-in Reach-in-Sandbox Ubuntu 24.04 cloud-init provisioning."""

from __future__ import annotations

import ast
import base64
import copy
import hashlib
import io
from pathlib import Path
import shutil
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

    assert parsed["runcmd"] == [
        ["systemctl", "daemon-reload"],
        ["systemctl", "enable", "amplifier-reach.service", "amplifier-reach-bridge.service"],
    ]


def test_composed_seed_files_preserve_ubuntu_command_and_enable_reach_with_verified_archive() -> None:
    recipe, packages = _synthetic_ubuntu_recipe()
    base_files = ubuntu_command.seed_files(recipe, packages)
    archive = ubuntu_reach.ReachArchiveSpec.for_architecture(
        "arm64",
        _VALID_SHA256,
        expected_bytes=123456,
    )
    assert archive.archive_path == "/var/lib/sandbox-computer/amplifier-reach-linux-aarch64.tar.gz"
    assert archive.install_dir == "/opt/amplifier-reach"
    assert archive.symlink_path == "/usr/local/bin/amplifier-reach"

    composed = ubuntu_reach.seed_files(
        recipe,
        packages,
        policy="internet-only",
        reach_archive=archive,
    )
    assert composed["meta-data"] == base_files["meta-data"]
    assert composed["network-config"] == base_files["network-config"]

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

    # runcmd order: base dpkg install -> verified Reach archive install -> daemon-reload -> enable -> start.
    assert len(parsed["runcmd"]) == 5
    assert parsed["runcmd"][0][:3] == ["sh", "-eu", "-c"]
    assert "dpkg --install" in parsed["runcmd"][0][3]
    assert parsed["runcmd"][1][:3] == ["sh", "-eu", "-c"]
    install_script = parsed["runcmd"][1][3]
    assert _VALID_SHA256 in install_script
    assert "/var/lib/sandbox-computer/amplifier-reach-linux-aarch64.tar.gz" in install_script
    assert "/opt/amplifier-reach" in install_script
    assert "/usr/local/bin/amplifier-reach" in install_script
    assert (
        'test "$(wc -c < /var/lib/sandbox-computer/amplifier-reach-linux-aarch64.tar.gz)" -eq 123456' in install_script
    )
    assert install_script.index("sha256sum -c -") < install_script.index("tar -xzf")
    assert install_script.index("tar -xzf") < install_script.index(
        "mv /opt/amplifier-reach.staging /opt/amplifier-reach"
    )
    assert all(term not in install_script for term in ("curl", "wget", "apt ", "pip ", "http://", "https://"))
    assert parsed["runcmd"][2] == ["systemctl", "daemon-reload"]
    assert parsed["runcmd"][3] == ["systemctl", "enable", "amplifier-reach.service", "amplifier-reach-bridge.service"]
    assert parsed["runcmd"][4] == ["systemctl", "start", "amplifier-reach.service", "amplifier-reach-bridge.service"]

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
        script = ubuntu_reach.reach_archive_install_script(spec)
        subprocess.run(["sh", "-n"], input=script, text=True, check=True)
        if symlink is None:
            assert "ln -sfn" not in script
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
    # Shallow top-level install_dir forbidden (rm -rf guard).
    for shallow in ("/opt", "/etc", "/usr", "/var"):
        with pytest.raises(ValueError, match="install_dir"):
            ubuntu_reach.ReachArchiveSpec(
                archive_path="/var/lib/sandbox-computer/reach.tar.gz",
                sha256=_VALID_SHA256,
                install_dir=shallow,
            )

    # Non-tarball suffix forbidden.
    with pytest.raises(ValueError, match=r"\.tar\.gz"):
        ubuntu_reach.ReachArchiveSpec(
            archive_path="/var/lib/sandbox-computer/reach.sh",
            sha256=_VALID_SHA256,
        )

    # archive_path overlapping install_dir or staging dir forbidden.
    with pytest.raises(ValueError, match="archive_path"):
        ubuntu_reach.ReachArchiveSpec(
            archive_path="/opt/amplifier-reach/reach.tar.gz",
            sha256=_VALID_SHA256,
            install_dir="/opt/amplifier-reach",
        )
    with pytest.raises(ValueError, match="archive_path"):
        ubuntu_reach.ReachArchiveSpec(
            archive_path="/opt/amplifier-reach.staging/reach.tar.gz",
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
    for bad_bytes in (0, -5, True, False, "100"):
        with pytest.raises(ValueError, match="expected_bytes"):
            ubuntu_reach.ReachArchiveSpec(
                archive_path="/var/lib/sandbox-computer/reach.tar.gz",
                sha256=_VALID_SHA256,
                expected_bytes=bad_bytes,  # type: ignore[arg-type]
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
    with pytest.raises(ValueError, match="ReachArchiveSpec"):
        ubuntu_reach.reach_runcmd(reach_archive="not-a-spec")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="start_services"):
        ubuntu_reach.reach_runcmd(start_services="yes")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="BootSpec"):
        ubuntu_reach.boot_spec("not-a-boot-spec")  # type: ignore[arg-type]
