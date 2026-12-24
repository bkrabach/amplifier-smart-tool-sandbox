"""Pinned official cloud media to protected private baselines, without automatic boot."""

from collections.abc import Sequence
from contextlib import suppress
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import time
from typing import Any, Never
from urllib.parse import urljoin
import uuid

from sandbox_computer.capabilities.baselines import baselines
from sandbox_computer.capabilities.environments import environments
from sandbox_computer.capabilities.lifecycle import lifecycle
from sandbox_computer.capabilities.sources import sources, ubuntu_command
from sandbox_computer.engines import network, qemu_tools
from sandbox_computer.engines.qemu import QemuEngine, _run
from sandbox_computer.runtime import process
from sandbox_computer.runtime.models import BootSpec
from sandbox_computer.runtime.store import Store, checked_id, digest, now
from sandbox_computer.schemas import SandboxComputerError

REACH_DTU_PRESET = "ubuntu-reach-dtu"
REACH_DTU_MEMORY_MB = 4096
REACH_DTU_DISK_SIZE_GB = 16
REACH_DTU_MIN_FREE_BYTES = 14 * 1024**3
PRESETS: tuple[str, ...] = (ubuntu_command.NAME, REACH_DTU_PRESET)
_BAKE_SOCKET_NAMES: tuple[str, ...] = (
    "qmp",
    "agent",
    "vnc",
    "serial",
    "tpm",
    "reach-vm",
    "preview-vm",
    "network",
    "network-ctl",
    "reach",
    "preview",
)


def _reach_dtu_seed_files(
    recipe: dict,
    packages: list[bytes],
    *,
    reach_archive: Any = None,
    archive_source: Path | bytes | None = None,
    start_reach_services: bool = False,
) -> dict[str, bytes]:
    from sandbox_computer.capabilities.sources import ubuntu_dtu, ubuntu_reach

    reach_seed = ubuntu_reach.seed_files(
        recipe,
        packages,
        policy="internet-only",
        reach_archive=reach_archive,
        archive_source=archive_source,
        start_services=start_reach_services,
        playwright_browsers_path=ubuntu_reach.DEFAULT_PLAYWRIGHT_BROWSERS_PATH,
    )
    return ubuntu_dtu.compose_seed_files(
        reach_seed,
        policy="internet-only",
        preview_port=ubuntu_dtu.DEFAULT_PREVIEW_PORT,
        start_services=False,
        require_docker=False,
    )


def _select_reach_dtu(
    store: Store, architecture: str | None, firmware: Path | None, firmware_vars: Path | None
) -> tuple:
    from sandbox_computer.capabilities.sources import ubuntu_dtu, ubuntu_reach

    base_record, base_spec, base_prep = ubuntu_command.select(store, architecture, firmware, firmware_vars)
    record = base_record.model_copy(update={"selector": REACH_DTU_PRESET})
    reach_archive_meta = dict(ubuntu_reach.PINNED_REACH_ARCHIVES[base_record.architecture])
    reach_archive = ubuntu_reach.ReachArchiveSpec.for_architecture(
        base_record.architecture,
        sha256=str(reach_archive_meta["sha256"]),
        expected_bytes=int(reach_archive_meta["bytes"]),
    )
    reach_entries = ubuntu_reach.reach_write_files(
        policy="internet-only",
        reach_archive=reach_archive,
        playwright_browsers_path=ubuntu_reach.DEFAULT_PLAYWRIGHT_BROWSERS_PATH,
    )
    reach_script = ubuntu_reach.reach_provision_script(
        reach_archive=reach_archive,
        start_services=True,
        seed_relpath=ubuntu_reach.seed_archive_key(reach_archive),
    )
    chromium_script = ubuntu_reach.chromium_provision_script()
    dtu_entries = ubuntu_dtu.dtu_write_files(
        policy="internet-only",
        preview_port=ubuntu_dtu.DEFAULT_PREVIEW_PORT,
        include_bridge_scripts=False,
    )
    dtu_script = ubuntu_dtu.dtu_provision_script(
        policy="internet-only",
        start_services=False,
        require_docker=False,
    )
    dtu_install = ubuntu_dtu.dtu_install_script()
    seed_hash = hashlib.sha256(
        json.dumps(
            {
                "preset": REACH_DTU_PRESET,
                "format": 2,
                "base_seed_recipe_sha256": base_prep["seed_recipe_sha256"],
                "reach_archive": reach_archive_meta,
                "reach_write_files": reach_entries,
                "reach_provision_script": reach_script,
                "chromium_provision_script": chromium_script,
                "dtu_write_files": dtu_entries,
                "dtu_provision_script": dtu_script,
                "dtu_install_script": dtu_install,
                "dtu_source": ubuntu_dtu.DEFAULT_DTU_SOURCE,
                "disk_size_gb": REACH_DTU_DISK_SIZE_GB,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    spec = ubuntu_reach.boot_spec(
        base_spec,
        policy="internet-only",
        reach_archive=reach_archive,
        memory_mb=REACH_DTU_MEMORY_MB,
        reach_channel=True,
    )
    spec = ubuntu_dtu.boot_spec(
        spec,
        policy="internet-only",
        preview_port=ubuntu_dtu.DEFAULT_PREVIEW_PORT,
        answer_iso=store.root / "sources" / (seed_hash + ".iso"),
        memory_mb=REACH_DTU_MEMORY_MB,
        preview_channel=True,
    )
    spec = spec.model_copy(
        update={
            "disk_size_gb": REACH_DTU_DISK_SIZE_GB,
            "deviations": [
                *spec.deviations,
                (
                    f"Self-contained {REACH_DTU_DISK_SIZE_GB}G baked baseline provisioned via temporary "
                    f"internet-only preparation VM (Reach v{ubuntu_reach.REACH_RELEASE_VERSION}, Playwright Chromium, "
                    f"Docker, and DTU {ubuntu_dtu.DEFAULT_DTU_VERSION} @ {ubuntu_dtu.DEFAULT_DTU_COMMIT[:7]}); "
                    "no runtime cloud-init seed ISO required."
                ),
            ],
        }
    )
    base_free_note = f"{base_prep['minimum_import_free_bytes']} free bytes for source cache, seed and protected import"
    missing = [item for item in base_prep["missing_prerequisites"] if item != base_free_note]
    minimum = max(base_prep["minimum_import_free_bytes"], REACH_DTU_MIN_FREE_BYTES)
    if shutil.disk_usage(store.root).free < minimum:
        missing.append(
            f"{minimum} free bytes for source cache, {REACH_DTU_DISK_SIZE_GB}G preparation bake and protected import"
        )
    if not network.supported():
        missing.append("internet-only host networking support for Reach/Chromium/Docker/DTU baseline baking")
    preparation = {
        **base_prep,
        "preset": REACH_DTU_PRESET,
        "seed_recipe_sha256": seed_hash,
        "policy": "internet-only",
        "preview_port": ubuntu_dtu.DEFAULT_PREVIEW_PORT,
        "reach_channel": True,
        "preview_channel": True,
        "disk_size_gb": REACH_DTU_DISK_SIZE_GB,
        "reach_archive": reach_archive_meta,
        "dtu_version": ubuntu_dtu.DEFAULT_DTU_VERSION,
        "dtu_commit": ubuntu_dtu.DEFAULT_DTU_COMMIT,
        "dtu_source": ubuntu_dtu.DEFAULT_DTU_SOURCE,
        "missing_prerequisites": missing,
        "minimum_import_free_bytes": minimum,
        "provisioning_helpers": [
            "ubuntu_reach.reach_archive_install_script",
            "ubuntu_reach.chromium_provision_script",
            "ubuntu_dtu.dtu_install_script",
        ],
    }
    return record, spec, preparation


def _wait_prep_stopped(prep_dir: Path, prep_id: str, prep_pid: int | None, *, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while True:
        try:
            running = process.verified(prep_dir, "provider-process.json", prep_id)
        except SandboxComputerError as error:
            if error.code != "process-identity-unverified" or time.monotonic() >= deadline:
                raise
            time.sleep(0.1)
            continue
        if running is None:
            break
        if time.monotonic() >= deadline:
            raise SandboxComputerError(
                "resource-release-unverified",
                "The temporary preparation VM process has not exited.",
                "Inspect the retained preparation process before retrying.",
            )
        time.sleep(0.1)
    if prep_pid is not None and prep_pid > 0:
        with suppress(ChildProcessError):
            os.waitpid(prep_pid, os.WNOHANG)


def _validated_bake_staging_dir(store: Store, raw_dir: object) -> Path:
    if not isinstance(raw_dir, str) or not raw_dir:
        _error(
            "bake-cleanup-unresolved",
            "The recorded preparation bake is missing its staging directory path.",
            "Inspect the saved operation and staging directory before retrying.",
        )
    staging_root = (store.root / "staging").resolve()
    candidate = Path(raw_dir)
    if (
        candidate.is_symlink()
        or candidate.parent.resolve() != staging_root
        or not candidate.name.startswith("bake-reach-dtu-")
    ):
        _error(
            "bake-cleanup-unresolved",
            f"The recorded preparation staging directory {raw_dir!r} is outside managed staging.",
            "Inspect the saved operation before removing any files.",
        )
    return candidate


def _cleanup_bake_resources(
    engine: QemuEngine,
    prep_dir: Path,
    prep_id: str,
    *,
    prep_pid: int | None = None,
    attempt_stop: bool = True,
    prior_errors: Sequence[str] = (),
) -> list[str]:
    """Confirm VM and gateway teardown before unlinking sockets and staging dir.

    Returns a list of unconfirmed teardown errors. When non-empty, sockets and
    ``prep_dir`` are intentionally retained on disk.
    """
    errors: list[str] = list(prior_errors)

    if attempt_stop:
        try:
            vm_status = engine.status(prep_id)
        except Exception as error:
            errors.append(f"check VM status ({prep_id}): {error}")
            vm_status = "unknown"
        if vm_status != "unreachable":
            try:
                engine.stop(prep_id, force=True)
            except Exception as error:
                errors.append(f"force-stop VM ({prep_id}): {error}")

        try:
            _wait_prep_stopped(prep_dir, prep_id, prep_pid, timeout=10.0)
        except Exception:
            try:
                process.stop_verified(prep_dir, "provider-process.json", prep_id)
            except Exception as stop_error:
                errors.append(f"stop VM process ({prep_id}): {stop_error}")
            else:
                try:
                    _wait_prep_stopped(prep_dir, prep_id, prep_pid, timeout=5.0)
                except Exception as rewait_error:
                    errors.append(f"confirm VM exit ({prep_id}): {rewait_error}")

        try:
            network.stop(prep_dir, prep_id)
        except Exception as error:
            errors.append(f"stop network gateway ({prep_id}): {error}")

    try:
        final_status = engine.status(prep_id)
        if final_status != "unreachable":
            errors.append(f"VM ({prep_id}) still reports status {final_status!r} after teardown")
    except Exception as error:
        errors.append(f"verify VM status ({prep_id}): {error}")

    try:
        if process.verified(prep_dir, "provider-process.json", prep_id) is not None:
            errors.append(f"VM process ({prep_id}) is still running after teardown")
    except Exception as error:
        errors.append(f"verify VM process ({prep_id}): {error}")

    try:
        if process.verified(prep_dir, "network-process.json", prep_id) is not None:
            errors.append(f"network gateway process ({prep_id}) is still running after teardown")
    except Exception as error:
        errors.append(f"verify network gateway ({prep_id}): {error}")

    if errors:
        return errors

    for sock_name in _BAKE_SOCKET_NAMES:
        with suppress(OSError):
            engine.socket(prep_id, sock_name).unlink(missing_ok=True)
    if prep_dir.exists():
        try:
            shutil.rmtree(prep_dir)
        except OSError as error:
            errors.append(f"remove staging directory ({prep_dir}): {error}")
    return errors


def _reconcile_baking(store: Store, operation_id: str, fingerprint: str, data: dict) -> dict:
    bake_id = data.get("bake_id")
    if not isinstance(bake_id, str) or not bake_id:
        _error(
            "bake-cleanup-unresolved",
            "The recorded preparation bake is missing its temporary VM identity.",
            "Inspect the saved operation and staging directory before retrying.",
        )
    prep_dir = _validated_bake_staging_dir(store, data.get("bake_staging_dir"))
    engine = QemuEngine(store.root)
    teardown_errors = _cleanup_bake_resources(engine, prep_dir, bake_id, attempt_stop=True)
    if teardown_errors:
        raise SandboxComputerError(
            "bake-cleanup-unresolved",
            f"Could not confirm teardown of interrupted preparation bake {bake_id}: {'; '.join(teardown_errors)}",
            "Inspect the retained staging directory, sockets, VM, and network gateway, then retry reconcile with the same operation_id.",
            details={
                "operation_id": operation_id,
                "bake_id": bake_id,
                "bake_staging_dir": str(prep_dir),
                "teardown_errors": teardown_errors,
            },
        )
    abandoned = {**data, "stage": "abandoned", "abandoned_at": now()}
    _save(store, operation_id, fingerprint, abandoned)
    return abandoned


def _bake_reach_dtu_baseline(
    store: Store,
    record: sources.SourceRecord,
    name: str,
    operation_id: str,
    fingerprint: str,
    spec: BootSpec,
    preparation: dict,
    inputs: dict,
    label: str,
    rationale: str,
) -> tuple[dict, Any]:
    from sandbox_computer.capabilities.sources import ubuntu_dtu, ubuntu_reach

    if preparation["missing_prerequisites"]:
        _error(
            "missing-prerequisite",
            "Ubuntu Reach+DTU preparation needs: " + "; ".join(preparation["missing_prerequisites"]),
            "Install or supply the named prerequisites explicitly, then use the same request. No engine is installed or guest booted.",
        )
    tools = qemu_tools.restore(preparation["engine_tools"], spec.architecture)
    reach_meta = preparation["reach_archive"]
    reach_media = sources._fetch_verified(
        str(reach_meta["url"]),
        str(reach_meta["sha256"]),
        store.root,
        int(reach_meta["bytes"]),
        set(ubuntu_reach.REACH_ARCHIVE_HOSTS),
        suffix=".tar.gz",
        expected_bytes=int(reach_meta["bytes"]),
    )
    reach_tarball = Path(str(reach_media["path"]))
    reach_archive = ubuntu_reach.ReachArchiveSpec.for_architecture(
        spec.architecture,
        sha256=str(reach_meta["sha256"]),
        expected_bytes=int(reach_meta["bytes"]),
    )

    def _build_prep_seed(recipe: dict, packages: list[bytes]) -> dict[str, bytes]:
        return _reach_dtu_seed_files(
            recipe,
            packages,
            reach_archive=reach_archive,
            archive_source=reach_tarball,
            start_reach_services=True,
        )

    inputs["answer_iso"] = ubuntu_command.materialize_seed(store, spec, preparation, build_files=_build_prep_seed)
    inputs["reach_archive"] = str(reach_meta["sha256"])

    media = sources.fetch_source(record, store.root)
    base_disk = Path(str(media["path"]))
    if record.media_bytes is not None and base_disk.stat().st_size != record.media_bytes:
        _error(
            "source-size-mismatch",
            "Verified cache length differs from its catalog record.",
            "Inspect the retained cache; no image was imported.",
        )

    staging_root = store.root / "staging"
    staging_root.mkdir(mode=0o700, exist_ok=True)
    prep_dir = Path(tempfile.mkdtemp(prefix="bake-reach-dtu-", dir=staging_root))
    prep_dir.chmod(0o700)
    prep_id = f"bake-{uuid.uuid4().hex[:12]}"
    engine = QemuEngine(store.root)
    baking_data: dict[str, Any] | None = None
    importing_recorded = False
    prep_started = False
    prep_pid: int | None = None
    bridge_errors: list[str] = []
    primary_error: BaseException | None = None
    try:
        prep_disk = prep_dir / "disk.qcow2"
        qemu_img = str(tools.image)
        _run([qemu_img, "create", "-f", "qcow2", "-F", "qcow2", "-b", str(base_disk.absolute()), str(prep_disk)])
        _run([qemu_img, "resize", str(prep_disk), f"{REACH_DTU_DISK_SIZE_GB}G"])
        prep_firmware_vars: Path | None = None
        if spec.firmware_vars is not None:
            prep_firmware_vars = prep_dir / "firmware-vars"
            shutil.copyfile(spec.firmware_vars, prep_firmware_vars)

        baking_data = {
            "operation_id": operation_id,
            "stage": "baking",
            "baseline_name": name,
            "record_id": label,
            "catalog_sha256": record.catalog_sha256,
            "source_sha256": record.expected_sha256,
            "rationale": rationale,
            "input_hashes": inputs,
            "started_at": now(),
            "preset": preparation["preset"],
            "preset_lock": preparation["lock_sha256"],
            "bake_id": prep_id,
            "bake_staging_dir": str(prep_dir),
            "reach_channel": True,
            "preview_channel": True,
            "policy": "internet-only",
        }
        _save(store, operation_id, fingerprint, baking_data)

        prep_started = True
        prep_pid = engine.start(
            prep_id,
            prep_dir,
            spec,
            policy="internet-only",
            reach_channel=True,
            preview_channel=True,
        )
        engine.wait_agent(prep_id, timeout=240)
        cloud_init = engine.execute(prep_id, ["cloud-init", "status", "--wait"], 240)
        if cloud_init.exit_code != 0:
            _error(
                "reach-dtu-bake-failed",
                f"Preparation VM cloud-init failed (exit {cloud_init.exit_code}): {(cloud_init.stderr or cloud_init.stdout)[-1000:]}",
                "Inspect prerequisites and retry; the temporary preparation VM was removed.",
            )
        network.prepare_guest(
            engine,
            prep_id,
            extra_listen=(ubuntu_dtu.DEFAULT_CONTAINER_PROXY_LISTEN,),
        )

        chromium_res = engine.execute(prep_id, ["/bin/sh", "-eu", "-c", ubuntu_reach.chromium_provision_script()], 600)
        if chromium_res.exit_code != 0:
            _error(
                "reach-dtu-bake-failed",
                f"Playwright Chromium provisioning failed (exit {chromium_res.exit_code}): {(chromium_res.stderr or chromium_res.stdout)[-1500:]}",
                "Check outbound HTTPS connectivity through the internet-only proxy and retry; the temporary preparation VM was removed.",
            )

        dtu_res = engine.execute(prep_id, ["/bin/sh", "-eu", "-c", ubuntu_dtu.dtu_install_script()], 600)
        if dtu_res.exit_code != 0:
            _error(
                "reach-dtu-bake-failed",
                f"Docker/DTU provisioning failed (exit {dtu_res.exit_code}): {(dtu_res.stderr or dtu_res.stdout)[-1500:]}",
                "Check outbound HTTPS connectivity through the internet-only proxy and retry; the temporary preparation VM was removed.",
            )

        bridge = engine.open_reach_bridge(prep_id)
        bridge_entered = False
        bridge_exc: tuple[Any, Any, Any] = (None, None, None)
        try:
            bridge.__enter__()
            bridge_entered = True
            health = ubuntu_reach.wait_for_reach_health(bridge.local_socket, timeout=60)
        except BaseException as exc:
            bridge_exc = (type(exc), exc, exc.__traceback__)
            raise
        finally:
            if bridge_entered:
                try:
                    bridge.__exit__(*bridge_exc)
                except Exception as close_error:
                    bridge_errors.append(f"close reach bridge ({prep_id}): {close_error}")
        if bridge_errors:
            _error(
                "reach-dtu-bake-failed",
                f"Guest Reach bridge did not close cleanly: {'; '.join(bridge_errors)}",
                "Inspect the retained preparation state and reconcile before retrying.",
            )
        if health.get("version") != ubuntu_reach.REACH_RELEASE_VERSION:
            _error(
                "reach-dtu-bake-failed",
                f"Guest Reach reported unexpected version {health.get('version')!r} (expected {ubuntu_reach.REACH_RELEASE_VERSION!r}).",
                "Verify the pinned Reach archive and retry; the temporary preparation VM was removed.",
            )

        dtu_check = engine.execute(
            prep_id,
            ["su", "-s", "/bin/sh", "sandbox", "-c", "digital-twin-universe check"],
            60,
        )
        if dtu_check.exit_code != 0:
            _error(
                "reach-dtu-bake-failed",
                f"Guest digital-twin-universe check failed as sandbox (exit {dtu_check.exit_code}): {(dtu_check.stderr or dtu_check.stdout)[-1000:]}",
                "Verify Docker and DTU permissions in the preparation VM; the temporary preparation VM was removed.",
            )

        engine.stop(prep_id, timeout=60)
        _wait_prep_stopped(prep_dir, prep_id, prep_pid)
        network.stop(prep_dir, prep_id)
        if engine.status(prep_id) != "unreachable":
            _error(
                "resource-release-unverified",
                "The temporary preparation VM is still reachable after shutdown.",
                "Inspect the retained preparation VM before retrying.",
            )
        if process.verified(prep_dir, "network-process.json", prep_id) is not None:
            _error(
                "resource-release-unverified",
                "The temporary preparation network gateway is still running after shutdown.",
                "Inspect the retained preparation gateway before retrying.",
            )
        prep_started = False

        flattened = prep_dir / "baked.qcow2"
        _run([qemu_img, "convert", "-O", "qcow2", str(prep_disk), str(flattened)], timeout=1800)
        prep_disk.unlink(missing_ok=True)

        token = "onboard-" + uuid.uuid4().hex
        data = {
            "operation_id": operation_id,
            "stage": "importing",
            "token": token,
            "baseline_name": name,
            "record_id": label,
            "catalog_sha256": record.catalog_sha256,
            "source_sha256": record.expected_sha256,
            "rationale": rationale,
            "input_hashes": inputs,
            "started_at": now(),
            "preset": preparation["preset"],
            "preset_lock": preparation["lock_sha256"],
        }
        _save(store, operation_id, fingerprint, data)
        importing_recorded = True
        final_spec = spec.model_copy(
            update={
                "disk": flattened,
                "answer_iso": None,
                "firmware_vars": (
                    prep_firmware_vars
                    if prep_firmware_vars is not None and prep_firmware_vars.exists()
                    else spec.firmware_vars
                ),
                "disk_size_gb": REACH_DTU_DISK_SIZE_GB,
            }
        )
        baseline = lifecycle.import_baseline(
            name,
            final_spec,
            store.root,
            source_provenance={
                "kind": f"reviewed-{preparation['preset']}-import",
                "onboarding_token": token,
                "catalog_sha256": record.catalog_sha256,
                "source_sha256": str(record.expected_sha256),
                "source_record_id": label,
                "source_identity": "not-observed",
                "preset_lock": preparation["lock_sha256"],
                "seed_sha256": inputs["answer_iso"],
                "reach_version": ubuntu_reach.REACH_RELEASE_VERSION,
                "reach_archive_sha256": str(reach_meta["sha256"]),
                "dtu_version": ubuntu_dtu.DEFAULT_DTU_VERSION,
                "dtu_commit": ubuntu_dtu.DEFAULT_DTU_COMMIT,
                "dtu_source": ubuntu_dtu.DEFAULT_DTU_SOURCE,
                "provisioned_stack": "reach-chromium-docker-dtu",
            },
            engine_tools=tools,
        )
        return data, baseline
    except BaseException as exc:
        primary_error = exc
        raise
    finally:
        teardown_errors = _cleanup_bake_resources(
            engine,
            prep_dir,
            prep_id,
            prep_pid=prep_pid,
            attempt_stop=prep_started,
            prior_errors=bridge_errors,
        )
        if teardown_errors:
            summary = "; ".join(teardown_errors)
            message = f"Could not confirm teardown of preparation bake {prep_id}: {summary}"
            if primary_error is not None:
                message = f"Preparation bake failed ({primary_error}) and teardown could not be confirmed: {summary}"
            details: dict[str, Any] = {
                "operation_id": operation_id,
                "bake_id": prep_id,
                "bake_staging_dir": str(prep_dir),
                "teardown_errors": teardown_errors,
            }
            if primary_error is not None:
                details["primary_error"] = str(primary_error)
                if isinstance(primary_error, SandboxComputerError):
                    details["primary_error_code"] = primary_error.code
            raise SandboxComputerError(
                "bake-cleanup-unresolved",
                message,
                "Retained preparation staging, sockets, and operation record for inspection. Stop any remaining process and run reconcile with the same operation_id.",
                details=details,
            ) from primary_error
        if baking_data is not None and not importing_recorded and primary_error is not None:
            abandoned = {
                **baking_data,
                "stage": "abandoned",
                "abandoned_at": now(),
                **({"failure_code": primary_error.code} if isinstance(primary_error, SandboxComputerError) else {}),
            }
            _save(store, operation_id, fingerprint, abandoned)


def _error(code, message, remedy) -> Never:
    raise SandboxComputerError(code, message, remedy)


def _tables(store):
    with store.connection() as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS source_onboarding (operation_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, data TEXT NOT NULL)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS baseline_pins (id TEXT PRIMARY KEY, baseline_id TEXT NOT NULL, revision INTEGER NOT NULL)"
        )


def _bounded_file(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("Retained source must be a bounded regular file")
        content = stream.read(limit + 1)
        if len(content) > limit:
            raise ValueError("Retained source grew beyond its bound")
        return content


def _record(store, record):
    """Recheck the retained exact catalog entry, rather than trust supplied URL/hash claims."""
    if record.selector in PRESETS:
        expected = ubuntu_command.source_record(record.architecture)
        if record.selector != ubuntu_command.NAME:
            expected = expected.model_copy(update={"selector": record.selector})
        if record != expected:
            _error(
                "source-provenance-invalid",
                "Source differs from the shipped Ubuntu preset recipe.",
                "Use the exact reviewed preset; no caller-supplied image identity is accepted.",
            )
        return hashlib.sha256(record.model_dump_json().encode()).hexdigest()
    if record.os != "ubuntu" or record.catalog_url != sources.UBUNTU or record.architecture not in ("arm64", "x86_64"):
        _error(
            "source-onboarding-unavailable",
            "Automatic onboarding currently accepts official Ubuntu cloud disks only.",
            "Use the signed Apple restore or licensed Windows manual baseline workflow; cloud disks are prepared servers, not desktop installers.",
        )
    cache = store.root / "sources"
    label = hashlib.sha256(record.model_dump_json().encode()).hexdigest()
    receipt = cache / (label + ".json")
    catalog = cache / (record.catalog_sha256 + ".catalog")
    try:
        retained = _bounded_file(receipt, 131072)
        raw = _bounded_file(catalog, 32 * 1024**2)
        if (
            sources.SourceRecord.model_validate_json(retained) != record
            or hashlib.sha256(raw).hexdigest() != record.catalog_sha256
        ):
            raise ValueError("Retained source changed")
        data = json.loads(raw)
        arch = "amd64" if record.architecture == "x86_64" else "arm64"
        entries = []
        for product in data["products"].values():
            if product.get("arch") != arch or product.get("version") != record.release or not product.get("supported"):
                continue
            entry = product.get("versions", {}).get(record.build, {}).get("items", {}).get("disk1.img")
            if entry:
                entries.append(entry)
        if not any(
            urljoin("https://cloud-images.ubuntu.com/", item["path"]) == record.media_url
            and item["sha256"] == record.expected_sha256
            and item.get("size") == record.media_bytes
            for item in entries
        ):
            raise ValueError("Record does not match retained official catalog entry")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as error:
        raise SandboxComputerError(
            "source-provenance-invalid",
            "The exact retained official catalog/record could not be independently checked.",
            "Resolve a source in this private registry; do not invent or edit a source record. No media was imported.",
        ) from error
    if not record.expected_sha256 or not record.media_url:
        _error(
            "source-verification-required",
            "The catalog lacks pinned SHA256 media.",
            "Use a supported pinned source with a published SHA256.",
        )
    return label


def _spec(record, spec, planned_seed=False, *, allow_network_proxy: bool = False):
    if (
        spec.engine != "qemu"
        or spec.guest_os != "linux"
        or spec.architecture != record.architecture
        or spec.release != record.release
        or spec.build != record.build
        or spec.distribution != "ubuntu"
        or spec.source_url != record.media_url
        or spec.fidelity != "prepared"
        or spec.disk is not None
        or spec.disk_format != "qcow2"
        or spec.kernel
        or spec.initrd
        or spec.cdrom
        or spec.tpm
        or spec.tpm_state
        or spec.engine_image
        or spec.desktop
        or (spec.network_proxy and not allow_network_proxy)
    ):
        _error(
            "source-boot-mismatch",
            "Boot settings do not match this prepared Ubuntu cloud disk.",
            "Declare exact source release/build/architecture/URL, prepared Linux/QEMU/Ubuntu, disk=null and qcow2. Desktop/install media, alternate kernels, TPM and network helpers require a separate explicit workflow.",
        )
    if (spec.guest_agent or spec.guest_python) and (spec.answer_iso is None or not spec.deviations):
        _error(
            "source-preparation-required",
            "Guest helper declarations need explicit private preparation media and disclosure.",
            "Supply your reviewed read-only seed and deviations, or leave guest helpers false. Onboarding never installs engines or prepares a guest implicitly.",
        )
    hashes = {}
    for name in ("firmware", "firmware_vars", "answer_iso"):
        value = getattr(spec, name)
        if value is not None and not (planned_seed and name == "answer_iso"):
            lifecycle._regular(value)
            hashes[name] = digest(value)
    return hashes


def _save(store, operation, fingerprint, data):
    with store.connection() as db:
        db.execute(
            "INSERT INTO source_onboarding VALUES (?,?,?) ON CONFLICT(operation_id) DO UPDATE SET data=excluded.data",
            (operation, fingerprint, json.dumps(data)),
        )


def _read(store, operation):
    with store.connection() as db:
        row = db.execute("SELECT fingerprint,data FROM source_onboarding WHERE operation_id=?", (operation,)).fetchone()
    return (row[0], json.loads(row[1])) if row else None


def _finish(store, operation, fingerprint, data, baseline):
    with store.lock("baseline-" + baseline.id):
        lifecycle._verify_baseline(store, baseline)
        environments.approve_baseline(baseline.id, baseline.revision, True, True, data["rationale"], store.root)
        completed = {
            **data,
            "stage": "imported-unobserved",
            "baseline_id": baseline.id,
            "revision": baseline.revision,
            "completed_at": now(),
        }
        with store.connection() as db:
            db.execute(
                "INSERT OR IGNORE INTO baseline_pins VALUES (?,?,?)", (data["token"], baseline.id, baseline.revision)
            )
            db.execute("UPDATE source_onboarding SET data=? WHERE operation_id=?", (json.dumps(completed), operation))
    return completed


def _unpin(store, operation, name, previous):
    """Release a recorded import's pin without preparing its inputs again."""
    data = previous[1] if previous else None
    if not isinstance(data, dict) or data.get("stage") not in (
        "imported-unobserved",
        "observed-instance",
        "contradicted-instance",
        "unlinked",
    ):
        _error(
            "onboarding-recovery-required",
            "Only a completed source operation can release its cleanup pin.",
            "Inspect the saved operation; incomplete imports remain retained.",
        )
    if data.get("operation_id") != operation or data.get("baseline_name") != name or data.get("baseline_id") != name:
        _error(
            "operation-conflict",
            "The requested name does not identify this recorded source operation.",
            "Use the exact operation identity and baseline name from its saved status.",
        )
    revision, token = data.get("revision"), data.get("token")
    if (
        type(revision) is not int
        or revision < 1
        or not isinstance(token, str)
        or not token
        or not isinstance(data.get("completed_at"), str)
        or not data["completed_at"]
    ):
        _error(
            "onboarding-recovery-required",
            "The source operation lacks a complete recorded baseline identity.",
            "Retain the operation for inspection; no pin was removed.",
        )
    with store.lock("baseline-" + name):
        baseline = store.baseline(name, revision)
        if baseline.provenance.get("onboarding_token") != token:
            _error(
                "source-lineage-mismatch",
                "The baseline provenance does not match this source operation.",
                "Retain both records for inspection; no pin was removed.",
            )
        with store.connection() as db:
            pin = db.execute("SELECT baseline_id,revision FROM baseline_pins WHERE id=?", (token,)).fetchone()
            if data["stage"] == "unlinked" and pin is None:
                return data
            if data["stage"] == "unlinked" or pin != (name, revision):
                _error(
                    "source-lineage-mismatch",
                    "The cleanup pin does not match the recorded source operation.",
                    "Retain the conflicting records; no other pin or baseline is changed.",
                )
            removed = db.execute(
                "DELETE FROM baseline_pins WHERE id=? AND baseline_id=? AND revision=?", (token, name, revision)
            )
            if removed.rowcount != 1:
                _error(
                    "source-lineage-mismatch",
                    "The cleanup pin changed before it could be released.",
                    "Inspect the saved operation and current pin; no completion was recorded.",
                )
            unlinked = {**data, "stage": "unlinked", "unlinked_at": now()}
            db.execute("UPDATE source_onboarding SET data=? WHERE operation_id=?", (json.dumps(unlinked), operation))
    return unlinked


def onboard(
    record: sources.SourceRecord | None,
    name: str,
    operation_id: str,
    spec: BootSpec | None,
    license_eligible: bool = False,
    no_charge: bool = False,
    rationale: str = "",
    action: str = "plan",
    state_root: Path | None = None,
    *,
    preset: str | None = None,
    architecture: str | None = None,
    firmware: Path | None = None,
    firmware_vars: Path | None = None,
) -> dict:
    checked_id(name)
    if (
        not isinstance(operation_id, str)
        or not operation_id
        or len(operation_id) > 1024
        or action not in ("plan", "apply", "status", "reconcile", "unpin")
        or not isinstance(rationale, str)
    ):
        _error(
            "invalid-onboarding-request",
            "Use a bounded operation identity and supported action.",
            "Choose plan/apply/status/reconcile/unpin; existing operations never change inputs.",
        )
    store = Store(state_root)
    _tables(store)
    lock = "source-" + hashlib.sha256(operation_id.encode()).hexdigest()[:40]
    with store.lock(lock):
        previous = _read(store, operation_id)
        if action == "status":
            if previous is None:
                _error(
                    "onboarding-not-found",
                    "No source onboarding operation has this identity.",
                    "Plan and explicitly apply first.",
                )
            stage = previous[1].get("stage")
            if stage == "baking":
                next_step = (
                    "An interrupted or unresolved preparation bake is recorded. Run reconcile with the same "
                    "operation_id to confirm VM/gateway teardown and clean up retained staging before retrying."
                )
            elif stage == "abandoned":
                next_step = (
                    "The previous preparation bake was cleanly abandoned and torn down. "
                    "Retry apply with the same operation_id to run a fresh bake."
                )
            else:
                next_step = "Import does not prove guest identity. Boot an owned clone and explicitly source-qualify; keep this record/media private."
            return {
                **previous[1],
                "next_step": next_step,
            }
        if action == "unpin":
            return _unpin(store, operation_id, name, previous)
        preparation = None
        if preset is not None:
            if preset not in PRESETS or record is not None or spec is not None:
                _error(
                    "invalid-onboarding-request",
                    "Choose a supported preset (ubuntu-command or ubuntu-reach-dtu) or an explicit source record/spec, not both.",
                    "Use a named preset without --record or --spec.",
                )
            if preset == ubuntu_command.NAME:
                record, spec, preparation = ubuntu_command.select(store, architecture, firmware, firmware_vars)
            else:
                record, spec, preparation = _select_reach_dtu(store, architecture, firmware, firmware_vars)
            licensing = preparation["licensing"]
            license_eligible, no_charge, rationale = (
                licensing["eligible"],
                licensing["no_charge"],
                licensing["rationale"],
            )
        elif (
            record is None
            or spec is None
            or any(value is not None for value in (architecture, firmware, firmware_vars))
        ):
            _error(
                "invalid-onboarding-request",
                "Explicit onboarding needs both a source record and boot specification.",
                "Provide --record and --spec, or choose --preset ubuntu-command or --preset ubuntu-reach-dtu.",
            )
        label = _record(store, record)
        inputs = _spec(
            record,
            spec,
            planned_seed=preparation is not None,
            allow_network_proxy=preset == REACH_DTU_PRESET,
        )
        if preparation:
            inputs.update(preset_lock=preparation["lock_sha256"], seed_recipe=preparation["seed_recipe_sha256"])
            inputs["engine_tools"] = hashlib.sha256(
                json.dumps(preparation["engine_tools"], sort_keys=True).encode()
            ).hexdigest()
        fingerprint = hashlib.sha256(
            json.dumps(
                {
                    "record": record.model_dump(mode="json"),
                    "name": name,
                    "spec": spec.model_dump(mode="json", by_alias=True),
                    "input_hashes": inputs,
                    "license_eligible": license_eligible,
                    "no_charge": no_charge,
                    "rationale": rationale,
                },
                sort_keys=True,
            ).encode()
        ).hexdigest()
        if previous and previous[0] != fingerprint:
            _error(
                "operation-conflict",
                "This source operation has different recorded inputs.",
                "Inspect the original identity; never replay with changed source, seed, settings or licensing.",
            )
        if previous and previous[1]["stage"] not in ("importing", "baking", "abandoned"):
            return previous[1]
        if action == "plan":
            is_reach_dtu = preset == REACH_DTU_PRESET
            seed_requirement = (
                "Pinned preparation seed and temporary internet-only preparation VM for Reach/Chromium/Docker/DTU baking; no host credentials"
                if is_reach_dtu
                else (
                    "Fixed offline preparation seed; no host credentials"
                    if preparation
                    else "Reviewed optional seed/configuration; no host credentials"
                )
            )
            effects = (
                (
                    f"Apply downloads the pinned Ubuntu cloud image and Amplifier Reach v{preparation['reach_archive']['version']} "
                    f"archive, boots a temporary {REACH_DTU_DISK_SIZE_GB}G internet-only preparation VM once to install Reach, "
                    f"Playwright Chromium, Docker, and DTU {preparation['dtu_version']} ({preparation['dtu_commit'][:7]}), "
                    "verifies Reach /health and digital-twin-universe check, flattens a self-contained qcow2 baseline "
                    "(no runtime seed ISO), and removes the temporary preparation VM. It does not install host engines or imply desktop readiness."
                )
                if is_reach_dtu and preparation
                else "Apply downloads verified official media and imports a protected private prepared server disk. It does not boot a VM, install host engines or imply desktop readiness."
            )
            return {
                "action": "plan",
                "baseline_name": name,
                "source_record": label,
                "source_sha256": record.expected_sha256,
                "input_hashes": inputs,
                "eligible_declarations": license_eligible is True and no_charge is True and bool(rationale.strip()),
                "eligibility_source": "reviewed-preset" if preparation else "caller",
                "requirements": [
                    "Reviewed fixed recipe licensing/no-charge facts"
                    if preparation
                    else "Explicit intended-use licensing and no-charge declaration",
                    "One compatible installed or caller-included QEMU/qemu-img set and host firmware/architecture",
                    "Private disk capacity for source cache and independent imported image",
                    seed_requirement,
                    "Explicit clone boot and guest identity qualification before observed-instance requests",
                ],
                "effects": effects,
                **({"preset": preparation, "spec": spec.model_dump(mode="json", by_alias=True)} if preparation else {}),
            }
        if license_eligible is not True or no_charge is not True or not rationale.strip() or len(rationale) > 4096:
            _error(
                "onboarding-license-required",
                "Explicit eligible intended use, no-charge and a bounded rationale are required before download/import.",
                "Review engine/guest/media terms; no license or engine cost is inferred.",
            )
        if previous:
            data = previous[1]
            stage = data["stage"]
            if stage == "baking":
                settled = _reconcile_baking(store, operation_id, fingerprint, data)
                if action == "reconcile":
                    return settled
            elif stage == "abandoned":
                if action == "reconcile":
                    return data
            else:
                found = [b for b in store.baselines() if b.provenance.get("onboarding_token") == data["token"]]
                if len(found) != 1:
                    _error(
                        "onboarding-recovery-required",
                        "The pending import has no unique committed baseline receipt.",
                        "Retain partial artifacts for inspection; no import or guest boot is replayed. A new operation is not an automatic cleanup remedy.",
                    )
                return _finish(store, operation_id, fingerprint, data, found[0])
        elif action == "reconcile":
            _error("onboarding-not-found", "No pending source import exists.", "Use plan/apply for a new operation.")
        if preset == REACH_DTU_PRESET:
            assert preparation is not None
            data, baseline = _bake_reach_dtu_baseline(
                store,
                record,
                name,
                operation_id,
                fingerprint,
                spec,
                preparation,
                inputs,
                label,
                rationale,
            )
            return _finish(store, operation_id, fingerprint, data, baseline)
        if preparation:
            inputs["answer_iso"] = ubuntu_command.materialize_seed(store, spec, preparation)
        media = sources.fetch_source(record, store.root)
        path = Path(str(media["path"]))
        if record.media_bytes is not None and path.stat().st_size != record.media_bytes:
            _error(
                "source-size-mismatch",
                "Verified cache length differs from its catalog record.",
                "Inspect the retained cache; no image was imported.",
            )
        token = "onboard-" + uuid.uuid4().hex
        data = {
            "operation_id": operation_id,
            "stage": "importing",
            "token": token,
            "baseline_name": name,
            "record_id": label,
            "catalog_sha256": record.catalog_sha256,
            "source_sha256": record.expected_sha256,
            "rationale": rationale,
            "input_hashes": inputs,
            "started_at": now(),
            **({"preset": preparation["preset"], "preset_lock": preparation["lock_sha256"]} if preparation else {}),
        }
        _save(store, operation_id, fingerprint, data)
        baseline = lifecycle.import_baseline(
            name,
            spec.model_copy(update={"disk": path}),
            store.root,
            source_provenance={
                "kind": f"reviewed-{preparation['preset']}-import" if preparation else "official-catalog-cloud-import",
                "onboarding_token": token,
                "catalog_sha256": record.catalog_sha256,
                "source_sha256": str(record.expected_sha256),
                "source_record_id": label,
                "source_identity": "not-observed",
                **(
                    {"preset_lock": preparation["lock_sha256"], "seed_sha256": inputs["answer_iso"]}
                    if preparation
                    else {}
                ),
            },
            engine_tools=(qemu_tools.restore(preparation["engine_tools"], spec.architecture) if preparation else None),
        )
        return _finish(store, operation_id, fingerprint, data, baseline)


def qualify(
    operation_id: str, instance_id: str, owner: str, generation: int | None = None, state_root: Path | None = None
) -> dict:
    from sandbox_computer.capabilities.baselines import observe

    store = Store(state_root)
    _tables(store)
    lock = "source-" + hashlib.sha256(operation_id.encode()).hexdigest()[:40]
    with store.lock(lock):
        previous = _read(store, operation_id)
        if previous is None or previous[1]["stage"] not in (
            "imported-unobserved",
            "observed-instance",
            "contradicted-instance",
        ):
            _error(
                "onboarding-recovery-required",
                "Qualification needs a completed still-linked source import.",
                "Inspect its status; no guest is created or automatically reconciled.",
            )
        fingerprint, data = previous
        instance = store.instance(instance_id)
        if (instance.baseline_id, instance.baseline_revision) != (data["baseline_id"], data["revision"]):
            _error(
                "source-lineage-mismatch",
                "This guest is not a direct clone of the imported source revision.",
                "Use the exact imported baseline; prepared captures need their own separately reviewed provenance.",
            )
        observed = observe.observe(instance_id, owner, generation=generation, state_root=store.root)
        matched = observed["status"] == "matched-instance"
        with store.lock("baseline-" + data["baseline_id"]):
            baseline = store.baseline(data["baseline_id"], data["revision"])
            baselines.update(
                store,
                baseline,
                "source-identity-observation",
                {
                    "provenance": {
                        **baseline.provenance,
                        "source_identity": "matched-instance" if matched else "contradicted-instance",
                        "source_observation_id": observed["id"],
                    }
                },
                {"observation_id": observed["id"], "matched": matched},
            )
        data = {
            **data,
            "stage": "observed-instance" if matched else "contradicted-instance",
            "observation_id": observed["id"],
            "observed_at": observed["observed_at"],
            "observation_scope": "Historical direct child instance/generation/time; no immutable-parent or hostile-kernel attestation, desktop or secret-free guarantee.",
        }
        _save(store, operation_id, fingerprint, data)
        return {**data, "declared_identity_checks": observed["declared_identity_checks"]}
