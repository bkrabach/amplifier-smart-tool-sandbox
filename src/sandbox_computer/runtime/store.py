"""Private registry, operation identities and cross-process mutation locks."""

from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime
import sys

try:
    import fcntl
except ImportError:
    fcntl = None
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
import uuid

from sandbox_computer.runtime.models import ManagedBaseline, ManagedInstance
from sandbox_computer.schemas import SandboxComputerError

ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,79}$")
REGISTRY_VERSION = 8


def now() -> str:
    return datetime.now(UTC).isoformat()


def default_state_root() -> Path:
    import sys

    if sys.platform == "darwin":
        return Path.home() / "Library/Application Support/sandbox-computer"
    return Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state")) / "sandbox-computer"


def checked_id(value: str) -> str:
    if not ID.fullmatch(value):
        raise SandboxComputerError(
            "invalid-identity",
            f"Invalid managed identity {value!r}.",
            "Use lowercase letters, digits and hyphens, at most 80 characters.",
        )
    return value


class Store:
    def __init__(self, root: Path | None = None) -> None:
        if sys.platform not in ("linux", "darwin"):
            raise SandboxComputerError(
                "unsupported-host",
                "Managed engines currently require Linux or macOS.",
                "Use deterministic validation here and a supported host for VM operations.",
            )
        self.root = (root or default_state_root()).absolute()
        if any(character in str(self.root) for character in (",", "\n", "\x00")):
            raise SandboxComputerError(
                "unsafe-state-root",
                "State paths cannot contain commas, newlines or NUL bytes.",
                "Choose a private path that is safe for engine argument syntax.",
            )
        if self.root.is_symlink():
            raise SandboxComputerError(
                "unsafe-state-root", "State root is a symlink.", "Use a private, real directory."
            )
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        info = self.root.stat()
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise SandboxComputerError(
                "unsafe-state-root",
                f"State directory {self.root} is not private to this user.",
                "Use an owned directory with mode 0700.",
            )
        for name in ("baselines", "instances", "locks", "staging"):
            directory = self.root / name
            if directory.is_symlink():
                raise SandboxComputerError(
                    "unsafe-state-root", f"{directory} is a symlink.", "Restore a real managed directory."
                )
            directory.mkdir(exist_ok=True, mode=0o700)
        self.db = self.root / "registry.sqlite3"
        if self.db.is_symlink():
            raise SandboxComputerError("unsafe-state-root", "Registry is a symlink.", "Restore a real registry file.")
        if self.db.exists() and not self.db.is_file():
            raise SandboxComputerError(
                "unsafe-state-root",
                "Registry is not a regular file.",
                "Inspect the owned state; directories and special files are not opened as a database.",
            )
        existed = self.db.exists() and self.db.stat().st_size > 0
        with self.connection() as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > REGISTRY_VERSION:
                raise SandboxComputerError(
                    "registry-version-unsupported",
                    "This registry was written by a newer incompatible tool.",
                    "Use the corresponding tool version; this version does not alter that registry.",
                )
            if version < REGISTRY_VERSION and existed:
                self._backup_registry(db, version)
            db.execute(
                "CREATE TABLE IF NOT EXISTS baselines (id TEXT, revision INTEGER, data TEXT NOT NULL, PRIMARY KEY(id,revision))"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS instances (id TEXT PRIMARY KEY, operation_id TEXT UNIQUE NOT NULL, fingerprint TEXT NOT NULL, data TEXT NOT NULL)"
            )
            db.execute(f"PRAGMA user_version={REGISTRY_VERSION}")
        self.db.chmod(0o600)

    def _backup_registry(self, source: sqlite3.Connection, version: int, label: str | None = None) -> None:
        name = checked_id(label) if label else f"registry-v{version}-before-v{REGISTRY_VERSION}"
        target = self.root / (name + ".sqlite3")
        if target.exists() or target.is_symlink() or target.with_suffix(".partial").exists():
            target = self.root / f"{name}-{uuid.uuid4().hex}.sqlite3"
        temporary = target.with_suffix(".partial")
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            os.close(fd)
            deadline = time.monotonic() + 10

            def progress(status: int, remaining: int, total: int) -> None:
                if time.monotonic() > deadline:
                    raise TimeoutError("Registry backup deadline exceeded")

            backup = sqlite3.connect(temporary)
            try:
                source.backup(backup, pages=128, progress=progress, sleep=0.01)
            finally:
                backup.close()
            with temporary.open("rb") as file:
                os.fsync(file.fileno())
            temporary.replace(target)
        except (OSError, sqlite3.Error) as error:
            raise SandboxComputerError(
                "registry-upgrade-recovery-required",
                "A private registry backup could not be completed.",
                "Inspect retained state and capacity before retrying; the registry was not upgraded.",
            ) from error

    @contextmanager
    def connection(self) -> Generator[sqlite3.Connection]:
        try:
            db = sqlite3.connect(self.db, timeout=5)
        except sqlite3.Error as error:
            raise SandboxComputerError(
                "registry-unavailable",
                "The private registry could not be opened.",
                "Inspect its retained files or restore a verified backup; do not recreate guest effects from missing records.",
            ) from error
        try:
            with db:
                yield db
        except sqlite3.Error as error:
            raise SandboxComputerError(
                "registry-unavailable",
                "The private registry could not complete a reliable transaction.",
                "Retain the registry and backups for recovery; no engine effect should be replayed from this failure.",
            ) from error
        finally:
            db.close()

    @contextmanager
    def lock(self, identity: str) -> Generator[None]:
        path = self.root / "locks" / (checked_id(identity) + ".lock")
        if fcntl is None:
            raise SandboxComputerError(
                "unsupported-host",
                "POSIX mutation locks are unavailable.",
                "Use a supported Linux or macOS engine host.",
            )
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise SandboxComputerError(
                    "operation-busy",
                    f"Another operation owns {identity}.",
                    "Inspect the existing operation and retry after it finishes.",
                ) from error
            yield
        finally:
            os.close(fd)

    def baseline(self, identity: str, revision: int | None = None) -> ManagedBaseline:
        checked_id(identity)
        with self.connection() as db:
            row = db.execute(
                "SELECT data FROM baselines WHERE id=? AND (? IS NULL OR revision=?) ORDER BY revision DESC LIMIT 1",
                (identity, revision, revision),
            ).fetchone()
        if row is None:
            raise SandboxComputerError(
                "baseline-not-found",
                f"No baseline {identity} revision {revision}.",
                "Import or capture that baseline before acquiring an instance.",
            )
        return ManagedBaseline.model_validate_json(row[0])

    def baselines(self) -> list[ManagedBaseline]:
        with self.connection() as db:
            return [
                ManagedBaseline.model_validate_json(row[0])
                for row in db.execute("SELECT data FROM baselines ORDER BY id,revision")
            ]

    def save_baseline(self, value: ManagedBaseline) -> None:
        with self.connection() as db:
            db.execute(
                "INSERT INTO baselines VALUES (?,?,?)", (value.id, value.revision, value.model_dump_json(by_alias=True))
            )

    def instance(self, identity: str) -> ManagedInstance:
        checked_id(identity)
        with self.connection() as db:
            row = db.execute("SELECT data FROM instances WHERE id=?", (identity,)).fetchone()
        if row is None:
            raise SandboxComputerError(
                "instance-not-found",
                f"No managed instance {identity}.",
                "List this registry's instances; unmanaged resources are never adopted implicitly.",
            )
        return ManagedInstance.model_validate_json(row[0])

    def instances(self) -> list[ManagedInstance]:
        with self.connection() as db:
            return [
                ManagedInstance.model_validate_json(row[0])
                for row in db.execute("SELECT data FROM instances ORDER BY id")
            ]

    def operation(self, operation_id: str, fingerprint: str) -> ManagedInstance | None:
        with self.connection() as db:
            row = db.execute("SELECT fingerprint,data FROM instances WHERE operation_id=?", (operation_id,)).fetchone()
        if row is None:
            return None
        if row[0] != fingerprint:
            raise SandboxComputerError(
                "operation-conflict",
                "Operation identity was reused with different inputs.",
                "Resume the original operation or supply a new operation identity.",
            )
        return ManagedInstance.model_validate_json(row[1])

    def save_instance(self, value: ManagedInstance, fingerprint: str | None = None) -> None:
        with self.connection() as db:
            if fingerprint is not None:
                db.execute(
                    "INSERT INTO instances VALUES (?,?,?,?)",
                    (value.id, value.operation_id, fingerprint, value.model_dump_json(by_alias=True)),
                )
            else:
                db.execute("UPDATE instances SET data=? WHERE id=?", (value.model_dump_json(by_alias=True), value.id))

    def directory(self, identity: str, verify: bool = True) -> Path:
        path = self.root / "instances" / checked_id(identity)
        if path.is_symlink():
            raise SandboxComputerError(
                "ownership-mismatch",
                "Instance directory is a symlink.",
                "Inspect ownership before recovering; nothing was removed.",
            )
        if verify:
            marker = path / "ownership.json"
            try:
                if marker.is_symlink() or json.loads(marker.read_text()) != {
                    "instance_id": identity,
                    "registry": str(self.root),
                }:
                    raise ValueError("ownership marker mismatch")
            except (OSError, ValueError) as error:
                # Deletion can lose its final rmdir acknowledgement after removing
                # the marker. Only the recorded, private, now-empty directory is
                # recoverable this way; remaining or replaced storage stays fenced.
                if path.is_dir() and not any(path.iterdir()):
                    value = self.instance(identity)
                    info = path.stat()
                    if (
                        value.pending_action == "destroy"
                        and value.pending_context.get("storage_device") == str(info.st_dev)
                        and value.pending_context.get("storage_inode") == str(info.st_ino)
                        and info.st_uid == os.getuid()
                        and not stat.S_IMODE(info.st_mode) & 0o077
                    ):
                        return path
                raise SandboxComputerError(
                    "ownership-mismatch",
                    f"Ownership of {identity} cannot be established.",
                    "Reconcile the retained directory manually; nothing was removed.",
                ) from error
        return path

    def create_directory(self, identity: str) -> Path:
        path = self.directory(identity, verify=False)
        path.mkdir(mode=0o700)
        (path / "ownership.json").write_text(json.dumps({"instance_id": identity, "registry": str(self.root)}))
        return path


def identity_for(operation_id: str) -> str:
    return "sb-" + uuid.uuid5(uuid.NAMESPACE_URL, operation_id).hex[:24]


def digest(path: Path) -> str:
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()
