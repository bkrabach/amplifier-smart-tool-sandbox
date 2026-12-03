"""Guest-only field-scoped identity/program inventory; no host credentials."""

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import stat
import subprocess
import sys


def bounded(path, limit):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                return None
            data = stream.read(limit + 1)
            return data if len(data) <= limit else None
    except OSError:
        return None


def main():
    encoded = sys.stdin.buffer.read(32769)
    if len(encoded) > 32768:
        raise ValueError("Inventory input exceeds bound")
    request = json.loads(encoded)
    if not isinstance(request, dict) or set(request) != {"paths", "packages"}:
        raise ValueError("Invalid inventory input")
    paths = request["paths"]
    packages = request["packages"]
    if not isinstance(paths, list) or len(paths) > 32 or not isinstance(packages, list) or len(packages) > 32:
        raise ValueError("Inventory count exceeds bound")
    release = {}
    data = bounded("/etc/os-release", 32768) or bounded("/usr/lib/os-release", 32768)
    if data:
        for line in data.decode(errors="replace").splitlines():
            key, sep, value = line.partition("=")
            if sep and key in ("ID", "VERSION_ID", "VERSION", "PRETTY_NAME"):
                parsed = shlex.split(value)
                if len(parsed) == 1:
                    release[key] = parsed[0][:1024]
    inventory = []
    for name in paths:
        if (
            not isinstance(name, str)
            or len(name) > 1024
            or "\x00" in name
            or ".." in Path(name).parts
            or not name.startswith(("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/opt/", "/usr/local/"))
        ):
            raise ValueError("Invalid program path")
        try:
            info = os.lstat(name)
            item = {
                "path": name,
                "kind": "link" if stat.S_ISLNK(info.st_mode) else "regular" if stat.S_ISREG(info.st_mode) else "other",
                "bytes": info.st_size,
                "sha256": None,
            }
            content = bounded(name, 4 * 1024 * 1024) if item["kind"] == "regular" else None
            if content is not None:
                item["sha256"] = hashlib.sha256(content).hexdigest()
        except FileNotFoundError:
            item = {"path": name, "kind": "missing", "bytes": 0, "sha256": None}
        inventory.append(item)
    if any(not isinstance(p, str) or not re.fullmatch("[a-z0-9][a-z0-9+.-]{0,79}", p) for p in packages):
        raise ValueError("Invalid package name")
    installed = {}
    package_method = "not-requested"
    if packages and Path("/usr/bin/dpkg-query").is_file():
        result = subprocess.run(
            ["/usr/bin/dpkg-query", "-W", "-f=${binary:Package}\t${Version}\t${db:Status-Abbrev}\n", "--", *packages],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if len(result.stdout) > 32768:
            raise ValueError("Package output exceeds bound")
        for line in result.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) == 3 and parts[2].startswith("ii"):
                name = parts[0].split(":")[0]
                if name in packages:
                    installed[name] = parts[1][:256]
        package_method = "dpkg-query"
    elif packages:
        package_method = "unavailable"

    def identifier(path, pattern):
        value = bounded(path, 256)
        if value is None:
            return None
        value = value.decode(errors="replace").strip().lower()
        return value if re.fullmatch(pattern, value) else None

    print(
        json.dumps(
            {
                "protocol": "sandbox-baseline-observation/v1",
                "kernel_system": platform.system(),
                "architecture": platform.machine(),
                "kernel_release": platform.release(),
                "python_version": platform.python_version(),
                "os_release": release,
                "machine_id": identifier("/etc/machine-id", "[a-f0-9]{32}"),
                "firmware_uuid": identifier("/sys/class/dmi/id/product_uuid", "[a-f0-9-]{36}"),
                "programs": inventory,
                "packages": installed,
                "package_method": package_method,
            }
        )
    )


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as error:
        print(json.dumps({"code": "guest-inventory-failed", "message": str(error)}), file=sys.stderr)
        sys.exit(1)
