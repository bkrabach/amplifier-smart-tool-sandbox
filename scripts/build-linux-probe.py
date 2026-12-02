"""Build an instrumented Linux qualification initramfs from trusted local binaries.

This is a test appliance, not an untouched distribution or installer baseline.
The generated kernel/image and third-party binaries must not be published here.
"""

import argparse
from pathlib import Path
import re
import shutil
import subprocess


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guest-agent", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--busybox", type=Path)
    parser.add_argument(
        "--network-probe", action="store_true", help="Explicitly add curl, CA roots and a virtual NIC setup"
    )
    args = parser.parse_args()
    root = args.output / "root"
    root.mkdir(parents=True, exist_ok=False)
    for name in [
        "bin",
        "sbin",
        "usr/sbin",
        "usr/bin",
        "proc",
        "sys",
        "dev",
        "tmp",
        "run",
        "etc",
        "workspace",
        "modules",
    ]:
        (root / name).mkdir(parents=True, exist_ok=True)
    busybox = args.busybox or Path(shutil.which("busybox") or "/usr/bin/busybox")
    shutil.copyfile(busybox, root / "bin/busybox")
    (root / "bin/busybox").chmod(0o755)
    for name in [
        "sh",
        "mount",
        "umount",
        "mkdir",
        "cat",
        "ls",
        "sleep",
        "echo",
        "sync",
        "env",
        "dd",
        "ip",
        "wget",
        "poweroff",
        "insmod",
        "mdev",
        "setsid",
        "cttyhack",
        "base64",
        "stat",
        "realpath",
        "test",
        "head",
        "chmod",
        "date",
        "grep",
        "kill",
        "nohup",
    ]:
        (root / "bin" / name).symlink_to("busybox")
    shutil.copyfile(args.guest_agent, root / "usr/sbin/qemu-ga")
    (root / "usr/sbin/qemu-ga").chmod(0o755)
    binaries = [args.guest_agent]
    if args.network_probe:
        curl = Path(shutil.which("curl") or "/usr/bin/curl")
        shutil.copyfile(curl, root / "bin/curl")
        (root / "bin/curl").chmod(0o755)
        binaries.append(curl)
        python = Path("/usr/bin/python3")
        shutil.copyfile(python, root / "usr/bin/python3")
        (root / "usr/bin/python3").chmod(0o755)
        binaries.append(python)
        stdlib = Path(
            subprocess.check_output(
                [str(python), "-c", "import sysconfig;print(sysconfig.get_path('stdlib'))"], text=True
            ).strip()
        )
        shutil.copytree(
            stdlib,
            root / stdlib.relative_to("/"),
            ignore=shutil.ignore_patterns("__pycache__", "test", "tests", "ensurepip", "site-packages"),
        )
        extensions = subprocess.check_output(
            [
                str(python),
                "-c",
                "import _socket,select,_struct,math,array;print(*[m.__file__ for m in [_socket,select,_struct,math,array] if hasattr(m,'__file__')],sep=chr(10))",
            ],
            text=True,
        ).splitlines()
        binaries.extend(Path(file) for file in extensions if file)
        certificates = root / "etc/ssl/certs"
        certificates.mkdir(parents=True)
        shutil.copyfile("/etc/ssl/certs/ca-certificates.crt", certificates / "ca-certificates.crt")
    dependencies = "\n".join(subprocess.check_output(["ldd", str(binary)], text=True) for binary in binaries)
    for path in set(re.findall(r"(/[^\s()]+)", dependencies)):
        source = Path(path)
        if source.is_file():
            dest = root / source.relative_to("/")
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, dest)
            dest.chmod(source.stat().st_mode & 0o777)
    modules = []
    for name in ["virtio_pci", "virtio_console", "virtio_blk", "ext4"]:
        lines = subprocess.check_output(["modprobe", "--show-depends", name], text=True).splitlines()
        for line in lines:
            if not line.startswith("insmod "):
                continue
            source = Path(line.split()[1])
            filename = source.name.removesuffix(".zst").removesuffix(".xz")
            destination = root / "modules" / filename
            if destination.exists():
                continue
            if source.suffix == ".zst":
                with destination.open("wb") as stream:
                    subprocess.run(["zstd", "-dc", str(source)], stdout=stream, check=True)
            elif source.suffix == ".xz":
                with destination.open("wb") as stream:
                    subprocess.run(["xz", "-dc", str(source)], stdout=stream, check=True)
            else:
                shutil.copyfile(source, destination)
            modules.append("/modules/" + filename)
    init = """#!/bin/sh
export PATH=/bin:/sbin:/usr/sbin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t tmpfs tmp /tmp
mount -t tmpfs run /run
mkdir -p /dev/pts
mount -t devpts pts /dev/pts
"""
    init += "\n".join("insmod " + path for path in modules)
    if args.network_probe:
        init += """
ip link set lo up
echo nameserver 127.0.0.1 >/etc/resolv.conf
"""
    init += """
mdev -s
mount -t ext4 /dev/vda /workspace
/usr/sbin/qemu-ga -p /dev/vport0p1 -d -t /run -f /run/qemu-ga.pid -l /run/qemu-ga.log
printf 'SANDBOX_READY\\n' >/dev/console
while true; do sleep 3600; done
"""
    (root / "init").write_text(init)
    (root / "init").chmod(0o755)
    (root / "sbin/shutdown").write_text("#!/bin/sh\nsync\numount /workspace\n/bin/poweroff -f\n")
    (root / "sbin/shutdown").chmod(0o755)
    disk = args.output / "disk.raw"
    with disk.open("wb") as stream:
        stream.truncate(64 * 1024 * 1024)
    subprocess.run(["mkfs.ext4", "-q", "-F", str(disk)], check=True)
    listing = b"\0".join(str(path.relative_to(root)).encode() for path in sorted(root.rglob("*"))) + b"\0"
    with (args.output / "initrd.cpio").open("wb") as stream:
        subprocess.run(
            ["cpio", "--null", "-o", "--format=newc", "--quiet"], cwd=root, input=listing, stdout=stream, check=True
        )
    print(args.output / "initrd.cpio")


if __name__ == "__main__":
    main()
