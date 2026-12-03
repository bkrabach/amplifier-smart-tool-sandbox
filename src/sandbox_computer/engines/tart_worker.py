"""Keep an offline Ethernet socket alive while a managed Tart VM runs."""

import select
import socket
import subprocess
import sys


def main() -> int:
    command = sys.argv[1:]
    host, guest = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        child = subprocess.Popen(
            [*command, f"--net-fd={guest.fileno()}"], pass_fds=(guest.fileno(),), stdin=subprocess.DEVNULL
        )
        guest.close()
        while child.poll() is None:
            readable, _, _ = select.select([host], [], [], 0.5)
            if readable:
                # Deliberately discard Ethernet frames. No packet reaches a host or network interface.
                host.recv(65536)
        return child.returncode
    finally:
        host.close()
        guest.close()


if __name__ == "__main__":
    raise SystemExit(main())
