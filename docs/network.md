# Restricted web access

Offline is the default. Version 0.6 adds an explicit `internet-only` option for
prepared Linux QEMU guests on a Linux host. Applications use a SOCKS5 proxy for
public IPv4 TCP ports 80 and 443. This supports ordinary web requests and downloads;
it does not provide transparent networking, UDP, arbitrary ports or IPv6.

The guest still has no virtual network adapter, host folder or forwarded host
credentials. The host gateway independently checks destinations. QEMU retains its
process protections. This is experimental coverage, not an independent hostile-
guest security audit. See [the connection contract](contracts/network.md) and
[dated verification](verification/network.json).

## Prepare explicitly

Use a Linux host with QEMU/KVM, `ip` from iproute2, and kernel/libc pidfd support.
The tool uses Python's pidfd bindings when available and named libc interfaces
otherwise; it does not fall back to killing an unverified numeric PID.

The baseline must deliberately contain QGA and `/usr/bin/python3` (Python 3.10+),
a working loopback interface and virtio serial support. Set these BootSpec fields
when importing it, along with its normal disk/boot identity:

```json
{
  "fidelity": "prepared",
  "guest_agent": true,
  "network_proxy": true,
  "deviations": ["Disclosed QGA and Python3 runtime for the scoped guest web proxy"]
}
```

This fragment is not a complete BootSpec. Read `baseline-import --help` and name
your authorized images and compatible boot configuration. Import does not install
these programs or attest their identity. Ordinary acquisition from this same
baseline remains offline until a caller explicitly requests the Internet policy.
A clean baseline without these declared dependencies is ineligible.

After checking intended-use licensing and cost, approve that exact revision with
`baseline-approve`. See `baseline-approve --help`; an approval is the operator's
declaration, not a grant of media rights. Then use `launch` with a request carrying
`network="internet-only"`, or:

```sh
sandbox-computer acquire --baseline PREPARED_BASELINE --operation-id web-test-001 --owner me --network internet-only
```

The result identifies the owned instance and its guest connection:
`socks5h://127.0.0.1:1080`. Inside that guest, for example:

```sh
curl --proxy socks5h://127.0.0.1:1080 https://example.com/
```

Use proxy-side DNS (`socks5h`). Keep TLS certificate checks enabled and maintain a
correct guest clock and CA trust store. The tool does not silently adjust guest
clock or trust settings. `NO_PROXY`, direct sockets or another proxy cannot add a
route that the guest does not have. Tart, native Windows and unprepared guests do
not inherit this option.

## Restrictions and lifetime

The packaged standard-library helper runs only in the explicitly prepared guest.
It accepts guest-loopback connections and carries bounded streams through a named
virtio serial channel. A private host Unix-socket gateway checks SOCKS5 CONNECT
requests, refuses other commands and permits only public IPv4 web destinations.
No host TCP listener or guest-selected host command is exposed.

Every DNS answer must be eligible. Private/reserved, host-interface, link-local,
carrier-grade, multicast, loopback, known metadata/service and mapped IPv6
addresses are refused. Connections pin numeric checked addresses rather than
resolving again while connecting. Host interface inspection failing denies the
connection. A public remote service can forward traffic elsewhere; this boundary
controls the destination reached by this host, not arbitrary remote services.

There are at most 16 active streams per transport, 32 KiB data frames, parser and
relay timeouts, a 1 GiB per-tunnel byte bound and a five-minute tunnel lifetime.
Malformed/oversized framing closes the transport. These bounds do not establish
host denial-of-service resistance. Guest/host helpers carry no model or host
credentials; any future credential exception needs a separate scoped design.

Stop, suspend and destroy release the owned host gateway. Suspend preserves guest
process state; existing external TCP sessions are lost. Before suspension the tool verifies and quiesces only its own guest helper using
guest pidfds. Resume starts a fresh helper/transport without replaying requests. Applications may independently retry their own work. A helper failure leaves no
direct route. Inspect retained state and use explicit lifecycle/recovery operations;
starting a replacement guest is never automatic. An interrupted bootstrap whose
guest helper never started may require explicit discard and a fresh operation.

Version 0.6 upgrades the private registry to format 4 after consistent backup.
Do not open upgraded state with 0.5 or earlier. Metadata backup does not restore
guest disks. Existing offline saved-state signatures remain compatible. Network
saved-state receipts additionally pin the helper implementation; incompatibility
retains the save and fails before starting another provider.

## Reproduce the narrow qualification

`scripts/build-linux-probe.py --network-probe` can build a deliberately instrumented
Linux qualification appliance from trusted local QGA, BusyBox, Python3, curl, CA
roots and matching kernel/modules. Generated images and binaries are private test
inputs, not part of this repository. This is not an untouched distribution image.
The qualification clock needed guest-only correction; certificate checking stayed on.

Independently check a known HTTPS response and concurrent requests, then denied
proxy requests for host/LAN/metadata/IPv6/alternate numeric addresses and direct
requests with proxy settings bypassed. Self-test a host canary before checking
that no guest connection reached it. Check missing host credentials/mounts and
absence of a NIC. Test suspend/resume boot identity, public HTTPS after resume,
helper-loss denial, cold boot identity/disk persistence and explicit cleanup.
Verify the protected baseline hashes and release all test resources.

The current model-backed `agent` capability remains offline-only and rejects an
Internet-enabled instance before model setup. Web access does not grant a broader
autonomous-execution profile.
