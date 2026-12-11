# Security

This is an experimental personal repository, not a Microsoft-managed product.
It has not received an independent security audit. Use disposable guests and
non-sensitive test data while qualification and hardening continue.

**Do not report vulnerabilities, guest credentials or private test material in
public issues or pull requests.** Use GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/bkrabach/amplifier-smart-tool-sandbox/security/advisories/new).

Only the latest preview revision receives fixes. There is no guaranteed response
or remediation time. The maintainer will triage private reports and coordinate
any disclosure with the reporter. Reports about Microsoft-owned dependencies
belong with [Microsoft Security Response Center](https://aka.ms/SECURITY.md).

The supported boundary, current restrictions and unverified areas are in
[the isolation contract](docs/contracts/isolation.md) and
[dated evidence index](docs/verification/README.md). A guest may be hostile.
Exported files are untrusted data; never automatically run or apply them on a host.

Explicit prepared Linux Python3/QGA staging uses held descriptors, openat2 scope
and atomic no-overwrite upload, with a 4 MiB bound. Concurrent path-mutation,
link/FIFO/mount and lost-acknowledgement cases were checked. These checks trust the
guest kernel/root and are not hostile-kernel or hypervisor attestation. Unsupported
guests fail; exported data remains untrusted. See [staging scope](docs/staging.md).

Offline is the default. The optional prepared Linux web proxy has narrow public
IPv4 web-port evidence and denies host/LAN/metadata destinations. That path adds
no virtual NIC, host mount or forwarded credential. Native Windows Sandbox has a
separate [ordinary networking choice](docs/windows-sandbox.md#choose-networking-for-one-desktop)
that can reach the host and LAN; it does not provide `internet-only` restrictions.
Other engines remain offline.
The stronger hostile-guest profile remains unavailable. Captured images may retain
private accounts, identifiers and secrets; unique-OS/secret-free guarantees fail
explicitly. See [profiles](docs/profiles.md), [network policy](docs/network.md) and
[baseline identity](docs/baselines.md).

The native Windows installer adapter has an explicit, separate I/O exception:
tool-owned read-only copies of named inputs and optionally one fresh empty writable
results directory. File permissions do not enable networking. Arbitrary host
folders, credentials and clipboard
remain unavailable. Result export waits for verified guest disposal and treats
selected bounded regular files as untrusted data. This is not a hostile-guest
containment claim; see [the contract](docs/contracts/isolation.md#explicit-native-installer-files).

Owner labels and leases coordinate trusted callers with access to a private local
registry. They are not multiuser authentication. Expiry fences new library effects
but does not stop guests or revoke previously shared desktop/control access.
Cancellation does not roll back admitted guest effects. Retain uncertain state,
inspect it independently and use explicit recovery before continuing.
