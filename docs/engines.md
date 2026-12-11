# VM engines and setup

A VM engine runs the test computer. QEMU, Tart and built-in Windows Sandbox
are the available engines; your computer and intended operating system determine
which path can work. Start with [the comparison](options.md) and
[first-test guide](getting-started.md). The setup details below are technical.

Engine software and operating-system images have separate delivery and licensing
requirements. The tool never installs an engine, accepts its license for you or
enables a system feature implicitly. A calling application can supply an already
verified included engine as described below.

## QEMU on Linux or macOS

Use compatible installed QEMU system and image programs, or an included set
explicitly supplied by the caller. Native Linux execution needs read/write access
to /dev/kvm. The adapter accepts explicit
KVM, HVF or TCG choices; emulation is never a fallback. Linux KVM is exercised;
Cross-architecture Linux TCG boot, disk, process/RAM continuity and cleanup are
now checked; HVF remains unqualified. See [the platform assessment](platform-assessment.md).

The library prefers a complete installed set for the requested operation, with
matching QEMU system/image versions. Otherwise `SANDBOX_COMPUTER_ENGINE_PREFIX`
may name an absolute verified included directory containing
`bin/qemu-system-aarch64` or `bin/qemu-system-x86_64`, `bin/qemu-img`, and
`share/qemu/`, with its libraries under `lib/` or `lib64/`. The Ubuntu command
preset also needs `bin/xorriso` (1.5.6 or later); generic existing guests do not.
Partial installed and included sets are never combined. Selection does not change
PATH, install software or fetch engine files. Included QEMU receives its own data
directory explicitly. The caller owns package verification and retention.

New starts record the selected executable and included library/data identities
in the existing process receipt. Cold restart, saved-session resume and stopped
capture keep that exact set even if PATH or the caller's prefix changes. Missing
or changed inputs refuse startup/capture; they do not select a replacement or
discard saved memory. Legacy saved-session signatures retain their existing
compatibility checks. See the [library reference](01-library.md#managed-guests)
for the retained prefix projection.

Import a standalone disk and/or explicit boot media with a BootSpec JSON file.
Use `sandbox-computer baseline-import --help` for fields. Protect source disks;
instances use independent copy-on-write overlays. QEMU controls and displays use
private Unix sockets. Guests have no virtual NIC, mounts or forwarded host keys.
Guest execution and staged transfer require an explicitly disclosed QEMU guest
agent. A pristine desktop baseline is not automatically instrumented.

For Windows installation, x86-64 QEMU supports an inbox SATA disk controller,
separate read-only UEFI code and per-instance writable VARS, plus an owned swtpm
software TPM. Supply `firmware`, `firmware_vars`, `disk_bus="sata"`, `tpm=true`,
`disk_size_gb` and official installation media. Optional `answer_iso` inputs are
explicit preparation, never hidden helpers. A stopped capture strips installation
media and copies current VARS/TPM state. A Windows desktop, private TPM,7-Zip installation/repair and prepared clone were
checked; broader recovery, licensing and guest coverage remain separate.

## Tart on Apple Silicon macOS

Install [Tart](https://tart.run/) independently. This project does not redistribute
it. Review its [current license](https://github.com/cirruslabs/tart/blob/main/LICENSE)
for your intended use; the inspected FSL-1.1-ALv2 permits internal use and includes
restrictions for competing commercial use. No universal licensing eligibility is
claimed by this tool.

`SANDBOX_COMPUTER_TART` can name an installed executable. The adapter uses its own
private Tart home. Use Apple-authorized restore media and suitable Apple hardware.
A restore yields a first-boot image. Explicit `prepare-macos` onboarding uses the
macOS 27+ provisioning API to create guest-only local credentials, enable automatic
login and disable SSH. Verify the desktop before minimally-onboarded capture.
No developer tools or command helper are installed automatically.

Tart desktop URLs contain private credentials. Keep them local or tunnel through
SSH. A VNC handshake establishes a display channel, not completed OS boot. Graceful
shutdown must happen inside an uninstrumented guest: native Tart stop can force
termination after a timeout, so the adapter requires an explicit force request.

## Built-in Windows Sandbox

This Windows-host option has a verified desktop lifecycle on one configuration. It can
avoid a separate Windows VM installation for a quick disposable desktop. Its
feature setup, host-edition constraints and ephemeral lifecycle differ from the
managed QEMU/Tart paths. See [setup and limits](windows-sandbox.md).

## Limits

Offline is the default. Linux QEMU can use an explicitly prepared Python3/QGA
proxy runtime for restricted public IPv4 web access; no virtual NIC is added.
Native Windows Sandbox can explicitly enable ordinary networking for one operation;
its virtual adapter and NAT can reach the host and LAN. Other guests/hosts remain
offline. See [Linux network limits](network.md) and
[native Windows networking](windows-sandbox.md#choose-networking-for-one-desktop).
Saved sessions depend on compatible engine versions, hardware and configuration;
never relabel stop as suspend. Imported preparation labels are declarations until
verified. The [preview record](verification/preview.json) describes actual coverage.

## Explicit read-only installer inputs

In 0.5, Tart accepts explicit `cdrom`/`answer_iso` files as additional read-only
virtual disks. Baseline import copies and hashes those regular files into the
private immutable store. Changed stored media fails before a clone starts;
linked files, devices and option-delimiter paths are rejected. No host directory
is shared. Capturing a stopped instance strips installer/input media for both
engines; preparation inside the resulting disk must still be disclosed.
This path requires 0.5; older Tart adapters did not attach these optional inputs.
