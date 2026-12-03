# Provider guide

Provider binaries and guest media are separately obtained dependencies. The tool
never installs them, accepts their license for you or enables a system feature
implicitly. Observe host licensing and capacity requirements before use.

## QEMU on Linux or macOS

Install QEMU system binaries and qemu-img using your OS package manager. Native
Linux execution needs read/write access to /dev/kvm. The adapter accepts explicit
KVM, HVF or TCG choices; emulation is never a fallback. Linux KVM is exercised;
Cross-architecture Linux TCG boot, disk, process/RAM continuity and cleanup are
now checked; HVF remains unqualified. See [the platform assessment](platform-assessment.md).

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

### Offline Windows ARM candidate

Windows ARM uses a separate device configuration: explicit `disk_bus="nvme"`,
the firmware framebuffer (`ramfb`), USB read-only installation/input media and
an ARM TIS TPM with Physical Presence Interface support. Supply matching UEFI
code and a writable per-instance VARS template. Windows-compatible ARM TPM
support requires QEMU 11.1 or later; the adapter checks the actual device's `ppi`
capability before starting a helper or VM, rather than trusting a version label.
See [QEMU's TPM documentation](https://www.qemu.org/docs/master/specs/tpm.html).

This path is offline. It adds no host mounts, network adapter, guest agent or
credential forwarding. Additional read-only input media can carry an explicitly
declared offline application fixture. ARM boot, Windows setup, a signed-in
desktop and application behavior require their own live observations; source
and argument tests alone do not qualify them. The current qualification is
tracked in [the platform assessment](platform-assessment.md).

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

This is a separate opportunistic Windows-host option under development. It can
avoid a separate Windows VM installation for a quick disposable desktop. Its
feature setup, host-edition constraints and ephemeral lifecycle differ from the
managed QEMU/Tart paths. See [the researched provider notes](windows-sandbox.md).

## Limits

Offline is the default. Linux QEMU can use an explicitly prepared Python3/QGA
proxy runtime for restricted public IPv4 web access; no virtual NIC is added.
Other guests/hosts remain offline. See [network setup and limits](network.md).
Saved sessions depend on compatible provider versions, hardware and configuration;
never relabel stop as suspend. Imported preparation labels are declarations until
verified. The [preview record](verification/preview.json) describes actual coverage.

## Explicit read-only installer inputs

In 0.5, Tart accepts explicit `cdrom`/`answer_iso` files as additional read-only
virtual disks. Baseline import copies and hashes those regular files into the
private immutable store. Changed stored media fails before a clone starts;
linked files, devices and option-delimiter paths are rejected. No host directory
is shared. Capturing a stopped instance strips installer/input media for both
providers; preparation inside the resulting disk must still be disclosed.
This path requires 0.5; older Tart adapters did not attach these optional inputs.
