# baseline-import

BootSpec JSON declares guest_os, architecture, release, fidelity, source_url and provider. QEMU accepts disk/kernel/initrd or cdrom, UEFI code plus firmware_vars, disk_size_gb, disk_bus and optional private software TPM. Instrumentation and preparation must be disclosed. Input images must be standalone regular files.

`disk_bus` accepts `virtio`, `sata` or explicit `nvme`. An offline Windows ARM
candidate uses NVMe, firmware framebuffer display, USB read-only optical media
and ARM TPM Physical Presence support. Supply matching UEFI code/VARS and a QEMU
device exposing `ppi` (QEMU 11.1+); absent support fails before helper/VM startup.
No Windows ARM desktop or application qualification follows from import alone.

## Arguments

- `NAME`: New baseline name.
- `--spec`: BootSpec JSON file.
- `--state-root`: Private managed state directory.

## Example

```bash
sandbox-computer baseline-import probe --spec boot.json
```

## Result and failures

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Unsupported network policy or provider behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.

For Tart in 0.5+, explicit `cdrom`/`answer_iso` regular-file inputs are copied and
checksummed in the private baseline, then attached only as read-only virtual
disks. They do not map a host folder. Colons/control characters in the stored
media path, links and special files are rejected. QEMU retains its existing
read-only media behavior. Capture strips source installer/input media.

An optional Linux prepared runtime can declare `guest_agent=true` and
`network_proxy=true` only when Python3 and QGA are deliberately present. This is a
preparation declaration, not runtime attestation or a network allowance. Ordinary
acquisition still defaults to offline. The explicit internet-only policy starts
a disclosed helper over virtio serial; it never installs Python/QGA in a clean
image. Record those deviations. After import, approve intended-use licensing/cost
for the exact revision, then select/launch or acquire it.
