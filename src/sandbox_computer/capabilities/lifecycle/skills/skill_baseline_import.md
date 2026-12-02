# baseline-import

BootSpec JSON declares guest_os, architecture, release, fidelity, source_url and provider. QEMU accepts disk/kernel/initrd or cdrom, UEFI code plus firmware_vars, disk_size_gb, disk_bus and optional private software TPM. Instrumentation and preparation must be disclosed. Input images must be standalone regular files.

## Arguments

- `NAME`: New baseline name.
- `--spec`: BootSpec JSON file.
- `--state-root`: Private managed state directory.

## Example

```bash
sandbox-computer baseline-import probe --spec boot.json
```

## Result and failures

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Offline-only policy, unsupported provider behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.
