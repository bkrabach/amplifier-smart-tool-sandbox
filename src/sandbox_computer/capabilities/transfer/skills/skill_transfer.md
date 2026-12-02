# transfer

Transfers one regular file, at most 4 MiB, under /workspace/ in a disclosed Linux QEMU/Python3/QGA runtime. BootSpec must declare guest_python=true or network_proxy=true. Host uploads must be explicitly named. Exports go to a generated private staging path with checksum/provenance; they are never executed or applied to a host workspace. Unsupported Windows or unprepared runtimes fail without a weaker fallback.

## Arguments

- `--instance-id`: Managed instance identity.
- `--direction`: upload or export.
- `--guest-path`: Explicit file below the guest staging root.
- `--owner`: Current work owner.
- `--source`: Authorized regular host input for upload only.
- `--state-root`: Private managed state directory.
- `--generation`: Optional current ownership generation fence.

## Example

```bash
sandbox-computer transfer --instance-id INSTANCE --owner demo --direction upload --guest-path /workspace/input.txt --source ./input.txt
```

## Result and failures

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Unsupported network policy or provider behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.

Version0.7 uses Linux openat2 to resolve beneath held directory descriptors without
symlinks or mount crossings. Upload creates an anonymous guest file and atomically
links it to a NEW name; existing targets are never overwritten. Guest permissions
and filesystem support for anonymous files/linking must be present. A directory
moved after it is opened remains the selected object; its replacement does not
retarget the operation. Guest kernel/root can still forge content/observations.

The4MiB bound keeps nested guest-agent encoding within the control-channel limit;
larger installers can use explicit read-only media. Host file contents are passed
as bounded stdin data, never embedded in shell or process arguments. Lost write
acknowledgement is uncertain; inspect the target before explicitly continuing.
Review exported artifacts before separately authorized host application/execution.
