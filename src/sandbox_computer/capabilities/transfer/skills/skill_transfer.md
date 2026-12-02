# transfer

Transfers one regular file, at most 16 MiB, under /workspace/ in an instrumented Linux guest. Host uploads must be explicitly named. Exports go to a generated private staging path with checksum/provenance; they are never executed or applied to a host workspace. Unsupported Windows no-follow semantics fail explicitly.

## Arguments

- `--instance-id`: Managed instance identity.
- `--direction`: upload or export.
- `--guest-path`: Explicit file below the guest staging root.
- `--owner`: Current work owner.
- `--source`: Authorized regular host input for upload only.
- `--state-root`: Private managed state directory.

## Example

```bash
sandbox-computer transfer --instance-id INSTANCE --owner demo --direction upload --guest-path /workspace/input.txt --source ./input.txt
```

## Result and failures

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Offline-only policy, unsupported provider behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.
