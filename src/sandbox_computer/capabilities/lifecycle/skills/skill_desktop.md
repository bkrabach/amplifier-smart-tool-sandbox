# desktop

Returns a private VNC Unix socket (QEMU) or loopback URL (Tart). Keep any password private; tunnel through SSH for remote access. readiness=display-channel-only explicitly requires a separate OS readiness check.

## Arguments

- `--instance-id`: Managed instance identity.
- `--state-root`: Private managed state directory.

## Example

```bash
sandbox-computer desktop --instance-id INSTANCE
```

## Result and failures

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Offline-only policy, unsupported provider behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.
