# macos-create

Restores signed Apple media into a private Tart source image on Apple Silicon. Uses separately installed Tart under its own license. Requires substantial free disk space; restoration alone does not establish a usable desktop.

## Arguments

- `NAME`: Owned source image name.
- `--ipsw`: Explicit Apple restore URL/path or latest compatible.
- `--state-root`: Private managed state directory.

## Example

```bash
sandbox-computer macos-create macos-source --ipsw /absolute/path/Restore.ipsw
```

## Result and failures

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Offline-only policy, unsupported provider behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.
