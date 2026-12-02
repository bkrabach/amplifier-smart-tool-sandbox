# source-resolve

Reads official Ubuntu SimpleStreams, Apple restore catalogs or Microsoft release information. Retains retrieval time, URL and catalog hash and pins a release/build. A current catalog entry is not hardware support or a redistribution license.

## Arguments

- `--os-name`: ubuntu, macos or windows.
- `--architecture`: arm64 or x86_64.
- `--selector`: latest-stable, latest-lts (Ubuntu), or pinned release.
- `--state-root`: Private managed state directory.

## Example

```bash
sandbox-computer source-resolve --os-name ubuntu --architecture arm64
```

## Result and failures

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Offline-only policy, unsupported provider behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.
