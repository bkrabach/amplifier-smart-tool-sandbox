# prepare-macos

Requires stopped first-boot Apple Silicon macOS with the Apple provisioning API (macOS 27+). Generates guest-only local credentials, enables automatic login and disables remote login. No guest helper or host credential is installed. Verify desktop then shut down and capture a minimally-onboarded revision.

## Arguments

- `--instance-id`: Stopped first-boot Tart instance.
- `--owner`: Current work owner.
- `--state-root`: Private managed state directory.

## Example

```bash
sandbox-computer prepare-macos --instance-id INSTANCE --owner demo
```

## Result and failures

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Unsupported network policy or provider behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.

`--generation`: Explicit current instance generation; required for effects/task creation when a coordination lease is active. Historical reads remain available after expiry.
