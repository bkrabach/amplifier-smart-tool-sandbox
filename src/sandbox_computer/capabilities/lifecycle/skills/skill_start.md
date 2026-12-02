# start

Cold boot from the current instance disk; volatile process memory is absent. Observe guest-agent readiness when disclosed, or display-channel readiness for graphical baselines. Use resume for saved sessions.

## Arguments

- `--instance-id`: Managed instance identity.
- `--owner`: Current work owner.
- `--generation`: Expected generation for fencing stale callers.
- `--force`, `--no-force`: Explicit force stop; no implicit graceful-to-force fallback.
- `--failed`, `--no-failed`: Retain a failed test when release policy requests it.
- `--state-root`: Private managed state directory.

## Example

```bash
sandbox-computer start --instance-id INSTANCE --owner demo
```

## Result and failures

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Offline-only policy, unsupported provider behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.
