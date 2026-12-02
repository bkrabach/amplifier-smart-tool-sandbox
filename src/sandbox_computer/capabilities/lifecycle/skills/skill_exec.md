# exec

Executes argv only through the disclosed guest command agent. The model has no host tool. -- separates executable flags from CLI options. Nonzero guest exit returns JSON and CLI exit 1. Timeout does not kill or replay the guest process.

## Arguments

- `--instance-id`: Managed instance identity.
- `--owner`: Current work owner.
- `ARGV`: Guest executable and arguments; use -- before argv.
- `--timeout`: Bounded guest execution timeout in seconds.
- `--generation`: Expected owner generation.
- `--state-root`: Private managed state directory.

## Example

```bash
sandbox-computer exec --instance-id INSTANCE --owner demo -- /bin/sh -c "uname -a"
```

## Result and failures

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Offline-only policy, unsupported provider behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.
