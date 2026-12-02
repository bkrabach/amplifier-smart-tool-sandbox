# baselines

Lists pinned immutable revisions and recorded source hashes. An imported baseline starts unverified; its preparation label is caller-declared.

## Arguments

- `--state-root`: Private managed state directory.

## Example

```bash
sandbox-computer baselines
```

## Result and failures

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Offline-only policy, unsupported provider behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.
