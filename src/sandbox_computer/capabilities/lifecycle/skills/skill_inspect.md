# inspect

Read-only observation of one managed identity, owner, generation, provider process and persisted lifecycle state. Inspection does not acquire authority or change guest state.

## Arguments

- `--instance-id`: Managed instance identity.
- `--state-root`: Private managed state directory.

## Example

```bash
sandbox-computer inspect --instance-id INSTANCE
```

## Result and failures

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Offline-only policy, unsupported provider behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.
