# inspect

Read-only observation of one managed identity, owner, generation, engine process and persisted lifecycle state. Inspection does not acquire authority or change guest state.

`connection.engine_prefix` identifies a QEMU guest's recorded included-engine
dependency, also when stopped/suspended or its files are missing. It is absent
for destroyed guests. Unknown/conflicting receipts refuse inspection rather than
authorize runtime cleanup. This existing entry initializes private registry/socket
directories when needed; it is not a filesystem-passive cleanup probe.

## Arguments

- `--instance-id`: Managed instance identity.
- `--state-root`: Private managed state directory.

## Example

```bash
sandbox-computer inspect --instance-id INSTANCE
```

## Result and failures

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Unsupported network policy or engine behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.
