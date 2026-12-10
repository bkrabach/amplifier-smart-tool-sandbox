# instances

Read-only observations from this private registry. Unknown or interrupted engine effects are reported rather than adopted or replayed.

Each QEMU guest may expose `connection.engine_prefix`, its retained included
runtime dependency, including stopped/suspended guests. Destroyed guests have no
reference. Missing runtime files do not erase it; unknown receipts refuse the
read. The existing entry may initialize its private registry/socket directories.

## Arguments

- `--state-root`: Private managed state directory.

## Example

```bash
sandbox-computer instances
```

## Result and failures

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Unsupported network policy or engine behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.
