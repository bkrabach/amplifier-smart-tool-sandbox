# acquire

Creates an independent clone and starts it by default. --stopped deliberately skips startup. A ready guest agent or display channel is observed; a display handshake does not prove that the OS has completed boot. Repeating an operation id returns its recorded instance; it never replays guest commands. An interrupted clone remains reserved for inspection.

## Arguments

- `--baseline`: Baseline name.
- `--operation-id`: Caller-persisted idempotent operation identity.
- `--owner`: Explicit work owner.
- `--revision`: Pinned baseline revision; latest recorded when omitted.
- `--retention`: destroy, retain-on-failure, persistent or park.
- `--network`: Required network policy; currently only none is enforceable.
- `--stopped`, `--no-stopped`: Clone without starting, for first-boot onboarding or inspection.
- `--state-root`: Private managed state directory.

## Example

```bash
sandbox-computer acquire --baseline probe --operation-id task-001 --owner demo --retention persistent
```

## Result and failures

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Offline-only policy, unsupported provider behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.
