# claim

Transfer named work ownership with the current generation. Old owner and stale generations lose mutation authority. Local OS user access to state remains the trust boundary; owner strings are coordination identities.

## Arguments

- `--instance-id`: Managed instance identity.
- `--owner`: Current owner accepting the handoff.
- `--new-owner`: Receiving work owner.
- `--generation`: Current generation; stale claims are rejected.
- `--state-root`: Private managed state directory.

## Example

```bash
sandbox-computer claim --instance-id INSTANCE --owner demo --new-owner review --generation 2
```

## Result and failures

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Offline-only policy, unsupported provider behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.
