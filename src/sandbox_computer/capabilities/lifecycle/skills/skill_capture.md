# capture

Requires a stopped guest and creates a new baseline revision. Fidelity defaults to prepared; declare minimally-onboarded only after verifying actual setup. An instance never inherits a pristine label automatically.

## Arguments

- `--instance-id`: Stopped managed instance.
- `--name`: New baseline name.
- `--owner`: Current work owner.
- `--fidelity`: Actual preparation level; defaults to prepared.
- `--state-root`: Private managed state directory.

## Example

```bash
sandbox-computer capture --instance-id INSTANCE --name prepared-probe --owner demo
```

## Result and failures

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Offline-only policy, unsupported provider behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.
