# Synthetic selection example

Every host, provider, release and baseline in `test-inventory.json` is synthetic.
The licensing and restriction flags are test inputs, not observations about real
software. None of these entries can be provisioned.

```bash
uv run sandbox-computer validate --request examples/request.json --inventory examples/test-inventory.json
```

Only `test-linux-minimal` satisfies this request. Other candidates show architecture,
preparation, policy, suspend and prerequisite exclusions. Keep the `kind: test`
label when changing the example.
