# adapter-call

Dispatch one closed deterministic library operation. Arguments: `--payload`
(strict JSON file), `--owner`, optional `--state-root`. Library:
`adapter_call(payload, owner, state_root=None)`. No optional SDK or model keys.

```sh
sandbox-computer adapter-call --payload request.json --owner me
```

Example payload: `{"operation":"policy","profile":"automation"}`. The strict
operation union is published in MCP tools/list and the installed
`capabilities/adapter/adapter.py` models. Operations are inventory, policy, select,
launch, inspect, execute, lifecycle and prune. No per-request owner, state root or host
shell/path dispatch. Execute/lifecycle require explicit positive generation.
Inspect refuses other owners. All domain policy, leases and recovery stay in the
ordinary library. Success returns `{"result":...}`; named failures use stderr and
exit1; invocation errors exit2. Lost results do not authorize replay. Read
`serve-mcp --help` for transport setup and its local trusted-process boundary.
