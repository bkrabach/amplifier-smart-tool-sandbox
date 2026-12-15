# serve-mcp

Run a local stdio MCP adapter using the optional official MCP Python SDK 2.x.
Install the matching `sandbox-computer[mcp]` release. Arguments: `--owner` and
optional `--state-root`. The caller launches and owns the process; no daemon,
HTTP listener, host shell tool, engine installation or model key is added.

```sh
sandbox-computer serve-mcp --owner me --state-root /private/tool-state
```

Configure that executable and argument array in your harness's stdio MCP settings.
The server offers `help`, `discover` and `sandbox_call`. The latter publishes a
closed discriminated request schema for inventory, policy, select, launch, inspect,
execute, lifecycle and prune. Library entry point: `adapter_call(payload, owner, state_root)`;
`serve_mcp(owner, state_root)` owns protocol startup. Unknown fields/operations fail.
Requests cannot override the startup-bound owner or state directory. Execute and
lifecycle require a current explicit generation; the library enforces leases,
ownership, policy and recovery. Launch requires ordinary eligible approved media.

This is a trusted local process interface, not tenant authentication or containment
of the host harness. It has the invoking account's state access. Guest commands
execute only through the existing guest library. No host paths, transfer, engine
installation, model task or arbitrary Python API dispatch is exposed. Inventory
and responses can contain private operational details: keep the transport private.
Tool errors retain named library errors and set MCP isError. Invalid protocol/schema
input fails without dispatch. A lost/cancelled response can mean uncertain guest
effects; independently inspect and recover, never automatically replay. Stopping
the stdio process does not destroy guests. Credentials are unnecessary for all
exposed deterministic operations; optional existing intelligence stays separate.
