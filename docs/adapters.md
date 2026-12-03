# Optional local MCP integration

Install the matching `sandbox-computer[mcp]` wheel or Git release. The official
[MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk) is optional
at runtime; the reviewed 2.3.0 API is pinned by the lock file. This integrates a
trusted local harness with existing deterministic operations. Existing constrained
model planning/tasks remain separate; no full-host intelligence adapter is used.

Configure your harness to launch `sandbox-computer` with the argument array
`["serve-mcp", "--owner", "me", "--state-root", "/private/tool-state"]`.
The harness owns stdin/stdout and the server process. No HTTP listener, background
service or provider installation is created. Use only trusted local clients.

Tools are `help(capability?)`, `discover()` and `sandbox_call(request)`. Read the
installed help, then inspect tools/list for the closed discriminated request
schema. For example, `{"operation":"policy","profile":"automation"}` is
deterministic. Inventory/select/launch/inspect/execute/lifecycle delegate to
`lib.adapter_call`; requests cannot override the startup owner or state directory.
Execute/lifecycle require an explicit positive current generation. Unknown fields,
operations and unsupported policies fail before dispatch. Launch uses normal
approval, licensing/cost, resource and policy eligibility; it downloads nothing.

An owner label coordinates existing state; the operating-system account's access
authorizes it. This is not authentication between untrusted tenants or protection
against a compromised host harness. Inventory and tool responses may include
private operational information. Do not connect stdio to a public relay or publish
responses without review. No host shell, arbitrary host paths, credential/model
setup, staging or unrestricted Python dispatch is exposed. Guest argv runs only
through the existing guest agent and remains untrusted.

Named domain errors return `isError` plus structured error code/message/remedy/
details. Invalid protocol input fails through the SDK. A cancelled/lost response
can leave effects uncertain: inspect the same identity and recover explicitly,
never automatically repeat commands. Process shutdown does not destroy guests.

The same deterministic boundary is available as `lib.adapter_call(payload, owner,
state_root)` and `adapter-call --payload request.json --owner me`. Direct library
callers do not need MCP. The server entry point is `lib.serve_mcp(owner, state_root)`.
See [live procedures](live-qualification.md) and [adapter evidence](verification/adapters.json).
