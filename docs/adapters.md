# Optional local MCP integration

Install the matching `sandbox-computer[mcp]` wheel or Git release. The official
[MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk) is optional
at runtime; the reviewed 2.3.0 API is pinned by the lock file. This integrates a
trusted local harness with existing deterministic operations. Existing constrained
model planning/tasks remain separate; no full-host intelligence adapter is used.

Configure your harness to launch `sandbox-computer` with the argument array
`["serve-mcp", "--owner", "me", "--state-root", "/private/tool-state"]`.
The harness owns stdin/stdout and the server process. No HTTP listener, background
service or engine installation is created. Use only trusted local clients.

Tools are `help(capability?)`, `discover()` and `sandbox_call(request)`. Read the
installed help, then inspect tools/list for the closed discriminated request
schema. For example, `{"operation":"policy","profile":"automation"}` is
deterministic. Inventory/select/launch/inspect/execute/lifecycle/prune delegate to
`lib.adapter_call`; requests cannot override the startup owner or state directory.
Execute/lifecycle require an explicit positive current generation. Unknown fields,
operations and unsupported policies fail before dispatch. Launch uses normal
approval, licensing/cost, resource and policy eligibility; it downloads nothing.
`prune` through the adapter is strictly scoped to instances owned by the
startup-bound owner (`dry_run` and `retain_on_failure_ttl` only) and never sweeps
global `TART_HOME/vms/`, scratch media, `staging/` or registry backups.

Lifecycle `launch` (via `acquire`) and `lifecycle` (`release`/`destroy`) trigger
the library's bounded, cooldown-gated `maybe_auto_prune` hook scoped strictly to
the startup-bound owner, cleaning only that owner's unambiguous garbage
instances (`failed-ephemeral`, `incomplete-destroy`, `abandoned-create` >24h).
It never touches other owners' instances and never auto-prunes `staging/`
exports, registry backups, orphaned Tart VMs, scratch media,
`crashed-ephemeral`, `abandoned-ephemeral`, `expired-lease-stopped` or
`retain-on-failure` instances.
Set `SANDBOX_COMPUTER_AUTO_PRUNE=0` in the server environment to disable this
automatic cleanup hook.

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
