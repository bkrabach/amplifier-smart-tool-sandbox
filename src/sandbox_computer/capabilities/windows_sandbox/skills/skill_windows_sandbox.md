# Built-in Windows Sandbox

Use an already installed modern Windows Sandbox client for a disposable desktop,
without a separate Windows guest installation. Eligible Windows editions and an
enabled feature are required. No command enables the feature, installs a client,
elevates privileges or restarts the host. Setup and any restart remain explicit.

## Arguments

- `--action`: config (default), discover, start, inspect, connect or destroy.
- `--owner`: Required work owner for native session operations.
- `--operation-id`: Required caller-persisted identity for start; retries never replay start.
- `--session-id`: Owned native UUID for inspect/connect/destroy.
- `--memory-mb`: 2048-65536 MiB; default 4096.
- `--state-root`: Optional private native-session registry, otherwise the user's LocalAppData.

```bash
sandbox-computer windows-sandbox --action config
sandbox-computer windows-sandbox --action discover
sandbox-computer windows-sandbox --action start --owner demo --operation-id clean-check-001
sandbox-computer windows-sandbox --action connect --owner demo --session-id UUID
sandbox-computer windows-sandbox --action destroy --owner demo --session-id UUID
```

Config generation is deterministic on every platform and returns an XML string
as JSON.configuration. It explicitly disables networking, vGPU, clipboard,
audio/video input and printer redirection, requests Protected Client, maps no
folders and installs no logon helper. This is requested configuration, not live
attestation. Inspect and start distinguish client-session presence from actual
OS desktop readiness. Existing unrelated sessions cause provider-busy and remain
untouched. Unknown client response formats fail without adopting a session.

Closing this provider discards its contents. It cannot capture a baseline,
select an arbitrary guest release or satisfy durable suspend/resume requirements.
Documented native exec lacks stdout; the bounded model agent is not offered for
this provider. Use another provider for those requirements. File sharing is not
enabled to work around missing I/O. See repository docs/windows-sandbox.md.

Results use JSON on stdout. Named errors with code/message/remedy/details use
stderr and exit 1; invalid invocation exits 2. An interrupted operation retains
its identity and may retain a mutation lock for explicit inspection. Never
remove a lock and replay an uncertain native start blindly.

Native registry access checks load the security module belonging to Windows
PowerShell explicitly, so inherited PowerShell 7 module paths cannot select a
different module. Owner and access checks still fail closed before session work.
