# Built-in Windows Sandbox

Use an already installed modern Windows Sandbox client for a disposable desktop,
without a separate Windows guest installation. Eligible Windows editions and an
enabled feature are required. No command enables the feature, installs a client,
elevates privileges or restarts the host. Setup and any restart remain explicit.

## Arguments

- `--action`: config (default), discover, start, inspect, connect, destroy or export.
- `--owner`: Required work owner for native session operations.
- `--operation-id`: Required caller-persisted identity for start; retries never replay start. Inspect accepts this identity without a session UUID after a lost start response.
- `--session-id`: Owned native UUID for inspect/connect/destroy.
- `--memory-mb`: 2048-65536 MiB; default 4096.
- `--state-root`: Optional private native-session registry, otherwise the user's LocalAppData.
- `--input-file`: Repeat for explicit prepared regular files copied into this start's private read-only input directory (32 files, 8 GiB total). No original parent folder is shared.
- `--allow-output`: On start only, explicitly create one empty operation-owned writable results directory.
- `--output-name`: One plain result filename for export after verified disposal, at most 4 MiB.

```bash
sandbox-computer windows-sandbox --action config
sandbox-computer windows-sandbox --action discover
sandbox-computer windows-sandbox --action start --owner demo --operation-id clean-check-001
sandbox-computer windows-sandbox --action inspect --owner demo --operation-id clean-check-001
sandbox-computer windows-sandbox --action connect --owner demo --session-id UUID
sandbox-computer windows-sandbox --action destroy --owner demo --session-id UUID
```

Config generation is deterministic on every platform and returns an XML string
as JSON.configuration. It explicitly disables networking, vGPU, clipboard,
audio/video input and printer redirection, requests Protected Client, maps no
folders and installs no logon helper. This is requested configuration, not live
attestation. Inspect and start distinguish client-session presence from actual
OS desktop readiness. Existing unrelated sessions cause engine-busy and remain
untouched. Unknown client response formats fail without adopting a session.
Inspecting an operation reads its existing record and session only; it never
starts or recreates a desktop. If both IDs are given, they must name the same
recorded operation. Connect and destroy still require the returned session UUID.

Closing this engine discards its contents. It cannot capture a baseline,
select an arbitrary guest release or satisfy durable suspend/resume requirements.
Documented native exec lacks stdout; the bounded model agent is not offered for
this engine. Use another engine for those requirements. Arbitrary file sharing is unavailable. Explicit installer inputs are copied and
hashed into `C:\sandbox\input`, mapped read-only; optional empty results map at
`C:\sandbox\output`. No logon command is added. Use the ordinary connected desktop
to launch prepared code inside the guest. The no-network/no-clipboard policy is
unchanged. This is a scoped installer exception, not automation or hostile-guest
protection. See repository docs/windows-sandbox.md.

Destroy the owned guest only after it writes results and desktop observation is
complete, then export selected data with `--action export --owner demo
--session-id UUID --output-name result.json`. Export requires an idle engine and
confirmed own disposal, rejects links/reparse points/hardlinks or replaced output
roots, and uses existing private artifact/hash/provenance staging. Never execute
the exported data automatically. Inputs, outputs and original receipts remain
for explicit owned cleanup. A lost or failed start never recopies/replays work.

Results use JSON on stdout. Named errors with code/message/remedy/details use
stderr and exit 1; invalid invocation exits 2. An interrupted operation retains
its identity and may retain a mutation lock for explicit inspection. Never
remove a lock and replay an uncertain native start blindly.

Native registry access checks load the security module belonging to Windows
PowerShell explicitly, so inherited PowerShell 7 module paths cannot select a
different module. Owner and access checks still fail closed before session work.
