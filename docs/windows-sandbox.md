# Built-in Windows Sandbox

**Desktop lifecycle verified on one Windows x64 configuration.** Repeated checks
opened a restricted desktop, connected, visually observed it, ran narrow guest
checks, closed it and opened a fresh one. Broader isolation and recovery checks
remain open. Earlier client failures remain in the [dated results](verification/windows-renewed.json).

This option fits a quick, disposable Windows desktop on an eligible Windows
computer. It is easiest when the optional Windows feature already works. Setup
may require administrator access and a restart. Closing the desktop discards it;
there is no reusable captured image or saved open session.

[Compare the other options](options.md). The technical setup and test details follow.
Microsoft source research below was checked on December 2, 2026.

## Where it fits

Windows Sandbox is a useful opportunistic engine for a quick clean desktop on
an eligible Windows host. It uses Microsoft's hypervisor and host-derived OS
components, avoiding a separately installed Windows guest image. It does not
select an arbitrary Windows release. Microsoft describes quick startup. The successful first launch included a
client update; it is not a repeatable startup benchmark.

The feature supports eligible Pro, Enterprise and Education editions, not Home.
Closing it discards its software, files and state. Guest-initiated restart can
preserve a session on Windows 11 22H2 and later; this is distinct from durable
suspend-to-disk or a reusable captured baseline. Microsoft currently documents
one instance at a time. These limits must exclude it from incompatible requests.

Source: [Microsoft overview and edition requirements](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/).

## Already installed versus setup

Detect the feature and actual client first. Use an already working installation
without enabling features or restarting the host. Otherwise report a setup action:
Windows Optional Features or the administrator-only `Containers-DisposableClientVM`
enablement command. Setup can require a restart. Host firmware virtualization,
at least 4 GB RAM, 1 GB disk and two cores are documented prerequisites. ARM64
support begins with Windows 11 22H2. Nested use requires exposed virtualization.
Microsoft also notes missing inbox Store apps on newer versions; a clean desktop
is not a promise that every familiar application is installed.

Source: [Microsoft installation guide](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-install).

## Explicit policy

The engine generates its own configuration instead of accepting Windows Sandbox
defaults. By default it disables networking, host clipboard, audio/video input,
printers and vGPU, requests Protected Client, and maps no host folders. A configuration
file records requested policy, not independent runtime attestation. Arbitrary
folder sharing is unavailable. The explicit installer exception below maps only
tool-owned copied inputs and an optionally created empty result directory; it
does not claim an isolated transport or hostile-guest protection.

Source: [Microsoft configuration options](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file).

## Choose networking for one desktop

`--networking disable` is the default; omission or explicit disable preserves
existing XML and operation fingerprints. `enable` is accepted only for `config`
and `start`:

```powershell
sandbox-computer windows-sandbox --action config --networking enable
sandbox-computer windows-sandbox --action start --owner me --operation-id connected-check-001 --networking enable
```

Enabled networking uses Windows Sandbox's virtual adapter and NAT and can reach
the host and LAN as well as the Internet. It is not the Linux `internet-only`
policy. Other integration restrictions and the separate file permissions remain.

Start persists the choice before launching. A retry with a different choice
conflicts, including after a lost response; no start is automatically replayed.
Inspect/connect/destroy/export read the original choice without toggling it.
Changing it requires disposal of the owned guest and a new operation ID.

Source support is implemented; live enabled-network qualification remains pending.
Configuration generation or session presence does not establish connectivity.

## Automation and version discovery

Microsoft documents a newer `wsb` CLI beginning with Windows 11 24H2, with JSON
output, session start/list/connect/stop and guest exec. Its documented exec path
returns an exit code without process I/O; user-context execution needs an active
connected session. Detect the installed command and supported options rather than
assuming a host build supplies all capabilities. Store-delivered client updates
also affect behavior. Do not claim a model can read guest stdout through an API
that does not return it.

Sources: [Microsoft CLI](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-cli)
and [client versions](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-versions).

## Remaining qualification

Configuration generation, edition checks and modern-client discovery are
implemented. Actual optional-feature readiness is not established by executable
presence. The current checked configuration has managed lifecycle and narrow
offline evidence; enabled networking, other client/host versions, full
runtime-policy attestation and interruption recovery still need qualification. Feature enablement and host
reboot remain explicit setup actions, separate from ordinary session creation.

## Preview API

`windows-sandbox --action config` generates restricted XML on any host. On Windows,
`discover` checks the modern client, and `start`, `inspect`, `connect` and `destroy`
coordinate an explicitly owned disposable session. A stable operation identity
prevents automatic replay after an uncertain result. Existing unrelated sessions
block start. The native registry checks its Windows ACL before mutation.

Published-wheel discovery, configuration and packaged help have been exercised
with Windows Python 3.13. Earlier native observations from the bounded retry:

- One host failed initialization and its owned processes were closed.
- A second host's file-based restricted configuration reached a real Windows 11
  Enterprise x64 desktop, guest build 26100, Store client 0.8.114.0. The host build
  was 26300; do not assume the guest's exact build equals the host's.
- Existing-login guest commands worked. Four hidden pseudo adapters were marked
  Not Present; there were no present adapters. Checks for host profiles and SMB
  mappings found none. Bounded TCP attempts to a working host listener, metadata
  and public IPv4/IPv6 destinations were denied; the listener received no guest
  connection. This does not independently attest every requested restriction.
- The installed library rejected a new launch while the manually opened session
  existed. Closing the session succeeded but returned an empty acknowledgement,
  now accepted for effect commands; session lists still require valid JSON.
- After close, the modern client returned cancelled gRPC errors even after one
  bounded cleanup of an owned helper. No further host repair or reboot was
  attempted in that earlier pass.

## Renewed managed lifecycle in 0.19

An installed public-source wheel on Windows x64, Python 3.13.12 and Store client
0.8.114.0 passed two consecutive managed restricted desktop cycles. The observed
guest build was 26100 on a host build 26300. Each desktop was independently
captured and visually checked. Guest checks found no present network adapters,
SMB mappings or host user profile; a bounded public TCP attempt was denied in
one cycle. These checks do not attest every requested integration restriction.

The repeated start with the same operation returned the same live session
without replay; another owner's destroy was refused. Managed destroy verified
absence before a new operation reopened a fresh desktop. Closing and retrying a
completed operation did not launch another session. See the dated evidence for
the exact checks and remaining limits; start acknowledgement times are not
rendered-desktop startup benchmarks.

Two tool defects found during this pass were corrected. The native folder ACL
query now explicitly loads Windows PowerShell's own security module, avoiding
incompatible ambient module selection while preserving the same owner/access
rules. Native client output uses temporary files rather than pipes, so a desktop
inheriting output handles cannot keep command completion or timeout handling
waiting for EOF. Returned streams are limited to 1 MiB each. The earlier failed
permission check and delayed connection result remain retained.

The requested graceful host restart did not complete: Windows recorded a failed
restart and retained the same boot identity. The successful cycles therefore do
not establish reboot recovery. No security restriction was relaxed to get a pass.

## Open and close a managed test desktop

On an eligible Windows computer with the feature already working:

```powershell
sandbox-computer windows-sandbox --action discover
sandbox-computer windows-sandbox --action start --owner me --operation-id desktop-check-001
```

Keep the returned `session_id`. Use it in place of `YOUR_SESSION_ID` below:

```powershell
sandbox-computer windows-sandbox --action connect --owner me --session-id YOUR_SESSION_ID
sandbox-computer windows-sandbox --action inspect --owner me --session-id YOUR_SESSION_ID
sandbox-computer windows-sandbox --action destroy --owner me --session-id YOUR_SESSION_ID
```

Check that the desktop is usable after connecting. `destroy` discards its files
and changes. A new test needs a new operation ID. If a command times out, inspect
the existing session before doing anything else; do not create a replacement to
hide an uncertain result. The tool refuses to take over an unrelated session.
If the start response was lost before you received the session UUID, inspect the
original operation directly:

```powershell
sandbox-computer windows-sandbox --action inspect --owner me --operation-id desktop-check-001
```

This reads the existing record and actual session without starting or recreating
anything. A missing record remains an error. If both IDs are supplied they must
match the same operation; connect and destroy still use the returned session UUID.

## Use the opportunistic desktop path

On an eligible host with the feature already working, generate the explicit
restricted configuration and open it with Windows Sandbox. For example, from a
Python environment containing this tool:

```python
from pathlib import Path
from sandbox_computer import lib

Path("offline-desktop.wsb").write_text(lib.windows_sandbox("config")["configuration"], encoding="utf-8")
```

Open that file using Windows Sandbox, observe the desktop and close it when done.
This direct path is manually managed and does not create a managed tool session.
No folder is mapped, so transfer work separately only through a qualified path.
Do not start another session while unrelated work is present. The managed
commands have the narrowly verified workflow above on a healthy modern client;
an unhealthy client must not trigger silent policy changes or feature enablement.

The private native registry now recognizes the standard OWNER RIGHTS entry only
when its actual owner is independently the current user, SYSTEM or Administrators.
Broader permission entries and foreign owners are rejected. This follows the
[Microsoft SID definition](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers).


## Explicit offline installer files

An explicitly authorized installer check can provide up to 32 named regular files,
8 GiB combined, enough for prepared offline applications and their prerequisites.
This is a flat file list: the tool does not traverse or expose user directories,
unpack archives, download dependencies, or execute supplied code on the host.
The original files are copied and hashed into a new private operation directory
mapped read-only at `C:\sandbox\input`. Original parent folders are never mapped.

```powershell
sandbox-computer windows-sandbox --action start --owner installer-check --operation-id installer-001 --input-file C:\task\prepared.zip --allow-output
sandbox-computer windows-sandbox --action connect --owner installer-check --session-id YOUR_SESSION_ID
```

`--allow-output` separately creates an empty private operation directory mapped
writable at `C:\sandbox\output`. The guest may write results there; nothing in
that directory is adopted or executed by the host. There is no automatic logon
command. Use the ordinary connected desktop to copy/unpack the prepared input
inside the guest and launch the installer. Existing desktop observation can
capture the visible result; client-session presence alone is not application
readiness. Networking remains disabled unless separately requested with
`--networking enable` on this start. Clipboard, audio/video, printers and vGPU
remain disabled and Protected Client remains requested. No guest command/stdout
transport or AI credential forwarding is added.

After the guest has written its finite results and observation is complete:

```powershell
sandbox-computer windows-sandbox --action destroy --owner installer-check --session-id YOUR_SESSION_ID
sandbox-computer windows-sandbox --action export --owner installer-check --session-id YOUR_SESSION_ID --output-name result.json
```

Export requires confirmed disposal and an idle native engine. It reads only the
named regular file, at most 4 MiB, rejects reparse points/links/hardlinks and a
replaced output directory, then publishes a new private `artifact` and provenance
receipt through the existing export owner. Treat it as untrusted data. There is
no archive extraction, recursive export or caller-selected host destination.
The staged inputs, outputs and original operation remain for explicit inspection
and owned cleanup; a failed preparation/start is never automatically replayed.
Changing input bytes, paths, memory, networking or output permission conflicts
with the original operation. Default no-input sessions retain their no-mount behavior.

This source path still needs its actual native installer-I/O qualification;
earlier desktop lifecycle evidence does not qualify the new exception.
