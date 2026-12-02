# Built-in Windows Sandbox

Research checked against Microsoft documentation on 2026-12-02. **Experimental:**
configuration generation and installed Windows help/discovery are verified. A
bounded two-host retry reached an actual restricted desktop on one Windows host;
the other failed initialization. Guest commands and narrow offline checks passed.
The modern client became unhealthy after closing the successful session, so its
complete automated lifecycle remains unqualified.

## Where it fits

Windows Sandbox is a useful opportunistic provider for a quick clean desktop on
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

The provider must generate its own restricted configuration instead of accepting
Windows Sandbox defaults: disable networking, host clipboard, audio/video input,
printers and vGPU; request Protected Client; map no host folders. A configuration
file records requested policy, not independent runtime attestation. Do not enable
folder sharing to simulate a safe file-transfer channel.

Source: [Microsoft configuration options](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file).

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
presence. Qualify native launch, actual desktop, effective isolation, release and
interruption on a healthy supported Windows host. Feature enablement and host
reboot remain explicit setup actions, separate from ordinary session creation.

## Preview API

`windows-sandbox --action config` generates restricted XML on any host. On Windows,
`discover` checks the modern client, and `start`, `inspect`, `connect` and `destroy`
coordinate an explicitly owned disposable session. A stable operation identity
prevents automatic replay after an uncertain result. Existing unrelated sessions
block start. The native registry checks its Windows ACL before mutation.

Published-wheel discovery, configuration and packaged help have been exercised
with Windows Python 3.13. Native desktop observations from the bounded retry:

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
  attempted. Automatic start/inspect/connect/destroy remains experimental.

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
Do not start another session while unrelated work is present. The typed automated
adapter remains available for explicit experiments on a healthy modern client;
an unhealthy client must not trigger silent policy changes or feature enablement.

The private native registry now recognizes the standard OWNER RIGHTS entry only
when its actual owner is independently the current user, SYSTEM or Administrators.
Broader permission entries and foreign owners are rejected. This follows the
[Microsoft SID definition](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers).
