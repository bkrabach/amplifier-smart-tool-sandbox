# Built-in Windows Sandbox

Research checked against Microsoft documentation on 2026-12-02. **Experimental:**
configuration generation and installed Windows help/discovery are verified. Native
startup failed on the available host; no successful native desktop or runtime
isolation qualification is claimed.

## Where it fits

Windows Sandbox is a useful opportunistic provider for a quick clean desktop on
an eligible Windows host. It uses Microsoft's hypervisor and host-derived OS
components, avoiding a separately installed Windows guest image. It does not
select an arbitrary Windows release. Microsoft describes quick startup; this
project has not measured its launch time.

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

The installed wheel's discovery, configuration and packaged help have been
exercised with Windows Python 3.13.18. Native-client lifecycle qualification is
blocked on this host. One available host's Store client returned internal gRPC
errors after closing its prior session; a restricted file-based attempt showed
an initialization error. Those results are failures, not a successful desktop
or a reason to relax policy automatically. All authorized test windows and known
project client processes were closed. A healthy client is required for the next
live attempt. Host setup/restart is not automated.
