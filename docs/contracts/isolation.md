# Sandbox Isolation and execution

**Owner:** Codex in this continuation; Brian owns direction. **Consumers:** engine owners, agent launch and interaction capabilities, callers.

Policies describe enforceable restrictions, not marketing labels. Default to no host mounts, no credential forwarding, no privileged host interfaces, no implicit access to local network, and no automatic host-side execution of guest artifacts. Network and input/output exceptions must be explicit, scoped and enforced; NAT alone does not establish LAN isolation. Workspace separation is not security isolation. Distinguish guest admin from host authority. A sandbox cannot contain host-side actions of a harness that retains unrestricted host tools.

Support both external guest control and running an agent inside a suitable sandbox. Model-backed preparation and diagnosis operate through scoped capabilities; they cannot expand policy or authorize host changes. Untrusted guest output is data. Export selected artifacts to a staging location with provenance and path/symlink validation; applying them is a separate authorized action. Do not copy host tokens into guests by default. Model credentials, network gateways and optional cloud costs require distinct authority. Do not claim malware-grade containment.

Planning receives the authorized request, context and capability inventory. It must not acquire host write, shell, credential or network authority merely because an intelligence adapter exposes those tools. Enforce its allowed actions during the run; validation of the final plan cannot undo earlier side effects. A prompt or temporary working directory alone does not enforce this restriction. Preparation and diagnosis receive only the additional scoped operations their assignment requires.

**Checks:** denied host file reads, guest attempts to reach host/LAN and credentials, scoped exports, path traversal, unsupported policy, attempts to alter policy from guest, guest agent without host shell access; a planning request attempts a host-side write before returning a valid plan and the write is denied. Explicit installer/automation profiles and the unavailable hostile-guest profile are defined in [the current policy](../profiles.md). Guest credential exceptions and stronger containment remain unavailable.

## First supported policy

Proposed initial scope: ordinary installer and dependency experiments in a VM with no host mounts or host credential forwarding, and host/LAN access denied. Internet access is a separate explicit allowance; when required, its enforcement must also prevent access to host and private network destinations. Until an engine demonstrates the required restrictions, it is ineligible for that policy. Minimum restrictions apply to clean desktop testing as well as agent execution.

The autonomous-agent slice additionally requires scoped input staging, controlled output export and an explicit credential-access design. A host-side agent retaining unrestricted host tools remains outside the guest's protection boundary. The clean-desktop milestone does not establish the autonomous-agent milestone. An already authorized policy exception may be applied within its scope without requesting approval again.

## Explicit native networking

The separate native Windows Sandbox adapter defaults to networking disabled.
Explicit enablement permits ordinary Windows networking, including possible host
and LAN access. This exception does not satisfy `deny-host-lan` or `internet-only`
and does not expand general request/profile choices. Other integration restrictions
and credential boundaries remain unchanged. The choice belongs to one operation;
see [the native contract and limits](../windows-sandbox.md#choose-networking-for-one-desktop).

## Explicit native installer files

An ordinary Windows installer trial may explicitly supply a finite set of files.
The native owner copies only those regular files into a new private operation
directory and maps that copy read-only. It never maps their original parent, a
user profile or an arbitrary caller-selected directory. A separate explicit
output permission maps one newly created empty operation directory writable.
Networking remains disabled unless separately enabled for that operation as
described above. Clipboard and other host integrations remain disabled; no host
credentials or automatic host execution are introduced. Default sessions still
map nothing. This is an installer exception, not the automation or hostile-guest
profile and not a claim that a mounted folder is equivalent to an isolated
transport.

Results remain untrusted. Only after confirmed guest disposal and an idle native
engine may the owner export a selected bounded regular file. It rejects links,
reparse points, hardlinks and replaced output roots, then uses ordinary private
artifact staging with count/hash/provenance. Guest paths never select host export
destinations. Failed or interrupted sessions and their staging remain available
for explicit inspection; disposal is never inferred from a lost command reply.
