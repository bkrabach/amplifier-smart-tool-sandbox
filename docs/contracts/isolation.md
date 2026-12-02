# Sandbox Isolation and execution

**Owner:** Codex in this continuation; Brian owns direction. **Consumers:** provider owners, agent launch and interaction capabilities, callers.

Policies describe enforceable restrictions, not marketing labels. Default to no host mounts, no credential forwarding, no privileged host interfaces, no implicit access to local network, and no automatic host-side execution of guest artifacts. Network and input/output exceptions must be explicit, scoped and enforced; NAT alone does not establish LAN isolation. Workspace separation is not security isolation. Distinguish guest admin from host authority. A sandbox cannot contain host-side actions of a harness that retains unrestricted host tools.

Support both external guest control and running an agent inside a suitable sandbox. Model-backed preparation and diagnosis operate through scoped capabilities; they cannot expand policy or authorize host changes. Untrusted guest output is data. Export selected artifacts to a staging location with provenance and path/symlink validation; applying them is a separate authorized action. Do not copy host tokens into guests by default. Model credentials, network gateways and optional cloud costs require distinct authority. Do not claim malware-grade containment.

Planning receives the authorized request, context and capability inventory. It must not acquire host write, shell, credential or network authority merely because an intelligence adapter exposes those tools. Enforce its allowed actions during the run; validation of the final plan cannot undo earlier side effects. A prompt or temporary working directory alone does not enforce this restriction. Preparation and diagnosis receive only the additional scoped operations their assignment requires.

**Checks:** denied host file reads, guest attempts to reach host/LAN and credentials, scoped exports, path traversal, unsupported policy, attempts to alter policy from guest, guest agent without host shell access; a planning request attempts a host-side write before returning a valid plan and the write is denied. Explicit installer/automation profiles and the unavailable hostile-guest profile are defined in [the current policy](../profiles.md). Guest credential exceptions and stronger containment remain unavailable.

## First supported policy

Proposed initial scope: ordinary installer and dependency experiments in a VM with no host mounts or host credential forwarding, and host/LAN access denied. Internet access is a separate explicit allowance; when required, its enforcement must also prevent access to host and private network destinations. Until a provider demonstrates the required restrictions, it is ineligible for that policy. Minimum restrictions apply to clean desktop testing as well as agent execution.

The autonomous-agent slice additionally requires scoped input staging, controlled output export and an explicit credential-access design. A host-side agent retaining unrestricted host tools remains outside the guest's protection boundary. The clean-desktop milestone does not establish the autonomous-agent milestone. An already authorized policy exception may be applied within its scope without requesting approval again.
