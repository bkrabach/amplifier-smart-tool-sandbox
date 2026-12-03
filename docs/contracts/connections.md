# Sandbox Provider and consumer connections

**Owner:** Codex in this continuation; Brian owns direction. **Consumers:** provider authors, harnesses, applications, CLI users.

The Python library is the capability; CLI and optional MCP/other adapters add no domain behavior. Canonical SMART_TOOL.md and smart-tool.json follow the upstream spec. Installed help and capability help are generated from library-owned guidance; optional SKILL.md only bootstraps install/update/help. Deterministic paths run without model credentials; genuine model-backed planning is separately discoverable. Smart paths fail explicitly when no intelligence provider is configured. Use typed requests/results, machine-readable failure causes and remedies, nonzero CLI failures, stdout results/stderr diagnostics, per-user state outside installation directory, noninteractive bounded operations.

Model-backed capabilities accept context as data at the library boundary and support asynchronous execution, observable progress and cancellation through the current Creator intelligence interface. Cancelling model work does not imply that a provider operation was rolled back or a VM destroyed: return the last known operation state and reconcile uncertain effects before retrying. A temporary model workspace is not an access boundary; intelligence adapters must uphold the [isolation contract](isolation.md). A deterministic foundation may precede the smart capability but is not yet a complete Smart Tool.

Provider discovery returns versioned capabilities and limitations. Provider operations include discover, plan, provision, inspect, start, stop, destroy; optional clone, capture, suspend, resume, checkpoint, desktop, exec, transfer and policy enforcement are independently declared and verified. Unsupported operations are explicit errors. Host and environment identity are distinct from provider names and execution sessions. Never treat a provider's claimed capability as evidence of enforcement. The registry reconciles observed state after uncertain effects before retrying; use leases and fencing where concurrent mutations are possible.

**Checks:** invoke equivalent library/CLI paths, no model credentials, absent prerequisite, stdin closed, unknown capability, stale lease, provider failure and lost acknowledgement; cancel model work during an uncertain provider operation and recover without duplicating it. **Open:** stronger tenant authorization, additional transports/providers and wider compatibility. Current local MCP and explicit trusted SSH contracts are versioned and documented. Use Creator scaffold and conformance tools rather than recreate them.

## Responsibility boundaries

The resolver owns eligible selection and provenance; lifecycle owns baseline and instance state; policy owns the restrictions that execution must enforce; providers translate those requirements into actual platform operations. The integration owner checks their combined user journey. Keep these as coherent modules initially; separate repositories only when independent ownership or reuse justifies the extra coordination.

A provider receives a validated request and explicit policy. Its result identifies the host, instance, operation, observed state, capability version and limitations. Errors distinguish an unsupported operation, unmet prerequisite, rejected policy, incompatible saved state, ownership conflict, timeout and uncertain effect, with a safe next action. CLI and library return the same domain outcome. Exact field names and transport are implementation choices until a consumer requires a versioned schema.

Lifecycle semantics are owned by the baseline and lifecycle contract; restriction semantics by isolation and execution; selection rules by environment selection and sources. Adapters must not weaken them. A capability change identifies affected consumers and invalidates evidence that no longer applies.

## Local MCP implementation

The optional stdio adapter uses the official Python SDK2.x with process-bound
owner/state and a closed deterministic `adapter_call` union. It adds no host tools,
model execution or network listener. Local OS account access remains authority;
labels are coordination. Lost responses do not authorize automatic replay. See
[adapter scope](../adapters.md) and [dated checks](../verification/adapters.json).

## Explicit trusted SSH implementation

Fixed sandbox-remote/v1 stdio checks matching tool versions and an existing
persistent host ID before mutable Store construction or guest dispatch. SSH
keys/trust files and destination paths are explicit; request host scope and
original inventory IDs remain unchanged. Remote domain behavior is the same
closed adapter_call union. A lost reply is uncertain, with no automatic replay
or host failover. See [remote contracts](../remote.md).
