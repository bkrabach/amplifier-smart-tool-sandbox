# source-qualify

Connect one direct child guest's scoped identity observation to a completed, still-linked official source onboarding operation. Arguments: --operation-id, --instance-id, --owner, --generation (required for leased effects), --state-root.

```sh
sandbox-computer source-qualify --operation-id source-001 --instance-id INSTANCE --owner me
```

Requires owned running Linux/QEMU with explicitly prepared Python3/QGA, exact source revision lineage, reconciled state and current lease/generation. Does not boot a VM, install helpers, clear pending work or accept a captured/unrelated baseline as the source image. Calls the library's fixed bounded baseline observation; raw identifiers never persist. A match records OS/architecture/distribution/release checks and a historical observation ID/time. Contradictions remain visible and fail observed-instance selection; they never silently quarantine or rewrite image bytes.

A local inventory candidate exposes source_identity_observed only after this matched exact-lineage workflow. Requests with source_identity=observed-instance reject unobserved lineages. Supplied inventories remain claims; launch always reobserves local authoritative state. The observation describes that direct child at that time. It is not immutable-parent/hostile-kernel attestation, universal compatibility, application/desktop readiness, unique OS identity or secret-free preparation. No model credentials. Named failures exit1; invalid invocation exit2; JSON stdout and errors stderr.
