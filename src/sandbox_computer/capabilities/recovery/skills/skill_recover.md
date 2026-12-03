Observe or explicitly reconcile interrupted owned operations. Default observation does not change a guest, adopt a process, replay creation or delete saved execution state. Current recovery is local to the private registry; engine-specific uncertainty remains explicit.

Arguments: `--instance-id ID`, `--owner NAME`, `--state-root PATH`, and optional `--resolution` (default observe). Every changing resolution requires `--generation N` matching the current record. Python: `lib.recover(instance_id, owner, generation, resolution, state_root)` returns RecoveryReport.

- observe: show recorded/pending action, actual engine status, process-receipt verification and retained artifact names/sizes.
- reconcile: adopt a verified existing process after interrupted start/readiness, confirm a validated saved session, or record an observed completed stop. It does not restart anything. Interrupted clone completeness is retained as failed.
- finalize-suspend: validate complete QEMU memory state, matching engine/kernel/architecture/boot configuration and checksum. Finish a completed migration and engine exit, or finalize after a lost exit acknowledgement. No shutdown substitutes for an incomplete save.
- discard-incomplete-save: only for a verified still-running QEMU guest whose migration is absent/failed/cancelled. Retain partial files in a private subdirectory and let the original guest continue.
- discard-instance: explicitly discard owned storage and any saved execution state after verifying process/control ownership. Unlike observation, this is destructive to that instance. It never removes protected baselines.

Missing or incompatible saved-state receipts reject resume before an engine starts. Older unsealed saved sessions need explicit inspection; no cold fallback occurs. Process identity must match, not merely a recycled PID. Ambiguous outcomes stay retained with named remedies. Display readiness is distinct from OS readiness. A changing recovery increments generation and fences stale callers.

Failures include ownership-conflict, stale-generation, generation-required, operation-busy, process-identity-unverified, provider-identity-mismatch (stable legacy error code), saved-state-unverified, saved-state-incompatible, recovery-not-settled and recovery-resolution-required. JSON results use stdout, named failures use JSON stderr and exit 1, invalid arguments exit 2. Keep raw process/display receipts private.

Interrupted captures carry a unique lineage token. Reconciliation verifies and returns the exact already committed baseline; it never recaptures after a lost acknowledgement. If no baseline was committed, explicit discard-capture retains the temporary image privately. Failed import directories remain retained for baseline inspection. Reports include the latest 20 durable recovery events; registry outcome and event commit atomically.
