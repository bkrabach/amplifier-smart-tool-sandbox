# checkpoint

Plan/apply/report/reconcile one durable stopped-disk checkpoint. Arguments:
--instance-id, --operation-id(stable), --owner, --generation, --action(default plan),
--state-root. Library: checkpoint(instance_id, operation_id, owner, generation=None,
action="plan", state_root=None). No model credentials or implicit shutdown.

```sh
sandbox-computer checkpoint --instance-id INSTANCE --operation-id before-test --owner me --generation 3
sandbox-computer checkpoint --instance-id INSTANCE --operation-id before-test --owner me --generation 3 --action apply
```

Only an already stopped nonpending owned instance is eligible. The capture is a
protected private prepared baseline, with generated identity and lineage. Its
consistency is stopped-disk: prior graceful shutdown is not attested and the disk
may be crash-consistent. No live RAM, secret scrubbing, in-place rollback or media
redistribution is promised. Launch an independent instance from the result using
ordinary library approval/acquire controls. Checkpoint images consume retained
private disk until explicitly managed through existing protected baseline cleanup.

Apply journals before ordinary fenced capture. Identical completed retry returns
the saved record; changed inputs fail. Pending retry refuses capture replay. Use
ordinary explicit instance recovery for a pending capture, then checkpoint
--action reconcile with the current generation: exactly one retained committed
generated target/source and verified hashes are required. A pre-dispatch death
with no committed capture stays unresolved; use a new operation only after review.
Report reads retained state without new effects. Owner/generation/lease stay
authoritative for effects and reconciliation. JSON stdout/named stderr exit1.
