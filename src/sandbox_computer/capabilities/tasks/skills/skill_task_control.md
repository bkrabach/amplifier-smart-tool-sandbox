# task-control

Deterministically inspect one owned task and its durable event cursor, or request cancellation/steering. No model credentials are needed. Arguments: --task-id, --owner, --action (show, cancel, steer, review; default show), --message (explicit 1-8192 characters for steer/review), --after (nonnegative event cursor), --state-root.

```bash
sandbox-computer task-control --task-id check-001 --owner me
sandbox-computer task-control --task-id check-001 --owner me --action cancel
```

Show returns task state/history, whether the runner lock is held, observed interruption/uncertainty and at most 100 events after the cursor. Continue pagination with next_cursor through latest_cursor. Event presence establishes saved observations, not current guest health. The current owner can read historical records after a provider-generation change; generation_applicable=false keeps them distinct, and changing control/execution remains fenced. A process interruption can leave a command pending: it may already have taken effect.

Cancellation is cooperative. It stops further scheduling/model work; it does not kill or undo a guest command already started. Such a command remains uncertain until independent inspection. Python shutdown can wait for its bounded execution thread. Steering is data for the next model request, at most 20 messages; it cannot change policy or host authority. It does not restart a current request.

Review is available only while no runner is active and an uncertain command remains. Independently inspect the guest, then explicitly record findings with --action review --message TEXT. The journal retains the original uncertainty and labels it operator-reviewed, not known success. A later task-run can request new proposals; stored commands are never replayed. Review cannot override caller-owned verification. Named ownership, generation, task, busy and recovery errors exit 1; invalid CLI invocation exits 2.

With executor=guest, cancellation stops new batches; an admitted batch may finish up to three commands. Review reconciles the prepared guest journal and host sequence without replay. No cancellation implies rollback.
