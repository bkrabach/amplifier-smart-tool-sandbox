# schedule

Durable opt-in one-shot jobs. Arguments: --schedule-id, --owner, --action
create/show/list/cancel/run-due/reconcile/review(default show), --instance-id,
--generation, --job diagnose/checkpoint(default diagnose), --due-at(timezone-aware
ISO8601), --reason(review findings), --state-root. List alone may omit schedule-id.
Library: schedule(schedule_id, owner, action="show", instance_id=None,
generation=None, job="diagnose", due_at=None, reason=None, state_root=None).

```sh
sandbox-computer schedule --schedule-id check-once --owner me --action create --instance-id INSTANCE --generation 3 --due-at 2027-01-01T12:00:00Z
sandbox-computer schedule --schedule-id check-once --owner me --action run-due
```

Nothing executes without an explicit run-due invocation after due time. No daemon,
cron/service installation, periodic polling, model call, VM creation, shutdown,
provider installation or paid cloud action. An external trusted scheduler may
invoke this command, but setting one up is separate. One invocation handles one
job. Jobs pin exact owner/instance/generation; effects recheck current ownership,
lease, pending state, policy and preparation. A generation change makes the queued
job fail safely. Checkpoint jobs must be queued on stopped instances; no implicit
stop is permitted. Diagnosis uses only the fixed prepared Linux read-only probe.

Creation is idempotent for identical inputs. Cancel only queued jobs; running work
is not rolled back. Admission journals before dispatch. Completed/cancelled/reviewed
retry never runs; failed/interrupted work requires inspection and cannot requeue.
Show/list read progress. Recover/reconcile the exact checkpoint first, then schedule
reconcile can acknowledge its saved complete result without dispatch. Diagnosis
with a lost acknowledgement needs independent inspection plus review --reason;
review retains uncertainty and never marks an unverified result as success.
Clock rollback before creation fails. These are local trusted-account coordination
records, not tenant authentication. Private schema sandbox-schedule/v1; checkpoints
use sandbox-checkpoint/v1; core8/task2 remain unchanged. JSON stdout, named stderr1.
