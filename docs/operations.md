# Diagnosis, checkpoints and one-shot schedules

These advanced commands help inspect a test computer, save a copy of its stopped
disk or queue a one-time check. They require prepared images and explicit ownership.
For keeping or discarding a normal test, start with [the first-test guide](getting-started.md).

These deterministic library capabilities preserve existing ownership, policy and
recovery. They require no model credentials, daemon, cloud service or host reboot.
The installed command help is authoritative for arguments and named failures.

## Observe and diagnose

`lib.diagnose(instance_id, owner, action="observe", generation=None, state_root=None)`
reads the owned instance/engine metadata, declared preparation and pending state.
Expired work remains readable. It never repairs, resumes, installs or asserts
that a guest/application is healthy. Results contain private operational details.

Explicit `--action probe --generation CURRENT` executes a fixed bounded read-only
probe through the existing guest boundary. It needs a running prepared Linux QEMU
baseline with declared Python3/QGA and a live lease. Facts cover OS/kernel/architecture,
memory, filesystem capacity, interface names and process count; unavailable OS
files are explicit. It does not read process arguments, environments, credentials
or user-selected host files, and it makes no network requests. Guest results remain
untrusted and unattested. A failed probe is named; no repair or retry is implicit.

## Capture a stopped disk checkpoint

```sh
sandbox-computer checkpoint --instance-id INSTANCE --operation-id before-test --owner me --generation CURRENT
sandbox-computer checkpoint --instance-id INSTANCE --operation-id before-test --owner me --generation CURRENT --action apply
```

Plan is the default and creates no image. Apply wraps the ordinary capture in a
durable identity. The instance must already be stopped and have no pending effect.
No shutdown is performed. The result is a protected private prepared baseline
with generated identity and source lineage. Consistency is **stopped-disk**:
prior graceful shutdown is not attested, so it may be crash-consistent. No live
RAM, secret scrubbing, in-place rollback or redistribution permission is implied.
Use the captured baseline for an independent fresh instance through ordinary
approval/acquire controls. It consumes retained disk until explicit baseline
maintenance removes it; source protection and references remain authoritative.

Identical completed apply returns the saved record. Changed inputs and unfinished
retry fail. If the caller dies, inspect the exact instance and use ordinary explicit
recovery for any pending capture. Then checkpoint `--action reconcile` with its
current generation can acknowledge exactly one retained committed target/source
after verifying its hashes. It never starts a replacement capture. Death before
capture admission with no committed result stays unresolved. `--action report`
is read-only and remains available during work.

Library: `checkpoint(instance_id, operation_id, owner, generation=None,
action="plan", state_root=None)`. This adds private `sandbox-checkpoint/v1` records;
core8/task2/measurement1 stay unchanged.

## Queue one explicit one-shot job

```sh
sandbox-computer schedule --schedule-id check-once --owner me --action create --instance-id INSTANCE --generation CURRENT --due-at 2027-01-01T12:00:00Z
sandbox-computer schedule --schedule-id check-once --owner me --action run-due
```

Due time must include a timezone. Nothing runs by itself: run-due checks one named
job, returns without effects before due time, and dispatches at most once. Optional
external scheduler configuration is separate. Only fixed diagnosis or an already
stopped disk checkpoint is supported. No periodic polling, model budget, automatic
VM creation, host feature installation, shutdown or paid action is available.

Creation pins owner, instance and generation. Effects recheck these and the live
lease/pending/preparation constraints at dispatch. Queue checkpoints after stopping,
using the resulting generation; later mutation/handoff makes a stale job fail.
Clock regression before creation prevents dispatch. Show/list read retained progress;
cancel only queued jobs. Running work cannot be rolled back by cancellation.

The job journals before dispatch. An interrupted/failed run is never requeued;
retry returns a named recovery requirement. For checkpoint jobs, first reconcile
the exact checkpoint result, then schedule reconcile acknowledges that saved
complete result without dispatch. A diagnosis with a lost acknowledgement requires
independent inspection and explicit review with findings; its state stays
reviewed-uncertain, not verified success. New work needs a new identity.

Library: `schedule(schedule_id, owner, action="show", instance_id=None,
generation=None, job="diagnose", due_at=None, reason=None, state_root=None)`.
Private metadata uses `sandbox-schedule/v1`. These are trusted local-account
coordination records, not untrusted tenant authentication. See [qualification
procedures](live-qualification.md) and [dated evidence](verification/operations.json).

## Prune abandoned VMs and scratch storage

```sh
sandbox-computer prune --dry-run
sandbox-computer prune --retain-on-failure-ttl 86400 --staging-ttl 86400 --media-ttl 86400
```

`prune` keeps Tart's opaque auto-pruning disabled (`TART_NO_AUTO_PRUNE=1`) and
reclaims private storage explicitly under per-instance registry locks:

- `persistent` and `park` instances are never pruned.
- Running, suspended, unreachable or unconfirmed-state VMs and instances with a
  live verified process are never destroyed, even when a wall-clock lease expires
  (for example after host sleep). Destruction requires a positively confirmed
  stopped/absent engine state and persists `pending_action="destroy"` before any
  irreversible engine deletion.
- Missing, unsupported or failing `tart` binaries never fall back to recursive
  `rmtree` on private Tart VM directories; unconfirmed or failed targets are
  skipped/reported instead.
- Instance state and leases are re-read inside `store.lock(instance_id)` before
  destruction so concurrent lease renewals are respected.
- `retain-on-failure` instances are kept for `--retain-on-failure-ttl` (default
  24 hours) after their last update while confirmed stopped/failed, then pruned.
- Failed-start `destroy`-mode ephemeral instances are destroyed automatically
  only when confirmed inactive; expired/abandoned stopped `destroy` instances are
  pruned explicitly.
- Owner-scoped calls (`--owner`, `adapter-call`, `serve-mcp`) prune only
  instances owned by that owner and never sweep global `TART_HOME/vms/`,
  `.cdr`/`.iso` media, `staging/` or registry migration backups.
- Administrative explicit `prune` (`owner=None`) also cleans confirmed-inactive
  orphaned private `TART_HOME/vms/` directories without a matching live/retained
  registry record, pinned baseline or `source-*` restore image; unreferenced
  `.cdr`/`.iso` scratch media older than `--media-ttl` (default 24 hours);
  `staging/` entries older than `--staging-ttl` (default 24 hours); and
  `registry-v*-before-v*.sqlite3` migration backups older than `--backup-ttl`
  (default 14 days, keeping the newest `--keep-backups`, default 1) without
  following symlinks.

### Bounded automatic cleanup (`maybe_auto_prune`)

Lifecycle `acquire`, `release` and `destroy` invoke a best-effort, cooldown-gated
(1 hour), time-budgeted (2 seconds) `maybe_auto_prune` hook scoped strictly to
the calling `owner`, cleaning only that owner's unambiguous garbage instances
(`failed-ephemeral`, `incomplete-destroy`, and `abandoned-create` older than
24 hours) without locking or touching other owners' instances or running global
sweeps. Direct administrative `maybe_auto_prune(store)` (`owner=None`) also
cleans registry migration backups older than 14 days (keeping the newest 1).
Automatic pruning never deletes `staging/` entries (preserving failed or
interrupted session exports for explicit inspection), `crashed-ephemeral`
(preserving host reboot recovery), `abandoned-ephemeral`,
`expired-lease-stopped` (preserving normal-stop instances), `retain-on-failure`
instances, orphaned Tart VM directories or scratch media — those remain strictly
for explicit `sandbox-computer prune`.
Set `SANDBOX_COMPUTER_AUTO_PRUNE=0` in the environment to disable automatic
pruning completely.

Library: `prune(dry_run=False, owner=None, retain_on_failure_ttl=86400,
staging_ttl=86400, backup_ttl=1209600, keep_backups=1, state_root=None,
media_ttl=86400)`.
Private report schema: `sandbox-prune/v1`. Also available through `adapter-call`
and `serve-mcp` (`{"operation": "prune", "dry_run": true}`) scoped strictly to
instances owned by the startup-bound owner and state root.
