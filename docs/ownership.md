# Coordination leases and accepted handoff

Leases coordinate trusted callers sharing a private registry. They are **not
user authentication**, a hypervisor boundary or revocation of an already opened
desktop/control connection. New and existing instances retain unbounded ownership
until explicitly leased; default operation identities remain compatible.

## Begin and renew

Read `inspect` or `lease --action show` for the instance's current generation.
Then explicitly begin a bounded lease:

```sh
sandbox-computer lease --instance-id INSTANCE --owner current --action renew --generation GENERATION --ttl 3600
```

The duration is 60-86400 seconds. Renew before expiry; renewal preserves generation
and in-progress task identity. The trusted host UTC clock supplies deadlines.
A clock earlier than issuance by more than five seconds refuses effects; this is
not protection from an adversary controlling the host clock.

Once leased, every new library guest effect requires the explicit current
generation. This includes lifecycle, exec, transfer, capture, macOS preparation,
readiness probes, task creation and the earlier agent loop. Durable task execution
uses its pinned generation. Supply `--generation` to these commands. Missing,
wrong-owner, stale-generation or expired calls fail before new guest effects.
Already admitted effects can finish; expiry never implies rollback.

## Offer and receiving acceptance

```sh
sandbox-computer lease --instance-id INSTANCE --owner current --action offer --new-owner next --generation GENERATION
sandbox-computer lease --instance-id INSTANCE --owner next --action accept --generation GENERATION --token OFFER_NONCE
```

An offer retains current ownership and returns a bounded nonce/deadline. The
receiver separately accepts that exact offer and generation. A state/generation
change, wrong nonce/receiver, withdrawn offer or missed deadline cannot transfer
ownership. `--action withdraw` removes an offer. Repeating a still-valid same-target
offer returns its existing nonce.

Acceptance advances generation and creates the receiver's lease. Old callers
are fenced. Continue the same instance by identity; retrying the old acquire or
launch request cannot adopt or duplicate handed-off work. **The provisional
one-step `claim` operation is retired in 0.10** and now returns
`handoff-acceptance-required` without changing ownership.

Transfer holds the instance lock and all associated task-run locks. A busy
provider or active task runner refuses transfer. No process is killed to obtain
ownership. Task creation also holds the instance lock, preventing a new task from
being inserted under an owner while transfer commits.

Inactive task ownership, applicable generation and a transfer event move in the
same database transaction as instance ownership. History/results remain intact.
Tasks from an earlier provider generation remain stale; a handoff cannot promote
them into execution on a later run. Historical records remain readable by the
current owner. Normal task generation/freshness rules still apply after restart.

If lifecycle or task effects remain unresolved, acceptance is refused unless the
receiver explicitly supplies `--accept-uncertain` after inspection. That flag
acknowledges transfer of the unknown state. It does **not** clear pending effects,
make them known or authorize their replay. Subsequent task/lifecycle continuation
still needs its independent review/recovery.

## Expired and abandoned work

Expiry prevents new library effects while preserving the VM, disk, saved RAM and
pending observations. Inspection, historical task/readiness/recovery observation
and cooperative task cancellation remain available. Existing desktop access and
already admitted guest work are outside lease revocation; these leases coordinate
cooperating host callers.

After the owner process exits and its task locks release, explicitly recover:

```sh
sandbox-computer lease --instance-id INSTANCE --owner receiver --action recover --generation GENERATION --reason "Owner process exited; retained guest and pending effects inspected"
```

Recovery requires an actually expired lease, exact generation and bounded findings.
Unbounded/live ownership cannot be recovered by this path. An active task lock
still refuses transfer; a caller-owned adapter that hangs indefinitely is outside
supported automatic recovery. Cancel/wait for bounded work or stop its owner
through a separate authorized action. The tool never reaps or replaces a guest
because its owner disappeared.

Recovery advances generation, preserves known/unknown state and transfers inactive
applicable task history. Pending effects require explicit `--accept-uncertain`
and remain blocked afterward. The new owner can continue permitted existing work
with explicit calls. No VM is cloned or guest command replayed during recovery.

## Library and compatibility

`lib.lease(instance_id, owner, action="show", generation=None, ttl=3600,
new_owner=None, token=None, reason=None, accept_uncertain=False, state_root=None)`
returns the instance, lease status, pending task IDs and latest 20 ownership events.
Show is observation. Other actions are explicit coordination mutations. Owner
labels and nonces are assertions among trusted callers with access to the private
host state, not credentials for a multiuser public service.

Registry format 6 receives a consistent private backup before upgrading format 5.
Version 0.9 or earlier refuses it. Metadata backups do not undo VM disks, guest
commands or model charges. Task schema remains 2. Do not mix/downgrade writers.
The installed [live checks](verification/leases.json) cover receiving acceptance,
uncertain task transfer/review, saved-RAM handoff, actual wall-clock expiry,
owner-process death and explicit recovery of the same guest, plus cleanup/hashes.
Live qualification is Linux ARM64/KVM; other provider paths remain separately scoped.
