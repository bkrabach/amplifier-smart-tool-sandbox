# Prepared guest worker and model broker

Choose `--executor guest` when the command worker and its resumable journal should
run inside the prepared guest. The host supplies bounded model access and durable
control; model credentials and tool authority stay on the host. This is an
explicit alternative to the default host controller's guest-command loop.

## Prerequisites and use

Use an owned, running, **offline automation** instance from a disclosed prepared
Linux QEMU baseline with QGA and `/usr/bin/python3`. BootSpec must declare
`guest_python=true` or `network_proxy=true` (which also declares Python). The latter
flag describes a runtime capability; the instance must still have network `none`.
The tool installs no Python, agent package, provider or guest network implicitly.

```sh
sandbox-computer task-create "Perform the bounded guest experiment" --task-id guest-experiment-001 --instance-id INSTANCE --owner me --executor guest --max-turns 3 --verification verification.json
sandbox-computer task-run --task-id guest-experiment-001 --owner me
sandbox-computer task-control --task-id guest-experiment-001 --owner me
```

The library equivalent is `lib.task_create(..., executor="guest")`, then the same
`task_run` and `task_control` APIs. Creation/control need no model credentials;
run uses the optional model adapter and normal authorized API access/charges.
Supply a meaningful caller-owned verification command. Model assessment and
worker output never override its failure. Export complete artifacts separately
through [atomic staging](staging.md), then independently check their bytes.

## Authority and transport

A fixed packaged standard-library helper runs via the existing disclosed QGA,
with a bounded JSON input on stdin. There is no guest NIC, HTTP model endpoint,
host TCP listener, shared directory, host shell tool, forwarded API key or
credential file. Guest commands run inside that one owned guest. The broker calls
a tool-free host model and accepts only the typed command-step schema; it cannot
be used as arbitrary host API, filesystem or network access.

Host ownership/provider generation, profile, network, task/session, helper hash,
input size, proposal shape, response identity/sequence and call budget are checked
independently of guest declarations. Guest output/context is untrusted data.
The same caller-owned custom-intelligence trust boundary applies as for other
model commands; the packaged adapter supplies no model tools.

This is scoped model mediation for an explicit task, not raw credentials in a
VM. The guest can influence model context through its reported observations, but
cannot increase the host's model-call budget or enable host tools. The initial
budget is 1-10, explicit additions are 0-10 and the lifetime maximum is 100 calls.
No provider operation is inferred from a guest/model request.

## Journals and bounds

The guest worker keeps a private session journal under
`/var/lib/sandbox-computer-agent/`. It records each command before execution and
holds a session lock. A batch remains pending between commands. Identical completed
session/sequence/input envelopes return their saved acknowledgement without
executing the stored argv. Changed or unresolved envelopes are refused. The host
separately journals a pending batch before dispatch and accepts only the expected
sequence, phase and command observations.

Each batch has at most three commands and 32 KiB of serialized argv, with a
30-second limit per command and 64 KiB combined stdout/stderr per command. Results
carry 4 KiB excerpts, complete byte counts/hashes and truncation flags. The guest
retains its latest 32 observations and a total count; each response carries the
latest eight and the earlier count. Host task history remains separately durable.
These are controlled excerpts, not a promise of a complete command transcript.

A task pins the helper's exact source hash. A different implementation requires
its matching version or a fresh explicit task; no old command is replayed to
rebuild state. Task journal schema 2 receives a private metadata backup when
upgrading schema 1. Version 0.8 refuses that newer task journal. Core registry
format remains 5; do not downgrade or mix task writers. Backups do not roll back
VM disks or side effects.

## Cancellation and recovery

Cancellation stops new model requests and new batches. **An already admitted
batch may complete up to its three commands.** It is not remotely killed or
rolled back. Caller shutdown can wait for that bounded execution thread. The host
retains the batch as uncertain even if the guest later finishes it; this conservative
result requires independent inspection.

Process/worker death or a lost acknowledgement also blocks continuation. Inspect
the actual guest and both saved observations. Use `task-control --action review
--message FINDINGS` only after that inspection. With no active runner, review
reconciles the guest continuation point, preserves uncertain history and advances
the host's expected sequence. New proposals may then proceed. Review never marks
unknown effects as independently known or overrides verification.

A worker that finished but failed caller verification is retained. Use a fresh
explicit repair task rather than pretending the failed result succeeded. Semantic
exactly-once execution is not promised; new proposals can describe repeated
actions. Saved command lists are never automatically replayed.

## Checked scope

Installed Linux ARM64/KVM checks covered lost completed acknowledgement, explicit
saved-ack deduplication, a worker killed during the first command of a two-command
batch, absence of the second effect, blocked replay, independent inspection/review,
caller verification, actual model mediation and independent exported bytes. An
invalid model completion was retained and resolved through explicit check-only
steering; a new host guard rejects it before guest dispatch. A separate-process
cancellation test records the admitted-batch behavior above.

Guest root/kernel can forge journals and outputs. Guest commands may modify the
guest broadly; they are not confined processes inside `/workspace`. Descendants
that deliberately detach are outside process-cleanup guarantees. Captures can
retain guest accounts, task journals and outputs; they are not sanitized clean
images. Host harness authority, hostile-kernel/hypervisor escape and denial-of-
service resistance remain unqualified. See [profiles](profiles.md),
[durable tasks](tasks.md) and [dated evidence](verification/guest-worker.json).
