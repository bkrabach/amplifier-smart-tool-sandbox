# task-run

Run or explicitly continue a recorded bounded task in the current owned prepared offline automation instance. Requires the openai extra and authorized model credentials (normal API charges may apply). Arguments: --task-id, --owner, --model (optional authorized model), --additional-turns (explicit 0-10; at most 100 lifetime model calls), --state-root.

```bash
sandbox-computer task-run --task-id check-001 --owner me
sandbox-computer task-run --task-id check-001 --owner me --additional-turns 2
```

The model receives no tools. Proposals execute only as bounded argv inside the owned guest. Every command is durably marked pending before execution and acknowledged independently afterward. Result excerpts are bounded, with full text hashes/counts and truncation flags; large outputs are not silently presented as complete. Create a scoped artifact separately when complete bytes are needed.

Completed tasks return their saved result without rerunning. Budget exhaustion returns a saved budget-exhausted state; extra model calls require an explicit additional-turns budget. Continuation gives new proposals the durable history and steering, never replaying stored commands. A pending uncertain guest effect blocks all continuation until independent inspection and an explicit task-control review. A crashed model request consumes its turn; guest command acknowledgements already saved remain known.

Completion is model-assessed unless the caller supplied an independent verification command at creation; only its successful result yields verified. Guest root/kernel can forge observations. Model cancellation or process interruption never implies guest rollback. Failures leave durable history and pending uncertainty; inspect task-control before retrying. No networking, credential forwarding, guest installation or host tool is added. Custom intelligence implementations remain trusted caller-owned host code.

Named errors on stderr exit 1, invalid invocation exits 2. Inspect JSON state as well as process exit: cancellation and budget exhaustion are returned as durable outcomes.

Tasks created with --executor guest use the disclosed prepared Linux Python3/QGA worker and a scoped tool-free host model broker. No model key, NIC or host tool enters the guest. Each batch has at most three commands, 32KiB serialized argv and 30s/64KiB output per command; guest result excerpts are 4KiB with complete counts/hashes. An admitted batch may finish after cancellation. Schema2 is backed up on upgrade and0.8 task readers are rejected. Helper hash/session/sequence stay pinned; never replay commands to rebuild missing state.
