# Durable guest tasks

Use durable tasks for work that needs progress, cancellation and explicit
continuation across caller interruptions. The earlier `agent` command remains a
bounded in-memory loop. Both require the explicit offline automation profile;
neither installs a guest runtime, forwards credentials or grants host tools.

## Create, run and inspect

Acquire an eligible prepared Linux QEMU/QGA instance with `--profile automation`.
Create a caller-owned verification JSON file where completion needs independent
checking, for example `{"argv":["/bin/test","-f","/workspace/result"]}`. A file
existence check establishes only existence; choose checks appropriate to your task.

```sh
sandbox-computer task-create "Inspect the prepared guest and report results" --task-id experiment-001 --instance-id INSTANCE --owner me --max-turns 3 --verification verification.json
sandbox-computer task-run --task-id experiment-001 --owner me
sandbox-computer task-control --task-id experiment-001 --owner me
```

Creation and control need no model credentials. Run needs the `openai` extra and
authorized API access; normal AI provider charges may apply. Create saves a stable
identity, objective/context, verification and owner/engine generation. Matching
creation retries return the same record; changed inputs conflict. A lifecycle
change or handoff that advances generation fences the prior task rather than
silently resuming it on a different engine run.

Use `lib.task_create`, asynchronous `lib.task_run` and `lib.task_control` for the
same behavior. Read each command's packaged `--help` for all arguments.

## Progress and continuation

Control returns saved task state, history, runner activity and up to 100 ordered
events after `--after CURSOR`. Use `next_cursor` until it reaches `latest_cursor`.
Model-start/result and command-start/result are separate events. The current owner
can read historical records after a generation change; `generation_applicable`
then becomes false and further execution/control remains fenced. Observations are
historical; a matching owner or event does not establish current application health.

| Saved outcome | Meaning and next action |
|---|---|
| `completed`, `verified` | The caller's supplied guest check returned success; inspect what that check actually establishes |
| `completed`, `model-assessed` | Model completion without a caller-owned check; no independent success assertion |
| `budget-exhausted` | Results retained; explicitly add 1-10 model calls to continue |
| `cancelled` | Further scheduling stopped; inspect known prior effects |
| `uncertain` or interrupted with a pending command | A guest command may already have taken effect; independently inspect before review |
| `failed` | Named failure and prior results retained; inspect events before another explicit run |

```sh
sandbox-computer task-run --task-id experiment-001 --owner me --additional-turns 2
sandbox-computer task-control --task-id experiment-001 --owner me --action steer --message "Inspect existing results before further changes"
sandbox-computer task-control --task-id experiment-001 --owner me --action cancel
```

The initial budget is 1-10 calls. Each continuation adds at most 10, with at most
100 lifetime model calls. Interrupted model requests consume a call; an interrupted
response can also leave AI provider billing uncertain. There is no automatic model
or command retry. Steering is bounded data for the next request, not an immediate
restart or a change in authority. The journal retains all accepted steering;
the current prompt includes its latest five messages and discloses earlier counts.

## Uncertain effects

The tool journals each command before starting it and acknowledges its result
afterward. Process death between those points leaves a pending effect. Another
runner is refused while one holds the task lock; control remains available.
A pending effect blocks continuation before model setup. The tool never loops over
stored commands to replay them. Fresh model proposals can still describe
semantically repeated actions; this is not an exactly-once execution guarantee.

Independently inspect the guest. If appropriate, explicitly record findings:

```sh
sandbox-computer task-control --task-id experiment-001 --owner me --action review --message "Independent inspection found one completed write; continue with checks only"
```

Review requires no active runner. It retains the original uncertainty as
`operator-reviewed-uncertain`; it does not convert it to known success or override
the supplied verification. A later explicit run requests new proposals with that
history. Cancellation during a guest command does not kill or roll it back. The
command may finish afterward; Python caller shutdown can wait for its bounded
execution thread. The journal stays uncertain until independent inspection.

## Output and trust

Each saved command result retains at most 16 KiB of stdout/stderr text, plus full
character counts, hashes and truncation flags. The model receives explicitly
labelled shorter excerpts of the latest eight commands. Large output is never
silently presented as complete. Export complete artifacts separately through
[atomic staging](staging.md) when needed. Task history/model content is private.

All model context and guest output is untrusted data. Only tool-free model
transport and owned guest argv execution are supplied. Custom intelligence is
trusted caller-owned host code. Guest root/kernel can forge observations; this
workflow does not establish malicious-kernel containment, semantic exactly-once
effects, host-harness protection or credentials/network exceptions. See
[profiles](profiles.md) and [the dated task evidence](verification/tasks.json).

## Guest executor

Version 0.9 adds explicit `task-create --executor guest` for a declared prepared
Linux Python3/QGA worker and scoped host model broker. Cancellation stops new
batches; an admitted batch may finish up to three commands. Guest journals and
host journals are reconciled together on explicit uncertainty review. See
[worker prerequisites, limits and trust](guest-worker.md). Default `host` preserves
the existing controller path.
