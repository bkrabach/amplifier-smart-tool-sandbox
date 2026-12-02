# Library reference

`from sandbox_computer import lib` is the primary interface. The CLI delegates
all domain behavior to it. Read `lib.skill()` or `lib.skill("capability")` for
installed help; every exposed command has its own packaged instructions.

## Deterministic discovery and selection

`discover()` reads host facts without probing virtualization. `providers()`
reports installed adapter prerequisites and limitations. `parse_request`,
`parse_inventory` and `validate_request` strictly validate requirements against
an explicitly labelled test or reported inventory. Successful selection is
relative to supplied claims, not live support evidence.

## Managed guests

`baseline_import(name, BootSpec, state_root)` pins an immutable revision;
`baselines()` lists revisions. `macos_create` restores an Apple source image.
`acquire(baseline_id, operation_id, owner, ..., start=True)` clones and starts a
managed guest; `start=False` deliberately leaves a stopped clone. Startup observes
the guest agent when declared or a display channel for a graphical baseline.
A display channel still requires a separate OS readiness check.

`inspect` and `instances` observe state. `lifecycle(instance_id, action, owner, ...)`
provides start/stop/suspend/resume/release/destroy; stop and suspend have distinct
promises. `claim` hands off named work ownership with a generation fence.
`capture` requires stopped consistency and defaults to prepared fidelity.
`prepare_macos` explicitly onboards a first-boot guest. Owner labels coordinate
callers; local OS access to private state remains the authorization boundary.

`execute` runs argv through a disclosed guest command agent. `desktop` returns
private display connection data. `transfer` stages bounded regular files; host
outputs use generated private paths, never guest-selected host destinations.
Timeouts leave uncertain guest effects for inspection rather than replay.

## Sources and intelligence

`source_resolve` retains an official catalog receipt and pins a release/build.
`source_fetch` requires official media with a published SHA256. Model guesses are
never a current-release source.

`await plan(intent, inventory, requirements=...)` uses a tool-free model and
checks its typed proposal deterministically. `await agent(instance_id, owner,
objective, verification=...)` runs a bounded model loop with guest-only commands.
`Verification(argv=[...])` is a caller-owned independent guest check: success is
labelled verified; without it the outcome remains model-assessed. The optional
OpenAI extra and authorized credentials are required only for model operations.

The Responses run interface exposes progress events, `result`, `cancel` and
`steer`. Steering restarts a tool-free model request (at most twice), emits a
restart event and keeps existing result/event consumers attached. Partial output
is advisory; only a completed typed and validated result can become a plan.
Cancelling while a guest command is executing does not undo that guest effect;
inspect the retained instance before explicitly continuing.

Failures raise `SandboxComputerError` with code, message, remedy and details.
The provisional API and current live limits are tracked in [current work](work.md).
