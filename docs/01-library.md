# Library reference

This is the developer reference. For a task-based introduction, start with
[Plan your first test](getting-started.md). VM software is called an **engine**;
model services are **AI providers**. See [compatibility](terminology.md) for renamed inputs.

`from sandbox_computer import lib` is the primary interface. The CLI delegates
all domain behavior to it. Read `lib.skill()` or `lib.skill("capability")` for
installed help; every exposed command has its own packaged instructions.

## Deterministic discovery and selection

`discover()` reads host facts without probing virtualization. `engines()`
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
promises. `lease` offers and separately accepts named work ownership with a generation
fence. One-step `claim` is retired in 0.10.
`capture` requires stopped consistency and defaults to prepared fidelity.
`prepare_macos` explicitly onboards a first-boot guest. Owner labels coordinate
callers; local OS access to private state remains the authorization boundary.

For a QEMU guest using an included engine, `inspect` and `instances` project its
recorded absolute prefix as `connection["engine_prefix"]`, including while stopped
or suspended. Destroyed guests have no such reference. This is a dependency
reference, not a health claim: it remains present when referenced files disappear.
Malformed or conflicting current receipts fail rather than imply cleanup is safe.
Projection reads existing process/saved-state receipts without scanning engine
files. These existing SDK entry points still initialize the private registry and
socket directory when necessary; they are not filesystem-passive cleanup probes.
Explicit owned stop/discard keeps its existing process and ownership fences.

`execute` runs argv through a disclosed guest command agent. `desktop` returns
private display connection data. `transfer` stages bounded regular files; host
outputs use generated private paths, never guest-selected host destinations.
Timeouts leave uncertain guest effects for inspection rather than replay.

## Native Windows desktops

`lib.windows_sandbox()` accepts keyword-only `networking="disable"` (default) or
`networking="enable"`. Enable is available for config/start and permits ordinary
Windows networking, including possible host/LAN access. See [per-operation
semantics and qualification](windows-sandbox.md#choose-networking-for-one-desktop).

## Sources and intelligence

`source_resolve` retains an official catalog receipt and pins a release/build.
`source_fetch` requires official media with a published SHA256. Model guesses are
never a current-release source.

`source_onboard(name="ubuntu-command", operation_id="prepare-001",
preset="ubuntu-command", state_root=...)` plans the fixed offline Ubuntu command
recipe without a caller-authored record or boot specification. `action="apply"`
prepares and imports it using the existing source-operation journal; it never
boots. ARM takes explicit `firmware` and `firmware_vars`, or the matched pair from
one caller-included tool set when both are omitted. Plan lists prerequisites
and exact inputs. The manual record/spec form remains available. Read
[onboarding](onboarding.md) before applying or qualifying a clone.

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

## Connected local requests

`state_location()` returns the absolute default managed-state `Path` without
opening a registry, probing an engine or creating a directory. A setup control can
keep this exact location before explicitly calling `inventory(state_root)`.
The native Windows session registry remains a separate documented state owner.

`inventory(state_root)` observes local engine prerequisites/versions, capacity
and imported baselines. Its declarations are separated from observed host facts;
it does not certify guest identity or hostile-guest protection.
`baseline_approve(id, revision, license_eligible, no_charge, rationale, state_root)`
records an operator's intended-use eligibility/cost declaration separately from
the immutable baseline. Defaults never infer licensing permission.

`select(request, state_root)` resolves supported official release selectors and
ranks eligible local candidates. `launch(request, operation_id, owner,
state_root, retention="destroy")` pins that selection before creating one owned
guest. Reusing the same operation id preserves its exact revision and observes
existing work; changed inputs or ownership conflicts fail. Requests may specify
minimum memory, CPU and disk configuration, allowed host identities, explicit
hourly budget (zero by default), distribution and preferred engines. Existing
baselines are not resized or relabelled silently. Capacity observations cannot
reserve resources against other applications.

The current local launch path uses no-charge, explicitly approved QEMU/Tart
baselines on Linux/macOS. Windows native sessions stay separate until qualified.
Graphical startup still reports a display channel, not automatic OS readiness.


## Recovery

`recover(instance_id, owner, generation=None, resolution="observe", state_root=None)`
observes pending effects without replay. Changing resolutions require the current
generation. Reconciliation can retain an existing verified engine, confirm a
stopped guest, recover an exact committed capture, or validate a saved session.
Explicit resolutions can finalize a complete QEMU suspension, retain incomplete
save/capture artifacts privately, or discard an owned instance. Ambiguous state
remains retained with a named remedy. Reports include the latest 20 recovery
events; outcome and event commit atomically.

QEMU saved memory now binds its checksum to the exact executable, host kernel,
architecture and BootSpec. A mismatch fails before another engine starts.
This deliberately conservative compatibility check does not promise cross-host
migration. Original saved sessions without a receipt are not silently trusted.

Version 0.3 upgrades private registry metadata after making a consistent private
backup. Older releases cannot read the new persisted fields. Do not downgrade a
registry in place; a metadata backup does not roll back mutated VM disks.

## Readiness observations

`readiness(instance_id, owner, checks=None, state_root=None, history=False)`
reports display, OS boot, login and application stages separately. A display
handshake passes only the display stage. Caller-supplied `ReadinessChecks` use
bounded guest argv and optional expected output; they require a disclosed guest
agent. No helper is installed for an uninstrumented desktop. Inspect that desktop
externally instead. `desktop_ready` requires all four explicit stages to pass
on the same running engine generation; the caller determines what each probe
actually establishes. Guest output remains untrusted data.

Each observation is durable and names the exact baseline, instance and engine
run. History returns the latest 20 with engine-generation applicability, not a
new readiness assertion. Even matching engine identity cannot detect a guest-
initiated reboot or later app failure. Recheck before relying on readiness.

## Restricted guest web access

Import a deliberately prepared Linux QEMU baseline with `guest_agent=True`,
`network_proxy=True` and guest `/usr/bin/python3`. After exact-revision eligibility
approval, use `launch(EnvironmentRequest(..., network="internet-only"), ...)` or
`acquire(..., network="internet-only")`. The returned connection names the guest
SOCKS5 proxy. Configure guest applications for proxy-side DNS; the host gateway
independently checks destinations. No network allowance is captured into a new
instance. Offline remains the default. See [setup, protocol and limits](network.md).

Version 0.10 upgrades metadata to registry format 6 after private backup; older
versions must not open it. Offline saved-state signatures remain compatible;
restricted-network saves also bind the exact helper code. External TCP sessions
are not preserved across suspend. A failed gateway leaves no direct route.

## Task profiles and atomic files

`lib.policy("automation")` returns typed assumptions, restrictions and limits
without effects. Requests and `acquire` accept an explicit `profile`; model tasks
require prepared offline automation. `hostile-guest` is always ineligible.
See [profiles](profiles.md).

`lib.transfer(identity, direction, guest_path, owner, source=None,
state_root=None, generation=None)` stages a regular file up to 4 MiB with explicit
ownership and optional generation fencing. Declared Linux Python3/QGA is required.
Uploads never overwrite; lost acknowledgements name uncertain effects instead of
replaying them. Exports return independently checked private staging/provenance.
See [scope, prerequisites and recovery](staging.md).

## Durable tasks

`task_create(task_id, instance_id, owner, objective, context=None, max_turns=3,
verification=None, state_root=None)` records a stable owned task without a model
call. `task_control(task_id, owner, action="show", message=None,
state_root=None, after=0)` reads cursor-based progress or requests cancel, steer
or an explicit uncertainty review. `await task_run(task_id, owner,
state_root=None, intelligence=None, model=None, additional_turns=0)` runs or
explicitly continues it. All work remains on the prepared offline automation
instance and pinned engine generation. See [durable tasks](tasks.md) for limits,
known/uncertain effects, excerpted outputs and cancellation semantics.

`task_create(..., executor="guest")` opts into the disclosed prepared guest worker
and scoped host model broker. The default `host` controller remains compatible.
See [guest execution, protocol and cancellation bounds](guest-worker.md).

## Ownership coordination

`lib.lease` adds explicit bounded renewal, offer/receiver acceptance and abandoned
expired-owner recovery. Existing ownership stays unbounded until opt-in. Once
leased, guest effects need the explicit current generation; capture, preparation,
readiness, agent and task_create accept a generation keyword. Task history is
preserved and pending effects require receiver acknowledgement plus later recovery.
See [ownership semantics and compatibility](ownership.md).

## Baseline evidence and maintenance

`baseline_manage` / `baseline-manage` reports exact-revision protection, references,
provenance and observations, and explicitly retires/quarantines/purges revisions.
`baseline_observe` / `baseline-observe` records one owned prepared Linux guest’s
bounded OS/program/package facts with private identifier comparisons. Neither file
hashes nor child observations certify a secret-free parent. Stronger `unique-os`
clone requirements fail explicitly. Read [the baseline guide](baselines.md) for
prerequisites, cleanup tokens/recovery and registry format 8 compatibility.

## Official source onboarding

`source_onboard(record, name, operation_id, spec, ..., action="plan")` checks the
retained official Ubuntu catalog and returns requirements without provisioning.
Explicit apply imports verified private prepared cloud media and pins provenance.
`source_qualify(operation_id, instance_id, owner, ...)` connects a direct prepared
child’s scoped identity; request `source_identity="observed-instance"` to require
that historical evidence. See [onboarding](onboarding.md) for licensing, explicit
seed/firmware, lost-ack recovery, pin release and limits.

`source_onboard(name=NAME, operation_id=ID, action="unpin", state_root=ROOT)`
releases only that completed operation's recorded cleanup pin. It checks saved
baseline provenance and pin identity without requiring original preparation
files or today's recipe. It preserves source history and does not delete a guest
or baseline.

## Repeated measurements

`measure(baseline_id, operation_id, owner, ..., action="plan")` defaults to an
eligibility/effects plan. Explicit run creates sequential owned offline trials via
normal selection, records timing/readiness/resources and retains failures without
replay. Report stays readable while a runner is active. Capture is optional and
retains protected private images. Caller desktop-check timing requires independent
visual qualification before treating it as a rendered desktop. See [measurement
contracts](measurements.md) and [live procedures](live-qualification.md).

## Optional process adapter

`adapter_call(payload, owner, state_root=None)` validates a closed deterministic request and delegates to existing capabilities. `serve_mcp(owner, state_root=None)` runs only the optional official SDK stdio transport. See [scope and setup](adapters.md).

## Prepared operations

`diagnose`, `checkpoint`, `schedule` and `prune` use existing ownership/policy and
explicit lock-safe boundaries. `prune(dry_run=False, owner=None,
retain_on_failure_ttl=86400, staging_ttl=86400, backup_ttl=1209600,
keep_backups=1, state_root=None, media_ttl=86400)` reclaims confirmed-inactive
expired/abandoned ephemeral instances, and when `owner=None` also sweeps
confirmed-inactive orphaned private Tart VM directories (`TART_NO_AUTO_PRUNE=1`
remains enforced, with no blind `rmtree` fallback), unreferenced `.cdr`/`.iso`
scratch media older than `media_ttl`, old `staging/` entries and old
`registry-v*-before-v*.sqlite3` migration backups (always keeping the newest one),
while never pruning `persistent`/`park` instances, active leases or running,
suspended or unconfirmed-state VMs. Owner-scoped `prune(owner=...)` evaluates only
that owner's instances. Lifecycle `acquire`/`release`/`destroy` run a bounded
`maybe_auto_prune` hook for unambiguous garbage only; disable with
`SANDBOX_COMPUTER_AUTO_PRUNE=0`.
Read [diagnosis, consistency, scheduling and pruning](operations.md)
before invoking guest probes, captures or cleanup.

## Explicit remote hosts

`remote_call`/`remote-call` uses an explicit trusted profile and closed library
request. Exact installed versions, SSH keys and persistent registry IDs are pinned;
original hard host constraints remain unchanged. See [setup and uncertainty](remote.md).
