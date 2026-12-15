# CLI reference

This is the command-line reference. New to the project? Start with
[Plan your first test](getting-started.md) and [compare options](options.md).
Commands return JSON; they do not provide a graphical setup app.

The CLI reads inputs, calls [the library](01-library.md) and prints JSON. Use
`-h` for terse arguments and `--help` for complete packaged capability instructions.

```bash
sandbox-computer discover
sandbox-computer engines
sandbox-computer validate --request request.json --inventory inventory.json
sandbox-computer baseline-import probe --spec boot.json
sandbox-computer acquire --baseline probe --operation-id test-001 --owner demo --retention persistent
sandbox-computer instances
sandbox-computer exec --instance-id INSTANCE --owner demo -- /bin/sh -c 'uname -a'
sandbox-computer suspend --instance-id INSTANCE --owner demo
sandbox-computer resume --instance-id INSTANCE --owner demo
sandbox-computer destroy --instance-id INSTANCE --owner demo
```

Replace INSTANCE with the acquired identity. These commands require authorized
media and installed prerequisites; the examples do not create or download them.
Use `--stopped` on acquire before explicit first-boot onboarding. Managed commands
accept `--state-root` for a private mode-0700 registry outside the installation.

Other capabilities cover inspect, start, stop, release, lease, capture, desktop,
prepare-macos, macos-create, transfer, source-resolve and source-fetch. Read the
individual help before use. Restricted web access requires an explicitly prepared
Linux baseline; see the network section below.

For tool-free model planning or a bounded guest-only agent, install the OpenAI
extra, configure authorized credentials and use `plan --help` or `agent --help`.
A caller-owned verification JSON contains `argv` and optional `timeout`; pass it
with `agent --verification check.json`. Model credentials never enter a guest.

Success prints JSON on stdout and exits 0. Named failures print JSON on stderr
with error.code, message, remedy and details, and exit 1. Invalid invocation
exits 2. Guest exec with a nonzero guest exit also exits 1. Nothing prompts for
input, and current-directory files are read only when explicitly named.

## Request to local environment

After importing appropriate authorized media, record the exact revision's
intended-use licensing and cost determination, then select or launch:

```bash
sandbox-computer baseline-approve --baseline-id example --revision 1 --license-eligible --no-charge --rationale "Eligible intended use and no engine/media charge"
sandbox-computer inventory
sandbox-computer select --request examples/local-request.json
sandbox-computer launch --request examples/local-request.json --operation-id my-first-experiment --owner me
```

The example request needs a prepared Linux baseline with a disclosed guest agent.
Use your own request after installation. All commands accept `--state-root` for
an isolated registry. `plan` can observe this local registry when `--inventory`
is omitted; planning remains proposal-only. `launch` never accepts a supplied
inventory as authority to create a VM. Repeated operation ids retain their pinned
choice and never implicitly restart stopped work or replace destroyed work.


## Recover an interrupted operation

```bash
sandbox-computer recover --instance-id YOUR_INSTANCE --owner me
sandbox-computer recover --instance-id YOUR_INSTANCE --owner me --generation CURRENT_GENERATION --resolution reconcile
```

Use the reported generation and a matching resolution from packaged help.
`finalize-suspend` accepts only verified complete saved state.
`discard-incomplete-save` keeps partial data privately and requires a verified
still-running guest. `discard-capture` explicitly retains incomplete capture
artifacts. `discard-instance` deliberately destroys that owned instance, including
saved execution state; observation/reconciliation never implies that choice.

## Check readiness

```bash
sandbox-computer readiness --instance-id INSTANCE --owner me --checks checks.json
sandbox-computer readiness --instance-id INSTANCE --owner me --history
```

Checks JSON accepts separate `boot`, `login`, `application` objects, each with
`argv`, optional `timeout` (at most 60 seconds) and optional `stdout_contains`.
Use caller-owned probes for the conditions you need; arbitrary commands are not
assumed read-only. Omitting checks observes only the engine's display channel.
Inspect each stage status in the JSON. A historical pass is not fresh readiness.
Use `--state-root` for a separate private registry.

## Explicit restricted web access

With an already approved prepared Linux QEMU baseline that declares Python3/QGA
proxy support:

```bash
sandbox-computer acquire --baseline PREPARED_BASELINE --operation-id web-check-001 --owner me --network internet-only
```

Use the returned proxy URL inside that guest, for example
`curl --proxy socks5h://127.0.0.1:1080 https://example.com/`. This enables only
public IPv4 web ports through a checked proxy. No virtual NIC or transparent
networking is added. See [network prerequisites and limits](network.md), then
inspect and explicitly release/destroy the owned instance when finished.

## Ordinary Windows Sandbox networking

`windows-sandbox` defaults to `--networking disable`. Config/start can explicitly
use `--networking enable` for ordinary Windows networking, including possible
host/LAN access. See [commands, per-operation semantics and qualification](windows-sandbox.md#choose-networking-for-one-desktop).

## Durable task control

Use `task-create`, `task-run` and `task-control` to preserve progress and control
across caller interruptions. Creation/control are deterministic. Run is explicitly
model-backed and pins the owned prepared offline automation instance. Supply a
caller-owned `--verification` at creation for independently checked completion.
Use control with `--action cancel` or `--action steer --message TEXT` from another
terminal. A pending uncertain guest effect blocks continuation until independent
inspection and `--action review --message FINDINGS`; cancellation never implies
rollback. See [the complete task walkthrough](tasks.md) and packaged command help.

For explicit prepared guest execution, add `--executor guest` to task-create.
The same run/control commands apply; model credentials stay on the host.
See [the guest worker guide](guest-worker.md), especially admitted-batch cancellation.

## Coordination leases

Use `lease --action renew` to explicitly begin/renew a bounded lease, then pass
`--generation` for leased guest effects. Ownership changes use separate offer and
receiving accept invocations; one-step claim is retired. Expired dead-owner work
can be explicitly recovered while preserving the same guest and pending effects.
See [accepted handoff and recovery](ownership.md).

## Baseline evidence and maintenance

`baseline_manage` / `baseline-manage` reports exact-revision protection, references,
provenance and observations, and explicitly retires/quarantines/purges revisions.
`baseline_observe` / `baseline-observe` records one owned prepared Linux guest’s
bounded OS/program/package facts with private identifier comparisons. Neither file
hashes nor child observations certify a secret-free parent. Stronger `unique-os`
clone requirements fail explicitly. Read [the baseline guide](baselines.md) for
prerequisites, cleanup tokens/recovery and registry format 8 compatibility.

## Official source onboarding

`source-onboard` defaults to a plan. Explicit apply needs retained source/spec
files, stable operation identity and reviewed licensing/no-charge declarations.
`source-qualify` observes a direct prepared child; requests can require that
historical source identity. See [the complete walkthrough](onboarding.md),
including interruption recovery and explicit cleanup-pin release.

For cleanup, `source-onboard --name NAME --operation-id ID --action unpin`
uses the saved operation in `--state-root`. No record/spec, preset or original
preparation files are required; baseline retirement and physical removal remain
separate actions.

## Repeated measurements

`measure --baseline-id IMAGE --operation-id UNIQUE --owner me` defaults to a plan.
Use `--action run`, explicit read-only `--checks`, optional `--capture` and
`--runs 3` for owned sequential trials. `--action report` reads partial progress
without taking the active runner lock. Failed trials retain work and refuse
workflow replay; see [the walkthrough](measurements.md).

## Optional local harness connection

`serve-mcp --owner me --state-root /private/tool-state` starts a local stdio MCP process. `adapter-call --payload request.json --owner me` exposes the same closed deterministic library boundary without the optional SDK. See [setup and limits](adapters.md).

## Prepared operations

`diagnose`, `checkpoint`, `schedule` and `prune` use existing ownership/policy and
explicit lock-safe boundaries. Use `prune --dry-run` to preview reclaimable bytes
before removing expired/abandoned ephemeral VMs, orphaned private Tart VM dirs or
scratch storage. Read [diagnosis, consistency, scheduling and pruning](operations.md)
before invoking guest probes, captures or cleanup.

## Explicit remote hosts

`remote_call`/`remote-call` uses an explicit trusted profile and closed library
request. Exact installed versions, SSH keys and persistent registry IDs are pinned;
original hard host constraints remain unchanged. See [setup and uncertainty](remote.md).
