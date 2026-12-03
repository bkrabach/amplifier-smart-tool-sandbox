# Repeatable lifecycle and readiness measurements

Use these advanced checks to measure a known setup repeatedly. Startup time
depends on your computer, starting image and what counts as ready. A connection
opening is different from a desktop you can use.

`measure` uses normal local selection/launch and an approved exact baseline. The
default is a plan. Explicit run creates sequential offline owned clones, records
each phase durably and destroys each successful trial. No model credentials,
engine installation or guest preparation are implicit.

```sh
sandbox-computer measure --baseline-id IMAGE --operation-id measurement-001 --owner me
sandbox-computer measure --baseline-id IMAGE --operation-id measurement-001 --owner me --action run --runs 3 --checks examples/qualification/linux-gnome-readiness.json --capture
sandbox-computer measure --baseline-id IMAGE --operation-id measurement-001 --owner me --action report
```

Use an explicitly private `--state-root` consistently. One to five trials are
accepted; the default is three. Licensing, cost, architecture, engine prerequisites
and capacity use the existing authoritative selection path. The exact revision is
pinned for the series. Every mutation fences ownership/generation. Failures retain
work and stop the series.

## What the numbers mean

- Creation-to-channel includes integrity checks, independent clone creation and
  boot. It is not an engine-only startup benchmark.
- Desktop-check timing requires a responding display plus successful caller boot, login
  and application checks from the same observed run. A display or command channel
  alone never creates a desktop-check timing. Actual rendered desktop qualification
  requires independent visual evidence; session/process presence can precede first paint.
- Suspend/resume and cold-start timings describe those explicit operations.
  Successful suspension verifies the engine process was released. Timings alone
  do not establish application continuity; use independent state/process checks.
- RSS and cumulative CPU time are snapshots of the owned verified engine
  process. They are not peak usage or measurements of the entire host.
- Logical bytes and allocated storage are separate. Sparse/copy-on-write disks
  and saved memory can differ substantially. Allocated blocks are per-file
  accounting and may include shared extents, not the uniquely reclaimable host
  space. Source images remain protected.
- Optional capture requires graceful stopped consistency. Captured prepared images
  remain protected and private for review; their storage cost is returned. They
  may retain accounts/secrets and are never automatically published or purged.

Min/median/max describe these samples on this configuration. Baseline preparation,
host caches/load, engine version, declared resources and storage can materially
change results. Integrity checks remain enabled. Zero interactive prompts within
the workflow does not mean zero setup effort; failed trials explicitly require
operator intervention.

## Choose appropriate readiness checks

[The GNOME fixture](../examples/qualification/linux-gnome-readiness.json) assumes
a prepared Linux desktop, `loginctl`, an active unlocked seat0 session for
a user with UID 1000 and a GNOME shell owned
by that user. It waits for an unlocked active session, the GNOME session-running
D-Bus condition and Plymouth exit; process presence alone proved too early in live
review. It needs the listed guest utilities and installs nothing. Adapt it for
your guest. These explicit conditions establish
those particular conditions; it does not test an unrelated installed application.
Visual review is a separate qualification observation.

The fixture's login and compositor probes are single explicit guest commands with
bounded internal polling. This handles asynchronous session startup. A failed
probe is never automatically replayed by the measurement engine. Checks execute
after initial start, resume and cold start; use benign read-only commands. No
credentials or arbitrary host paths belong in them. For a headless test appliance,
use [the command-channel fixture](../examples/qualification/linux-command-readiness.json)
and report desktop timing as unavailable.

Continuity measurements are enabled by default; `--no-continuity` omits the
suspend/resume/cold-start phases. `--force-stop` explicitly permits a forced cold
stop for a suitable test appliance. It cannot be combined with `--capture`, since
forced power loss cannot be presented as graceful capture consistency.

## Interruption and failed trials

The private `sandbox-measurement/v1` journal records the planned instance identity
before creation and the phase before every effect. Identical completed retry
returns saved results. Changed inputs fail. An unfinished retry returns
`measurement-recovery-required`; it never starts another clone, reruns a guest
check or repeats cleanup.

Read the report, inspect its exact instance and use explicit existing lifecycle
recovery if necessary. Failed cleanup is retained too. Independent inspection or
manual cleanup does not rewrite the original trial as a successful measurement.
Start a new reviewed experiment with a new operation identity. Keep private raw
readiness/state separate from a deliberately sanitized shareable summary.

See [live qualification procedures](live-qualification.md). Dated values and retained findings are in [the measurement evidence](verification/measurements.json).

## Observed Ubuntu configuration

Three sequential prepared Ubuntu 26.04.1 x86-64/KVM instances used QEMU 10.2.3,
6 GiB declared RAM and2 vCPUs. A private previously reviewed desktop reference,
bounded half-second frame observation and independent review confirmed all three
accepted frames. Startup includes source integrity checks and clone/boot; host
file caches were not forcibly cleared.

| Observation | Median | Range |
|---|---:|---:|
| Creation to command channel |23.5s|23.5-28.8s|
| Creation to observed desktop frame |31.7s|31.5-37.5s|
| Suspend in separate capture/lifecycle batch |33.2s|32.9-33.6s|
| Resume to command channel in that batch |20.3s|20.0-21.8s|
| Stopped prepared capture in that batch |47.6s|46.7-47.7s|

The capture/lifecycle batch also had three trials, at its recorded programmatic
conditions. Its early visual startup fields were rejected, not merged into the
verified frame series. Each retained capture accounted for about 6.49 GiB of file
blocks; engine RSS at the accepted desktop frames was about 2.14-2.21 GiB, not
peak host memory. Captures remain protected/private. All created test guests were
destroyed and protected source hashes stayed unchanged.

Initial probes exposed two usability errors: a one-shot application check could
fail before GNOME started, while process/session checks could pass before first
paint. The public bounded probes and [display observer](../scripts/qualify-desktop-frames.py)
make those conditions explicit. Earlier failed/invalidated trials remain in the
evidence. The successful automated trials made no interactive prompts; baseline
preparation and independent image review are separate effort. These are few
configuration-specific observations, not performance targets for other hosts.
