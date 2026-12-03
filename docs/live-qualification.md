# Reproduce live qualification

Contract tests exercise library policy and synthetic providers. Live qualification
uses an installed distribution, real provider/guest and independently observed
effects. Neither automatically certifies another OS, preparation or isolation
boundary. Keep exact private receipts; publish only reviewed summaries.

## Prepare an explicit test configuration

1. Install a pinned released wheel or Git tag outside the source checkout. Read
   every command's installed help and record tool/provider/host/guest versions.
2. Obtain providers and eligible official media separately. Review licensing and
   no-charge intended use. No test procedure enables host features, reboots a
   shared host or silently installs a guest helper.
3. Use a private state root, protected pinned baseline and distinct owner/operation
   identities. Record fidelity, guest accounts and every preparation. No host
   credentials, shared workspace or control addresses belong in published evidence.
4. Record baseline artifact hashes before and after. Verify scope and capacity,
   including saved-memory/capture storage. Preserve unrelated guests and services.

[Official onboarding](onboarding.md) covers prepared Ubuntu server cloud images;
[the existing desktop/application procedures](qualification.md) cover installation
and real application journeys. They are different fixtures.

## Repeated desktop or command measurements

Use [the measurement walkthrough](measurements.md) with the explicit
[GNOME](../examples/qualification/linux-gnome-readiness.json) or
[headless Linux](../examples/qualification/linux-command-readiness.json) checks.
Adapt user IDs, commands and expectations to your own prepared guest. Read-only
bounded waiting inside a caller probe is explicit; the engine never retries a
failed phase automatically.

For a desktop claim, retain both stage results and independently reviewed display
captures. Check that frames show the intended user desktop rather than boot,
greeter or lock screens. Record display-capture overhead in timings. A command
channel or translated application is insufficient proof of a native desktop.
Report each sample and configuration, allocated/logical storage and sampled
resources; do not generalize a few measurements into universal startup claims.

## Observe a rendered desktop

The opt-in [display observer](../scripts/qualify-desktop-frames.py) combines the
caller’s programmatic checks with bounded QEMU frame observation. Supply a private
P6 PPM reference that you have already visually verified as the intended logged-in
desktop, at the same resolution and appearance as the test fixture.

```sh
/path/to/installed/python /path/to/checkout/scripts/qualify-desktop-frames.py --baseline IMAGE --operation-id visual-001 --owner me --state-root /private/test-state --checks /path/to/linux-gnome-readiness.json --reference /private/known-desktop.ppm --output /private/new-visual-receipt.json --runs 3
```

The example checks static wallpaper and left-dock regions at half-second intervals
after the guest conditions pass. Its normalized regions and RGB thresholds are
specific to this example; adapt them for another desktop rather than treating them
as universal detection. Each trial uses a fresh owned guest, keeps frames private
and destroys the successful guest. The source is rehashed; there is no guest
preparation, model call, external service or media redistribution.

GNOME/session/process conditions can precede first paint: live review found both
splash and black frames after such conditions passed. Inspect every accepted frame
independently before calling its timing rendered-desktop evidence. Reference matching
is an observation aid, not OS/kernel attestation. Timing includes integrity checks,
clone/boot, caller probes, camera polling and capture overhead; report the observation
resolution and preparation. A private reference image is not bundled with this repo.

Pin this harness to the matching installed release: it uses an explicit test-only
patch at the private observation boundary. Failed comparisons/operations retain the
measurement, guest and frames for review; do not blindly rerun the same identity.

## Caller death after a real guest effect

The opt-in [interruption harness](../scripts/qualify-measurement-interruption.py)
requires an already approved offline Linux baseline with explicit Python3/QGA.
Run it with that release's matching installed tool, outside the checkout:

```sh
/path/to/installed/python /path/to/checkout/scripts/qualify-measurement-interruption.py --baseline IMAGE --operation-id interruption-001 --owner me --state-root /private/test-state --output /private/new-receipt.json
```

The harness deliberately uses a test-only patch at a private library boundary;
pin its checkout and installed version together. It starts one owned guest via
normal selection, appends a generated constant to a scoped guest `/tmp` file, and
exits its caller process after that effect but before the phase acknowledgement.
It then reads the actual guest independently, verifies retry is refused, verifies
the effect remains exactly once, explicitly discards only that test instance and
rechecks the protected baseline. No model, provider installation, media download
or host credential enters the guest.

A successful receipt is created with mode 0600 and refuses overwrite. The
historical unfinished measurement remains retained; independent test cleanup does
not label it completed. If qualification fails, inspect the saved measurement and
exact instance before any further action. Failures retain work and no unrelated
resource is cleaned up. A cleanup interruption needs the normal explicit recovery
path, not a repeated full harness run.

## Caller death while saving or restoring execution state

The opt-in [lifecycle interruption harness](../scripts/qualify-lifecycle-interruption.py)
uses one new owned offline Linux QEMU guest with explicitly prepared Python3/QGA
and at most 1024 MiB RAM. Use an existing eligible baseline; the script installs
no provider, media, guest helper or model access. Run the matching release's
installed Python from outside its source tree:

```sh
/path/to/installed/python /path/to/matching/source/scripts/qualify-lifecycle-interruption.py --baseline IMAGE --revision 1 --operation-id saved-state-001 --owner me --state-root /private/test-state --output /private/new-recovery-journal.json
```

This deliberately terminates qualification callers after a sealed memory save
but before its publication, after completed save publication, and after provider
restore but before its registry acknowledgement. These are version-pinned,
test-only patches, not production fault-injection APIs. Each pending action
must refuse retry. Unpublished saved memory needs explicit finalize-suspend;
completed saves and the verified restored process use explicit reconciliation.
Stale generations and a foreign owner must remain fenced.

Independent guest reads compare boot identity, a process's birth identity, an
advancing in-memory counter and an fsynced disk proof. The restore window is
also observed directly through the exact verified provider before library
reconciliation. Check the original saved provider process is released and the
same single restored provider remains. No cold boot or guest write substitutes
for restoring RAM.

The mode-0600 journal is reserved before guest creation and updated durably with
the exact phase, instance, script hash and private guest/recovery observations.
Failures retain work; inspect that journal and the exact instance before recovery.
Existing output or operation identities refuse another run. A successful run
explicitly destroys only its new guest, rechecks the protected baseline and
checks prior instance records are unchanged. Raw journals contain private
identifiers and belong outside publication. See [dated results](verification/lifecycle-interruption.json).

This covers three prepared Linux QEMU acknowledgement windows. It does not
establish host-crash recovery, all mid-transfer failures, another provider or
guest, desktop readiness or malicious-guest containment.

## Instrumented Linux appliance

[The fixture builder](../scripts/build-linux-probe.py) accepts trusted local
BusyBox/QGA inputs and the host's matching native library/module dependencies.
Its initramfs is deliberately instrumented, not a pristine distribution desktop.
Use it on the matching architecture; running native `ldd`/`modprobe` over foreign
binaries is not a cross-build workflow. A privately built matching x86 appliance
can be moved to an ARM host for explicit TCG testing; do not publish the generated
kernel, VM disk or third-party media here.

For saved-state qualification, independently compare boot identity, a process's
birth identity and advancing RAM state across suspend/resume; observe provider
process release. Separately cold boot and check disk persistence/RAM loss. Reject
native execution requirements when using emulation. Test failures and unsupported
provider operations stay visible. See [the platform assessment](platform-assessment.md).

## Optional local MCP adapter

Install the matching release with the `mcp` extra. Using the official SDK client
and `StdioServerParameters`, launch `sandbox-computer serve-mcp --owner OWNER
--state-root PRIVATE_STATE`. List tools; read `help("serve-mcp")`; compare
`discover` and `sandbox_call({"operation":"policy"})` with the ordinary library.
List the closed schema; confirm owner/state overrides and unknown operations fail.

On an explicitly eligible prepared offline baseline, call sandbox_call with
operation launch, a typed request, candidate_id, stable operation_id and persistent
retention. Save the returned instance/generation; identical retry must return it.
Execute a harmless unique guest file write through MCP, then independently inspect
its bytes through the ordinary library. Refuse a wrong-owner server and stale
generation; independently confirm unchanged bytes. Close stdio and verify the
guest remains; use a fresh server to explicitly destroy that exact owned instance
with its current generation. Rehash protected sources. Retain failed/uncertain
identities for inspection rather than replay. See [dated result](verification/adapters.json).

## Diagnosis, checkpoints and one-shot jobs

Use an installed matching release and eligible offline prepared Linux Python/QGA
guest. Compare fixed diagnose probe facts with independent guest reads; missing
distribution files on an instrumented fixture must be reported as unavailable.
Queue a due diagnosis, run explicitly, then confirm identical retry returns saved
result. Check a future queued job has no effects and can be cancelled. Start a
real bounded lease, queue a job, allow actual wall-clock expiry and verify due
dispatch refuses while observation still works. Explicitly recover ownership.
Queue another job then change instance generation; dispatch must refuse it.

Write/fsync a unique harmless disk proof in the owned guest, then explicitly stop
it. Plan a checkpoint and inspect its stopped-disk/no-RAM/prior-shutdown limits.
In a qualification-only child process, wrap the existing capture boundary to
terminate with os._exit after capture returns but before checkpoint acknowledgement.
Read the pending checkpoint; repeated apply must refuse. Independently inspect/
recover any exact pending lifecycle effect, then reconcile with the current
generation. Exactly one generated protected capture must exist and its hashes
must match. Boot an independent fresh clone and read the expected disk bytes.
Never relabel forced shutdown as guest-consistent.

Repeat caller termination at the scheduler acknowledgement boundary after its
checkpoint returns. Run-due must refuse replay; inspect the exact completed
checkpoint then reconcile the schedule without new capture. Retain useful failures
and private images, explicitly destroy only owned test guests, and rehash protected
originals. Ordinary production use never injects process termination. See [dated
evidence](verification/operations.json) and [usage](operations.md).

## Explicit trusted remote hosts

Install matching release wheels on caller and already trusted destination. Set up
an independently verified SSH key/trust file and persistent inventory host ID;
keep real profiles, addresses and outputs private. Record original protected
baseline hashes and confirm there is no other owned trial guest. Compare remote
inventory/policy with the destination's ordinary installed library. A separate
empty private registry can qualify discovery without opening an older runtime.

Use a valid incorrect test host key, wrong registry pin and wrong protocol SDK
version; each must refuse before guest dispatch. For an independent no-write
check, hash the database bytes directly, without constructing Store in the hash
helper itself. Preserve hard request host_ids and verify wrong-host selection
refuses without routing elsewhere. Explicitly approve eligible/no-charge existing
fixture media; no provider or media install is part of transport qualification.

For actual lost response, a qualification-only executable on the trusted account
can call ordinary remote.serve after wrapping lib.adapter_call: call the original
once, then os._exit before its returned result is framed. Point a separate explicit
profile at that owned wrapper. First launch must complete; caller receives a named
transport failure. Independently inspect the deterministic planned instance on
the same host. Only after finding the exact running identity, retry identical
launch through the normal installed executable; exactly one instance must remain.
Never generalize launch identity retry to arbitrary execute. The wrapper is not
a product API, deployment service or automatic crash-injection path.

Check wrong owner/stale generation, then a harmless fsynced guest disk proof with
independent destination-library byte verification. Inspect actual interface types,
flags, addresses and routes; inactive software tunnels are not physical NICs.
Suspend/resume must retain boot/RAM-only proof while releasing the provider; an
explicit cold restart keeps disk but loses RAM-only proof. Explicitly destroy only
the trial guest. Rehash protected originals with durable per-image progress; large
read-only verification must not become an invented pass when a caller times out.
Retain failures and original receipts privately. See [dated evidence](verification/remote.json).
