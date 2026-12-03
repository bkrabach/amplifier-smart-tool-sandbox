# Changes

## 0.21.0

- Built-in Windows Sandbox now reads “Desktop lifecycle verified,” scoped to its
  repeated checked workflow on one configuration. Isolation and recovery limits
  remain visible; historical failures stay in the evidence.
- Website and entry guides explain setup, clean/prepared images, saving versus
  restarting, and host/guest choices in everyday language. A comparison applies
  the same completion standard to every implemented and assessed option.
- VM software is now called an engine. Discovery uses `engines`; public JSON uses
  engine names. Legacy command/import/input aliases, registry serialization,
  approval/retry identities and signed network sources preserve saved work.
  See docs/terminology.md for output-key changes and compatibility exceptions.


## 0.20.0 — reproducible saved-session recovery checks (preview)

- Add an opt-in Linux QEMU qualification script that terminates its callers at three save/restore boundaries, retains a private progress journal and requires explicit reconciliation before retry.
- Include public qualification/support scripts in the source archive and fail the publication check when a current script is missing.
- Independently compare guest boot, process birth, advancing RAM state and disk proof; verify provider release, the same single restored provider, ownership/generation fences and scoped cleanup.
- Keep ordinary runtime behavior and registry formats unchanged. Live evidence remains specific to the tested prepared fixture.

## 0.19.0 — Windows native permission checks (preview)

- Load the built-in Windows PowerShell security module explicitly when checking the native registry's permissions. Inherited PowerShell module paths can otherwise prevent a restricted directory from being checked.
- Preserve owner and access restrictions, stable native operation identities and explicit failure before launch when privacy cannot be established.
- Capture native client output through temporary files so a desktop inheriting output handles cannot hold acknowledgement or timeout handling open. Bound each returned stream to 1 MiB.
- Retain the renewed Windows Sandbox results separately from earlier client failures; automatic lifecycle qualification remains conditional on the actual installed client.

## 0.18.0 — explicit trusted remote hosts (preview)

- Route closed deterministic library calls through explicit SSH trust/key profiles with no inherited forwarding/proxy configuration.
- Check exact SDK version and original persistent registry identity before state migration or guest dispatch; retain ownership, hard host scope, policy and no-replay errors.
- Assess additional provider paths individually; add no automatic cloud spending, provider installation or cross-host RAM migration.

## 0.17.0 — diagnosis, checkpoints and one-shot schedules (preview)

- Add metadata observation and explicit fixed read-only prepared Linux diagnosis, without repair or model calls.
- Journal stopped-disk checkpoints with private protected lineage and explicit no-RAM/prior-shutdown limits; reconcile committed captures without replay.
- Queue one-shot diagnosis/checkpoint jobs with explicit run-due, owner/generation/lease checks and durable no-replay recovery. No daemon or automatic provisioning.

## 0.16.0 — local MCP integration (preview)

- Add an optional official MCP 2.x stdio adapter with canonical help, discovery and closed deterministic library calls.
- Bind owner/state at process startup; preserve library leases, generation fencing, named errors and no-replay recovery. No host shell, network listener or model calls.
- Keep the ordinary library/CLI usable without the optional SDK. State formats remain core8/task2/measurement1.

## 0.15.0 — maintenance and release policy (preview)

- Define provisional API/artifact compatibility, tested configuration boundaries, latest-preview fixes and private state format/backup requirements.
- Make maintainer governance, contribution/support limits and reproducible release gates explicit; preserve published tags/assets and fix forward.
- Preserve runtime behavior and core8/task2/measurement1. No new provider, model cost or support promise.

## 0.14.0 — repeated measurements and live qualification (preview)

- Add plan/run/report for sequential owned offline lifecycle/readiness/storage measurements, durable no-replay journals and read-only progress during an active runner.
- Distinguish caller desktop-check timing from independently verified rendered desktops; capture keeps protected private prepared revisions. Failed phases retain work.
- Publish read-only readiness fixtures and an opt-in actual caller-death/guest-effect qualification harness. Core8/task2 stay unchanged.

Validation: 291 Linux tests, Mac289+2Linux-onlyskip; installed3-trial KVM/TCG, Ubuntu capture/lifecycle and independently reviewed rendered-desktop series; public actual process-death and visual-observer harnesses; live progress, cleanup and protected hashes. Earlier false readiness findings remain retained. See docs/verification/measurements.json.

## 0.13.0 — platform assessment and CPU emulation (preview)

- Qualify x86-64 Linux CPU emulation on ARM64 with explicit TCG/native request distinctions, disk work, saved process/RAM continuity, cold restart and cleanup.
- Publish individual Windows ARM, HVF, Intel macOS and persistent Windows-host assessments with unavailable prerequisites retained. No new native Windows Sandbox work.
- Preserve runtime API/core8/task2; source-backed coverage distinguishes upstream possibilities from this tool’s evidence.

Validation: installed live instrumented Linux TCG checks and all protected baseline hashes passed; exact limits and fixture findings in docs/verification/platforms.json.

## 0.12.0 — pinned source onboarding (preview)

- Connect retained official Ubuntu catalog/media to protected private prepared cloud baselines with explicit licensing, seed/firmware provenance and cleanup pins.
- Journal imports before effects, reconcile a unique committed provenance token after lost acknowledgement and retain ambiguous partial work without reimport.
- Explicitly qualify a direct prepared child and let requests require historical observed source identity. Refuse unobserved or unrelated lineage.
- Core registry format 8 backs up and rejects older writers; task schema 2 and default request identities remain compatible.

Validation: 281 Linux checks, macOS 279 plus two Linux-only skips; installed actual importer process death/reconciliation, offline Canonical cloud preparation/identity, unobserved-source refusal, qualified request launch/retry, retained startup timeouts and explicit recovery, cleanup and protected-image hashes. See docs/verification/onboarding.json.

## 0.11.0 — baseline evidence and maintenance (preview)

- Add protected revision maintenance, explicit retirement/quarantine, reference-aware token-fenced cleanup and retained provenance tombstones. Clone/import/selection share the baseline lock.
- Add bounded prepared Linux instance identity/program/package observations, private keyed identifier comparisons and explicit retained-private identity policy. Refuse unsupported unique OS identity guarantees.
- Upgrade core metadata to format 7 after private backup; older writers refuse it. Preserve default request/launch fingerprints and task schema 2.

Validation: 266 automated checks; installed artifact/help and live qualification recorded in docs/verification/baselines.json. Two installed Ubuntu clones passed scoped identity/inventory, retained OS identity/distinct firmware, reference/retirement/quarantine refusals, physical cleanup/tombstone, original hashes and cleanup. One retained storage-backend interruption recovered explicitly.

## 0.10.0 — coordination leases and accepted ownership (preview)

- Add explicit optional lease renewal/expiry, offers, separate receiving-owner acceptance, withdrawal and expired abandoned-owner recovery. Preserve one instance and retained known/unknown work; no automatic reaping or replacement.
- Require current generations for leased effects, hold associated task locks through transfer and atomically transfer applicable inactive task ownership/history. Task creation holds the instance lock; stale provider tasks remain stale.
- Require receiver acknowledgement of pending effects without clearing them. Keep historical reads/cooperative task cancellation available after expiry.
- Retire provisional one-step claim with handoff-acceptance-required; use offer/accept. Core registry upgrades to format6 after private backup and rejects0.9/earlier readers. Task schema stays2 and default operation identities remain compatible.

Validation: 254 automated checks; installed uncertain-write handoff/review with one effect, old owner/generation denials, suspended guest handoff with same boot/process/RAM counter, real60-second expiry while guest kept running, actual owner-process exit, explicit recovery and task continuation on the same VM, cleanup and protected baseline hashes. See docs/verification/leases.json for platform, packaging and trust limits.

## 0.9.0 — prepared guest worker and scoped model broker (preview)

- Add explicit task executor=guest for disclosed prepared offline Linux Python3/QGA. A resumable worker and journal run inside the guest; bounded tool-free model access remains on the host without forwarding credentials or adding networking.
- Pin helper/session/sequence, journal whole batches and each command before effects, retain pending state between commands and return saved acknowledgements for identical completed envelopes.
- Reconcile host/guest journals only on explicit review. Cancellation stops new batches; an admitted batch can finish up to three commands. Independently validate protocol/bounds and caller verification before success claims.
- Back up task schema1 before schema2; older task readers refuse it. Preserve core registry format5 and legacy default identities. Reject malformed completion before guest dispatch.

Validation: 245 Linux checks; installed actual lost acknowledgement/deduplication, guest worker killed mid-batch, absent later effect, blocked replay, explicit review, independent verification, guest absence of host credentials/route, three-call actual model task with retained invalid completion and check-only continuation, exact exported bytes, crossprocess cancellation/admitted-batch checks, owned VM cleanup and unchanged baseline hashes. See docs/verification/guest-worker.json for platform, packaging and remaining limits.

## 0.8.0 — durable guest task control (preview)

- Add stable task creation, journalled progress, cooperative cancellation, data-only steering and explicit continuation budgets.
- Persist pending commands before guest effects and known results after acknowledgement. Process loss leaves uncertainty and blocks continuation until independent inspection/review; saved commands are never automatically replayed.
- Pin owner/provider generation, refuse duplicate runners, retain bounded result excerpts with full text hashes/counts and distinguish caller verification from model assessment.
- Keep deterministic creation/control free of model credentials. Model calls remain tool-free, offline guest execution remains explicit and cancellation never implies rollback.

Validation: automated contract/failure checks, installed actual guest effect followed by runner process death, blocked continuation, explicit review and independent verification; separate-process CLI cancellation, durable cursors and a real three-call model task with independent content/export checks. See docs/verification/tasks.json for exact scope and release checks.

## 0.7.0 — explicit task profiles and atomic staging (preview)

- Carry installer/automation profiles through requests, inventory, selection and
  owned instances. Refuse the unavailable hostile-guest profile even when supplied
  inventory claims support. Model tasks require a prepared offline automation instance.
- Replace check-then-open guest file transfer with a one-shot Linux Python3/QGA
  helper using openat2 and held descriptors. Uploads publish anonymous files to new
  names atomically; exports read one held regular file. No weaker fallback.
- Bound transfers to 4 MiB, independently check exported count/hash, retain private
  provenance and fence ownership/generation. Lost upload acknowledgements report
  uncertain effects and expected hashes without replaying the write.
- Upgrade private metadata to format 5 after backup. Preserve existing default
  request identities and exact-revision approvals; enabled preparation flags are
  never discarded for compatibility. Do not use 0.6 or earlier on upgraded state.

Validation: 222 automated tests and live Linux ARM64/KVM checks for 4 MiB round
trip, refused overwrite/link/FIFO/mount crossing, concurrent path mutation and
lost acknowledgement recovery. Guest root/kernel remains trusted for these
filesystem observations; no hostile-kernel or hypervisor certification is claimed.
See [the staging evidence](docs/verification/staging.json).

## 0.6.0 — restricted web access (preview)

- Add explicit Linux QEMU SOCKS5 web access through a disclosed prepared Python3/QGA guest helper and a bounded virtio serial channel. No guest NIC, host listener/mount/credential, NAT fallback or weaker QEMU process filter.
- Check every destination/DNS answer, pin public IPv4 web connections and deny private/host/metadata/IPv6/other-port traffic. Keep host and guest transport parsing bounded.
- Record and release the owned gateway on stop/suspend/destroy; fail closed on helper loss. Preserve guest RAM/boot continuity through suspend while external TCP sessions reconnect without request replay.
- Use named libc pidfd interfaces when portable Python lacks bindings; preserve verified atomic helper shutdown.
- Upgrade private metadata to registry format4 with a consistent private backup. Do not open upgraded state with0.5 or earlier. Existing offline saved-state signatures remain compatible; network saved-state receipts also pin the helper implementation.

Validation: 202 automated tests; live HTTPS/content/concurrency, destination denials, helper loss, suspend/restart and cleanup; installed connected request/retry/recovery, default-offline captured clone and injected gateway-launch interruption. Exact platform/CI and security limits remain in the dated evidence.

## 0.5.0 — installer inputs and real applications (preview)

- Copy and checksum explicit Tart installer input files in the immutable baseline; attach only read-only virtual disks. Reject links, devices and option-delimiter paths.
- Strip installer/input media from Tart captures as already done for QEMU. Keep preparation labels separate from verification.
- Verify official Firefox installation/signing and GUI fixture on macOS, retaining its failed headless CLI limitation. Verify 7-Zip privilege failure, explicit guest UAC repair and archive round trip on Windows.
- Verify independent prepared clones without installer input media, unchanged protected minimal baselines and test-instance cleanup. Windows evaluation licensing remains explicitly unqualified.


- Preserve ownership evidence through partial storage removal. Report `destroy-incomplete` and explicitly recover only the exact recorded private empty directory after a lost final removal; retain populated or replaced unmarked storage.

## 0.4.0 — readiness and desktop qualification (preview)

- Observe display, OS boot, login and application checks independently; record durable results scoped to an exact instance and provider generation. Historical success is never a fresh readiness assertion.
- Keep uninstrumented desktops uninstrumented: guest command checks report unavailable without an explicitly disclosed agent.
- Accept empty successful acknowledgements from native Windows start/stop/connect commands while still checking session presence/absence. Lists still require valid JSON.
- Recognize the Windows OWNER RIGHTS permission entry only when the actual owner is independently the current user, SYSTEM or Administrators; broader entries and foreign owners still fail.
- Verify official Ubuntu desktop installation, a real missing-dependency failure, retained failure, offline repair, functional application checks, prepared clone persistence and unchanged minimal-baseline hashes.
- Record the bounded two-host native Windows retry: an actual restricted desktop and guest/network checks succeeded on one host; the modern client became unhealthy after close, so automatic native lifecycle remains experimental.


## 0.3.0 — explicit operation recovery (preview)

- Record pending lifecycle/preparation/capture effects before provider operations.
- Reconcile verified existing processes after lost start acknowledgements; never start a replacement automatically.
- Seal QEMU saved memory with integrity and exact runtime/configuration receipts. Reject corrupt, incompatible or older unsealed saves before starting a provider; finalize complete migrations after lost exit acknowledgements.
- Recover captured baseline identity through a unique lineage token instead of recapturing. Record bounded durable recovery history with atomic state/event commits.
- Require owner/generation fencing for changing recovery; retain ambiguous outcomes and partial artifacts. Use verified Linux process handles for helper cleanup.
- Back up pre-versioned registries privately before upgrading, reject future registry formats and name corruption errors without replacing data.

Registry compatibility: 0.3 adds persisted fields older releases cannot read. Do not share an upgraded registry with 0.1/0.2 or downgrade it in place. Registry backups preserve metadata, not a rollback of guest disks. Old unsealed QEMU saved sessions remain retained and require explicit inspection; no cold-boot fallback occurs.

Validation: live Linux interruption/reconciliation, corrupt-save refusal, original boot/PID/RAM continuity, capture acknowledgement recovery, independently booted captured content and verified cleanup. The full failure matrix and additional provider journeys remain in the backlog.

## 0.2.0 — local request workflow (preview)

- Connect observed local inventory to deterministic selection and owned creation.
- Check minimum resources, host scope, distribution, cost and provider preferences.
- Require explicit per-revision intended-use licensing and no-charge declarations.
- Commit the selected revision before effects; retries preserve identity and reject changed inputs, stale owners and legacy-operation collisions.
- Let model planning observe local inventory without a supplied inventory file.
- Track all authorized follow-up work in the prioritized delivery backlog.

Validation: 133 tests, development checks, and a live Linux ARM64 request/guest-command/retry/rejection/cleanup journey. Other live paths remain qualified only as separately documented. This is a provisional API release.

## 0.1.0 — initial public preview

Managed QEMU/Tart lifecycle, constrained model planning/guest tasks, experimental built-in Windows Sandbox, official-source resolution, packaged help, CI and GitHub Pages. Dated live observations and limits are in docs/verification/preview.json.
