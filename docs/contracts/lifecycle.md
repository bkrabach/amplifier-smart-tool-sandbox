# Sandbox Baseline and lifecycle

**Owner:** Codex in this continuation; Brian owns direction. **Consumers:** callers, engine owners, verification owner.

An OS source is installation media. A baseline is an immutable versioned installed state, with lineage, configuration, source identity, verification and engine compatibility. An instance is an independent mutable environment. A checkpoint belongs to an instance; a saved session contains restorable running state. Never boot a protected baseline directly. Capture from a consistent quiesced state. Current captures retain private accounts/identity; automatic secret removal and unique OS identity are unavailable. Stronger unique-os requests must fail explicitly. Capture does not imply verification or redistribution permission.

Acquire creates a fresh clone or explicitly reuses a compatible named instance. Reuse must respect ownership, lease, policy and fidelity; a modified instance never qualifies as pristine. Use copy-on-write where supported. Release applies the declared retention policy (destroy, retain on failure, park, persistent). Destroy is scoped to owned managed resources and verifies removal. Evidence requested for retention survives destruction.

For engines declaring the corresponding operation, stop gracefully shuts down and retains disk; start cold boots. Suspend persists execution state to disk and releases guest RAM and CPU; resume restores that state. Unsupported suspend fails without silently shutting down. An unavailable operation returns a named failure. Built-in Windows Sandbox offers neither durable suspend/resume nor baseline capture; an uninstrumented Tart guest requires shutdown inside its desktop, while engine stop requires explicit force. No public pause operation. Park may allow disk-only preservation only when explicitly permitted. Saved-state compatibility, storage cost and security must be reported. Checkpoints distinguish disk-only, crash-consistent and guest-consistent properties; live-state cloning is not promised universally.

**Checks:** independent clone mutations, baseline unchanged, interrupted capture, lease conflict, suspended open process restored, host resource reduction measured, incompatible saved state, graceful stop, retained failed instance, verified destruction. **Open:** engine-specific snapshot implementation, retention defaults beyond disposable-first, unattended recurring scheduling. Explicit one-shot jobs are implemented below.

## Clean image fidelity

A fresh clone is clean relative to its baseline; it is not necessarily an untouched operating system. Every baseline declares whether it is at first boot, minimally onboarded, or prepared with additional software. Record accounts, onboarding choices, guest agents, developer tools, settings and other deviations. A request for an out-of-box installation test must reject a baseline whose added dependencies could conceal installation failures. Desktop and automation helpers must be disclosed; select a less instrumented baseline when the test requires it.

## Observable lifecycle

Before creation, return the selected baseline revision, resolved guest identity, required policy, retention choice and supported operations. Acquisition completes only when the requested desktop or command channel is usable; a running VM alone is insufficient. Return a stable instance identity and connection details. A timeout returns a reconcilable operation identity and known resource state. Inspection distinguishes running, stopped, suspended, failed and unknown states; it must not infer destruction from an unreachable engine. A failed suspend preserves the last observed state and reports recovery options without claiming that RAM was released.

**Additional checks:** run an installer requiring an absent dependency against both minimal and prepared baselines; detect the difference. Lose the acquisition acknowledgement and recover the same instance without creating a second one. Suspend a process with unsaved state, resume it, and inspect both that state and host resource use.

## Delivered coordination scope

New QEMU guests retain the exact selected engine tools across cold restart,
suspend/resume and stopped capture. A changed caller preference cannot replace
them. Included executable, library/data and saved-memory identities are verified
at their use boundaries; unknown or changed inputs preserve the guest for
recovery. Existing legacy saved-state signatures remain valid under their prior
checks. Current process and saved-state receipts own this binding; inspection
exposes retained included-prefix dependencies even without a live process, and
destroyed guests release them. No separate receipt store or cleanup owner is added.

Cleanup of a completed source import uses its recorded operation and exact
baseline/pin identity after SDK or engine updates. It does not require the
original preparation files or reselect today's recipe. Unknown or inconsistent
records remain retained. Releasing that source pin preserves provenance and
observations; instance ownership, baseline protection, retirement and fresh-state
physical cleanup checks remain separate requirements.

Optional [coordination leases](../ownership.md) gate new library effects by
trusted owner label, expiry and explicit generation. Transfer requires receiving
acceptance, excludes active task runners and retains unresolved state. Expiry
never implies stop/destruction or revocation of external desktop access. Strong
multiuser authentication is outside this local private-registry contract.

## Implemented stopped checkpoints and one-shot schedules

Checkpoint wraps exactly one ordinary stopped capture per durable identity. It
never stops a running guest. Consistency is explicitly stopped-disk with prior
graceful shutdown unattested; no RAM or in-place rollback is implied. New
protected private baselines preserve lineage and ordinary cleanup restrictions.
Unacknowledged capture is inspected/reconciled, never repeated. Opt-in schedules
only dispatch fixed diagnosis or stopped checkpoint after explicit run-due, with
current owner/generation/lease checks and no daemon/model/provisioning. See
[operation contracts](../operations.md) and [dated evidence](../verification/operations.json).
