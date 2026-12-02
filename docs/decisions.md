# Sandbox direction and decisions

## User-confirmed direction

- Repository target `bkrabach/amplifier-smart-tool-sandbox`; general hardware-adaptive environments, including cross-OS and cross-architecture where feasible.

- Free local options and interactive desktop access; clean OS software verification and safe agent/experimental operations are first-class.

- Capture prepared states for repeated fresh instances; reuse, suspend to disk, resume and stop. Suspend must preserve running state and free host RAM/CPU; stop/start retains disk and cold boots. No need for public pause. The accepted sequencing permits the desktop prototype before its separate continuity verification.

- Use current stable OS knowledge, Smart Tools and Creator conventions, and Converge for design and ongoing work.

- Include built-in Windows Sandbox as an opportunistic Windows-host option, with explicit feature/setup and lifecycle limits. Research current Microsoft guidance; do not assume a restart or a separate Windows VM installation is always necessary.

## Proposed technical bets (not blanket approval)

The accepted 2026-12-02 S0 assignment uses Creator's Python/uv scaffold for the
local foundation. The provisional distribution and CLI name is `sandbox-computer`
(no local command or PyPI collision found on that date); the repository target is
unchanged. No remote or registry entry has been created. These internal choices
remain reversible within S0. [Acceptance scope](agreements/2026-12-02-s0.json).

- Python/uv, Creator scaffold, Tart first on Apple Silicon; QEMU/KVM/libvirt on Linux x86-64 next. Validate real provider licensing, OS support and suspend semantics before relying on them.

- Deterministic policy enforcement and resolver validation, model-backed `plan` initially; later prepare/diagnose/assess if evidence warrants. A delivered Smart Tool must include a real model-backed capability; invoking it is optional and deterministic operations need no model credentials. Optional thin integrations; no mandatory daemon or cloud.

- Local-only first, host-aware identities to permit later federation. Reuse Digital Twin Universe where its contracts fit rather than duplicate functionality; investigate before Incus investment.

- Immutable baseline revisions and managed registry with lease/reconciliation semantics. Measure benefits before committing to performance targets.

## Open consequential choices

- Threat model and network/credential mediation for autonomous agents; which providers can enforce which policies. Owner must approve stronger guarantees before those claims ship.

- License and distribution decisions, especially guest OS media and commercial provider terms; no automatic redistribution or spending.

- Exact package/command identity, public/private repository and publication authority, named component owners and budgets. No publication or ownership handoff has been authorized by this packet.

## Release identity evidence

The earlier packet listed exact OS release versions without retained supporting source extracts or verified images. Those versions are withdrawn as established facts. Brian's correction that current releases must be checked remains governing direction. Resolve current official release, media, architecture, build and host compatibility before selecting or validating an image; retain the source and retrieval date in the working record.

## Proposed bets and reconsideration

| Bet | Reason and scope | Tradeoff and reconsideration condition |
|---|---|---|
| Apple Silicon clean desktop first | Addresses the original installation-testing need with one complete path | Does not establish cross-platform coverage. Reconsider the first provider if free intended-use licensing, fidelity, desktop control or required restrictions fail. |
| Tart as an initial candidate | Explore whether its workflow reduces provisioning and clone effort | Candidate only; support and licensing are unverified here. Compare alternatives against the same journey before commitment. |
| QEMU/KVM/libvirt as a later x86-64 candidate | Explore a separate native guest route on suitable Linux hardware | Adds host setup and a second provider. Reconsider if setup cost outweighs the additional verified coverage. |
| Library-first Python/uv and thin adapters | Make domain behavior reusable across callers | Confirm current Smart Tools and Creator requirements before fixing packaging or public interfaces. |
| Model-backed planning, optional to invoke | Reduce the expertise needed to express a feasible request while satisfying the Smart Tools requirement for embedded intelligence | Constrain the model's execution authority as well as validating its output. Reconsider the chosen smart capability if planning adds latency or ambiguity without reducing user effort. |
| Immutable baselines and managed instance identity | Enable repeatability and continuation | Validate storage, identity regeneration and recovery costs. Reconsider caching strategy if savings do not materialize. |

Provider experiments may resolve implementation choices within an authorized assignment. Changing a shared product promise follows the agreement process in the verification contract.

## Continuation reconciliation on 2026-12-02

The recovered user messages confirm the direction above: free interactive desktops (messages 1–5), portability across harnesses (7), hardware-adaptive environments and safe agent experiments (9), reusable prepared states and resource-releasing continuity (11), current release discovery, suspend rather than pause, and Converge (13). Message 17 requests review before commitment. The historical assistant's provider recommendations, coverage tables, performance figures and release assertions remain proposals or unsupported claims; they do not establish acceptance or live behavior.

The request to resume advanced the review. Brian subsequently accepted the three
recommended defaults and the bounded S0 assignment with “Yes, go for it.” The
acceptance record pins that reviewed packet. Provider installation, VMs and
publication remain outside S0; routine implementation choices within its scope
belong to its executor.
