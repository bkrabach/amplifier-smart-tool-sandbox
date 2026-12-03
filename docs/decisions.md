# Sandbox direction and decisions

## User-confirmed direction

- Repository target `bkrabach/amplifier-smart-tool-sandbox`; general hardware-adaptive environments, including cross-OS and cross-architecture where feasible.

- Free local options and interactive desktop access; clean OS software verification and safe agent/experimental operations are first-class.

- Capture prepared states for repeated fresh instances; reuse, suspend to disk, resume and stop. Suspend must preserve running state and free host RAM/CPU; stop/start retains disk and cold boots. No need for public pause. The accepted sequencing permits the desktop prototype before its separate continuity verification.

- Use current stable OS knowledge, Smart Tools and Creator conventions, and Converge for design and ongoing work.

- Include built-in Windows Sandbox as an opportunistic Windows-host option, with explicit feature/setup and lifecycle limits. Research current Microsoft guidance; do not assume a restart or a separate Windows VM installation is always necessary.

- Write current user guidance for average information workers; keep developer references precise. Use **VM engine** for VM software and reserve **AI provider** for model services. Show verified workflows with their scope and remaining checks.

## Current implementation choices and remaining bets

The initial [S0 assignment](agreements/2026-12-02-s0.json) used Creator's
Python/uv scaffold. Subsequent authorized work delivered the provisional
`sandbox-computer` library/CLI, public repository, GitHub release packages and
Pages preview. No PyPI publication is claimed. Engine/runtime qualification is
scoped in [current work](work.md) and dated evidence; implementation does not
establish universal compatibility or acceptance of every earlier technical bet.

- Python/uv and Creator scaffold; Tart on Apple Silicon and direct QEMU/KVM on Linux ARM64/x86-64 have scoped live evidence. QEMU TCG adds instrumented x86-on-ARM observations. Libvirt remains a separate assessed option, not an installed runtime dependency. Engine licensing, OS compatibility and saved-state semantics remain configuration-specific.

- Deterministic policy enforcement and source validation accompany real tool-free model planning and bounded guest tasks. Invoking intelligence is optional; deterministic operations need no model credentials. Fixed prepared Linux diagnosis, stopped-disk checkpoints, explicit one-shot jobs and optional local MCP integration are delivered, with no mandatory daemon or cloud.

- Local workflows now have explicit trusted SSH routing with host-key, exact SDK-version and persistent registry pins; labels remain coordination rather than tenant authentication. Digital Twin Universe, Incus, libvirt and Windows accelerators are assessed separately in engine-assessment.md; no unrelated services or engine states are adopted.

- Immutable baseline revisions and managed registry with lease/reconciliation semantics. Measure benefits before committing to performance targets.

## Open consequential choices

- Stronger autonomous threat models and guest credential exceptions. Installer and prepared offline automation profiles are explicit; hostile-guest containment remains unavailable. Restricted web access has narrow prepared Linux evidence, with other engines offline.

- License and distribution decisions, especially guest OS media and commercial engine terms; no automatic redistribution or spending.

- Stable 1.0/API support and component ownership beyond this preview remain future decisions. The current latest-preview-only compatibility/governance model is explicit in [maintenance](maintenance.md). The public repository, Pages and ongoing PR releases are authorized; Codex owns this delivery. Broader execution/cost commitments, paid cloud services and guest-media redistribution are not inferred.

## Release identity evidence

The earlier packet listed exact OS release versions without retained supporting source extracts or verified images. Those versions are withdrawn as established facts. Brian's correction that current releases must be checked remains governing direction. Resolve current official release, media, architecture, build and host compatibility before selecting or validating an image; retain the source and retrieval date in the working record.

## Original technical bets and reconsideration

| Bet | Reason and scope | Tradeoff and reconsideration condition |
|---|---|---|
| Apple Silicon clean desktop first | Addresses the original installation-testing need with one complete path | Does not establish cross-platform coverage. Reconsider the first engine if free intended-use licensing, fidelity, desktop control or required restrictions fail. |
| Tart as an initial candidate | Explore whether its workflow reduces provisioning and clone effort | Narrow Apple Silicon desktop/continuity/application evidence is now recorded; intended-use licensing and broader support still need per-user assessment. |
| QEMU/KVM/libvirt as a later x86-64 candidate | Explore a separate native guest route on suitable Linux hardware | Adds host setup and a second engine. Reconsider if setup cost outweighs the additional verified coverage. |
| Library-first Python/uv and thin adapters | Make domain behavior reusable across callers | Confirm current Smart Tools and Creator requirements before fixing packaging or public interfaces. |
| Model-backed planning, optional to invoke | Reduce the expertise needed to express a feasible request while satisfying the Smart Tools requirement for embedded intelligence | Constrain the model's execution authority as well as validating its output. Reconsider the chosen smart capability if planning adds latency or ambiguity without reducing user effort. |
| Immutable baselines and managed instance identity | Enable repeatability and continuation | Validate storage, identity regeneration and recovery costs. Reconsider caching strategy if savings do not materialize. |

Engine experiments may resolve implementation choices within an authorized assignment. Changing a shared product promise follows the agreement process in the verification contract.

## Continuation reconciliation on 2026-12-02

The recovered user messages confirm the direction above: free interactive desktops (messages 1–5), portability across harnesses (7), hardware-adaptive environments and safe agent experiments (9), reusable prepared states and resource-releasing continuity (11), current release discovery, suspend rather than pause, and Converge (13). Message 17 requests review before commitment. The historical assistant's engine recommendations, coverage tables, performance figures and release assertions remain proposals or unsupported claims; they do not establish acceptance or live behavior.

The request to resume advanced the review. Brian subsequently accepted the three
recommended defaults and the bounded S0 assignment with “Yes, go for it.” The
acceptance record pins that reviewed packet. Engine installation, VMs and
publication remain outside S0; routine implementation choices within its scope
belong to its executor.

## Current delivery authority

After the historical S0 acceptance, Brian authorized implementation, engine/guest qualification, a public repository and GitHub Pages, then all 22 follow-up outcomes with verified PR releases as progress lands. Codex in this continuation owns execution and integration. The bounded native Windows retry is complete; further native repair is skipped. This authority is broader than S0, while unsupported platform/security claims and consequential open choices remain explicit in the backlog and evidence. No historical agreement or original Page snapshot is rewritten.
