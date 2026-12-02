# Current work

The public repository is an early preview. Development and qualification are
ongoing; the API is provisional. Updates land through pull requests.

## Verified so far

- The library/CLI and packaged help pass 80 automated tests, lint and type checks.
- QEMU/KVM runs explicitly instrumented Linux qualification guests on ARM64 and x86-64.
- Linux ARM64 suspend/resume preserved boot identity, a process and a RAM-only nonce; cold restart lost volatile state and retained disk changes.
- Apple Silicon macOS reached a real desktop after explicit local-account onboarding, with no developer tools installed.
- A real tool-free model plan passed deterministic eligibility checks.
- A real bounded model task wrote a file only in an offline Linux guest; a caller-owned guest command independently verified its content.

See [the dated preview record](verification/preview.json) for limits. Synthetic
inventories and fake providers test contracts; they do not establish live support.

## In progress

1. Finish macOS installer success/failure, independent-clone and saved-session checks with resource measurements.
2. Complete Windows x86-64 installation on KVM with UEFI, an instance-private software TPM and official evaluation media. Installer visibility is not a completed Windows workflow.
3. Expand negative host/LAN/path tests, interruption recovery, retention and stale-owner checks.
4. Protect/check Tart baseline contents and qualify captured boot/TPM state.
5. Finish model cancellation/steering tests, packaging, installed examples, conformance and bounded model-assisted design/spec review.
6. Qualify built-in Windows Sandbox separately: restricted configuration and native ownership APIs are implemented; installed Windows help/discovery/configuration passed, while this host's native client initialization needs investigation.
7. Refresh the verification matrix after each observed result; keep public CI and Pages current.

## Direction and boundaries

The accepted priorities are a clean Apple Silicon desktop first, required
suspend-to-disk verified separately, and explicit isolation with no host mounts,
credential forwarding or privileged host interfaces. Agent experiments are a
separate outcome requiring their own evidence. Baseline preparation and native
architecture must remain explicit. Offline is currently the only enforceable
network policy; Internet requests fail instead of falling back to ordinary NAT.

Current source guidance was reviewed at Smart Tools `b9112cfb`, Creator
`2554018e` (0.4.0), Converge `9c785283`, and Digital Twin Universe `c048abcc`
(0.6.13). DTU's inspected Docker Compose environments do not replace this VM
lifecycle; its inspected full-host Codex path is not used as constrained planning.
Tart is separately installed under its own license, not bundled.

The public history begins with a sanitized preview snapshot. Original private
conversation exports, Page snapshots and local continuation history remain
intact outside publication. They are not required to build or use this project.
