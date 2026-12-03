# Further engine assessment

For currently checked workflows, see [all options](options.md). These technical
assessments do not establish that an engine is implemented or ready to use.

Assessed on2026-12-02. These are source-backed candidates and observed prerequisites,
not new managed adapters or guest qualification. Existing per-OS evidence remains
in [the platform matrix](platform-assessment.md). No paid service, global engine
installation, host reboot or adoption of unrelated environments was performed.

| Candidate | Assessment and next technical gap | Current state |
|---|---|---|
| Incus | Linux server/daemon, kernel/container/storage/network prerequisites and VM-specific lifecycle need an explicit adapter. Profiles, snapshots and remote API alone do not satisfy this tool's ownership, offline policy and saved-RAM contracts. | No Incus binary found on the inspected Linux VM host. Not added or qualified by this project. |
| libvirt/QEMU | Supports explicit system/session connections and SSH transport. Reusing its managed domains needs separate identity, policy, storage/saved-state and interruption mapping. | virsh is present on the inspected Linux VM host; existing host domains/services were not adopted or modified. Current tool controls its own direct QEMU instances. |
| Windows WHPX/Hyper-V | Upstream accelerators are host/architecture-specific; Windows process, filesystem, networking and saved-state handling need a persistent managed Windows adapter. | Current managed store/engine transport requires Linux/macOS. Existing Windows hardware assessment found no available QEMU binary; no feature change/reboot or native Sandbox retry. |
| macOS HVF / Intel macOS | Upstream acceleration does not prove a licensed eligible machine/media/device combination. | Existing capacity/hardware gaps remain; no new Mac VM or large engine stack installed. |
| Digital Twin Universe | Its documented container/Compose workflows may complement prepared service testing, but do not supply this project's clean desktop and qualified suspend-to-disk boundary. | Existing reviewed source remains separate; no full-host model harness substituted for constrained planning. |
| Explicit trusted SSH routing | Reuses the existing destination library rather than adopting another manager's state. Exact version/key/registry pins and hard request host scope are required. | Implemented as remote-call/remote-serve; see dated installed evidence for the checked path. |

The [Incus requirements](https://linuxcontainers.org/incus/docs/main/requirements/)
identify Linux kernel/LXC/system prerequisites;
[its VM/container overview](https://linuxcontainers.org/incus/docs/main/explanation/containers_and_vms/)
separates those instance types. [libvirt connection URIs](https://libvirt.org/uri.html)
describe system/session and remote transports. Those interfaces would need dedicated
contract qualification rather than transparent engine substitution.

[QEMU's accelerator table](https://www.qemu.org/docs/master/system/introduction.html)
distinguishes KVM, HVF, WHPX and TCG and cautions that machine/device options differ.
The current public [Digital Twin Universe source](https://github.com/microsoft/amplifier-smart-tool-digital-twin-universe)
documents its own workflow; prior review provenance remains in the work record.
[OpenSSH configuration](https://man.openbsd.org/ssh_config) is the source for the
explicit trusted transport settings. A future engine must earn its own dated
policy, clone, continuity, desktop, interruption and artifact checks.

[Microsoft Hyper-V requirements](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/host-hardware-requirements)
separately describe hardware, firmware and feature requirements. The presence of
a Windows host or a management utility does not qualify a persistent adapter.
