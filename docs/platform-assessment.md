# Platform assessment

For a plain-language choice, see [all options](options.md). This technical
assessment distinguishes a host (your computer) from a guest (the test computer).

Assessed December 2, 2026. Hardware availability, an installed engine, an adapter
and a checked guest journey are separate conditions. Upstream QEMU capabilities
do not establish this tool's coverage. Exact private host receipts are excluded
from publication; [sanitized evidence](verification/platforms.json) records scope.

| Path | Current result | Constraint or next qualification |
|---|---|---|
| Linux ARM64 host, ARM64 guest, KVM | Boot, file staging, network policy, process/RAM continuity and recovery checked | Instrumented/prepared guests; broader distributions and hostile-guest certification remain open |
| Linux x86-64 host, x86-64 guest, KVM | Ubuntu desktop/install/package journeys, prepared cloud source and Windows desktop/application journeys checked | Each guest/preparation/licensing scope remains separate |
| Linux ARM64 host, x86-64 guest, TCG | Actual x86 CPU emulation, scoped disk work, suspend/resume process/RAM, cold restart and cleanup checked | Small instrumented Linux initramfs; no emulated desktop or Windows compatibility claim |
| Apple Silicon macOS, Tart macOS guest | Desktop, Firefox GUI/signature, retained CLI failure, prepared clone and saved session checked | Further applications/recovery; no general developer-tool-free automation claim |
| macOS QEMU/HVF | Assessed; unqualified here | Available Apple Silicon host supports Hypervisor.framework but has no QEMU binary and little disk headroom above its preservation floor |
| Windows ARM guest | Official media/host options researched; unqualified here | No available qualified adapter/engine/media/capacity combination. No Windows ARM hardware was available; Apple Silicon alone does not supply a qualified path |
| Intel macOS guest | Assessed; unqualified | No Intel Apple host available. The Apple Silicon restore/Tart path does not establish Intel macOS coverage |
| Persistent native Windows host | Assessed; unavailable in current managed adapter | Both inspected Windows hosts are x86-64 and lack QEMU binaries. Managed registry/process/filesystem control currently requires Linux/macOS; WHPX/Hyper-V need separate adapters |
| Built-in Windows Sandbox | Repeated managed restricted lifecycle checked on one Windows x64 configuration | Earlier client failures retained; other host/client combinations, full runtime policy and interruption recovery remain unqualified. See [renewed evidence](verification/windows-renewed.json) |

## What emulation established

An installed tool on Linux ARM64 explicitly selected a QEMU x86-64 TCG baseline.
A native-execution request refused that candidate. The guest reported `x86_64`,
performed independent disk write/read checks and retained the disk file across
an explicit cold restart. Suspend/resume preserved boot identity, one process's
birth identity and its advancing RAM counter; suspension released the engine
process. Cold restart changed boot identity and lost the RAM counter. The owned
VM was destroyed and protected baseline hashes stayed unchanged.

The kernel exposes a down unconfigured software IPIP tunnel as well as loopback.
It had no physical guest network device, assigned external address or route; no
NIC or policy exception was added. A first fixture assertion expecting only
loopback was corrected to check these actual boundaries. The BusyBox fixture
also lacks `nohup`; the failed helper was retained and its RAM counter used the
existing guest `setsid` applet with its own PID receipt. No package was installed.

These are narrow instrumented-Linux observations. Full-system CPU emulation is
different from application translation. A translated application does not prove
guest architecture, and a TCG Linux success does not qualify emulated Windows,
macOS, another machine model, desktop usability or every saved-state combination.

## Source-backed constraints

[QEMU's accelerator overview](https://www.qemu.org/docs/master/system/introduction.html)
distinguishes KVM, macOS HVF, Windows WHPX and TCG. Its
[build-platform matrix](https://www.qemu.org/docs/master/about/build-platforms.html)
describes upstream host support. Engine versions, machine types, device settings
and this adapter's host primitives still need their own checks. There is no
automatic accelerator or architecture fallback.

[Microsoft's Windows ARM ISO guidance](https://learn.microsoft.com/en-us/windows/arm/iso)
describes official ARM media and VM options on ARM Windows and Apple Silicon.
x64 Hyper-V does not run ARM64 guests. Media availability is distinct from
licensing eligibility, driver/device compatibility and a qualified local workflow.
No paid cloud VM was used to fill missing hardware coverage.

Apple restore signatures and licensing remain specific to authorized Apple
hardware/media and intended use. No Intel guest or cross-architecture Apple
support is inferred from the checked Apple Silicon path. Preserve the available
Mac's disk floor rather than installing a large new engine/media stack merely
to change a coverage label. See [engine prerequisites](engines.md).
