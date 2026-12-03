# Which option fits your test?

A **VM engine** is the software that runs a separate test computer. It is unrelated
to an **AI provider**, which supplies a language model. Some engines can run several
operating systems; the tested combinations matter more than the engine name alone.

**Verified** below means the named workflow passed on the recorded configuration.
It is not a promise about every computer, application or security threat. Earlier
failed trials remain in the linked records. Review updated December 3, 2026;
underlying tests have their own dates.

Processor labels: **x86-64** means 64-bit Intel/AMD PCs. **ARM64** is another
processor family, used by Apple Silicon Macs and some Linux/Windows computers.
The host and test computer must match a checked combination below.

## Workflows that have passed

| Your computer → test computer | Verified workflow | Important limits | Evidence and reproduction |
|---|---|---|---|
| Linux ARM64 → Linux ARM64, QEMU/KVM | Commands, independent copies, saved memory/process continuity, cold restart, scoped file transfer and recovery at three interrupted save/restore boundaries | Instrumented prepared image. Does not establish a clean desktop or every interruption case. | [Initial](verification/preview.json), [interruption](verification/lifecycle-interruption.json), [repeat checks](live-qualification.md) |
| Linux x86-64 → Ubuntu x86-64, QEMU/KVM | Desktop installation, failed package install and repair, reusable prepared copy; separate probe session checks | More apps/distributions and interruption cases need tests. Desktop checks and instrumented session checks are distinct trials. | [Desktop](verification/desktop-native.json), [apps](verification/applications.json), [procedure](qualification.md#ubuntu-desktop) |
| Apple Silicon Mac → macOS, Tart | Desktop setup, Firefox install/display, independent prepared copy, saved process/memory and released running resources | More apps and recovery cases need tests. Eligible Apple hardware/media and Tart terms apply. | [Initial](verification/preview.json), [apps](verification/applications.json), [procedure](qualification.md#firefox-on-macos) |
| Linux x86-64 → Windows x86-64, QEMU/KVM | Desktop installation, 7-Zip permission failure and repair, archive round trip, independent prepared copy and saved memory | More apps and recovery cases need tests. Tested evaluation had expired; it grants no license for your use. This is a Linux-host path. | [Desktop](verification/desktop-native.json), [apps](verification/applications.json), [procedure](qualification.md#7-zip-on-windowskvm) |
| Eligible Windows x64 → built-in Windows Sandbox | **Desktop lifecycle verified:** repeated start/connect/visual desktop/guest-check/close/reopen, stable retry and owner checks | Tested on one configuration; broader isolation and recovery checks remain open. No durable saved session, reusable captured image or returned guest stdout. | [Renewed tests](verification/windows-renewed.json), [setup and limits](windows-sandbox.md) |
| Linux ARM64 → Linux x86-64, QEMU/TCG | Emulated CPU, disk work, saved process/memory, cold restart and cleanup | Instrumented command-line image only. No emulated desktop/Windows claim. Performance differs from hardware virtualization. | [Platform tests](verification/platforms.json), [assessment](platform-assessment.md) |

AI-assisted planning and commands are an optional layer, not another VM engine.
[Bounded Linux tasks](tasks.md) have independent result, cancellation and interruption
checks; more tasks and guest systems need tests. Your AI provider's charges apply.

## Options still awaiting a working, verified path

| Option | Current position | What would make it usable here |
|---|---|---|
| Windows ARM guest | Unverified; separate media work remains open | Eligible media with a matching published checksum, suitable hardware/engine, then a full desktop journey. Do not use the rejected download. |
| QEMU/HVF on Apple Silicon | Assessed, not qualified | Eligible guest/media, available Mac capacity and real desktop/session/recovery checks. |
| Intel Mac host | Assessed, not qualified | Suitable available hardware, eligible media and an implemented, qualified combination. |
| QEMU/WHPX on a Windows host | Assessed, not implemented as a managed path | Windows process/storage/network integration plus installation, desktop, ownership and recovery checks. |
| Persistent Hyper-V on Windows | Assessed, not implemented | A dedicated adapter, feature prerequisites and the same lifecycle/policy evidence. |
| Incus / libvirt | Assessed, not integrated | Dedicated adapters with scoped ownership, clean-copy, desktop, policy and recovery checks. Their existing VMs are not automatically adopted. |
| Digital Twin Universe | Separate service-testing tool | No demonstrated clean desktop/saved-memory path matching these contracts. See [assessment](engine-assessment.md). |

CPU acceleration names such as KVM, HVF and WHPX describe how an engine uses the
host's hardware. They are not interchangeable desktop products. See
[platform details](platform-assessment.md) and [other engine assessments](engine-assessment.md).

## The same completion standard for every option

Each option needs a named task, a recorded setup and evidence for each relevant
step. A missing optional feature does not invalidate a narrower workflow that passed.

1. **Prepare:** identify host, engine, guest/media, preparation, cost/license
   eligibility and capacity. Explain setup or restart requirements before effects.
2. **Open and use:** create one owned test, actually observe its desktop where
   claimed, perform a real task and independently check the result.
3. **Handle failure:** retain the same failed test, repair explicitly where relevant,
   and refuse changed retries or another owner's changes.
4. **Finish:** close/discard the owned test, verify absence and protect starting
   images and unrelated work. Reopen a fresh test when freshness is the claim.
5. **Save and recover, when supported:** prove memory/process continuity separately
   from cold restart, verify resources released, and test uncertain effects before retry.
6. **Report limits:** distinguish requested restrictions from observed enforcement.
   Record unsupported features, failed attempts and hardware/media dependencies.

## Next qualification work, in order

1. **Completed in 0.21:** checked old-to-new saved sessions, image/approval/retry
   identities and renamed-engine interruption handling on available Linux.
   [Results](verification/engine-names.json).
2. Extend interruption/recovery and ordinary task evidence on the checked Linux
   paths. The existing three caller-death windows are a start, not a full matrix.
3. Repeat native Windows checks after the Reach update and device coordination:
   independently inspect remaining restrictions, exercise interruption/reconnect,
   then expand client/host coverage. Successful reboot recovery is still unproven.
4. Extend macOS and Windows/QEMU app/recovery journeys when their machines are
   available. Do not interrupt another task's use of a machine.
5. Qualify additional architecture/engine paths only when hardware, media and an
   adapter are ready. Windows ARM media work has a separate owner.

This list applies a consistent standard; it does not turn unavailable machines
into test passes. [Technical records](verification/README.md) retain the exact scope.
