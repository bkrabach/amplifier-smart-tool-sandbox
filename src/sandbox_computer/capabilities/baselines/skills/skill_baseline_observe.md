# baseline-observe

Record a bounded OS/program observation of one owned running Linux QEMU instance with explicitly declared Python3/QGA. Arguments: --instance-id, --owner, --program (repeat up to32 absolute paths under guest program directories), --package (repeat up to32 simple Debian package names), --generation (required for leased effects), --state-root. No helper is installed implicitly, and uninstrumented/Tart/Windows automatic inventory fails explicitly.

```sh
sandbox-computer baseline-observe --instance-id INSTANCE --owner me --program /usr/sbin/qemu-ga --package qemu-guest-agent
```

The fixed guest helper reads kernel/architecture/os-release and selected program/package facts, never host files. Host parsing independently bounds shape, scope and counts. Raw machine/firmware identifiers are discarded; private per-registry keyed comparisons are stored instead. Keep identity-hmac.key private with registry backups. Its key never enters a guest/model and is not authentication.

The result is scoped to the exact instance, baseline lineage, generation and time. It distinguishes matched/mismatched/missing declared fields, requested inventory, helper hash and limitations. A modified child can differ from its parent: observations do not automatically quarantine the immutable baseline. Explicit maintenance findings can quarantine it after investigation. Read the latest observations again through baseline-manage show. Guest root/kernel can forge observations; no hostile-kernel attestation, current application-health, unique-OS identity or secret-free template is certified. Images/accounts remain private and retained by default. Model credentials are not needed. Named errors exit1; invocation errors exit2.
