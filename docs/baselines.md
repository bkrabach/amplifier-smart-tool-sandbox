# Baseline evidence and maintenance

A baseline is a protected starting image. Each test gets a separate copy. Use
a clean image to find new-user install problems, or a prepared one for repeat work.
The technical evidence and maintenance commands follow.

Baseline image bytes and boot settings are immutable revisions. Protection,
retirement, quarantine and observations are separate mutable records. New and
legacy revisions default to protected. Direct imports record operator provenance;
an official-looking URL alone does not establish the origin of installed bytes.

```sh
sandbox-computer baseline-manage --baseline-id IMAGE --revision 1
sandbox-computer baseline-manage --baseline-id IMAGE --revision 1 --action check-files
sandbox-computer baseline-observe --instance-id INSTANCE --owner me --program /usr/sbin/qemu-ga --package qemu-guest-agent
```

`check-files` compares artifact hashes; it does not identify the installed OS.
`baseline-observe` requires an owned running QEMU Linux guest explicitly prepared
with Python3/QGA. The fixed helper records kernel, architecture, os-release and
up to 32 requested program paths/packages. No preparation is installed implicitly.
Other guest/engine observations fail explicitly. Leased effects require the
current `--generation`.

Each observation names the instance, baseline lineage, generation, time and
helper hash. It compares declared OS, architecture, distribution and release.
Missing facts and mismatches remain visible. This is an observation of that child
at that time, not an attestation of its immutable parent or guest kernel. A
modified child can explain a mismatch; quarantine is a separate explicit operator
decision. `baseline-manage` returns the latest five observations and 20 events.

Raw machine and firmware identifiers are discarded before persistence. Keyed
comparisons use a private per-registry 32-byte key with mode 0600; retain that key
with private registry backups. Comparisons work within that registry and do not
authenticate a guest. The key is never forwarded to the guest or model. See
[systemd's confidentiality guidance](https://www.freedesktop.org/software/systemd/man/latest/machine-id.html).

## Private clone identity

Images may retain guest accounts, credentials, machine IDs and application state.
`retained-private` explicitly records that policy; it is never a secret-free
certification. Independent virtual hardware UUIDs do not establish unique OS
identity. A request containing `"clone_identity": "unique-os"` fails before
creation: automatic OS identity/secret rotation is unavailable. No captured image
or account is published by this workflow. Review preparations independently before
using a baseline for an installer or automation task.

## Retire, quarantine and remove

Retired, quarantined and purged revisions cannot create new instances. Existing
dependent work remains retained. Restore and unquarantine recheck file integrity;
they do not erase observations or establish guest identity.

```sh
sandbox-computer baseline-manage --baseline-id IMAGE --revision 1 --action retire --reason "Superseded revision; dependents reviewed"
sandbox-computer baseline-manage --baseline-id IMAGE --revision 1 --action unprotect --reason "Explicit removal of unused private revision"
sandbox-computer baseline-manage --baseline-id IMAGE --revision 1
sandbox-computer baseline-manage --baseline-id IMAGE --revision 1 --action purge --expected-token TOKEN_FROM_SHOW --reason "Remove reviewed unused artifacts"
```

Purge requires retirement, explicit unprotection, a reason, a fresh state token
and no retained instance, reserved launch or explicit pin. It locks the same
baseline scope as import/clone/reservation. There is no force-delete option.
Physical cleanup supports simple QEMU artifacts only; TPM, Tart and nested
cleanup return unavailable. Unrecorded files, links, changed hashes and replaced
directories are retained. Directory identity and a nonce are committed before
removal, and deletions use held private directory descriptors. After interruption,
inspect current state/references and explicitly retry with its fresh token.
Metadata, provenance and the purged tombstone remain; source files outside the
registered revision are never deleted.

Current registry format 8 is backed up before upgrade. Use 0.12 or later afterward;
older readers refuse it. A metadata backup cannot restore deleted image files
or undo guest effects. See [qualification evidence](verification/baselines.json).
