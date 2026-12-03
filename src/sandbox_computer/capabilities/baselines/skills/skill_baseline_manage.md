# baseline-manage

Deterministic evidence and maintenance for an exact immutable image/spec revision. Arguments: --baseline-id, --revision, --action (show, check-files, protect, unprotect, retire, restore, quarantine, unquarantine, retained-private, purge), --reason (explicit bounded findings for changes), --expected-token (fresh state token for purge), --state-root.

Show returns metadata, references, latest20 events, latest5 scoped observations and a state token. check-files independently checks protected image hashes; hashes do not establish installed OS identity. New/legacy revisions are protected by default. Retired/purged/quarantined revisions are excluded from new selection/acquisition; existing dependent work is retained. Changing evidence/protection is distinct from changing immutable image bytes or BootSpec.

Purge needs explicit retirement, unprotection, reason, fresh token and NO retained instance/reserved-launch/explicit-pin reference. No force-delete option. It supports simple QEMU artifact sets; TPM/Tart/nested cleanup fails explicitly. A durable directory identity/nonce is recorded before deletions. Only registered regular artifacts with matched hashes are removed, relative to held private directory descriptors. Links, changed/unrecorded files and replaced directories are refused. Interruption retains pending cleanup; read the fresh status/token and explicitly retry. Metadata/provenance remains as a purged tombstone.

```sh
sandbox-computer baseline-manage --baseline-id IMAGE --revision 1
sandbox-computer baseline-manage --baseline-id IMAGE --revision 1 --action retire --reason "Superseded; reviewed dependents"
```

retained-private records explicit retained identity/secrets; it never certifies absence of guest credentials. Independent virtual hardware identity does not prove a unique OS identity. Stronger unique-os requirements remain unavailable and fail before creation. No model credentials or guest installation. Errors on stderr exit1; invalid invocation exits2. Registry format7 is backed up and older writers rejected; backups do not undo physical cleanup.
