# source-onboard

Plan or explicitly apply a pinned official Ubuntu cloud-disk import. Arguments: --record (exact source-resolve JSON retained in this registry), --spec (matching prepared BootSpec JSON with disk=null), --name, --operation-id, --action plan/apply/status/reconcile/unpin, --license-eligible, --no-charge, --rationale, --state-root.

The default plan does not download, import or boot. It rechecks retained record/catalog hashes and the exact official release/build/architecture/media entry. Apply requires explicit intended-use licensing/no-charge/rationale, downloads checksum/length-checked private media, imports an immutable protected prepared Linux/QEMU server disk and records catalog/media/input provenance plus a cleanup pin. No provider installation, VM boot or guest helper is implicit. This is not a desktop installer. Firmware and optional read-only seed are explicit inputs, checksummed into stable operation identity. Python/QGA declarations require a disclosed seed; actual guest identity still needs source-qualify. No model credentials.

BootSpec must match record guest OS=linux/distribution=ubuntu, architecture, release, build, source_url, fidelity=prepared, disk=null/disk_format=qcow2. Alternate kernel/install media, desktop, TPM, network helper and Tart workflows are unavailable. Apple uses separately signed provider restore; Windows requires licensed manual media. No paid service or redistribution is introduced.

```sh
sandbox-computer source-onboard --record source.json --spec cloud-boot.json --name ubuntu-cloud --operation-id source-001
sandbox-computer source-onboard --record source.json --spec cloud-boot.json --name ubuntu-cloud --operation-id source-001 --action apply --license-eligible --no-charge --rationale "Reviewed eligible private use and no provider/media charge"
```

Retries preserve one imported revision and refuse changed inputs. A pending import with a unique committed provenance token can be reconciled without reimport. Missing/ambiguous partial effects return onboarding-recovery-required and remain retained. Status returns saved history. Explicit unpin releases only a completed source operation's cleanup pin using the same original inputs/declarations; it never deletes a baseline, revokes licensing or discards an instance. Normal retirement/protection/reference rules still apply.

Import starts unobserved. Explicit source-qualify on a direct owned prepared clone connects historical child identity evidence; requests can require source_identity=observed-instance. Guest output is not parent/kernel attestation, unique identity, absence of secrets or desktop readiness. Registry8 backs up before upgrade and rejects older writers; task schema2 unchanged. Named errors exit1, invalid invocation exit2; JSON stdout, errors stderr.
