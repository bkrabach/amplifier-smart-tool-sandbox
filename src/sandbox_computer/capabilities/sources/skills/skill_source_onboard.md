# source-onboard

Plan or explicitly apply a protected Ubuntu cloud-disk import. Choose either
`--preset ubuntu-command`, `--preset ubuntu-reach-dtu`, or `--record` plus `--spec`. Common arguments: `--name`,
`--operation-id`, `--action plan/apply/status/reconcile/unpin`, `--state-root`.

The fixed preset pins Ubuntu 24.04 build 20261017 for native x86_64/arm64 and a
reviewed two-package Canonical QGA/liburing2 closure. Optional `--architecture`
defaults to this host. QEMU/qemu-img/xorriso must form one compatible installed
or explicitly caller-included set (`SANDBOX_COMPUTER_ENGINE_PREFIX`). ARM takes
`--firmware` and `--firmware-vars`; if both are omitted it may use only that
included set's `share/qemu/edk2-aarch64-code.fd` and `edk2-arm-vars.fd`. A partial
explicit pair is never silently completed. Firmware and selected tool hashes
bind the operation; xorriso also binds the seed. Plan shows
missing tools, native accelerator, firmware and storage
prerequisites. Apply refuses missing prerequisites before downloads. It never
installs an engine or silently uses emulation. Source-owned licensing/no-charge
facts apply to this fixed local-use recipe; no manual declarations are needed.

```sh
sandbox-computer source-onboard --preset ubuntu-command --name ubuntu-command --operation-id command-001
sandbox-computer source-onboard --preset ubuntu-command --name ubuntu-command --operation-id command-001 --action apply
```

The preset explicitly prepares a read-only NoCloud seed with locked offline
packages, existing Python3, a password-locked account and private workspace.
`ubuntu-reach-dtu` reuses the same pinned Ubuntu 24.04 image and offline QGA
packages while also downloading the pinned Amplifier Reach v0.6.10 Linux
archive and booting a temporary 16G `internet-only` preparation VM once during
`apply` to install Reach, Playwright Chromium, Docker, and pinned DTU 0.8.6
(`63c1b17`), verify Reach `/health` and `digital-twin-universe check`, and
flatten a self-contained qcow2 baseline (`answer_iso=null`, 4096 MiB RAM,
`network_proxy=true`, `reach_channel=true`, `preview_channel=true`) before
removing the temporary VM. No guest NIC, SSH, shared host folder, host
credential or arbitrary guest script is accepted. For `ubuntu-command`, import
does not boot or qualify a guest. Actual clone checks, identity qualification
and host acceptance remain separate.

For explicit mode, `--record` is the exact source-resolve JSON retained in this
registry; `--spec` is a matching prepared BootSpec JSON with disk=null. This mode
requires `--license-eligible`, `--no-charge` and `--rationale` for effects.

The default plan does not download, import or boot. It rechecks retained record/catalog hashes and the exact official release/build/architecture/media entry. Apply requires explicit intended-use licensing/no-charge/rationale, downloads checksum/length-checked private media, imports an immutable protected prepared Linux/QEMU server disk and records catalog/media/input provenance plus a cleanup pin. No engine installation, VM boot or guest helper is implicit. This is not a desktop installer. Firmware and optional read-only seed are explicit inputs, checksummed into stable operation identity. Python/QGA declarations require a disclosed seed; actual guest identity still needs source-qualify. No model credentials.

BootSpec must match record guest OS=linux/distribution=ubuntu, architecture, release, build, source_url, fidelity=prepared, disk=null/disk_format=qcow2. Alternate kernel/install media, desktop, TPM, network helper and Tart workflows are unavailable. Apple uses separately signed engine restore; Windows requires licensed manual media. No paid service or redistribution is introduced.

```sh
sandbox-computer source-onboard --record source.json --spec cloud-boot.json --name ubuntu-cloud --operation-id source-001
sandbox-computer source-onboard --record source.json --spec cloud-boot.json --name ubuntu-cloud --operation-id source-001 --action apply --license-eligible --no-charge --rationale "Reviewed eligible private use and no engine/media charge"
```

Retries preserve one imported revision and refuse changed inputs. A pending import with a unique committed provenance token can be reconciled without reimport. Missing/ambiguous partial effects return onboarding-recovery-required and remain retained. Status returns saved history.

Explicit unpin needs only the exact saved `--name`, `--operation-id` and private `--state-root`. It checks the completed operation, matching baseline provenance and exact cleanup pin under their existing locks. It does not resolve today's recipe, engine or catalog, or require old firmware/seed files. Creation arguments are unnecessary and cannot change the saved cleanup identity. A repeated completed unpin returns the same result; inconsistent or incomplete records remain retained. The original fingerprint, licensing rationale and observations remain. Unpin never deletes a baseline, revokes licensing or discards an instance; separate retirement/protection/reference rules still apply.

```sh
sandbox-computer source-onboard --name ubuntu-command --operation-id command-001 --action unpin
```

Import starts unobserved. Explicit source-qualify on a direct owned prepared clone connects historical child identity evidence; requests can require source_identity=observed-instance. Guest output is not parent/kernel attestation, unique identity, absence of secrets or desktop readiness. Registry8 backs up before upgrade and rejects older writers; task schema2 unchanged. Named errors exit1, invalid invocation exit2; JSON stdout, errors stderr.
