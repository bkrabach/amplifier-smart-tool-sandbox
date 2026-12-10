# Official source to private baseline

`source-resolve` pins official release/build/media information and retains its
catalog. `source-onboard` now connects that exact record to a private protected
baseline. Automatic onboarding currently covers Ubuntu prepared server cloud
disks. These images are not minimally onboarded desktops or installation media.
Apple still needs signed engine restore; Windows needs separately licensed
manual media. Neither gets a speculative automatic path.

## Prepare a command environment

The `ubuntu-command` preset supplies one reviewed, pinned Ubuntu 24.04 server
image and offline command preparation. It is a prepared environment, not a fresh
desktop or an installation test against an untouched OS. It does not select
"latest" and does not install VM software on your computer.

```sh
sandbox-computer source-onboard --preset ubuntu-command --name ubuntu-command --operation-id ubuntu-command-001
sandbox-computer source-onboard --preset ubuntu-command --name ubuntu-command --operation-id ubuntu-command-001 --action apply
```

Plan reports the exact image, package hashes, space estimate and missing
prerequisites without downloading or importing them. It defaults to the host's
native architecture. QEMU, qemu-img and xorriso use one complete compatible
[installed or caller-included set](engines.md#qemu-on-linux-or-macos). Linux needs
usable KVM; macOS uses HVF without an implicit emulation fallback. Explicit
`--firmware` and `--firmware-vars` remain authoritative. If both are omitted on
ARM, only the selected included set's `share/qemu/edk2-aarch64-code.fd` and
`share/qemu/edk2-arm-vars.fd` may supply the pair; a partial explicit pair is never
completed silently. Their hashes join the operation identity and normal protected
baseline copy. The selected seed tool also binds the seed filename and operation,
so changed tools never overwrite or silently reuse a prior seed. No engine,
firmware, credential or paid service is installed. The reviewed recipe supplies the local-use
licensing and no-charge facts; it requires no extra eligibility checkbox.

Apply verifies the fixed Canonical image and two offline packages through the
existing download cache, builds a read-only `CIDATA` seed and imports a protected
baseline. The seed adds QGA and liburing2, uses the image's Python3, creates a
locked `sandbox` account and private `/workspace`, and disables SSH and the
irrelevant network wait. It supplies no password, host credential, NIC or shared
host folder and runs no apt/pip/network resolver. The exact image manifests and
signed Canonical package indexes establish the reviewed dependency closure in
[`ubuntu-command.json`](../src/sandbox_computer/capabilities/sources/ubuntu-command.json).
Changing the recipe requires a source change; callers cannot supply guest scripts.

An import is still **unobserved**. Use ordinary `acquire`, `source-qualify`, command
and file checks on an owned clone before selecting it for work. Source tests and
seed construction do not establish first-use readiness or Mac HVF compatibility.
Engine/firmware packaging and actual per-platform first-use qualification remain
separate work. A changed recipe or firmware never repeats preparation or import
under the same operation. Status and cleanup use its saved identity as described
below.

## Use an explicit source and preparation

```sh
sandbox-computer source-resolve --os-name ubuntu --architecture x86_64 --selector latest-lts > source.json
sandbox-computer source-onboard --record source.json --spec cloud-boot.json --name ubuntu-cloud --operation-id source-001
sandbox-computer source-onboard --record source.json --spec cloud-boot.json --name ubuntu-cloud --operation-id source-001 --action apply --license-eligible --no-charge --rationale "Reviewed private intended use and no engine/media charge"
```

Use one private `--state-root` consistently. Plan is the default: no media
download, image import or VM boot. Apply requires separate affirmative intended-use
licensing and no-charge declarations. It checks the retained record/catalog hash
and exact official entry, downloads SHA256/length-checked media, imports a protected
revision and records catalog/media/input provenance plus a cleanup pin. It does
not install a host engine, boot a VM or infer a desktop, guest identity or
redistribution permission.

The BootSpec JSON must use Linux/QEMU, Ubuntu distribution, prepared fidelity and
the record's exact architecture/release/build/media URL, with `disk: null` and
`disk_format: "qcow2"`. Choose supported memory/CPU/firmware explicitly. The tool
supplies the verified cached disk. Alternate kernel/install media, desktop, TPM,
Tart and network-helper settings require separate workflows. Firmware and optional
read-only seed files are hashed into the operation fingerprint.

## Explicit preparation

Official cloud images can require configuration before a command channel works.
Leave guest helpers false unless you supply a reviewed private seed and disclose
the preparation in `deviations`. The seed is an explicit guest configuration input;
do not put host credentials in it. Outside the named preset, no helper is installed implicitly. Prepared
automation must never qualify as an untouched installer-testing environment.

[NoCloud](https://docs.cloud-init.io/en/latest/reference/datasources/nocloud.html)
supports offline configuration through an ISO labelled `CIDATA`, with `user-data`
and `meta-data` at its root. A live qualification seed explicitly installs separately
signature/index/hash-checked Canonical packages offline and starts QGA. It adds no
guest NIC, cloud service or forwarded host credential. Guest service startup is
separate from package installation; QGA's static unit can start when its virtio
port is present. No OS media, seed credentials or private control addresses are
redistributed.

An offline cloud image can spend longer than the adapter's 60-second command
channel deadline waiting for networking. The checked image proceeded after its
network wait expired and completed its explicit offline preparation. A named
`readiness-timeout` retains the running VM and pending start. Inspect that exact
instance and explicitly reconcile its current generation after the command
channel becomes ready; do not launch a replacement or add ordinary networking.
See [interruption recovery](02-cli.md#recover-an-interrupted-operation).

## Observe before requesting observed lineage

```sh
sandbox-computer acquire --baseline ubuntu-cloud --operation-id cloud-check-001 --owner me --profile automation
sandbox-computer source-qualify --operation-id source-001 --instance-id INSTANCE --owner me
```

Qualification requires a running owned direct clone of the imported revision with
explicit prepared Python3/QGA. It uses the bounded baseline observer to compare
OS, architecture, distribution and release. Current leases require `--generation`.
Captured or unrelated baseline ancestry is rejected. Matching facts, the observation
ID and time remain durable; contradictions remain explicit.

A request can require `"source_identity": "observed-instance"`. Plain operator
imports and unobserved sources cannot satisfy it; local selection/launch reads the
recorded matched source lineage. Supplied inventory remains claims. This is
historical evidence about one child/generation/time, not attestation of immutable
parent bytes or a hostile kernel, and does not guarantee fresh application health,
desktop readiness, unique OS identity or absence of guest secrets.

## Interruption and cleanup

The stable operation ID pins source, boot settings, seed hashes and declarations.
Changed inputs fail. An import journal is committed before engine work, with its
token included in the baseline's own commit. A lost acknowledgement can be recovered
using `--action reconcile` with the original inputs/declarations: a unique committed
revision is reused, never imported again. Uncommitted/ambiguous partial effects stay
retained and require inspection. `--action status` reads the saved operation.

Completed source operations pin their baseline against physical cleanup. Explicit
`--action unpin` uses the exact saved name and operation ID in the same private
registry. It verifies the completed operation, baseline provenance and matching
pin under their existing locks. It releases that pin only; it deletes no image or
instance. Old recipe, engine, catalog, firmware and seed inputs are not needed
for cleanup after an update. Omit creation arguments such as `--record`, `--spec`
and `--preset`; they do not select a different cleanup identity. The original
fingerprint, declarations and observations remain. Repeating an already completed
unpin returns its recorded result; incomplete imports and conflicting records
remain retained.

```sh
sandbox-computer source-onboard --name ubuntu-command --operation-id ubuntu-command-001 --action unpin
```

Protection, retirement and every other reference still apply. See
[baseline maintenance](baselines.md). Registry format 8 is backed
up before upgrade and rejects 0.11 or earlier writers; task schema 2 is unchanged.
Metadata backups do not undo guest or physical storage effects.

See [the dated qualification evidence](verification/onboarding.json), including retained startup timeouts and explicit same-guest recovery.
