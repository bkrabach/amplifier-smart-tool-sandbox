# Preview maintenance and compatibility

This is a personal experimental project maintained by
[@bkrabach](https://github.com/bkrabach). It is not a Microsoft-managed product.
The repository's Microsoft policy files follow the reviewed upstream recipe;
they do not enroll this project in Microsoft's CLA, support or security services.
The project owner decides direction and releases. Codex owns the currently
authorized delivery and integration; it does not create a support commitment.

## Release identity and supported configurations

All current 0.x versions are previews, including releases displayed as GitHub's
latest release. There is no stable 1.0 API promise, production certification, LTS
branch, guaranteed response time or automatic backport policy. Only the latest
preview receives fixes. A stable-support commitment would require a separate
explicit maintainer decision and evidence.

Python 3.13 is the tested runtime; the package requires Python 3.13 or later.
Other Python versions are not automatically qualified by that version range.
Deterministic discovery/validation/help run without model credentials. Managed
QEMU/Tart operations currently require Linux/macOS and separately installed
providers, eligible media and an appropriate private state root. Windows-host
deterministic/package checks do not establish native managed VM support.

Supported evidence is configuration-specific: provider/version, host/guest
architecture, accelerator, preparation, networking and operation each matter.
Use [the platform assessment](platform-assessment.md) and
[dated evidence index](verification/README.md). An upstream capability table or
passing CI runner is not a guest qualification. No implicit paid provider,
feature installation, host reboot or media redistribution is part of an upgrade.

## API and artifact policy

The library is the primary interface; CLI, packaged help and optional adapters
must reuse its policy, ownership, errors and recovery. The 0.x Python API, strict
JSON schemas, named errors and CLI options may change between preview releases.
Incompatible changes need release notes and an explicit state/protocol fence when
older writers could misinterpret data. Never silently discard unknown required
state or replay an unacknowledged effect after an upgrade.

Pin a matching Git tag or release wheel for repeatable work. `main` is a moving
preview. Public qualification harnesses that inject a private library boundary
must match the installed release; those private symbols are not stable APIs.
Model-backed operations additionally depend on an optional constrained provider
and authorized access; a full-host model harness is not a compatible substitute.

Published tags and release assets should remain immutable. Correct a bad release
with a new version and clear notes rather than replacing its checksums. There is
no PyPI publication workflow or implied permission to upload OS images. The
GitHub repository, release assets and static Pages are the current distribution.

## Private state compatibility

Registry format and tool version are different. The known recent formats are:

| Tool release | Core registry | Task journal | Additional scope |
|---|---:|---:|---|
|0.8|5|1|Durable host task records|
|0.9|5|2|Prepared guest worker journal/session fields|
|0.10|6|2|Coordination leases and accepted handoff|
|0.11|7|2|Baseline protection, identity observations and cleanup|
|0.12-0.13|8|2|Official source onboarding and pins|
|0.14-0.17|8|2|Additive private measurement/checkpoint/schedule journals (each v1)|

Use the current release for current workflows. Older compatible core readers do
not acquire new capabilities merely because they can parse the registry. Readers
that do not understand the core/task/measurement format must refuse it. In
particular, 0.11 or earlier cannot open current core 8 state. Do not downgrade an
upgraded registry in place or mix old task writers with task schema 2.

Core/task upgrades make a consistent private metadata backup first. A SQLite
backup does not restore deleted image bytes, undo guest commands or revert a VM.
Retain source disks, UEFI/TPM state, saved RAM receipts and the private identity
comparison key with private backups as appropriate. Never publish any of them.
Saved RAM remains tied to its recorded provider executable, host/configuration
and helper compatibility; a package rollback is not a cross-host migration path.

## Governance and support

Current delivery uses maintainer-driven pull requests. Normal protection rules
remain configured; the maintainer may use the configured maintainer-through-PR
exception after checks pass. That is not an independent code or security review.
Do not remove protections simply to get a change merged.

External contributions are not being accepted yet, public issues are disabled,
and there is no commercial support or SLA. Forks and experiments are welcome;
preview feedback can refer to a relevant public PR. Contribution/support changes
belong in [CONTRIBUTING](../CONTRIBUTING.md) and [SUPPORT](../SUPPORT.md) before
claiming a broader program. Vulnerability reports remain private through
[SECURITY](../SECURITY.md). Do not post credentials, private host/control details,
source archives or guest media in public discussion.

The release procedure and evidence requirements are in [releasing](releasing.md).
