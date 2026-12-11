# Sandbox Computer

Try software in a separate test computer. Keep a failed install to investigate,
reuse a useful starting image, or discard the test copy when you are done.
Supported options can also save your open session for later.

**Early command-line preview.** Setup currently needs Python and VM software;
there is no graphical setup app yet. Work with a technical teammate if needed.

[See the preview](https://bkrabach.github.io/amplifier-smart-tool-sandbox/) ·
[Plan your first test](docs/getting-started.md) · [Compare all options](docs/options.md)

[Watch the 60-second story](https://bkrabach.github.io/amplifier-smart-tool-sandbox/#intro-video)
(with narration, optional captions and a text version).

## What can I use?

| Your computer | Test computer | What has passed |
|---|---|---|
| Eligible Windows x64 | Built-in Windows Sandbox | **Desktop lifecycle verified:** repeated open, connect, check, close and reopen on one configuration. Broader isolation and recovery checks remain open. |
| Apple Silicon Mac | macOS through Tart | Desktop setup, Firefox, independent copies and saved sessions |
| Linux x86-64 | Ubuntu or Windows x86-64 through QEMU/KVM | Desktop installation, real software install failure/repair and reusable prepared copies; separate session checks |
| Linux ARM64 | Linux through QEMU/KVM | Prepared command-line work, file transfer, saved sessions and three interrupted-save recovery cases |
| Linux ARM64 | Emulated x86-64 Linux through QEMU/TCG | Command-line CPU/disk/session checks; no emulated desktop claim |

Each result applies to the recorded setup. It does not certify every application,
computer or security threat. [The comparison](docs/options.md) includes remaining
checks, hardware/media dependencies and options still awaiting implementation.
[Dated records](docs/verification/README.md) retain successful and failed trials.

## Inspect the preview

With [Python 3.13+](https://www.python.org/downloads/) and
[uv](https://docs.astral.sh/uv/) installed:

```bash
uv tool install git+https://github.com/bkrabach/amplifier-smart-tool-sandbox
sandbox-computer discover
sandbox-computer engines
sandbox-computer --help
```

These commands need no AI account and create no test computer. `engines` reports
available VM software and limits. [VM engines and OS media](docs/engines.md) are
separate setup requirements; Windows Sandbox has its own [setup guide](docs/windows-sandbox.md).

## Prepare, test, finish

Choose a clean starting image for new-user installation checks, or a prepared one
for repeat work. Commands call this protected image a **baseline**, and each test
copy an **instance**. The [first-test guide](docs/getting-started.md) explains the choices;
the [CLI walkthrough](docs/02-cli.md#request-to-local-environment) covers setup.
For command work, the [Ubuntu preset](docs/onboarding.md#prepare-a-command-environment)
plans a fixed offline preparation and reports the VM software still needed.
Import and actual guest qualification remain separate steps.

Keep a failed test, discard the copy, or save the open session on a supported path.
Stopping keeps the disk and boots again later. Saving also preserves running memory
and frees the engine's running resources. Windows Sandbox discards its session
when closed and cannot save it for later.

Test computers start offline by default. A limited [web-access path](docs/network.md)
is available for specially prepared Linux images. Windows Sandbox can explicitly
enable [ordinary networking for one desktop](docs/windows-sandbox.md#choose-networking-for-one-desktop),
which can reach the host and local network. Host folders and credentials are not
shared by default. Native Windows installer tests can explicitly share only copied
installer files and a new empty results folder through a
[scoped exception](docs/windows-sandbox.md#explicit-offline-installer-files).
Read the [security limits](SECURITY.md) before experiments.
Optional [AI-assisted tasks](docs/tasks.md) need your AI provider account and may incur
normal API charges.

## Go further

[All guides](docs/README.md) · [Python library](docs/01-library.md) ·
[CLI reference](docs/02-cli.md) · [Current work](docs/work.md) ·
[Maintenance](docs/maintenance.md) · [Terminology compatibility](docs/terminology.md)

The library owns behavior and help; the CLI and optional integrations delegate to
it. Results are JSON, and failures include an explanation and remedy. Current APIs
may change between previews. Legacy names and saved-work identities remain supported
as described in the compatibility guide.

## Contributing

This personal preview currently uses maintainer-driven pull requests while the
initial workflows are qualified. See [CONTRIBUTING.md](CONTRIBUTING.md) for checks.
External contributions are not yet being accepted. Forks and experiments are welcome.

This project has adopted the [Microsoft Open Source Code of Conduct](https://opensource.microsoft.com/codeofconduct/).
For more information see the [Code of Conduct FAQ](https://opensource.microsoft.com/codeofconduct/faq/) or
contact [opencode@microsoft.com](mailto:opencode@microsoft.com) with any additional questions or comments.

This repository is not enrolled in Microsoft's CLA service and does not claim
an automated Microsoft CLA check. See [the repository audit](docs/repository-audit.md)
for how the upstream recipe is applied to this independent project.

## Trademarks

This project may contain trademarks or logos for projects, products, or services. Authorized use of Microsoft
trademarks or logos is subject to and must follow
[Microsoft's Trademark & Brand Guidelines](https://www.microsoft.com/legal/intellectualproperty/trademarks/usage/general).
Use of Microsoft trademarks or logos in modified versions of this project must not cause confusion or imply Microsoft sponsorship.
Any use of third-party trademarks or logos are subject to those third-party's policies.
