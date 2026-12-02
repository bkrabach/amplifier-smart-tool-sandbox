# Sandbox Computer

A library and CLI for disposable guest computers, desktop installer checks and
bounded agent experiments. Start from a protected baseline, use an independent
instance, then discard it or keep a session where the provider supports it.

**Early preview:** implementation and live qualification are in progress.
[Explore the project](https://bkrabach.github.io/amplifier-smart-tool-sandbox/)
or follow [current work](docs/work.md) and
[pull requests](https://github.com/bkrabach/amplifier-smart-tool-sandbox/pulls).

## Try the preview

Python 3.13+ and [uv](https://docs.astral.sh/uv/) are required.

```bash
uv tool install git+https://github.com/bkrabach/amplifier-smart-tool-sandbox
sandbox-computer discover
sandbox-computer --help
sandbox-computer providers
```

Discovery and deterministic validation require no model credentials. `providers`
reports installed adapters; it does not install a provider or certify a guest.
QEMU/Tart operations currently need Linux or macOS and separately installed
providers. Model-backed commands require the `openai` extra and authorized API
credentials. They may incur your provider's normal API charges.

From a checkout, try the explicitly synthetic selection example:

```bash
uv sync --frozen
uv run sandbox-computer validate --request examples/request.json --inventory examples/test-inventory.json
```

## What works today

| Path | Observed result | Remaining evidence |
|---|---|---|
| Linux ARM64 / KVM | Boot, guest commands, true session save/restore, cold restart, staged files | Full negative isolation and recovery matrix |
| Linux x86-64 / KVM | Native boot and guest shell | Further lifecycle and desktop journeys |
| Apple Silicon / Tart | Signed macOS restore, explicit onboarding, actual desktop, no developer tools | Installer, clone and continuity qualification |
| Windows x86-64 / KVM | Installation experiment running with UEFI and private TPM | Completed installed desktop workflow |
| Built-in Windows Sandbox | Restricted configuration and native session adapter in development | Windows-host live qualification; see [provider notes](docs/windows-sandbox.md) |
| Model planning and guest agent | Real validated plan and one guest task with an independent content check | Broader cancellation, adversarial and recovery coverage |

These are narrow observations, not a general compatibility or containment
certification. The Linux probe is deliberately instrumented. See the dated
[evidence and limitations](docs/verification/preview.json).

## How to use it

- [Library reference](docs/01-library.md) and [CLI reference](docs/02-cli.md)
- [Providers and prerequisites](docs/providers.md)
- [Built-in Windows Sandbox](docs/windows-sandbox.md)
- [Design and contracts](docs/contracts/README.md)
- [Development and verification](CONTRIBUTING.md)

The library owns every capability. `sandbox-computer COMMAND --help` prints its
packaged instructions; `-h` prints terse arguments. Results are JSON. Failures
carry a named code, explanation and remedy. No command silently substitutes a
weaker provider, translated architecture or ordinary NAT for a hard requirement.

Only offline networking is implemented. Guests get no host workspace mounts,
forwarded credentials, clipboard integration or privileged host devices through
these adapters. Exported data goes to private staging and is never automatically
run or applied on the host. These are implementation boundaries under active
verification; read [SECURITY.md](SECURITY.md) before experimenting.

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
