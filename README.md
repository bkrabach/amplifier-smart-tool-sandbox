# Sandbox Computer

A library and CLI for disposable guest computers, desktop installer checks and
bounded agent experiments. Start from a protected baseline, use an independent
instance, then discard it or keep a session where the provider supports it.

**Early preview:** the [prioritized delivery](docs/backlog.md) is complete.
Supported paths have configuration-specific evidence; broader
platform and security qualification remain open.
[Explore the project](https://bkrabach.github.io/amplifier-smart-tool-sandbox/)
or read [dated evidence](docs/verification/README.md), [current work](docs/work.md) and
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

## From a request to a local environment

Local `inventory`, `baseline-approve`, `select` and `launch` now connect requests
to owned environments: explicit eligibility and resource checks, with one durable selected
revision per launch operation. See [the CLI walkthrough](docs/02-cli.md#request-to-local-environment)
and [the prioritized backlog](docs/backlog.md). Graphical connection and OS
desktop readiness remain separate observations.

## What works today

| Path | Observed result | Remaining evidence |
|---|---|---|
| Linux ARM64 / KVM | Process/RAM continuity, caller-death recovery, cold restart, independent clone, bounded staging, negative network/path/ownership checks | Full interruption matrix and malicious-guest escape resistance |
| Linux x86-64 / KVM | Probe continuity/cleanup plus official Ubuntu desktop install, real package failure/repair and captured clone | Application journeys and wider recovery |
| Linux ARM64 host / x86-64 TCG | Actual x86 CPU, disk checks, saved process/RAM, cold restart and cleanup | Instrumented Linux fixture only; no emulated desktop/Windows claim |
| Apple Silicon / Tart | Actual desktop, Firefox signing/GUI fixture, retained CLI failure, prepared clone, saved process/RAM and resource release | Broader applications and recovery cases |
| Windows x86-64 / KVM | Actual installed desktop, ready TPM, 7-Zip privilege failure/repair/round trip and prepared clone; RAM continuity | Broader applications and recovery; expired evaluation watermark observed |
| Built-in Windows Sandbox | Repeated managed restricted desktops, guest checks, stable retries and close/reopen on one host | Broader policy/interruption coverage; earlier client failures retained. [Experimental provider and manual path](docs/windows-sandbox.md) |
| Model planning and guest agent | Real validated plan, independently checked guest task, cancellation/steering and adversarial-plan tests | Broader tasks and recovery coverage |

These are narrow observations, not a general compatibility or containment
certification. The Linux probe is deliberately instrumented. See the dated
[initial evidence](docs/verification/preview.json) and
[desktop/readiness results](docs/verification/desktop-native.json) and
[real application journeys](docs/verification/applications.json).

## How to use it

- [Library reference](docs/01-library.md) and [CLI reference](docs/02-cli.md)
- [Providers and prerequisites](docs/providers.md) and [platform assessment](docs/platform-assessment.md)
- [Built-in Windows Sandbox](docs/windows-sandbox.md)
- [Ownership leases and accepted handoff](docs/ownership.md)
- [Baseline evidence, private identity and maintenance](docs/baselines.md)
- [Official source onboarding](docs/onboarding.md)
- [Measurements](docs/measurements.md) and [reproducible live qualification](docs/live-qualification.md)
- [Diagnosis, stopped checkpoints and one-shot schedules](docs/operations.md)
- [Local MCP integration](docs/adapters.md), [trusted remote hosts](docs/remote.md) and [further provider assessment](docs/provider-assessment.md)
- [Durable tasks and cancellation](docs/tasks.md), [prepared guest worker](docs/guest-worker.md)
- [Task profiles and authority](docs/profiles.md) and [atomic file staging](docs/staging.md)
- [Design and contracts](docs/contracts/README.md)
- [Development and verification](CONTRIBUTING.md), [maintenance policy](docs/maintenance.md) and [release procedure](docs/releasing.md)

The library owns every capability. `sandbox-computer COMMAND --help` prints its
packaged instructions; `-h` prints terse arguments. Results are JSON. Failures
carry a named code, explanation and remedy. No command silently substitutes a
weaker provider, translated architecture or ordinary NAT for a hard requirement.

Offline networking is the default. An explicit [restricted Internet path](docs/network.md)
is available for prepared Linux QEMU guests through a checked SOCKS5 web proxy.
Guests get no host workspace mounts,
forwarded credentials, clipboard integration or privileged host devices through
these adapters. Exported data goes to private staging and is never automatically
run or applied on the host by this tool. These are implementation boundaries under active
verification; read [SECURITY.md](SECURITY.md) before experimenting.

Explicit installer and automation profiles are available; stronger hostile-guest
containment remains unavailable. Atomic staging now requires a declared prepared
Linux Python3/QGA runtime, accepts files up to 4 MiB and never overwrites a guest
target. Other guests fail explicitly. Existing private registries upgrade to
format 8 after backup; do not open upgraded state with 0.11 or earlier.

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
