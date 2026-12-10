---
smart_tool_format: 1
name: sandbox-computer
version: 0.21.0
description: Try software in separate test computers and manage disposable sessions
use_cases:
  - Test installers and guest commands in independently cloned computers
  - Save and restore running sessions where the engine is qualified
  - Plan environments with a tool-free model and deterministic validation
platforms:
  - linux
  - macos
  - windows
requires:
  - name: OpenSSH client and explicit trusted host
    purpose: Optional pinned remote library calls with matching installed releases
    install: https://github.com/bkrabach/amplifier-smart-tool-sandbox/blob/main/docs/remote.md
    optional: true
  - name: Optional MCP extra
    purpose: Trusted local stdio harness integration only
    install: https://github.com/bkrabach/amplifier-smart-tool-sandbox/blob/main/docs/adapters.md
    optional: true
  - name: Windows Sandbox feature and client
    purpose: Optional native disposable Windows desktops; desktop lifecycle verified on one configuration
    install: https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-install
    optional: true
  - name: QEMU
    purpose: Managed guest operations with the QEMU adapter
    install: https://www.qemu.org/download/
    optional: true
  - name: Restricted Internet runtime
    purpose: Optional Linux QEMU web proxy with iproute2, atomic process handles and disclosed guest Python3/QGA
    install: https://github.com/bkrabach/amplifier-smart-tool-sandbox/blob/main/docs/network.md
    optional: true
  - name: Tart
    purpose: Apple Silicon macOS guests with separately licensed Tart
    install: https://tart.run/quick-start/
    optional: true
  - name: OpenAI extra and authorized API access
    purpose: Model-backed plan and guest-agent capabilities only
    install: https://github.com/bkrabach/amplifier-smart-tool-sandbox/blob/main/docs/01-library.md
    optional: true
---

Sandbox Computer is an early preview. The library owns every capability; the CLI
is a JSON adapter. Read each capability's --help before use and the repository's
verification matrix before relying on a platform claim.

Install from https://github.com/bkrabach/amplifier-smart-tool-sandbox:

```bash
uv tool install git+https://github.com/bkrabach/amplifier-smart-tool-sandbox
sandbox-computer discover
sandbox-computer engines
```

Deterministic discovery and validation need no model credentials. Managed guests
require separately installed QEMU or Tart, explicit authorized media and private
state. Offline is the default; explicit restricted Internet requires a disclosed
Linux QEMU Python3/QGA proxy baseline. Other policies fail.
No host mounts by default, credential forwarding or implicit guest helper installation.
Native Windows installer trials may explicitly share copied read-only inputs
and a new empty result directory; bounded exports require confirmed disposal.

Use protected baselines and stable acquire operation IDs. Acquire starts a clone
unless --stopped is explicit. A display handshake establishes a channel, not OS
readiness. Stop loses volatile memory; suspend preserves it only where qualified.
Retention, ownership and uncertain effects remain explicit.

Model-backed plan and agent require the openai extra and authorized API access.
The model receives no tools. Proposed guest commands execute only in the owned
VM. Supply a caller-owned verification for independently checked completion;
otherwise the result is model-assessed. Model cancellation does not roll back a
guest process already started. Exports stay untrusted in private staging.

Results are JSON on stdout; named errors use stderr and exit 1; invocation errors
exit 2. Detailed docs, current limits and ongoing work are in the repository.
