# Threat profiles and authority

Choose the permissions appropriate to your test. The tool supports ordinary
installer checks and prepared Linux automation. Stronger protection for running
deliberately malicious software is not available. Technical boundaries follow.

A profile states the task and its assumptions. It does not certify containment.
Use `sandbox-computer policy --profile NAME` or `lib.policy(NAME)` to read its
typed report without creating an environment or configuring a model.

| Profile | Implemented use | Conditions |
|---|---|---|
| `installer` | Ordinary installer/dependency experiments | Independent guest; offline by default; no implicit host mounts/devices/credentials; prepared Linux may explicitly request the checked web proxy |
| `automation` | Bounded guest commands and model tasks | Explicitly prepared offline Linux QEMU/QGA; atomic staging additionally requires declared Python3 and kernel/filesystem support |
| `hostile-guest` | Unavailable | A VM label or inventory claim cannot establish malicious-kernel, hypervisor-exploit or host denial-of-service containment |

The request, candidate and instance carry the profile. Use
`EnvironmentRequest(profile="automation", ...)` with select/launch, or:

```sh
sandbox-computer acquire --baseline PREPARED_LINUX --operation-id task-001 --owner me --profile automation
```

Changing profile under the same operation identity conflicts. Existing installer
work is never promoted implicitly to model execution. The current `agent` requires
automation and rejects an Internet-enabled or installer instance before model
setup/calls. Inventory claims cannot enable an unavailable profile; creation
rechecks actual local prerequisites and baseline declarations.

## Trust and credentials

The host kernel, hypervisor, tool installation, registry owner and caller's host
integration are trusted. A harness retaining host shell/filesystem tools can still
change the host through those tools. Putting one activity in a guest does not
constrain its other authority. Only the packaged tool-free model transport is
qualified here; custom intelligence implementations are caller-owned host code.

Guest administrator authority does not grant host authority. Guest output, source
files, metadata and model suggestions remain untrusted data. Malicious guest
root/kernel can forge observations or modify helper execution; filesystem race
checks do not attest against that adversary. The unavailable profile keeps this
stronger threat explicit.

No host tokens, credential stores or AI provider headers are copied into the guest.
The host model adapter obtains authorized credentials on the host and exposes no
model tools. The optional [prepared guest worker](guest-worker.md) uses only a scoped host
model broker for its recorded task; no API key or general host API enters the
guest. Raw guest credential exceptions remain unavailable. Further exceptions
need explicit scoped configuration and independently checked outputs; a request
cannot authorize spending or forwarding by inference.

## Concrete exceptions and limits

Restricted Internet is a separate explicit installer-profile choice for disclosed
prepared Linux runtimes. It permits checked public IPv4 web connections. Local
interface/private/metadata destinations are refused in tested cases. Public NAT/
hairpin forwarding and arbitrary public forwarding services cannot be inferred
from local interfaces. Keep the guest offline when that threat matters. See
[network limits](network.md).

[Atomic staging](staging.md) resolves relative to opened directory objects.
Renaming them does not retarget their held descriptors to replacement links.
This protects tested concurrent path mutation with a trusted guest kernel; it does
not protect guest secrets from guest root, authenticate content or authorize host
execution. Resource exhaustion, CPU side channels, malicious-kernel/hypervisor
escape resistance and unrestricted host-harness actions remain outside verified
protection. Native Windows Sandbox is a separate experimental session adapter.
No stronger guarantee follows from configuration, model review or a test total.

The native adapter's separate [networking choice](windows-sandbox.md#choose-networking-for-one-desktop)
can permit ordinary host/LAN access. It does not satisfy `internet-only` or add a
choice to the general request/profile APIs.

The native installer adapter can explicitly copy named installer files into a
read-only mapped directory and optionally map one new empty results directory.
This limited [installer I/O exception](contracts/isolation.md#explicit-native-installer-files)
does not itself enable networking, expose arbitrary host directories or clipboard,
or add guest automation/model authority. Export waits for verified disposal.
