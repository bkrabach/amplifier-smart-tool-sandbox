# diagnose

Arguments: --instance-id, --owner, --action observe/probe(default observe),
--generation, --state-root. Library: diagnose(instance_id, owner, action="observe",
generation=None, state_root=None). Deterministic; no model credentials.

`sandbox-computer diagnose --instance-id INSTANCE --owner me` observes private
owned metadata/provider status and pending effects. Expired work remains readable.
No guest command, repair, resume, installation or readiness assertion occurs.
Explicit --action probe requires current generation, live lease, running prepared
Linux Python3/QGA. Fixed bounded read-only observations cover OS/kernel/architecture,
memory, filesystem capacity, interface names and process count. No environment,
credentials, process argv, network access or user-selected host path is read.
Guest facts remain untrusted/unattested; baseline preparation stays explicit.
The existing execute boundary rechecks owner/generation/lease/pending state. A
failed probe is named; there is no automatic retry or repair. JSON stdout, named
errors stderr exit1, invalid invocation exit2. Returned operational data is private.
