# agent

Requires a running owned offline VM with a disclosed guest command agent, the openai extra and OPENAI_API_KEY. The model only proposes guest argv; the executor cannot run these on the host. Set a bounded objective and turn budget. Treat guest output as untrusted. Completion reports distinguish model assessment from independently checked evidence.

## Arguments

- `--verification`: Caller-owned JSON containing guest `argv` and optional `timeout`. A zero exit establishes the caller's check; without it the result is labelled model-assessed.

- `OBJECTIVE`: Bounded guest-only experimental objective.
- `--instance-id`: Owned running guest-agent instance.
- `--owner`: Current work owner.
- `--context`: Explicit context data file.
- `--max-turns`: Hard turn budget, 1 to 10.
- `--model`: Configured model identifier.
- `--state-root`: Private managed state directory.

## Example

```bash
sandbox-computer agent "Write and verify /workspace/result.txt" --instance-id INSTANCE --owner demo --max-turns 3
```

## Result and failures

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Unsupported network policy or provider behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.

Restricted-web instances are rejected with agent-network-ineligible before model
setup or calls. This capability retains its offline-only contract; a broader
autonomous-work profile requires separate qualification.

Version0.7 also requires an instance acquired with profile=automation; the tool
never promotes an existing installer instance to model execution implicitly.

For durable progress/control across caller interruptions, use task-create, task-run and task-control. This earlier agent loop remains in-memory; neither path automatically replays saved commands.

`--generation`: Explicit current instance generation; required for effects/task creation when a coordination lease is active. Historical reads remain available after expiry.
