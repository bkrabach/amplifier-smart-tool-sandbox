# plan

Requires the optional openai extra and OPENAI_API_KEY. The Responses API call exposes tools=[]. The model proposes a typed request and candidate IDs. Deterministic validation rejects changed hard requirements, invented IDs and ineligible candidates. It does not provision.

## Arguments

- `INTENT`: Natural-language environment objective.
- `--inventory`: Explicit inventory JSON file.
- `--request`: Optional immutable hard-requirements JSON.
- `--context`: Optional UTF-8 context file passed as data.
- `--model`: Configured model identifier.
- `--timeout`: Bounded model request timeout.

## Example

```bash
sandbox-computer plan "Offline Linux for a shell experiment" --inventory inventory.json --request request.json
```

## Result and failures

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Offline-only policy, unsupported provider behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.
