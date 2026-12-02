Compare hard requirements with an explicit inventory. This checks supplied claims;
it never contacts a provider or verifies isolation, media, licensing or a desktop.

Arguments:

- `--request PATH`: a UTF-8 JSON `EnvironmentRequest` file. The library accepts the
  typed value; `lib.parse_request(content)` parses JSON content.
- `--inventory PATH`: a UTF-8 JSON `Inventory` file, labelled `test` or `reported`.
  The library accepts the typed value; `lib.parse_inventory(content)` parses content.

```bash
sandbox-computer validate --request examples/request.json --inventory examples/test-inventory.json
```

These example paths are relative to a source checkout. In an installed tool, pass
your own files. `schemas.py` in the skill directory defines every field.

Requests specify `guest_os` (`linux`, `macos`, `windows`), optional guest architecture
(`arm64`, `x86_64`, `x86_32`), execution mode (`native`, `emulated`), pinned guest
release, preparation (`first-boot`, `minimally-onboarded`, `prepared`), desktop and
required operations. Default isolation is `vm` and network is `none`;
`internet-only` must be requested explicitly. S0 always requires a no-charge,
license-eligible candidate and declared denial of host mounts, credentials, privileged host interfaces and
host/LAN access. Dynamic release selectors must be resolved from official sources
before validation; S0 has no live catalog.

Python: `lib.validate_request(request, inventory)` returns `ValidationReport` with
eligible candidates, every excluded candidate and its reasons. Candidates retain
baseline revision, host/guest identity and execution mode. Application translation
cannot satisfy a different guest architecture. Preparation levels match exactly.
Results say `supplied-inventory-only` and retain the inventory kind.

When none qualifies, the library raises `SandboxComputerError` with stable `code`,
`message`, `remedy` and the exclusion report in `details`. CLI results use stdout;
domain failures use JSON on stderr and exit 1, bad invocations exit 2.
