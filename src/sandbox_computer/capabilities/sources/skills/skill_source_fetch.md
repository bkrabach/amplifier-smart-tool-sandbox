# source-fetch

Downloads only a record with official media URL and published SHA256, verifies the hash and stores private media. Apple/Microsoft catalog entries without a published digest require an explicit manual source workflow. Images are never bundled or published.

## Arguments

- `--record`: SourceRecord JSON with an official published SHA256.
- `--state-root`: Private managed state directory.

## Example

```bash
sandbox-computer source-fetch --record source.json
```

## Result and failures

`source-hash-mismatch` reports `expected_sha256`, `actual_sha256`,
`bytes_received` and `expected_bytes` (null when the source record has no size).
The rejected download is not cached, and only that attempt's partial file is
removed. These details describe the current attempt, not an earlier failure.

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Unsupported network policy or provider behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.
