# engines

Reports available binaries, versions and adapter limits. QEMU selects a complete
compatible installed set, otherwise the caller's absolute
`SANDBOX_COMPUTER_ENGINE_PREFIX` (`bin/`, `share/qemu/`, `lib/` or `lib64/`). It
never changes PATH, downloads or installs an engine. Generic QEMU needs matching
system/image tools; only Ubuntu seed preparation additionally needs xorriso.
Available or compatible does not mean a guest journey was qualified. Restricted
Internet remains limited to explicitly prepared Linux guests; other guests stay
offline.

## Arguments

- `--state-root`: Private managed state directory.

## Example

```bash
sandbox-computer engines
```

## Result and failures

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Unsupported network policy or engine behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.
