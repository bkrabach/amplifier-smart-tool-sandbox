Read process-level OS, CPU architecture and Python version as JSON. There are no arguments.

```bash
sandbox-computer discover
```

Python: `sandbox_computer.lib.discover()` returns `HostFacts`.
Provider discovery is `not-requested` (use the separate `providers` capability), virtualization is `unverified`, and
`verified_operations` is empty. Hosting this tool does not establish guest support.
This capability reads facts without running external tools or installing anything.
