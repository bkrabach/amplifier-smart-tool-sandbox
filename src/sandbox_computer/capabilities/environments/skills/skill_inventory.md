Observe local baselines, installed provider executables/versions, accelerator prerequisites, logical CPUs, memory estimates, state-volume space and explicit licensing/cost approvals. This creates no guest. Local managed inventory currently requires Linux/macOS; Windows native sessions remain a separate capability.

Arguments: `--state-root PATH` selects a private registry. Python: `lib.inventory(state_root)` returns an Inventory with kind=local, observation time, a registry-local host identity, candidates and unavailable baselines.

OS identity, preparation and resources are baseline declarations. Approval is an operator declaration, not a license grant. Policy describes the adapter configuration, not hostile-guest certification. Capacity is observed, not a reservation against other applications. Hashes are verified on acquisition rather than rehashing every baseline during inventory.

Failures include unsupported-host, unsupported-architecture and unsafe-state-root. Results are JSON on stdout; named failures are JSON on stderr with exit 1. Invalid arguments exit 2.
