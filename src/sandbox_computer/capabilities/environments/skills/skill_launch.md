Select an eligible local baseline and create one owned environment. The durable selection is committed before creation. Repeating the same operation preserves the chosen revision, even when newer baselines appear. Changed inputs fail; an interrupted uncertain operation is retained for recovery rather than automatically duplicated.

Arguments: `--request PATH`, `--operation-id ID` (persist one unique id per experiment), `--owner NAME`, optional `--candidate-id ID`, `--retention destroy|retain-on-failure|persistent|park` (default destroy), and `--state-root PATH`. Python: `lib.launch(request, operation_id, owner, state_root, retention, candidate_id)`.

Only local managed QEMU/Tart paths participate. Existing imported baselines need baseline-approve. No provider installation, guest media download or paid purchase occurs. Offline is the default. Explicit internet-only is available for a declared Linux QEMU Python3/QGA proxy baseline; applications must use the returned SOCKS5 endpoint. The library rechecks capacity/eligibility before effects, checks protected hashes during acquisition, and returns selection plus ManagedInstance. A graphical display channel still needs a separate OS desktop-readiness check.

A retry observes an existing instance without restarting a stopped one. Destroyed operations do not create replacements; use a new operation id for a fresh experiment. Previous ownership handoff fences the old owner. Failure/readiness details identify retained state; cancellation never implies rollback.

Failures include no-eligible-environment, operation-conflict, ownership-conflict, operation-busy, operation-recovery-required, selection-changed and named provider failures. JSON stdout, named JSON stderr/exit 1, invalid arguments exit 2.
