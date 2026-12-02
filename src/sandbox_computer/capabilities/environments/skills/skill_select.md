Resolve a typed request against freshly observed local inventory without creating an instance. This is deterministic and needs no model credentials. Imported baselines must exist and have explicit licensing/cost approval.

Arguments: `--request PATH` is EnvironmentRequest JSON, optional `--candidate-id ID` narrows selection but cannot bypass requirements, and `--state-root PATH` selects the private registry. Python: `lib.select(request, state_root, candidate_id)`.

Hard requirements include guest OS, distribution, pinned release, architecture, execution mode, fidelity, desktop, network, operations, minimum memory_mb/cpus/disk_size_gb, allowed host_ids and max_hourly_cost (default zero). preferred_providers ranks only eligible choices. Resources are the baseline's actual configured allocation; they are not resized silently. A selected larger allocation must also fit observed capacity.

Latest release selectors use official catalogs; Linux requires distribution=ubuntu for the current catalog adapter, plus explicit architecture. Resolution may access the official catalog, not the guest network. The result retains original/resolved requirements, source receipt, selected exact baseline revision, exclusions and limitations. No missing-media or older-release fallback occurs.

Failures include no-eligible-environment with all exclusions, release-context-required, candidate-ineligible and source/catalog failures. Selection does not authorize creation and does not certify baseline declarations. JSON stdout, named JSON stderr/exit 1, invalid arguments exit 2.
