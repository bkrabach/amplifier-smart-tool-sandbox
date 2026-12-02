Record or revoke intended-use licensing and no-charge declarations for one exact immutable baseline revision. No media is downloaded and no provider license is accepted by this command. The immutable baseline is unchanged; approval is a separate private registry record bound to its specification.

Arguments: `--baseline-id ID`, `--revision N`, `--rationale TEXT`, optional affirmative `--license-eligible` and `--no-charge`, and `--state-root PATH`. Both declarations default false, allowing explicit revocation. Rationale is nonempty and at most 4096 characters. New baseline revisions require their own approval.

Python: `lib.baseline_approve(identity, revision, license_eligible, no_charge, rationale, state_root)`.

Approve only media/provider use for which you have established eligibility. Local launch currently offers only declared no-charge baselines. Failures include invalid-approval, baseline-not-found, operation-busy and unsafe-state-root. JSON results use stdout; named failures use stderr and exit 1; bad arguments exit 2.
