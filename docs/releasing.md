# Release procedure

Release only concrete reviewed source, docs and evidence. Implementation,
synthetic tests, installed artifacts and live qualification are distinct gates.
A failed or unavailable path stays labelled; never turn a retained failure into
success because another configuration passed.

## Prepare the change

1. Use a `codex/` branch and a pull request against the public repository. Keep
   `main` usable. If the working project contains private continuation history,
   curate a separate sanitized publication checkout; never push that private
   history or rely only on ignore rules to remove committed secrets.
2. Update library behavior, CLI/adapters, packaged capability help, references,
   manifest/skill/package versions, lock file and change log together. Keep current
   implementation distinct from proposals, historical agreements and open decisions.
3. Review state/protocol compatibility. Preserve stable default operation identities
   where intended. Add a backup/version fence before incompatible writers can
   misread new state. Document what a backup cannot undo.
4. Add meaningful boundary/failure tests for behavioral changes. Run required
   existing checks for documentation or version changes; do not manufacture tests
   that merely repeat prose or implementation details.

## Verify before merge

```sh
uv sync --frozen
uv run pytest
uv run prek run --all-files
uv build
uv run python scripts/check-public-tree.py --history
```

Stage new source files before hooks so they are included. Inspect the complete
diff and both wheel/sdist, not just the working tree. Audit all reachable public
Git objects and current artifacts for private archives, state, credentials,
control URLs, VM disks/media and copied development/reference trees. Preserve
original private exports/snapshots separately and verify their hashes where
this delivery workspace has them; a public build must not require that archive.

Install the resulting wheel in isolation and run from outside the source tree.
Confirm the current source archive includes every tracked public script; the
public-tree check enforces this for the current version. Install the archive
separately and run its qualification scripts' help from outside the checkout.
For a live-qualified harness, compare its archived bytes with the retained
qualification source hash before publishing reproduction instructions.
Check every installed help/resource, direct library versus CLI behavior, closed
stdin, empty working directory and deterministic operation without model keys.
Run the current reviewed Smart Tools conformance kit and record its revision and
every PASS/FAIL/SKIP. A mechanical conformance result is not a containment claim.

For changed provider/guest behavior, qualify the installed path on an explicitly
prepared/eligible real fixture. Include relevant negative cases, interruption or
uncertainty, independent output checks, retained useful failures, owned-resource
cleanup and protected source hashes. Do not substitute fake-provider tests or a
different OS. Publish only sanitized versioned evidence and reproducible procedures.
Use [live qualification](live-qualification.md) for current harnesses and limits.

Require the configured Linux/macOS/Windows package CI checks for the exact PR head.
Review lint/types/hooks and any platform skips. Site changes also require desktop,
tablet and mobile checks, assets, overflow, copy behavior and a usable no-JavaScript
path. Missing hardware stays explicitly unavailable; it does not justify weaker
isolation, shared-host disruption or an unexpected paid cloud deployment.

## Publish and verify

Merge only the reviewed exact head through the configured PR policy. Build or
retain the final release wheel/sdist from that sanitized public tree. Never attach
an artifact built from private working history just because its package name fits.
Tag the full merged commit SHA and publish the reviewed release notes/assets.
The public release must state preview scope, validation and material limits.

Then independently verify anonymous asset downloads against built SHA256 values,
the public main version, all main CI checks and Pages deployment. Fetch the actual
deployed HTML/assets and confirm the expected content, not merely a successful
workflow badge. Report pending checks as pending until they complete.

If verification fails, preserve the evidence and fix forward with a reviewed
change/version. Do not move an existing tag, silently replace assets, erase a
failed trial or restore old metadata over newer guest effects. Release completion
does not imply all optional hardware/providers are supported. See the
[maintenance/compatibility policy](maintenance.md) for the current support boundary.
