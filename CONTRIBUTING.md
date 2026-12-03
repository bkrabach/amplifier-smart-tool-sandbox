# Development

Use Python 3.13 and uv. From this checkout:

```bash
uv sync --frozen
uv run pytest
uv run prek run --all-files
```

The hooks run lock validation, Ruff lint/format and ty type checking. Stage new
files before running hooks, because `--all-files` examines files known to Git.
Standalone checks are `uv run ruff check .`, `uv run ruff format --check .` and
`uv run ty check .`. Changes to the capability surface also update its packaged
skill, `lib.py`, CLI, tests and library/CLI references.

The reviewed upstream revisions and scaffold provenance are in `docs/work.md`.
`reference/` holds ignored local source checkouts. To repeat the exact S0 kit:

```bash
git clone https://github.com/microsoft/amplifier-smart-tools reference/amplifier-smart-tools
git -C reference/amplifier-smart-tools checkout b9112cfbe5bf23ecee64ec8487dea2cdba75c79c
uv run -- uv run --no-project reference/amplifier-smart-tools/conformance/run.py .
```

Skip the clone when that checkout already exists. Record the actual revision for
future refreshed checks. A conformance PASS is a mechanical result; it does not
verify model capability, provider behavior or containment. Record every SKIP.

Build with `uv build`. Inspect both artifacts for private paths and exercise a
wheel installed into an isolated environment from outside the source directory.
Linux and Apple Silicon macOS have narrow live observations; platform declarations must reflect the dated evidence.

Keep `.continuation/`, `.development/`, `reference/`, environments, caches and build
artifacts out of Git and publication. Preserve the private source exports and
Page snapshots verbatim. Do not run a generated full-access intelligence adapter
as a constrained planner.

Current contribution/governance boundaries are in [maintenance](docs/maintenance.md).
Maintainer releases follow [the release procedure](docs/releasing.md), including
installed/live checks, exact-head CI, publication/history privacy and anonymous
release/Pages verification. Published artifacts and tags are preserved; fixes go
forward under a new version.
