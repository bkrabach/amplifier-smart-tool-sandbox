# prune

Explicit, lock-safe storage pruning for abandoned/expired instances, private Tart
VM directories and scratch artifacts. Arguments: `--dry-run`, `--owner` (when
supplied, prunes only that owner's instances and skips global sweeps),
`--retain-on-failure-ttl` (seconds, default 86400), `--staging-ttl` (seconds,
default 86400), `--media-ttl` (seconds, default 86400), `--backup-ttl` (seconds,
default 1209600), `--keep-backups` (minimum newest migration backups kept,
default 1), `--state-root`.
Library: `prune(dry_run=False, owner=None, retain_on_failure_ttl=86400,
staging_ttl=86400, backup_ttl=1209600, keep_backups=1, state_root=None,
media_ttl=86400)`.
Deterministic; no model credentials.

```sh
sandbox-computer prune --dry-run
sandbox-computer prune --retain-on-failure-ttl 86400 --staging-ttl 86400 --media-ttl 86400
```

`--dry-run` reports eligible items, `reclaimable_bytes` and `reclaimed_bytes: 0`
without modifying files or registry records.

Safety rules enforced under per-instance locks:
- `persistent` and `park` instances are never pruned.
- Running, suspended, unreachable or unconfirmed-state VMs and instances with a
  live verified process are never destroyed, even if a wall-clock lease expired
  (protects laptops waking from sleep). Destruction requires a positively
  confirmed stopped/absent engine state and persists `pending_action="destroy"`
  before irreversible deletion.
- Instance records and leases are re-read inside the per-instance lock before
  destruction so concurrent lease renewals are respected; busy locks are skipped.
- `retain-on-failure` instances stay available until `--retain-on-failure-ttl`
  elapses after their last update while confirmed stopped/failed.
- Failed-start `destroy`-mode ephemeral instances are cleaned up automatically
  only when confirmed inactive; abandoned/expired stopped `destroy` instances
  are pruned explicitly.
- Owner-scoped calls (`--owner`, `adapter-call`, `serve-mcp`) evaluate only that
  owner's instances and never sweep global `TART_HOME/vms/`, `.cdr`/`.iso` media,
  `staging/`, or registry migration backups.
- Tart auto-prune remains disabled (`TART_NO_AUTO_PRUNE=1`), and missing or
  failing `tart` binaries never trigger a blind `rmtree` fallback. Administrative
  explicit `prune` (`owner=None`) prunes confirmed-inactive orphaned private
  `TART_HOME/vms/` directories, unreferenced `.cdr`/`.iso` scratch media older
  than `--media-ttl`, private `staging/` entries older than `--staging-ttl`, and
  `registry-v*-before-v*.sqlite3` backups older than `--backup-ttl` (keeping the
  newest `--keep-backups`) without following symlinks.
- Lifecycle `acquire`/`release`/`destroy` also invoke bounded, cooldown-gated
  `maybe_auto_prune` scoped strictly to the calling owner for unambiguous
  garbage only (`failed-ephemeral`, `incomplete-destroy`, `abandoned-create`
  >24h); it never touches other owners' instances, `staging/` exports or global
  sweeps. Set `SANDBOX_COMPUTER_AUTO_PRUNE=0` to disable.

Returns private `sandbox-prune/v1` JSON with `reclaimed_bytes`,
`reclaimable_bytes`, `bytes_by_category`, `pruned`, `skipped` and `errors`.
JSON stdout, named errors stderr exit 1, invalid invocation exit 2.
