# prune

Explicit, lock-safe storage pruning for abandoned/expired instances, private Tart
VM directories and scratch artifacts. Arguments: `--dry-run`, `--owner`,
`--retain-on-failure-ttl` (seconds, default 86400), `--staging-ttl` (seconds,
default 86400), `--backup-ttl` (seconds, default 1209600), `--keep-backups`
(minimum newest migration backups kept, default 1), `--state-root`.
Library: `prune(dry_run=False, owner=None, retain_on_failure_ttl=86400,
staging_ttl=86400, backup_ttl=1209600, keep_backups=1, state_root=None)`.
Deterministic; no model credentials.

```sh
sandbox-computer prune --dry-run
sandbox-computer prune --retain-on-failure-ttl 86400 --staging-ttl 86400
```

`--dry-run` reports eligible items, `reclaimable_bytes` and `reclaimed_bytes: 0`
without modifying files or registry records.

Safety rules enforced under per-instance locks:
- `persistent` and `park` instances are never pruned.
- Running VMs and instances with a live verified process are never destroyed, even
  if a wall-clock lease expired (protects laptops waking from sleep).
- Instance records and leases are re-read inside the per-instance lock before
  destruction so concurrent lease renewals are respected; busy locks are skipped.
- `retain-on-failure` instances stay available until `--retain-on-failure-ttl`
  elapses after their last update while stopped/failed.
- Failed-start `destroy`-mode ephemeral instances are cleaned up automatically
  when confirmed not running; abandoned/expired stopped `destroy` instances are
  pruned.
- Tart auto-prune remains disabled (`TART_NO_AUTO_PRUNE=1`). Orphaned private
  `TART_HOME/vms/` directories without a matching live/retained registry record,
  pinned baseline, `source-*` restore image or running VM state are pruned.
- Orphaned `.cdr`/`.iso` scratch media (not referenced by any non-purged baseline,
  live/retained instance or active onboarding), private `staging/` entries older
  than `--staging-ttl`, and `registry-v*-before-v*.sqlite3` migration backups
  older than `--backup-ttl` (always keeping the newest `--keep-backups`) are
  pruned without following symlinks.

Returns private `sandbox-prune/v1` JSON with `reclaimed_bytes`,
`reclaimable_bytes`, `bytes_by_category`, `pruned`, `skipped` and `errors`.
JSON stdout, named errors stderr exit 1, invalid invocation exit 2.
