# Changes

## 0.2.0 — local request workflow (preview)

- Connect observed local inventory to deterministic selection and owned creation.
- Check minimum resources, host scope, distribution, cost and provider preferences.
- Require explicit per-revision intended-use licensing and no-charge declarations.
- Commit the selected revision before effects; retries preserve identity and reject changed inputs, stale owners and legacy-operation collisions.
- Let model planning observe local inventory without a supplied inventory file.
- Track all authorized follow-up work in the prioritized delivery backlog.

Validation: 133 tests, development checks, and a live Linux ARM64 request/guest-command/retry/rejection/cleanup journey. Other live paths remain qualified only as separately documented. This is a provisional API release.

## 0.1.0 — initial public preview

Managed QEMU/Tart lifecycle, constrained model planning/guest tasks, experimental built-in Windows Sandbox, official-source resolution, packaged help, CI and GitHub Pages. Dated live observations and limits are in docs/verification/preview.json.
