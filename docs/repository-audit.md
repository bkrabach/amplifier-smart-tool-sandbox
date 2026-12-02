# Repository audit basis

Reviewed Microsoft's [repo-audit recipe](https://github.com/microsoft/amplifier/blob/3a8f2dfd86b5451b9e8ce32145909a1833bc66dd/recipes/repo-audit.yaml)
version 1.11.0 on 2026-12-02. The recipe's reference is
[amplifier-core at 9614052](https://github.com/microsoft/amplifier-core/tree/9614052f7c9e493977dcba3f5c98ebd4d8591ec5).
This is a scoped checklist review, not a claim that the full agent-driven recipe ran.

| Check | Action |
|---|---|
| LICENSE | MIT notice from Creator/upstream preserved; project attribution in NOTICE |
| CODE_OF_CONDUCT.md | Canonical Microsoft Open Source Code of Conduct file included |
| SECURITY.md | Private reporting policy, experimental scope and upstream reporting distinction |
| SUPPORT.md | Experimental/no-SLA policy and current work links |
| README Contributing | Exact heading, conduct text and current contribution policy |
| README Trademarks | Canonical trademark section retained |
| Issues | Disabled during initial preview |
| Branch governance | Subsequent changes use codex/ branches and PRs; owner PR bypass can preserve recorded merges |
| Discoverability | Public repo and Pages site; no edit to Microsoft's MODULES.md or other repository is implied |

The personal repository is not a Microsoft organization repository. Its security
and contribution text is intentionally adapted instead of falsely promising a
Microsoft security response, CLA service or CLA bot. Microsoft-only team bypass
actors and organization membership requirements do not apply. The recipe's
verbatim-file comparison would report these deliberate adaptations as differences.
No full compliance PASS is claimed.

Only a sanitized source/docs/site tree is published. Original private source
exports, raw receipts, guest credentials, control URLs, media and VM files are
excluded from both public Git history and built packages. Public CI exercises
automated contracts; live guest evidence is separately labelled.
