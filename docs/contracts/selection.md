# Sandbox Environment selection and sources

**Owner:** Codex in this continuation; Brian owns direction. **Consumers:** callers, engine owners, baseline owner.

The request states hard requirements separately from preferences: guest OS/release/architecture, fidelity, isolation and access policy, desktop, lifecycle, resources, cost and host scope. Discover actual host OS, architecture, virtualization, engine versions, capacity and supported operations. Resolve release selectors from official sources with retrieval date, source, build and checksum or signature where offered. Distinguish latest released, available media, and latest compatible. An explicit latest request with stale or unavailable authoritative information fails or reports an explicitly accepted pinned alternative; never silently substitutes an older version. Do not mutate existing baselines when catalogs change. Never select a paid or unlicensed option automatically.

Rank only candidates that satisfy hard requirements; explain excluded alternatives, native versus emulated execution, fidelity limits and cost. Model-backed planning proposes typed requests; deterministic validation decides feasibility. Host federation is an extension, not a requirement for the first slice. Do not advertise untested host platforms as supported.

**Checks:** outdated catalog, unsupported macOS guest, missing media, architecture mismatch, no eligible engine, offline pinned baseline, paid-only candidate. A valid result includes resolved identity and provenance. **Open:** refresh cadence, source-specific acquisition mechanisms, engine ranking weights.

## Coverage and fidelity

The named Ubuntu command preset is an explicitly pinned, source-reviewed prepared
recipe. Its fixed local-use eligibility/no-charge facts derive from its recorded
image, package and QEMU terms, not a caller's invented declaration. It reports
missing prerequisites before import and never installs engines or falls back to
emulation. Preparing a protected baseline supplies no observed guest identity or
command-readiness claim; the ordinary owned-clone qualification remains required.
Manual media and other intended uses retain their separate eligibility boundary.

Report host OS and architecture, guest OS and architecture, execution mode, desktop availability, baseline fidelity, and independently supported lifecycle operations. Hardware virtualization, full-system emulation and guest application translation are different capabilities. A successful translated application does not establish native guest architecture coverage. A two-host setup is a candidate coverage strategy, not a promise to cover every OS or hardware behavior; Intel macOS coverage remains a separate investigation.

The first clean desktop workflow must have a no-charge local path for the intended use. Engine licensing eligibility, guest media rights and optional service charges are separate constraints. If none qualifies, report the gap. Exact engine selection remains conditional on those checks.

**Additional checks:** a request for native x86-64 behavior must reject an ARM guest using application translation; a request for first-boot testing must reject an already-onboarded baseline.
