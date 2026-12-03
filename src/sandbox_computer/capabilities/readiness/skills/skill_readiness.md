Observe display, boot, login and application readiness separately for one owned
instance. A running provider or successful display handshake never implies login
or a working application. No model credentials are needed.

Library: `lib.readiness(instance_id, owner, checks=None, state_root=None, history=False)`.
`ReadinessChecks` contains optional `boot`, `login`, `application` checks, each with
`argv`, `timeout` (at most 60 seconds) and optional `stdout_contains`. These are
explicit caller-authorized guest commands, not a promise that arbitrary probes
are read-only. Choose checks that actually establish the requested conditions.
Uninstrumented desktops report the other stages as not checked or unavailable;
no helper is installed automatically. Inspect those desktops externally.
Probe output exceeding 32 KiB in total is rejected with a size/digest receipt;
large guest output is not copied into the durable readiness history.

CLI: `sandbox-computer readiness --instance-id INSTANCE --owner me --checks checks.json`.
Use `--state-root` for an isolated private registry.
For example, a disclosed Linux guest can use a boot check with
`{"boot":{"argv":["/bin/cat","/proc/sys/kernel/random/boot_id"]}}`.
This checks a boot identifier; login and application remain unchecked.

Returns independent per-stage results and elapsed times, exact instance/baseline
and run identity, and a durable observation. `desktop_ready` requires all four
checks to pass on a still-running instance. `--history` returns the latest 20
observations with their current-run applicability; historical success is not
fresh evidence after lifecycle/ownership changes. No control endpoint is recorded.
Failures include ownership conflict, invalid checks, pending recovery and provider
channel errors. Probe failures are recorded per stage; inspect the JSON statuses.

`--generation`: Explicit current instance generation; required for effects/task creation when a coordination lease is active. Historical reads remain available after expiry.
