# acquire

Creates an independent clone and starts it by default. --stopped deliberately skips startup. A ready guest agent or display channel is observed; a display handshake does not prove that the OS has completed boot. Repeating an operation id returns its recorded instance; it never replays guest commands. An interrupted clone remains reserved for inspection.

## Arguments

- `--baseline`: Baseline name.
- `--operation-id`: Caller-persisted idempotent operation identity.
- `--owner`: Explicit work owner.
- `--revision`: Pinned baseline revision; latest recorded when omitted.
- `--retention`: destroy, retain-on-failure, persistent or park.
- `--profile`: installer (default), automation for a prepared offline Linux QEMU guest, or unavailable hostile-guest. Read policy --help before choosing.
- `--network`: none (default), or internet-only for a disclosed Linux QEMU Python3/QGA proxy baseline.
- `--stopped`, `--no-stopped`: Clone without starting, for first-boot onboarding or inspection.
- `--state-root`: Private managed state directory.

## Example

```bash
sandbox-computer acquire --baseline probe --operation-id task-001 --owner demo --retention persistent
```

## Result and failures

JSON on stdout. Named failures on stderr include code, message, remedy and details, with exit 1; invalid invocation exits 2. --state-root, where available, selects a private mode-0700 registry (defaults to the user state directory). No command changes the current working directory or installation. Unsupported network policy or provider behavior, missing prerequisites, ownership conflicts and uncertain effects fail explicitly.

For `internet-only`, BootSpec must explicitly declare `guest_agent=true` and
`network_proxy=true` with guest `/usr/bin/python3`. The tool launches its disclosed
standard-library helper in that prepared guest and returns
`connection.network_proxy_url` (`socks5h://127.0.0.1:1080`). Configure guest
applications to use it with proxy-side DNS. Only public IPv4 TCP ports 80/443 are
allowed. No virtual NIC, host route, host credential or host folder is added.
Tart, unprepared guests and non-Linux hosts are ineligible. See docs/network.md.
The result names the running/stopped instance; use inspect, readiness or desktop
next, then explicit release/destroy when finished. VM process protections remain.
