# Explicit trusted remote hosts

`remote-call` routes the same closed deterministic adapter request to one explicitly
configured trusted Linux/macOS SSH account. The destination must already have the
matching installed tool, eligible providers/media and an initialized private
inventory. Nothing discovers credentials, installs a provider or spends money.
The SSH account is trusted with host access; this is not untrusted tenant hosting.

## Configure trust independently

Create a private RemoteProfile JSON with label, hostname(DNS/IPv4), user, optional
port(default22), absolute local known_hosts and identity_file, absolute remote
executable and state_root, and expected_host_id. Read the persistent host_id from
ordinary inventory on an independently authenticated host. Pin the existing verified
SSH host key in the explicit known_hosts file. There is no trust-on-first-use or
automatic fingerprint acceptance. A new/unknown mapping must be verified before
adding it. Do not commit real profiles, addresses, keys or responses.

Local trust/key files must be owned regular files, not symlinks or writable by
others. Use simple literal paths without whitespace or SSH expansion tokens (including
percent, dollar, tilde, braces, quotes and backslash).
The remote executable/state paths may contain spaces and are shell-quoted as
literal arguments; no arbitrary remote command template is accepted. Profile
labels select a route while returned inventory preserves original host IDs.

```sh
sandbox-computer remote-call --profile private-host.json --payload request.json --owner me
```

For example request.json may contain `{"operation":"inventory"}`. Read adapter
help/schema before selecting, launching or executing guest work. Requests cannot
change the startup owner/state root. The original request host_ids restrictions
remain authoritative on the destination. Execute/lifecycle require a positive
current generation; normal licensing/cost, resources, policy and leases remain
unchanged. No local substitute or next-host fallback is attempted.

## Transport and uncertainty

OpenSSH runs with explicit identity/known-hosts, strict checking, batch mode and
no inherited user/system config, agent forwarding, tunnels, proxy/local commands
or connection reuse. Authentication keys stay on the caller; none are delegated
to a guest or model. The remote process handles one fixed sandbox-remote/v1 JSON
request, bounded to64KiB, and returns a response up to4MiB. No network listener or
background server is installed. The caller's response timeout is bounded. Both
peers are trusted account processes; this is not denial-of-service containment.

The server checks the exact tool version, then reads the existing registry host
identity read-only before constructing a mutable Store. A wrong pin/version
cannot create/upgrade a registry or dispatch guest effects. Once matched, only
`adapter_call`'s existing deterministic union is available. Arbitrary host shell,
Python API, staging, provider/media installation and model tasks are unavailable
through this transport. Existing constrained intelligence can remain on the caller.

A timeout, disconnect, malformed output or lost acknowledgement can leave effects
uncertain. Closing SSH is not a remote rollback or guest destruction guarantee.
Independently inspect the exact trusted host/operation/instance, then explicitly
recover. No command is automatically replayed. An identical launch may use only
its ordinary stable-identity retry semantics; do not generalize that to exec.
Saved RAM remains host/provider/configuration-bound; federation is not migration.

Library: `parse_remote_profile(content)`,
`remote_call(profile, payload, owner, timeout=180)`, and internal
`remote_serve(owner, state_root=None)`. Remote domain errors preserve code, message
and remedy. Local profile validation and transport errors are named. CLI success
is JSON stdout; named failures use stderr/exit1; invalid invocation exits2.
See [adapter boundary](adapters.md), [qualification](live-qualification.md),
[dated evidence](verification/remote.json) and [further providers](provider-assessment.md).
