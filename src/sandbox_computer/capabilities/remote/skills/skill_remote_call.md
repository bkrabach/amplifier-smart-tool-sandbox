# remote-call

Arguments: --profile(explicit private RemoteProfile JSON), --payload(closed
adapter operation JSON), --owner, --timeout(default180,max300 seconds). Library:
parse_remote_profile(content), remote_call(profile, payload, owner, timeout=180).
No model credentials or automatic provider installation. Trusted Linux/macOS
OpenSSH accounts only; no tenant isolation or public listener.

```sh
sandbox-computer remote-call --profile private-host.json --payload request.json --owner me
```

Profile requires label, hostname(DNS/IPv4), user, optional port(default22), absolute
local known_hosts and identity_file, absolute remote executable and state_root,
and expected_host_id(the independently verified persistent remote registry ID).
Use an already authenticated/pinned host. No trust-on-first-use bootstrap exists.
Local key/trust files must be owned regular files, not symlinks or writable by
others. Simple trust/key paths without SSH expansion tokens are required (including
percent, dollar, tilde, braces, quotes and backslash).
Never commit real profiles, keys, operational responses or host addresses.

Only adapter_call's closed deterministic union is dispatched. The command has
no host shell API, transfer, model execution, media download or provisioning
installation operation. SSH is batch/strict host-key checking with explicit
trust/identity, no inherited config, agent forwarding, tunnels, proxy commands,
connection reuse or local commands. Remote keys never enter a guest or model.
Both releases must match exactly; the server checks that and expected registry
identity BEFORE domain dispatch. Original remote inventory host IDs are preserved;
profile labels route without replacing authority. Request host_ids restrictions
are preserved by the remote library. Policy, lease, owner, generation and normal
licensing/resource validation are unchanged.

Success returns profile label, original host_id, version and result. Remote domain
errors retain code/message/remedy. Transport timeout, malformed/oversized output or
lost acknowledgement may leave remote effects uncertain: inspect the same host,
operation and instance before explicitly recovering. No failover, substitute local
execution, command replay, cross-host RAM migration or paid service is automatic.
Launch retry has only the ordinary library's stable-identity semantics; it does
not authorize retry of arbitrary guest commands. Input64KiB, response4MiB.
JSON stdout/named stderr exit1; CLI invocation errors2. Read repository remote.md.
