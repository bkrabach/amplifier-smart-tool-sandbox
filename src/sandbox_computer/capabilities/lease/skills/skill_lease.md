# lease

Deterministic coordination for trusted callers sharing a private registry. No model credentials, VM installation or automatic destruction. Existing work is unbounded until explicitly leased. Lease expiry refuses new library effects; it does not stop the VM or revoke an existing desktop/control connection. Owner labels are caller assertions, not authentication.

Arguments: --instance-id, --owner (acting owner; receiver for accept/recover), --action (show, renew, offer, accept, withdraw, recover; default show), --generation (required for changes), --ttl (60-86400 seconds; default 3600), --new-owner (offer target), --token (exact offered nonce), --reason (explicit bounded independent recovery findings), --accept-uncertain (explicitly carry unresolved task/lifecycle effects), --state-root (private registry).

```bash
sandbox-computer lease --instance-id INSTANCE --owner me --action renew --generation 1 --ttl 3600
sandbox-computer lease --instance-id INSTANCE --owner me --action offer --new-owner next --generation 1
sandbox-computer lease --instance-id INSTANCE --owner next --action accept --generation 1 --token OFFER_NONCE
```

An offer leaves current ownership unchanged. The receiver separately accepts its nonce, deadline and generation. Acceptance fences old callers with a new generation. Active associated task runners or a busy instance prevent transfer; no shared-host process is killed. Inactive applicable task history transfers atomically with ownership. Prior provider generations stay stale. Unknown effects remain pending and require explicit acceptance plus later independent review/recovery before task continuation.

Renew before expiry. Expired dead-owner work can be explicitly recovered with the exact generation and --reason; it is never cloned, reaped or replaced automatically. Recovery of an unbounded/live lease is refused. An active task lock must first be released through cancellation, normal completion or owner-process exit. Leased guest mutations require explicit generations; missing fences cannot authorize effects. History and cooperative task cancellation remain available after expiry. Trusted host UTC clock is required; clock predating issuance fails closed.

Show returns current ownership/lease/offer, pending-task identities and the latest 20 ownership events. This is historical coordination data, not guest-health or security attestation. Named errors on stderr exit 1; invalid invocation exits 2. Core format6 gets a private backup and0.9/older readers are rejected; metadata backups do not roll back VM effects. Legacy claim refuses one-step transfer; use separate offer and receiving acceptance.
