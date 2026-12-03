# task-create

Record an owned durable guest task without a model call or guest command. Requires a running, explicitly prepared offline Linux QEMU/QGA instance with profile=automation. Existing installer instances are never promoted. Task identity is stable: matching creation retries return the existing task; changed inputs conflict.

Arguments: OBJECTIVE (1-16384 characters), --task-id (lowercase managed identity), --instance-id, --owner, optional --context (UTF-8 data, at most 32768 characters), --max-turns (1-10, default 3), --verification (caller-owned JSON argv/timeout), --state-root (private registry), --executor (host or guest; default host). Guest selects an explicit prepared Python3 worker inside the offline guest, with a bounded host model broker; no credentials or networking enter the guest.

```bash
sandbox-computer task-create "Inspect the prepared guest" --task-id check-001 --instance-id INSTANCE --owner me
```

Returns the saved task as JSON. Creation requires no model credentials. It pins current owner/generation; an ownership or provider-generation change fences subsequent execution. History and model content remain private. Creating a task never runs it: use task-run explicitly. Named errors on stderr exit 1, invocation errors exit 2. Read task-control and task-run help before continuation.

`--generation`: Explicit current instance generation; required for effects/task creation when a coordination lease is active. Historical reads remain available after expiry.
