# remote-serve

Internal fixed stdio protocol for an authenticated trusted SSH account. Arguments:
--owner, --state-root. Library: remote_serve(owner, state_root=None). No optional
SDK/model keys needed. Nothing listens on a network port or persists as a daemon.

The normal caller is `remote-call` with explicit pinned host key and persistent
registry identity. One sandbox-remote/v1 newline JSON request is accepted, max64KiB;
one bounded response, max4MiB, names protocol, installed release and original
registry host ID. Caller version and expected host ID must match BEFORE dispatch.
Only the strict adapter_call operation union is available, with bound owner/state.
Unknown envelope fields and arbitrary API/host-shell dispatch are refused. Errors
are protocol JSON; remote-call converts domain failures into named CLI failures.

Do not expose this process through an unauthenticated relay or run it as a public
service. SSH account privileges remain the trust boundary; owner labels coordinate
work rather than authenticating tenants. No state root, account credential or
host tool is delegated to guest/model. Lost stdout can leave guest effects
uncertain; observe/recover the exact retained instance. Closing SSH is not a
remote rollback, cancellation or VM destruction guarantee. Use matching releases
and preserve private state; metadata upgrades never revert guest disks.
