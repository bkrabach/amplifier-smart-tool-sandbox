# Atomic scoped file staging

Version0.7 replaces the guest shell-check followed by a separate guest-agent open.
Staging now needs disclosed Linux QEMU/Python3/QGA. Declare `guest_python=true` in
BootSpec, or existing `network_proxy=true` which also declares Python3. Neither
flag enables networking or installs Python in a clean image. Other guests fail
explicitly without a weaker fallback.

The guest needs Python3/ctypes, Linux openat2 on ARM64/x86-64, a real `/workspace`
directory and anonymous-file support. Upload publication needs guest
CAP_DAC_READ_SEARCH for linkat AT_EMPTY_PATH; the root QGA qualification guest
provides it. Missing support fails rather than switching to a pathname operation.
Preparation and guest administrator authority remain disclosed.

## New destination names

```sh
sandbox-computer transfer --instance-id INSTANCE --owner me --direction upload --guest-path /workspace/input.txt --source ./input.txt
sandbox-computer transfer --instance-id INSTANCE --owner me --direction export --guest-path /workspace/result.txt
```

Uploads never replace an existing target. Choose a fresh name or manage prior
files explicitly in the owned guest. Inputs must be stable regular host files
without a final symlink. Guest paths are bounded to1024 encoded bytes. Optional
`--generation` fences stale callers; ownership and pending lifecycle effects are
checked before guest access.

The bound is **4MiB per file**, reduced from the earlier16MiB streaming path. This
keeps nested guest-agent encoding within its bounded control message and avoids
unsafe multi-call pathname reopening. Larger installers can use explicit
[read-only media](providers.md#explicit-read-only-installer-inputs). Data enters
the helper on bounded stdin, never through shell commands or argv.

## Scope and trust

The helper opens `/workspace`, then uses Linux openat2 with BENEATH, NO_SYMLINKS,
NO_MAGICLINKS and NO_XDEV. Held descriptors survive name changes without following
replacements. Mount crossings, traversal, links and special-file content are
refused. Upload writes and flushes an anonymous O_TMPFILE, then atomically links
that held file into a new name. There is no named temporary file to swap; link
publication cannot overwrite a target.

Scope attaches to the opened directory object. If a concurrent actor moves it,
the operation keeps that object instead of opening its replacement. The reported
guest path is requested input, not a promise that names could not change. Bounded
scope observations help diagnosis; malicious guest root/kernel can forge them.

Export reads one held regular-file descriptor with a hard byte bound. The host
independently checks count/hash and stages bytes in a generated private folder
with provenance, instance/baseline/generation and observed scope. Guest paths never
select host destinations. Content/provenance is never automatically executed,
applied or treated as authority. Concurrent content writes can change bytes; the
checksum identifies staged data, not an authenticated hostile-guest snapshot.

## Failure and recovery

Lost/rejected upload acknowledgements return `uncertain-transfer-effect` with the
instance, requested path, expected count/hash and underlying cause. The file may
already exist. Explicitly export/compare it before deciding what to do. The tool
never replays the write automatically; even an explicit retry cannot overwrite an
existing target. Export never accepts truncated/malformed data as complete.
Host staging failures are named; diagnostic partial data stays private.

[Dated checks](verification/staging.json) cover4MiB, oversize refusal, existing
targets, links/FIFO/bind mount, concurrent directory/link replacement with an
unchanged outside canary, and injected lost acknowledgement followed by independent
export. These are narrow filesystem tests, not malicious-kernel/hypervisor certification.

Linux interface references:
[openat2](https://man7.org/linux/man-pages/man2/openat2.2.html),
[anonymous files](https://man7.org/linux/man-pages/man2/open.2.html),
[linkat](https://man7.org/linux/man-pages/man2/link.2.html).
