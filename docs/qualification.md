# Reproduce the narrow desktop checks

Use only media and provider licenses appropriate to your intended use. These are
observed qualification procedures, not a compatibility or containment guarantee.
The [dated evidence](verification/desktop-native.json) records the tested scope.
Media, guest credentials and live control addresses are not distributed here.

## Ubuntu desktop

The tested source was Canonical's official Ubuntu 26.04.1 desktop AMD64 ISO,
SHA256 checked against its official HTTPS SHA256SUMS. This is not a GPG claim.
Import the installer using a BootSpec with Linux, x86_64, KVM, desktop enabled,
6 GiB memory, 2 CPUs, a 48 GiB disk and matching UEFI code/VARS templates. Keep
networking offline and omit guest agents and host mounts. Use provider paths that
exist on your host; the tool does not install firmware or accept media terms.

Acquire an owned instance, connect to its private display, and install to that
instance's virtual disk. The observed choices were the default application set,
no proprietary extras, no encryption, a generated guest-only local account and
automatic login. Shut down inside the guest, capture as minimally onboarded,
and discard the installation instance. The captured spec must omit installer
media. Boot an independent clone, finish first-login onboarding and inspect:

```sh
cat /etc/os-release
uname -m
id
ip -brief addr
command -v pkgconf || echo PKGCONF_ABSENT
command -v gcc || echo GCC_ABSENT
```

The observed result was Ubuntu 26.04.1 LTS, x86_64, only loopback networking,
and both programs absent. This image has a local account and onboarding choices;
it is not an untouched first-boot image.

For the real application journey, three unmodified pkgconf 2.5.1-4 packages from
the same checked Canonical ISO were supplied on explicitly read-only virtual
media. No host folder was mapped. Installing pkgconf alone with `sudo dpkg -i`
failed because pkgconf-bin was missing. Release with failed=true retained the
same running owned instance. Explicitly install libpkgconf7, pkgconf-bin and
pkgconf, check exit status and run `sudo dpkg --audit`, `pkgconf --version` and
a caller-created .pc fixture with known version/Cflags. Record failure and repair
separately. Never present the repaired image as the original minimal image.

The qualification used a controlled read-only media attachment; a general media
attachment API is not yet provided. QEMU BootSpec's explicit read-only
`answer_iso` is available when preparing inputs before launch. Do not substitute
a shared host directory or unreviewed provider arguments.

Capture a stopped repaired instance as prepared. Boot its independent clone and
check the application again. Verify protected minimal-baseline hashes and discard
owned test instances. Captures retain local guest identity until a separately
verified clone-identity/secret workflow is applied; do not distribute these images.

## Native Windows

Follow [the native guide](windows-sandbox.md) for feature prerequisites and the
restricted file-based desktop path. The observed successful desktop is distinct
from the modern client's unhealthy automated lifecycle. Hidden adapters marked
Not Present are not active network devices. Check actual adapter status and
bounded connectivity to a working host listener; preserve failed results too.
Do not infer clipboard or Protected Client attestation from configuration XML.
Close the owned native session and verify its processes are gone. Do not stop
unrelated sessions or reboot a shared host to obtain a pass.

## Readiness API

For explicitly instrumented guests, use `readiness` with separate caller-owned
boot, login and application probes. An unavailable display stays unavailable
even if command probes pass. `--history` returns historical observations; matching
provider identity alone does not establish current application health. A live
installed-wheel check demonstrated these distinctions and discarded its VM.
