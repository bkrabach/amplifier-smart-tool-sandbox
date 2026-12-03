# Reproduce the narrow desktop checks

Use only media and provider licenses appropriate to your intended use. These are
observed qualification procedures, not a compatibility or containment guarantee.
The [desktop evidence](verification/desktop-native.json) and
[application evidence](verification/applications.json) records the tested scope.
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
restricted file-based desktop path and configuration-specific managed lifecycle
results. Keep earlier client failures in the evidence. Hidden adapters marked
Not Present are not active network devices. Check actual adapter status and
bounded connectivity to a working host listener; preserve failed results too.
Do not infer clipboard or Protected Client attestation from configuration XML.
Close the owned native session and verify its absence and remote desktop exit.
An idle client server can remain without an active guest. Do not stop
unrelated sessions or reboot a shared host to obtain a pass.

## Readiness API

For explicitly instrumented guests, use `readiness` with separate caller-owned
boot, login and application probes. An unavailable display stays unavailable
even if command probes pass. `--history` returns historical observations; matching
provider identity alone does not establish current application health. A live
installed-wheel check demonstrated these distinctions and discarded its VM.

## Firefox on macOS

Use the official Mozilla macOS DMG and compare SHA256 with the matching official
HTTPS release manifest. The tested 161.0.1 input was supplied on a containing ISO
through Tart BootSpec `answer_iso`; the tool copies/checksums that file and passes
only a read-only virtual disk flag. Check `mount` inside the guest for read-only
media, hash the DMG again, and confirm Firefox and Xcode were initially absent.
Mount the DMG read-only and use `codesign --verify --deep --strict`, certificate
inspection, an explicit installation copy, `--version` and `spctl --assess`.
Record these independent checks rather than treating a checksum as notarization.

The observed direct headless invocation failed with a profile-folder error and
a macOS Terminal data-access-blocked notification. An explicit temporary profile
also failed. Retain that result; no broader Terminal privacy permission was
needed for the separately tested normal `open -a /Applications/Firefox.app`
LaunchServices path. Finish normal browser onboarding without account/import and
render a local fixture containing a caller-chosen marker. This checks an offline
GUI path, not Internet access or browser-download quarantine handling.

Put the fixture in a persistent guest directory, gracefully shut down inside
the guest, capture as prepared and discard the working instance. A cold independent
clone must report the application version, lack the original input volume and
render the persistent fixture. Check full protected baseline hashes and discard
the clone. Preserve at least 12 GiB free on the qualification Mac throughout.

## 7-Zip on Windows/KVM

Use the official vendor-linked x64 MSI, record its release-asset digest and actual
Authenticode status. The tested 26.06 MSI was NotSigned; no signing claim is made.
Supply it through explicit read-only `answer_iso` with networking offline, no
host mounts and no guest agent. Confirm application absence and a non-elevated
caller token. A normal silent per-machine `msiexec /i ... ALLUSERS=1 /qn /norestart`
with a guest-local log failed 1603; log Error 1925 established insufficient
privileges. Machine/user AlwaysInstallElevated policies were both zero.

Retain the same failed instance. Explicitly elevate the installer with guest UAC
consent; record exit status and product version. Create, test and extract an
archive with 7-Zip, then independently compare extracted text with a known literal.
Check each exit code. One consent expired before installation; record an explicit
retry instead of pretending the first request succeeded.

Shut down inside the guest, capture as prepared, discard the source and boot an
independent clone. Check version, absent original installation media and fixture
contents again; test the archive again. Verify protected baseline hashes and
clean up both test instances. The observed Windows 11 Enterprise Evaluation guest
had an expired-evaluation watermark; these checks establish no production licensing
eligibility. Prepared images retain guest accounts and are not redistributed.
