# Security

This is an experimental personal repository, not a Microsoft-managed product.
It has not received an independent security audit. Use disposable guests and
non-sensitive test data while qualification and hardening continue.

**Do not report vulnerabilities, guest credentials or private test material in
public issues or pull requests.** Use GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/bkrabach/amplifier-smart-tool-sandbox/security/advisories/new).

Only the latest preview revision receives fixes. There is no guaranteed response
or remediation time. The maintainer will triage private reports and coordinate
any disclosure with the reporter. Reports about Microsoft-owned dependencies
belong with [Microsoft Security Response Center](https://aka.ms/SECURITY.md).

The supported boundary, current restrictions and unverified areas are in
[the isolation contract](docs/contracts/isolation.md) and
[preview evidence](docs/verification/preview.json). A guest may be hostile.
Exported files are untrusted data; never automatically run or apply them on a host.
