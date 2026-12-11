# Restricted Internet connection

B2 implementation scope: explicit `internet-only` on Linux QEMU guests, with
ordinary offline networking unchanged. This permits SOCKS5 CONNECT traffic to
public IPv4 TCP ports 80 and 443. Applications must opt into the returned guest
proxy endpoint and proxy-side DNS. UDP, direct routing, IPv6, other ports, BIND
and UDP ASSOCIATE are refused. This is a restricted Internet path, not transparent
networking for every application. Tart and native Windows do not inherit it.

The prepared Linux baseline must explicitly declare QGA, Python3 and the proxy
helper capability. Starting this policy launches the packaged guest helper through
that disclosed agent. It exposes SOCKS5 only on guest loopback port 1080 and
carries bounded multiplexed byte streams over one named virtio serial port to an
owned host gateway. There is no virtual NIC, guest route, host TCP listener,
shared directory or forwarded host credential. QEMU retains all existing process
filters, including spawn=deny and elevateprivileges=deny.

Sixteen simultaneous streams, 32 KiB frames, parser timeouts and bounded relays
limit this interface. Invalid framing closes the transport. The host gateway
checks destinations independently of the helper; a hostile guest can replace its
helper but cannot select a host command or bypass destination checks that way.
No engine command is spawned for each guest connection.

The gateway rejects non-global, reserved, multicast, link-local, carrier-grade,
loopback, known metadata/service and actual host-interface IPv4 addresses. All DNS
answers must pass; each connection pins a numeric checked address. IPv6 and
alternate numeric address encodings cannot bypass this check. Host interface
inspection failing closes the connection. Redirects cause new independently
checked requests. Proxy settings inherited from the host are not used.

Authorization is the caller's explicit network choice, persisted with the instance.
It is not a license to copy host/model credentials. Prepared captures do not
persist an Internet allowance into new instances. Host helpers have owned process
receipts; stop, suspend and destroy release them, and interrupted starts require
explicit recovery. A gateway failure removes Internet access. External TCP sessions do not survive
suspend; the tool starts a fresh helper and serial transport without replaying requests. Clean baselines lacking the explicitly declared runtime are ineligible.

Verification needs a real public HTTPS response checked by the caller and denied
host/LAN/metadata/direct/IPv6/DNS/alternate-proxy attempts, including a working
host canary. Regression checks cover rebinding/mixed DNS, failed inspection,
parser bounds, resource bounds, lost start/cleanup and policy persistence. No
malicious-guest escape or denial-of-service certification is established. A public
service may itself forward traffic elsewhere; this boundary controls the direct
destination reached by this host, not the behavior of arbitrary remote services.

Owner: Codex implements/integrates within the authorized backlog; Brian owns
product direction. Primary engine reference:
https://www.qemu.org/docs/master/system/invocation.html
The prepared Linux path has narrow live evidence in [network checks](../verification/network.json). This does not qualify other engines or stronger containment.

The native Windows Sandbox adapter separately offers explicit ordinary networking
through its virtual adapter and NAT, with possible host/LAN access. Its
`networking="enable"` choice does not provide this restricted Internet policy or
change the general request/profile APIs. See [the native networking contract and
qualification limits](../windows-sandbox.md#choose-networking-for-one-desktop).
