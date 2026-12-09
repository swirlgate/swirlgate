"""Block encrypted DNS that goes around the box (a zone's `block_doh`).

A device with its own DNS-over-HTTPS (Chrome's or Android's secure DNS, an app with a resolver built in)
never asks swirlgate, so the blocklists and the DNS policies do not apply to it. DoH is HTTPS on 443 and
cannot be told apart from the rest by port, so the block is by the public resolvers' own names and
addresses:

  names      answered NXDOMAIN by swirlgate's DNS (with the canary names that tell Firefox and iCloud
             Private Relay to step aside): a client that looks its DoH server up gets nothing
  addresses  443 (TCP and UDP, for HTTP/3) and 853 (DoT, DoQ) to them is rejected on the way out of the
             zone: a client with the address built in (8.8.8.8, 1.1.1.1) gets a reset and falls back to
             the DNS it got from DHCP, which is swirlgate's

The box's own DoH upstream (modules/doh.py) is unaffected: it is the box's output, not forwarded traffic,
and it reaches its servers by address, never by asking DNS. The lists are the big public resolvers only;
a private or self-hosted DoH server is not on them."""
from __future__ import annotations

NAMES = (
    "dns.google", "dns.google.com", "8888.google",
    "cloudflare-dns.com", "one.one.one.one", "1dot1dot1dot1.cloudflare-dns.com",
    "dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net",
    "doh.opendns.com", "dns.opendns.com", "doh.familyshield.opendns.com",
    "dns.nextdns.io", "dns.adguard-dns.com", "dns.adguard.com", "doh.cleanbrowsing.org",
    "doh.mullvad.net", "dns.mullvad.net", "freedns.controld.com", "doh.dns.sb",
    "dns.alidns.com", "doh.pub", "dns.cloudflare.com",
)

V4 = (
    "8.8.8.8", "8.8.4.4",                                  # Google
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",   # Cloudflare (+ families)
    "9.9.9.9", "149.112.112.112", "9.9.9.10", "149.112.112.10", "9.9.9.11", "149.112.112.11",  # Quad9
    "208.67.222.222", "208.67.220.220", "208.67.222.123", "208.67.220.123",   # OpenDNS
    "94.140.14.14", "94.140.15.15", "94.140.14.15", "94.140.15.16",   # AdGuard
    "185.228.168.168", "185.228.169.168", "185.228.168.9", "185.228.169.9",   # CleanBrowsing
    "194.242.2.2", "194.242.2.3", "194.242.2.4",           # Mullvad
    "76.76.2.0", "76.76.10.0",                             # Control D
    "45.90.28.0", "45.90.30.0",                            # NextDNS (anycast)
    "185.222.222.222", "45.11.45.11",                      # DNS.SB
    "223.5.5.5", "223.6.6.6",                              # AliDNS
)

V6 = (
    "2001:4860:4860::8888", "2001:4860:4860::8844",
    "2606:4700:4700::1111", "2606:4700:4700::1001", "2606:4700:4700::1112", "2606:4700:4700::1002",
    "2606:4700:4700::1113", "2606:4700:4700::1003",
    "2620:fe::fe", "2620:fe::9", "2620:fe::10", "2620:fe::fe:10", "2620:fe::11", "2620:fe::fe:11",
    "2620:119:35::35", "2620:119:53::53",
    "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
    "2a0d:2a00:1::", "2a0d:2a00:2::",
    "2a07:e340::2", "2a07:e340::3",
    "2606:1a40::", "2606:1a40:1::",
    "2a07:a8c0::", "2a07:a8c1::",
    "2a09::", "2a11::",
    "2400:3200::1", "2400:3200:baba::1",
)
