"""One way to read an address or a prefix that came from outside (the brain, a downloaded feed, a database
row, an uplink's DHCP answer), and to turn it back into text that may go into an nft script or a config file.

Python's `ipaddress` accepts an IPv6 scope id: `2001:db8::1%anything` parses, and `str()` keeps the text after
the `%` — spaces, braces, semicolons, newlines. Such a string in an `nft -f -` script is an injection. So:

  1. the text must be made of `[0-9A-Fa-f:./]` only (no `%`, no space, no brace, no newline), at most 64 long;
  2. it is parsed, then REBUILT from integers, so what leaves is the canonical text of the number and nothing
     of what was typed;
  3. `element()` is the last gate before nft text: lower-case hex digits, colons, dots and one prefix length.

`parse_net(..., unmap=True)` also turns an IPv4-mapped IPv6 address (`::ffff:192.0.2.1`) into the IPv4 one, so a
mapped form cannot dodge a check made on the IPv4 side."""
from __future__ import annotations

import ipaddress
import re

PLAIN = re.compile(r"[0-9A-Fa-f:./]{1,64}")
ELEMENT = re.compile(r"[0-9a-f:.]{2,45}(/[0-9]{1,3})?")
MAC_ELEMENT = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")

Net = ipaddress.IPv4Network | ipaddress.IPv6Network
Addr = ipaddress.IPv4Address | ipaddress.IPv6Address


def is_plain(text) -> bool:
    return isinstance(text, str) and PLAIN.fullmatch(text) is not None


def parse_net(text, *, unmap: bool = False) -> Net:
    """A network from text; ValueError for anything that is not plainly one (a scope id included)."""
    text = text.strip() if isinstance(text, str) else text
    if not is_plain(text):
        raise ValueError("not a plain IP address or prefix")
    net = ipaddress.ip_network(text, strict=False)
    if net.version == 4:
        return ipaddress.IPv4Network((int(net.network_address), net.prefixlen))
    if unmap and net.prefixlen >= 96 and net.network_address.ipv4_mapped is not None:
        return ipaddress.IPv4Network((int(net.network_address.ipv4_mapped), net.prefixlen - 96))
    return ipaddress.IPv6Network((int(net.network_address), net.prefixlen))


def parse_addr(text, *, unmap: bool = False) -> Addr:
    """One address from text (no prefix); ValueError otherwise."""
    text = text.strip() if isinstance(text, str) else text
    if not is_plain(text) or "/" in text:
        raise ValueError("not a plain IP address")
    a = ipaddress.ip_address(text)
    if a.version == 4:
        return ipaddress.IPv4Address(int(a))
    if unmap and a.ipv4_mapped is not None:
        return ipaddress.IPv4Address(int(a.ipv4_mapped))
    return ipaddress.IPv6Address(int(a))


def net_text(net: Net) -> str:
    """A lone address bare, a prefix with its length: the form kept in the ledger and written to nft."""
    return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)


def plain_text(text: str) -> str:
    """An address or a network of the config as validation read it and not as it was written, for a rendered file.
    Programs do not agree on the other forms Python takes: systemd reads the prefix length /024 as octal, a /20, and
    drops a line that has a netmask. An address written without a prefix length stays without one."""
    net = parse_net(text)
    return str(net) if "/" in text else str(net.network_address)


def element(text: str) -> str:
    """The text, if and only if it is safe to put in an nft set element; else ValueError."""
    if not isinstance(text, str) or ELEMENT.fullmatch(text) is None:
        raise ValueError("not a safe nft element")
    return text
