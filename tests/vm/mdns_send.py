"""Send one unsolicited mDNS answer (PTR _swirlgate-bench._tcp.local → bench.local) from this netns, the way a
device announces a service, so the bench can see whether swirlgate's reflector carries it to another network."""
import socket
import struct
import sys


def name(n: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\0"


src = sys.argv[1]                                   # this client's own IPv4 address
msg = struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 0)  # a response, authoritative, one answer
rdata = name("bench._swirlgate-bench._tcp.local")
msg += name("_swirlgate-bench._tcp.local") + struct.pack("!HHIH", 12, 1, 120, len(rdata)) + rdata
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(src))
s.bind((src, 5353))
for _ in range(3):
    s.sendto(msg, ("224.0.0.251", 5353))
