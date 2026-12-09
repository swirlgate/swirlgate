"""Minimal SNTP query for the VM bench: prints the server's stratum, exit 1 on no answer.

sntp.py <server> [<source address>]: the second argument binds the query to that local address."""
import socket
import sys

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
if len(sys.argv) > 2:
    s.bind((sys.argv[2], 0))
s.sendto(b"\x1b" + 47 * b"\0", (sys.argv[1], 123))
try:
    data, _ = s.recvfrom(512)
except OSError:
    sys.exit(1)
print(data[1])
