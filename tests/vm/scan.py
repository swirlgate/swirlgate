"""Bench helper: a quick TCP port sweep from one source address (crowdsec suite, port-scan scenario).

    python3 scan.py <source address> <target> <first port> <count>

Non-blocking connects, all at once, then a short wait: against a drop policy nothing answers, and
each SYN still reaches the box's input chain (and its log rule)."""
import selectors
import socket
import sys
import time

src, dst, first, count = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
sel = selectors.DefaultSelector()
socks = []
for port in range(first, first + count):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((src, 0))
    s.setblocking(False)
    s.connect_ex((dst, port))
    socks.append(s)
    time.sleep(0.02)
time.sleep(1)
for s in socks:
    s.close()
