"""The bench's dns-flood suite: an upstream that answers or stays silent by name, a client that floods, one that asks.

    dns_flood.py upstream ADDRESS             *.silent.test is never answered, any other name is 192.0.2.1 at once
    dns_flood.py flood SERVER RATE SECONDS    RATE questions a second for names under silent.test, each a new one
    dns_flood.py ask SERVER COUNT             COUNT new names, one at a time; prints how many were answered
"""
import random
import socket
import struct
import sys
import time


def question(label: str, domain: str) -> bytes:
    name = b"".join(bytes([len(p)]) + p.encode() for p in (label, domain, "test")) + b"\0"
    return struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0) + name + b"\0\1\0\1"


def upstream(address: str) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((address, 53))
    while True:
        d, peer = s.recvfrom(4096)
        end = d.index(b"\0", 12) + 5
        if b"\x06silent\x04test\0" in d[12:end]:
            continue
        s.sendto(d[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + d[12:end] + b"\xc0\x0c\0\1\0\1\0\0\0\5\0\4\xc0\0\2\1", peer)


def flood(server: str, rate: float, seconds: float) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setblocking(False)
    due = time.monotonic()
    end = due + seconds
    while time.monotonic() < end:
        try:
            s.sendto(question(f"f{random.randrange(10**12)}", "silent"), (server, 53))
            s.recv(4096)
        except OSError:
            pass
        due += 1 / rate
        time.sleep(max(0, due - time.monotonic()))


def ask(server: str, count: int) -> None:
    answered = 0
    for _ in range(count):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        s.sendto(question(f"a{random.randrange(10**12)}", "open"), (server, 53))
        try:
            answered += s.recv(4096)[3] & 15 == 0
        except OSError:
            pass
        s.close()
        time.sleep(0.05)
    print(answered)


if __name__ == "__main__":
    verb, args = sys.argv[1], sys.argv[2:]
    if verb == "upstream":
        upstream(args[0])
    elif verb == "flood":
        flood(args[0], float(args[1]), float(args[2]))
    else:
        ask(args[0], int(args[1]))
