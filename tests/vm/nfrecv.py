#!/usr/bin/env python3
"""A stand-in for nfcapd on the bench: a NetFlow v9 receiver that keeps what the checks need.

Nothing here is a flow analyser. For every datagram it records the version field (so the suite can
say the export really is v9) and, for every flow record it can place, the IPv4 source and destination
— which is all the export suite asks about. A record needs the template that describes it, so
templates are kept for the life of the process — which means this listener has to be running before
the exporter sends its first datagram: pmacctd sends the templates with the first one and data-only
datagrams after that.

Measured on the bench (softflowd 1.1.1-1 and pmacctd 1.7.8-2+b2, Debian 13) rather than assumed from
RFC 3954, and the differences are real, so both forms are accepted:

  - the header: RFC 3954's is 24 octets, softflowd's is 20 — it has no unix_nsecs — so each datagram
    is walked both ways and the layout whose flow sets fill it exactly wins. pmacctd's is the 20-octet
    one;
  - a template's field entries are (type, length), in that order;
  - the header's flow-set count covers the templates only: the data flow sets follow them in the same
    datagram, so the walk runs to the end of the datagram rather than to the count;
  - flow sets and records are packed with no padding — a record is exactly the sum of its field
    lengths and a data flow set can end with a few bytes of slack. The RFC's per-field padding is
    tried as a fallback, so a conformant exporter parses too;
  - pmacctd sends four templates at once: two for IPv4 records (types 8 and 12) and two for the IPv6
    ones it keeps whether or not the filter asks for them (types 27 and 28). Only the IPv4 pair
    carries addresses this suite asks about.

Anything that cannot be parsed is recorded as unparsed, never guessed at: a FAIL should say "nothing
arrived", not "something wrong arrived".

    python3 nfrecv.py --addr <bench-address> --port 2055 --out /run/swirlgate-bench/nfrecv.jsonl
"""
from __future__ import annotations

import argparse
import json
import socket
import struct
import sys

NF_IPV4_SRC_ADDR = 8
NF_IPV4_DST_ADDR = 12
HEADER_SIZES = (24, 20)                      # RFC 3954's header, and softflowd's (no unix_nsecs)
FLOWSET = struct.Struct(">HH")               # flowset id, length
TEMPLATE = struct.Struct(">HH")              # template id, field count
FIELD = struct.Struct(">HH")                 # field type, field length


def padded(length: int) -> int:
    """The RFC's rule: each field is padded to a 4-byte boundary."""
    return (length + 3) // 4 * 4


def record_sizes(spec: list[tuple[int, int]]) -> list[int]:
    """Sizes a record can have under the two layouts seen in the wild, packed first."""
    packed = sum(length for _, length in spec)
    aligned = sum(padded(length) for _, length in spec)
    return [packed, aligned] if aligned != packed else [packed]


def walk(data: bytes, start: int, templates: dict[int, list[tuple[int, int]]]):
    """Flow sets from `start` to the end of the datagram. Templates go to a copy, so a layout that
    turns out to be wrong leaves nothing behind."""
    seen, flows, unparsed, pos = dict(templates), [], 0, start
    while pos + FLOWSET.size <= len(data):
        fs_id, fs_len = FLOWSET.unpack_from(data, pos)
        if fs_len < FLOWSET.size or pos + fs_len > len(data):
            unparsed += 1
            break
        body = data[pos + FLOWSET.size: pos + fs_len]
        if fs_id == 0:                          # templates, any number, back to back
            at = 0
            while at + TEMPLATE.size <= len(body):
                tid, nfields = TEMPLATE.unpack_from(body, at)
                end = at + TEMPLATE.size + FIELD.size * nfields
                if end > len(body):
                    unparsed += 1
                    break
                seen[tid] = [FIELD.unpack_from(body, at + TEMPLATE.size + FIELD.size * i)
                             for i in range(nfields)]
                at = end
        elif fs_id in seen:
            spec = seen[fs_id]
            sizes = [s for s in record_sizes(spec) if s and len(body) >= s]
            if not sizes:
                unparsed += 1                   # the template and the data disagree: say so
            else:
                # Whichever layout leaves the least slack: softflowd's packed records leave a few
                # bytes at the end of a flow set, a conformant exporter's leave none.
                size = min(sizes, key=lambda s: len(body) % s)
                for at in range(0, len(body) - size + 1, size):
                    record, off = {}, at
                    for number, length in spec:
                        if number in (NF_IPV4_SRC_ADDR, NF_IPV4_DST_ADDR) and length == 4:
                            key = "src" if number == NF_IPV4_SRC_ADDR else "dst"
                            record[key] = socket.inet_ntoa(body[off:off + 4])
                        off += length
                    if len(record) == 2:
                        flows.append(record)
        pos += fs_len
    return flows, unparsed, len(data) - pos, seen


def parse(data: bytes, templates: dict[int, list[tuple[int, int]]]) -> dict:
    """One datagram: its version, and the IPv4 pairs of the records it carries."""
    if len(data) < min(HEADER_SIZES):               # not even the shorter header: nothing to read
        return {"version": None, "flows": [], "unparsed": "short"}
    version = struct.unpack_from(">H", data, 0)[0]  # both layouts start with the version
    # The two header lengths both unpack; only one of them makes the flow sets tile the datagram.
    flows, unparsed, left, seen = min(
        (walk(data, h, templates) for h in HEADER_SIZES if len(data) >= h),
        key=lambda w: (w[1] != 0, abs(w[2])))
    if left:
        unparsed += 1
    templates.update(seen)
    return {"version": version, "flows": flows, "unparsed": unparsed}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--addr", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.addr, args.port))
    templates: dict[int, list[tuple[int, int]]] = {}
    with open(args.out, "a") as log:
        while True:
            data, _ = sock.recvfrom(65535)
            line = json.dumps(parse(data, templates))
            log.write(line + "\n")
            log.flush()                              # the suite greps while this keeps running
    return 0


if __name__ == "__main__":
    sys.exit(main())
