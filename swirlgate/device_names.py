"""The names an administrator gives devices in the console, by MAC address.

A name here is a label for people: "Orkun's phone" for a device that announces no name, or a model and serial number.
It is not a host name, is in no DNS answer and changes nothing the box does, so it is kept in the console's database
and not in the configuration: giving one is no change to apply."""
from __future__ import annotations

import sqlite3
import time

from swirlgate import audit, textclean

NAME_MAX = 64


def names(conn: sqlite3.Connection) -> dict[str, str]:
    return {r["mac"]: r["name"] for r in conn.execute("SELECT mac, name FROM device_names")}


def give(conn: sqlite3.Connection, mac: str, name: object, actor: str) -> str:
    """Name the device with this MAC (lower case), or take its name away with an empty one. The name as it was kept:
    one printable line of at most NAME_MAX characters."""
    kept = textclean.clean(name, NAME_MAX)
    had = conn.execute("SELECT name FROM device_names WHERE mac = ?", (mac,)).fetchone()
    if kept == (had["name"] if had else ""):
        return kept
    if kept:
        conn.execute("INSERT INTO device_names (mac, name, named_at, named_by) VALUES (?, ?, ?, ?) "
                     "ON CONFLICT(mac) DO UPDATE SET name = excluded.name, named_at = excluded.named_at, "
                     "named_by = excluded.named_by", (mac, kept, int(time.time()), actor))
        audit.record(conn, actor, "device.name", f"{mac}: {kept}")
    else:
        conn.execute("DELETE FROM device_names WHERE mac = ?", (mac,))
        audit.record(conn, actor, "device.name.remove", mac)
    return kept
