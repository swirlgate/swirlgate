"""The AI add-on: MCP access for AI clients and the brain.

The code is part of swirlgate; the add-on is a switch. Installed means the marker file the root helper
writes (`swirlgate-priv addon-install ai`, swirlgate/addons/install.py). With it off, MCP and the brain are
absent: their pages redirect to Add-ons, `POST /mcp` and `POST /brain/pair` answer 404, the brain watch
exits, `swirlgate brain …` refuses, and `[brain]` in a config is refused by validation.

Removing it is refused while anything uses it (`in_use`): an MCP token, a paired brain, or `[brain]` in the
running config. The administrator revokes, unpairs and removes the section on purpose; nothing is deleted here.

Kept free of swirlgate imports at module level: config.py asks `installed` while it validates.
"""
from __future__ import annotations

import re
import sqlite3
import tomllib
from pathlib import Path

NAME = "ai"
RUNNING = Path("etc/swirlgate/swirlgate.toml")
NOT_INSTALLED = "the AI add-on is not installed"


def installed(root: Path | str = Path("/")) -> bool:
    """Is the AI add-on on, on the box at `root`? (tests switch it with the `ai_addon` fixture)"""
    from swirlgate.addons import marker
    return marker(NAME, root).is_file()


NEEDS_ADDON = ("needs the AI add-on, which is not installed: install it on the Add-ons page, "
               "or run sudo swirlgate priv addon-install ai")
NEEDS_PROXY = ("a direct link with updates = true needs the update proxy, and squid is not installed: install the "
               "update proxy: Add-ons → Brain → Install the update proxy, or `sudo swirlgate brain proxy-install` "
               "(or set updates = false)")


def config_errors(cfg, root: Path | str = Path("/"), running=None) -> list:
    """What a config the administrator wants to stage or apply needs and the box lacks: every add-on its
    sections ask for (swirlgate/addons/needs.py), the brain's included, in one list; and the retired-key,
    argument, MAC and fetched-URL rules that are checked in the same three places.

    Asked where a NEW config is accepted (the console's edit, `swirlgate validate`, apply) and not in
    config.validate: that one also runs at boot, before /var/lib/swirlgate (and so the marker) is
    mounted, and on rollback and reactivate, which put back a config that was accepted already. `running`
    is the config in effect, which apply, `swirlgate validate` and the console's edit pass in: a box
    upgraded with a direct link already applied has the proxy on by default and no squid yet, and it must
    still boot (the doctor's brain-updates says so); refusing every later apply until squid is installed
    would hold unrelated changes hostage, so only a config that turns the proxy on newly is refused there."""
    from swirlgate.addons import needs
    from swirlgate.config import (argument_name_errors, duplicate_errors, fetch_url_errors, new_mac_errors,
                                  retired_key_errors)
    names = argument_name_errors(cfg, running)        # asked in the same three places
    names += duplicate_errors(cfg, running)           # likewise
    names += new_mac_errors(cfg, root, running)       # the MAC rules, likewise
    names += fetch_url_errors(cfg, running)           # a fetched URL that names the box itself, likewise
    return needs.errors(cfg, root, running) + retired_key_errors(cfg) + names


def _state(root: Path | str) -> Path:
    from swirlgate import db
    return Path(root) / str(db.state_dir()).lstrip("/")


def _brain_section(root: Path | str) -> bool:
    try:
        text = (Path(root) / RUNNING).read_text()
    except OSError:
        return False
    try:
        return "brain" in tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        # a running config that does not parse still says what it holds: err on the side of "in use"
        return re.search(r"^\s*\[\s*brain\s*[\].]", text, re.M) is not None


def in_use(root: Path | str = Path("/")) -> list[str]:
    """What uses the add-on now, in words for the administrator; empty when nothing does. Reads the console's
    database (MCP tokens, the brain row) and the running config. A database that cannot be read raises
    (sqlite3.Error, OSError): the caller must not take that for "unused"."""
    out = []
    path = _state(root) / "swirlgate.db"
    if path.is_file():
        from swirlgate import db
        conn = db.connect(path.parent)
        try:
            tokens = conn.execute("SELECT COUNT(*) FROM mcp_tokens").fetchone()[0]
            paired = conn.execute("SELECT name FROM brain WHERE id = 1").fetchone()
        finally:
            conn.close()
        if tokens:
            out.append(f"{tokens} MCP token{'s' if tokens != 1 else ''} (revoke {'them' if tokens != 1 else 'it'} on Add-ons → MCP)")
        if paired is not None:
            out.append(f"the paired brain {paired[0]} (unpair it on Add-ons → Brain)")
    if _brain_section(root):
        out.append("[brain] in the applied configuration (remove it and apply)")
    return out


def upgrade(root: Path | str = Path("/")) -> dict:
    """The package's postinst (`swirlgate-priv ai-upgrade`), once per box: a box that used MCP or the brain
    before the add-on existed keeps them (the marker is written when a token exists, a brain row exists or
    the running config has `[brain]`); any other box, a fresh install included, comes up with AI off.

    Once: the decision is the add-on directory itself. Its absence means no version that knows the add-on
    ran here yet; after this it exists, and later upgrades leave the administrator's choice alone. A database
    that cannot be read keeps AI on: hiding what may be in use is the worse mistake."""
    from swirlgate.addons import MARKERS, marker
    d = Path(root) / MARKERS
    if d.is_dir():
        return {"decided": False, "installed": marker(NAME, root).is_file()}
    try:
        uses = in_use(root)
    except (sqlite3.Error, OSError) as e:
        uses = [f"the console's database could not be read ({e})"]
    d.mkdir(parents=True, exist_ok=True)
    d.chmod(0o755)
    if uses:
        m = marker(NAME, root)
        m.write_text("installed by the upgrade: " + "; ".join(uses)[:500] + "\n")
        m.chmod(0o644)
    return {"decided": True, "installed": bool(uses), "because": uses}


def refuse_remove(root: Path | str = Path("/")) -> str | None:
    """The reason removing the add-on is refused, or None when it may go."""
    try:
        uses = in_use(root)
    except (sqlite3.Error, OSError) as e:
        return f"the AI add-on stays: the console's database could not be read ({e})"
    if uses:
        return "the AI add-on is in use: " + "; ".join(uses)
    return None
