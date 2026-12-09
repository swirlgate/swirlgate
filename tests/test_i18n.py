"""tools/msgfmt.py — the stdlib-only .po -> .mo compiler.

Round trip: a small catalog (header, multi-line strings, escapes, one plural) goes through the
tool and comes back through gettext.GNUTranslations, which is what the console will read at
runtime. A broken catalog fails with a message that names the line.
"""
import sqlite3
import gettext
import io
import subprocess
import sys
from pathlib import Path

import pytest

from tools.msgfmt import PoError, compile_mo, parse_po

ROOT = Path(__file__).resolve().parent.parent
MSGFMT = ROOT / "tools" / "msgfmt.py"

PO = '''\
# a comment, and a translator note
# swirlgate console, Turkish
msgid ""
msgstr ""
"Project-Id-Version: swirlgate\\n"
"Content-Type: text/plain; charset=UTF-8\\n"

msgid "Status"
msgstr "Durum"

msgid "My password"
msgstr ""
"Şifrem"

msgid "Sign out"
msgstr "Çıkış yap"

msgid "Unapplied changes"
msgstr "Uygulanmamış değişiklikler"

msgid "An apply is waiting to be confirmed."
msgstr "Onay bekleyen bir uygulama var."

msgid "%(name)s was renamed"
msgstr "%(name)s yeniden adlandırıldı"

msgid "Reboot required"
msgstr "Yeniden başlatma gerekiyor"

msgid "one session"
msgid_plural "%(count)s sessions"
msgstr[0] "bir oturum"
'''


def _mo(tmp_path: Path, text: str = PO) -> gettext.GNUTranslations:
    po = tmp_path / "swirlgate.po"
    po.write_text(text, encoding="utf-8")
    mo = tmp_path / "swirlgate.mo"
    r = subprocess.run([sys.executable, str(MSGFMT), str(po), str(mo)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return gettext.GNUTranslations(io.BytesIO(mo.read_bytes()))


def test_a_po_round_trips_through_gettext(tmp_path):
    t = _mo(tmp_path)
    assert t.gettext("Status") == "Durum"
    assert t.gettext("My password") == "Şifrem"           # a msgid wrapped over lines
    assert t.gettext("Unapplied changes") == "Uygulanmamış değişiklikler"
    assert t.gettext("%(name)s was renamed") == "%(name)s yeniden adlandırıldı"
    assert t.gettext("Reboot required") == "Yeniden başlatma gerekiyor"
    assert t.gettext("Sign out") == "Çıkış yap"
    # an msgid the catalog does not have falls back to the source text, as gettext always does
    assert t.gettext("Not in the catalog") == "Not in the catalog"


def test_the_header_survives_the_trip(tmp_path):
    t = _mo(tmp_path)
    assert "charset=UTF-8" in t.info()["content-type"]


def test_the_named_placeholder_is_not_broken(tmp_path):
    t = _mo(tmp_path)
    assert t.gettext("%(name)s was renamed") % {"name": "wan"} == "wan yeniden adlandırıldı"


def test_plural_forms_come_back_through_ngettext(tmp_path):
    t = _mo(tmp_path)
    assert t.ngettext("one session", "%(count)s sessions", 1) == "bir oturum"


def test_escapes_survive(tmp_path):
    text = ('msgid ""\nmsgstr ""\n"Content-Type: text/plain; charset=UTF-8\\n"\n\n'
            'msgid "line one\\nline two\\ttab \\"quoted\\" end"\n'
            'msgstr "satır bir\\nsatır iki\\tsekme \\"alıntı\\" son"\n')
    entries = parse_po(text)
    assert entries["line one\nline two\ttab \"quoted\" end"] == \
        'satır bir\nsatır iki\tsekme "alıntı" son'
    t = gettext.GNUTranslations(io.BytesIO(compile_mo(entries)))
    full = 'line one\nline two\ttab "quoted" end'
    assert t.gettext(full) == 'satır bir\nsatır iki\tsekme "alıntı" son'


def test_the_tool_writes_the_same_entries_parse_po_reads(tmp_path):
    po = tmp_path / "swirlgate.po"
    po.write_text(PO, encoding="utf-8")
    entries = parse_po(po.read_text(encoding="utf-8"))
    mo = tmp_path / "swirlgate.mo"
    mo.write_bytes(compile_mo(entries))
    t = gettext.GNUTranslations(io.BytesIO(mo.read_bytes()))
    for msgid, msgstr in entries.items():
        if msgid and not isinstance(msgstr, tuple):
            assert t.gettext(msgid) == msgstr


def test_a_missing_msgstr_is_refused(tmp_path):
    text = ('msgid ""\nmsgstr ""\n"Content-Type: text/plain; charset=UTF-8\\n"\n\n'
            'msgid "Status"\n')
    with pytest.raises(PoError, match="no msgstr"):
        parse_po(text)


def test_a_catalog_without_a_header_is_refused(tmp_path):
    with pytest.raises(PoError, match="header"):
        parse_po('msgid "Status"\nmsgstr "Durum"\n')


def test_a_bad_line_names_itself(tmp_path):
    text = ('msgid ""\nmsgstr ""\n"Content-Type: text/plain; charset=UTF-8\\n"\n\n'
            'msgstr "Durum"\n')
    with pytest.raises(PoError, match="line 5"):
        parse_po(text)


def test_the_command_line_reports_a_bad_catalog(tmp_path):
    po = tmp_path / "bad.po"
    po.write_text('msgid "Status"\n', encoding="utf-8")
    r = subprocess.run([sys.executable, str(MSGFMT), str(po), str(tmp_path / "x.mo")],
                       capture_output=True, text=True)
    assert r.returncode == 1
    assert "bad.po" in r.stderr


# --- the users table's `language` column ----------------------------------------

from swirlgate import db, users  # noqa: E402


def _db_before_the_language(tmp_path, with_user: bool):
    """A state DB as a box had it before: every migration up to (not including) `language`."""
    conn = sqlite3.connect(tmp_path / "swirlgate.db", isolation_level=None)
    upto = next(i for i, s in enumerate(db.MIGRATIONS) if "ADD COLUMN language" in s)
    for i, script in enumerate(db.MIGRATIONS[:upto], start=1):
        for statement in filter(str.strip, script.split(";")):
            conn.execute(statement)
        conn.execute(f"PRAGMA user_version = {i}")
    if with_user:
        conn.execute("INSERT INTO users (username, password_hash, role, created_at) "
                     "VALUES ('owner', 'x', 'admin', 0)")
    conn.close()


def test_an_existing_user_gets_english_when_the_db_is_upgraded(tmp_path):
    _db_before_the_language(tmp_path, with_user=True)
    conn = db.connect(tmp_path)
    row = conn.execute("SELECT language FROM users WHERE username = 'owner'").fetchone()
    assert row["language"] == "en"


def test_a_new_user_starts_in_english(tmp_path):
    conn = db.connect(tmp_path)
    user_id = users.create_first_admin(conn, "admin", "correct horse battery")
    row = conn.execute("SELECT language FROM users WHERE id = ?", (user_id,)).fetchone()
    assert row["language"] == "en"


def test_set_language_reads_back(tmp_path):
    conn = db.connect(tmp_path)
    user_id = users.create_first_admin(conn, "admin", "correct horse battery")
    users.set_language(conn, user_id, "tr")
    assert conn.execute("SELECT language FROM users WHERE id = ?", (user_id,)).fetchone()["language"] == "tr"


def test_an_unknown_language_is_refused(tmp_path):
    conn = db.connect(tmp_path)
    user_id = users.create_first_admin(conn, "admin", "correct horse battery")
    with pytest.raises(users.UserError, match="English or"):
        users.set_language(conn, user_id, "de")


def test_the_database_refuses_a_language_the_console_does_not_have(tmp_path):
    conn = db.connect(tmp_path)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO users (username, password_hash, role, created_at, language) "
                     "VALUES ('x', 'h', 'admin', 0, 'fr')")
