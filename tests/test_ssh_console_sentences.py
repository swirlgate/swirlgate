"""Two console sentences about SSH, checked against the code (packaging/debian/postinst places the
keys-only drop-in on a box from the installer, elsewhere once an admin has a key; port 22 is reached where a zone's
input accepts, the LAN on a new box), in English and in the tr catalog."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PO = (ROOT / "swirlgate/web/locale/tr/LC_MESSAGES/swirlgate.po").read_text()


def test_the_wizard_does_not_promise_password_ssh():
    text = (ROOT / "swirlgate/web/templates/welcome_step2.html").read_text()
    assert "keeps signing in by password" not in text and "keeps signing in by password" not in PO
    assert "on the box's own screen; on a box from the swirlgate installer, SSH takes keys only." in text
    assert "kutunun kendi ekranında <code>%(user)s</code> olarak yine oturum açabilirsiniz" in PO


def test_the_security_page_says_where_ssh_answers():
    text = (ROOT / "swirlgate/web/templates/security.html").read_text()
    assert "only from the management network" not in text and "yalnızca yönetim ağından" not in PO
    assert "answers only on networks whose zone accepts input (on a new box: the LAN, not the uplink)" in text
    assert "bölgesi girişe izin veren ağlarda yanıt verir" in PO


def test_the_kept_mode_says_why_in_each_mode(tmp_path, monkeypatch):
    """A verdict's wish for a lower mode is held while another incident still needs the running one: in defense that
    incident had evidence in the last 20 minutes; in monitoring it is still open (no time window there)."""
    import sys
    sys.path.insert(0, str(ROOT / "tests" / "agent"))
    from test_decision_and_clock_cases import owner_ms, severe

    from swirlagent import incidents, verdicts
    from swirlagent.pipeline import Pipeline
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    said = {}
    for mode in ("defense", "monitoring"):
        p = Pipeline(owner_ms(None), book=incidents.Book(), save=False)
        now = 1_800_000_000.0
        from swirlagent.signals import Signal
        p.book.add([severe(h, now - 5, count=8) for h in ("192.168.10.140", "192.168.10.141")]
                   + [Signal("ids.spread", h, 5, {"inside_targets": 12}, at=now - 5)
                      for h in ("192.168.10.140", "192.168.10.141")], now - 1)
        a, b = sorted(p.book.incidents.values(), key=lambda i: i.host)
        assert b.score >= 5
        p._round, p._confirmed = (now, None), True
        p._mode_info = {"mode": mode, "by": "brain:test"}
        monkeypatch.setattr(p, "_mode_now", lambda channel, m, _mode=mode: _mode)
        with p._held(a, mode, object()):
            said[mode] = verdicts._HOLD.v("management")
    assert said["defense"].endswith(f"still needs defense (it had evidence in the last 20 minutes)"), said
    assert said["monitoring"].endswith("still needs monitoring (it is still open)"), said
