"""The paired brain's own host is never isolated or blocked, whoever asks (swirlgate/brain_host.py, the engine in
swirlgate/actions.py, the pairing's MAC in swirlgate/brain.py). Which MAC is the brain's: the one it paired from,
[brain] wake_mac, and on a direct link anything on that wire — never merely the MAC that answers for its address."""
import io
import json
import subprocess

import pytest

from swirlgate import actions, brain, brain_host, config, db, mcp
from tests.conftest import EXAMPLE
from tests.test_brain_act import EnginePriv, Clock, brain_client, ledger, make_cfg, make_ctx, refusals, run_tool
from tests.test_brain_wake import DIRECT

NOW = 1_800_000_000
BRAIN_IP = "192.168.50.7"            # the example's `srv` network (br-srv), a lan link
BRAIN_MAC = "02:00:00:00:b2:01"      # the MAC it paired from
ATTACKER = "02:00:00:00:66:66"       # an inside host that took over the brain's address (ARP spoofing)
LINK_MAC = "02:00:00:00:d1:01"       # on a direct link's wire


class Neigh:
    """A runner like actions.nft_run: `ip -j neigh show` from `rows`, `ip -j addr show` empty, nft recorded."""
    def __init__(self, rows=()):
        self.rows, self.scripts, self.calls = list(rows), [], []

    def __call__(self, argv, input=None):
        self.calls.append(argv)
        if argv[:3] == ["ip", "-j", "neigh"]:
            return subprocess.CompletedProcess(argv, 0, json.dumps(self.rows), "")
        if argv[:2] == ["ip", "-j"]:
            return subprocess.CompletedProcess(argv, 0, "[]", "")
        self.scripts.append(input)
        return subprocess.CompletedProcess(argv, 0, "", "")


def neigh(dev, ip, mac, state="REACHABLE"):
    return {"dst": ip, "dev": dev, "lladdr": mac, "state": [state]}


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "console"))
    c = db.connect()
    yield c
    c.close()


def pair_row(conn, mac=BRAIN_MAC, name="test"):
    conn.execute("INSERT INTO brain (id, name, token_hash, paired_at, paired_by, mac) VALUES (1, ?, 'x', ?, 'admin', ?)",
                 (name, NOW, mac))


def lan_cfg(extra=""):
    cfg, errors = config.loads(EXAMPLE.read_text() + f'\n[brain]\nlink = "lan"\nnetwork = "srv"\naddress = "{BRAIN_IP}"\n'
                               + extra)
    assert errors == [], errors
    return cfg


def direct_cfg(extra=""):
    cfg, errors = config.loads(EXAMPLE.read_text() + DIRECT + extra)
    assert errors == [], errors
    return cfg


def isolate(conn, cfg, mac, run=None, **kw):
    kw.setdefault("actor", "root")
    return actions.add(conn, cfg, "isolate_device", mac, 30, reason="", run=run or Neigh(), now=NOW, **kw)


# --- which MACs are the brain's --------------------------------------------------------------------------

def test_the_brains_macs_are_the_paired_one_and_wake_mac_and_nothing_without_brain():
    cfg = lan_cfg('wake_mac = "02:00:00:00:b2:02"\n')
    assert brain_host.macs(cfg, BRAIN_MAC) == {BRAIN_MAC, "02:00:00:00:b2:02"}
    assert brain_host.macs(cfg, None) == {"02:00:00:00:b2:02"}
    plain, _ = config.loads(EXAMPLE.read_text())
    assert brain_host.macs(plain, BRAIN_MAC) == set()


def test_on_a_lan_link_the_mac_behind_the_brains_address_is_not_protected_by_holding_it():
    cfg = lan_cfg()
    entries = [{"dev": "br-srv", "address": BRAIN_IP, "mac": ATTACKER, "state": "reachable"}]
    assert brain_host.macs(cfg, BRAIN_MAC, entries) == {BRAIN_MAC}          # the attacker's MAC is not in it
    assert brain_host.behind_address(cfg, entries) == ATTACKER
    assert brain_host.moved(cfg, BRAIN_MAC, entries) == ATTACKER             # the signal of its own
    same = [{"dev": "br-srv", "address": BRAIN_IP, "mac": BRAIN_MAC, "state": "reachable"}]
    assert brain_host.moved(cfg, BRAIN_MAC, same) is None
    assert brain_host.moved(cfg, None, entries) is None                      # nothing known: nothing to compare
    other_dev = [{"dev": "br-home", "address": BRAIN_IP, "mac": ATTACKER, "state": "reachable"}]
    assert brain_host.behind_address(cfg, other_dev) is None                 # only on the brain's own network


def test_on_a_direct_link_everything_on_the_wire_is_the_brain():
    cfg = direct_cfg()
    entries = [{"dev": "usb0", "address": "198.18.0.2", "mac": LINK_MAC, "state": "reachable"},
               {"dev": "br-srv", "address": "192.168.50.9", "mac": ATTACKER, "state": "reachable"}]
    assert brain_host.macs(cfg, None, entries) == {LINK_MAC}


# --- the engine: nobody isolates it -------------------------------------------------------------------

def test_a_person_cannot_isolate_the_paired_mac_not_even_with_force(conn):
    cfg = lan_cfg()
    pair_row(conn)
    for force in (False, True):
        with pytest.raises(actions.ActionError, match="paired brain's own host") as e:
            isolate(conn, cfg, BRAIN_MAC, actor="alice", force=force)
        assert "switch it offline or unpair it on Add-ons" in str(e.value)
    with pytest.raises(actions.ActionError, match="paired brain's own host"):
        isolate(conn, cfg, BRAIN_MAC.upper(), actor="alice")               # any spelling
    assert conn.execute("SELECT count(*) FROM actions").fetchone()[0] == 0


def test_wake_mac_is_protected_and_unpairing_frees_the_paired_mac(conn):
    cfg = lan_cfg('wake_mac = "02:00:00:00:b2:02"\n')
    pair_row(conn)
    with pytest.raises(actions.ActionError, match="paired brain's own host"):
        isolate(conn, cfg, "02:00:00:00:b2:02")
    conn.execute("DELETE FROM brain")                                       # unpaired: the token is dead too
    assert isolate(conn, cfg, BRAIN_MAC).target == BRAIN_MAC


def test_without_brain_in_the_running_config_nothing_extra_is_protected(conn):
    plain, _ = config.loads(EXAMPLE.read_text())
    pair_row(conn)
    assert isolate(conn, plain, BRAIN_MAC).target == BRAIN_MAC


def test_on_a_lan_link_the_attackers_mac_behind_the_brains_address_can_still_be_isolated(conn):
    cfg = lan_cfg()
    pair_row(conn)
    run = Neigh([neigh("br-srv", BRAIN_IP, ATTACKER)])
    assert isolate(conn, cfg, ATTACKER, run=run).target == ATTACKER
    nft = run.calls.index(["nft", "-f", "-"])
    assert not any(c[:3] == ["ip", "-j", "neigh"] for c in run.calls[:nft])  # the decision never asks the table
    # after the isolate the box forgets the entry that put the attacker behind the brain's address,
    # so its answers to the brain stop going to the isolated MAC
    assert run.calls[nft + 1:] == [["ip", "-j", "neigh", "show"], ["ip", "neigh", "del", BRAIN_IP, "dev", "br-srv"]]


def test_only_entries_of_the_isolated_mac_are_forgotten_and_never_a_permanent_one(conn):
    from swirlgate import actions
    run = Neigh([neigh("br-srv", BRAIN_IP, ATTACKER), neigh("br-srv", "192.168.50.140", ATTACKER),
                 neigh("br-srv", "192.168.50.9", "02:00:5e:00:53:09"), neigh("lan3", "192.168.40.2", ATTACKER,
                                                                             "PERMANENT")])
    assert actions.forget_neighbours(ATTACKER, run) == [f"{BRAIN_IP} on br-srv", "192.168.50.140 on br-srv"]
    assert actions.forget_neighbours(ATTACKER, lambda *a, **k: (_ for _ in ()).throw(OSError())) == []


def test_the_brains_address_is_refused_whichever_mac_holds_it(conn):
    cfg = lan_cfg()
    pair_row(conn)
    for run in (Neigh([neigh("br-srv", BRAIN_IP, ATTACKER)]), Neigh([neigh("br-srv", BRAIN_IP, BRAIN_MAC)])):
        for force in (False, True):
            with pytest.raises(actions.ActionError, match="reserves for its own links") as e:
                actions.add(conn, cfg, "block_ip", BRAIN_IP, 30, actor="alice", reason="", run=run, now=NOW, force=force)
            assert "paired brain's address" in str(e.value) and "switch it offline" in str(e.value)


def test_on_a_direct_link_the_mac_on_the_wire_is_protected_even_unpaired(conn):
    cfg = direct_cfg()
    run = Neigh([neigh("usb0", "198.18.0.2", LINK_MAC), neigh("br-srv", "192.168.50.9", ATTACKER)])
    with pytest.raises(actions.ActionError, match="paired brain's own host"):
        isolate(conn, cfg, LINK_MAC, run=run, force=True)
    assert isolate(conn, cfg, ATTACKER, run=run).target == ATTACKER
    assert isolate(conn, cfg, "02:00:00:00:d1:02", run=Neigh()).target == "02:00:00:00:d1:02"   # ip neigh says nothing


# --- every way in: the brain's token, the console's admin, the CLI ------------------------------------

def test_the_brains_token_cannot_isolate_its_own_host_and_is_told_protected(conn):
    cfg, clock = make_cfg(), Clock()
    pair_row(conn)
    engine = EnginePriv(conn, cfg, clock)
    ctx = make_ctx(conn, cfg, brain_client(cfg), engine, clock)
    with pytest.raises(Exception, match="that target is protected"):
        run_tool("isolate_device", ctx, mac=BRAIN_MAC, minutes=30, reason="it scanned the DMZ")
    with pytest.raises(Exception, match="that target is protected"):
        run_tool("block_ip", ctx, address=BRAIN_IP, minutes=30, reason="it scanned the DMZ")
    assert ledger(conn) == []
    assert [d.split(" — ")[0] for _, d in refusals(conn)] == ["isolate_device: protected", "block_ip: protected"]


def helper(paths, run):
    from swirlgate import priv

    def call(verb, *args, input=None):
        import contextlib
        import sys
        out = io.StringIO()
        with contextlib.redirect_stdout(out), pytest.MonkeyPatch.context() as m:
            m.setattr(sys, "stdin", io.StringIO(input or ""))
            code = priv.main([verb, *args], paths, run)
        return code, json.loads(out.getvalue())
    return call


@pytest.fixture
def box(tmp_path, monkeypatch, conn):
    from swirlgate.apply import Paths
    paths = Paths(tmp_path / "root")
    paths.running.parent.mkdir(parents=True)
    paths.running.write_text(EXAMPLE.read_text() + f'\n[brain]\nlink = "lan"\nnetwork = "srv"\naddress = "{BRAIN_IP}"\n')
    pair_row(conn)
    return paths


def test_the_console_admin_is_refused_through_the_root_helper(box, conn):
    code, out = helper(box, Neigh())("action-add", input=json.dumps(
        {"kind": "isolate_device", "target": BRAIN_MAC, "minutes": 30, "reason": "", "actor": "admin"}))
    assert code == 2 and "paired brain's own host" in out["error"] and "unpair" in out["error"]
    assert conn.execute("SELECT count(*) FROM actions").fetchone()[0] == 0


def test_the_cli_with_force_is_refused(box, conn, monkeypatch, capsys):
    from swirlgate import cli, privsock
    run = Neigh()
    call = helper(box, run)

    def request(argv, input=""):
        code, out = call(*argv, input=input)
        return code, json.dumps(out), ""
    monkeypatch.setattr(privsock, "request", request)
    monkeypatch.setattr("os.geteuid", lambda: 0)
    assert cli.main(["action", "isolate", BRAIN_MAC, "--force"]) == 2
    assert "paired brain's own host" in capsys.readouterr().err
    assert run.scripts == [] and conn.execute("SELECT count(*) FROM actions").fetchone()[0] == 0


# --- the pairing records the MAC --------------------------------------------------------------------------

def test_learn_mac_records_the_neighbour_entry_of_the_brains_address_and_audits_it(conn):
    cfg = lan_cfg()
    pair_row(conn, mac=None)
    rows = [{"dev": "br-srv", "address": "192.168.50.9", "mac": ATTACKER, "state": "reachable"},
            {"dev": "br-srv", "address": BRAIN_IP, "mac": BRAIN_MAC, "state": "reachable"}]
    assert brain.learn_mac(conn, cfg, lambda verb: (0, {"error": None, "neighbours": rows})) == BRAIN_MAC
    assert brain_host.paired_mac(conn) == BRAIN_MAC
    audit = conn.execute("SELECT actor, detail FROM audit WHERE action = 'brain.mac'").fetchall()
    assert [(a["actor"], a["detail"]) for a in audit] == [("brain:test", BRAIN_MAC)]


def test_learn_mac_without_an_answer_records_nothing_and_says_so(conn):
    cfg = lan_cfg()
    pair_row(conn, mac=None)

    def broken(verb):
        raise OSError("no helper")
    assert brain.learn_mac(conn, cfg, broken) is None
    assert brain.learn_mac(conn, cfg, lambda verb: (2, {"error": "?"})) is None
    assert brain_host.paired_mac(conn) is None
    assert "not recorded" in conn.execute("SELECT detail FROM audit WHERE action = 'brain.mac'").fetchone()[0]


def test_a_brain_paired_before_the_mac_column_has_no_mac_and_the_column_arrives_empty(tmp_path, monkeypatch):
    upto = next(i for i, s in enumerate(db.MIGRATIONS) if "ADD COLUMN mac " in s)
    monkeypatch.setattr(db, "MIGRATIONS", db.MIGRATIONS[:upto])
    old = db.connect(tmp_path)
    old.execute("INSERT INTO brain (id, name, token_hash, paired_at, paired_by) VALUES (1, 'old', 'x', 1, 'admin')")
    old.close()
    monkeypatch.undo()
    new = db.connect(tmp_path)
    assert brain_host.paired_mac(new) is None
    new.close()


# --- [[quarantine]], MAC feeds, doctor brain-host ---------------------------------------------------------

def test_a_quarantine_of_wake_mac_is_a_config_error():
    text = (EXAMPLE.read_text() + f'\n[brain]\nlink = "lan"\nnetwork = "srv"\naddress = "{BRAIN_IP}"\n'
            'wake_mac = "02:00:00:00:B2:02"\n'
            '\n[[quarantine]]\nmac = "02:00:00:00:b2:02"\nname = "oops"\n')
    cfg, errors = config.loads(text)
    errors += config.new_mac_errors(cfg)          # a new config's check, not validate's
    assert any("quarantine[0].mac" in str(e) and "the brain's own network card" in str(e) for e in errors), errors
    cfg, errors = config.loads(text.replace('wake_mac = "02:00:00:00:B2:02"\n', ""))
    assert errors + config.new_mac_errors(cfg) == []


def _feed(tmp_path, macs, brain_info):
    from swirlgate import blockfeed
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "sensor.list").write_text("".join(m + "\n" for m in macs))
    rendered = tmp_path / "blockfeed.json"
    rendered.write_text(json.dumps({"feeds": [{"name": "sensor", "kind": "mac"}], "own": [], "brain": brain_info}))
    return blockfeed, cache, rendered


def test_the_mac_feed_loader_leaves_the_brains_macs_out(tmp_path, conn):
    pair_row(conn)
    blockfeed, cache, rendered = _feed(tmp_path, [BRAIN_MAC, "02:00:00:00:b2:02", ATTACKER, LINK_MAC],
                                       {"macs": ["02:00:00:00:b2:02"], "direct": "usb0"})
    seen = []

    def run(cmd, input=None, **kw):
        if cmd[:3] == ["ip", "-j", "neigh"]:
            return subprocess.CompletedProcess(cmd, 0, json.dumps([neigh("usb0", "198.18.0.2", LINK_MAC)]), "")
        seen.append(input)
        return subprocess.CompletedProcess(cmd, 0, "", "")
    assert blockfeed.load(rendered, run=run, cache=cache)
    assert ATTACKER in seen[0]
    assert BRAIN_MAC not in seen[0] and "02:00:00:00:b2:02" not in seen[0] and LINK_MAC not in seen[0]


def test_without_brain_the_mac_feed_loads_every_mac(tmp_path, conn):
    pair_row(conn)
    blockfeed, cache, rendered = _feed(tmp_path, [BRAIN_MAC, ATTACKER], None)
    seen = []
    assert blockfeed.load(rendered, run=lambda cmd, input, **kw: seen.append(input) or subprocess.CompletedProcess(cmd, 0),
                          cache=cache)
    assert BRAIN_MAC in seen[0] and ATTACKER in seen[0]


def test_the_rendered_feed_file_carries_the_brains_config_macs():
    from swirlgate.modules import firewall
    cfg = direct_cfg('wake_mac = "02:00:00:00:b2:02"\n'
                     '\n[[block_feed]]\nname = "sensor"\nurl = "https://feeds.example.com/macs.txt"\nkind = "mac"\n')
    info = json.loads(firewall.MODULE.render(cfg)[firewall.FEEDS])["brain"]
    assert info == {"macs": ["02:00:00:00:b2:02"], "direct": "usb0"}


def doctor_root(tmp_path, extra="", mac=BRAIN_MAC, link="lan"):
    from swirlgate import doctor
    (tmp_path / "etc/swirlgate").mkdir(parents=True)
    brain_text = (f'\n[brain]\nlink = "lan"\nnetwork = "srv"\naddress = "{BRAIN_IP}"\n' if link == "lan" else DIRECT)
    (tmp_path / doctor.CONFIG_FILE).write_text(EXAMPLE.read_text() + brain_text + extra)
    c = db.connect(tmp_path / "var/lib/swirlgate/console")
    pair_row(c, mac=mac)
    c.close()
    return doctor


def nft_and_neigh(rows=(), isolated=()):
    def run(argv, input=None):
        if argv[:3] == ["ip", "-j", "neigh"]:
            return subprocess.CompletedProcess(argv, 0, json.dumps(list(rows)), "")
        if argv[:3] == ["nft", "-j", "list"]:
            elems = [{"elem": {"val": m, "timeout": 600}} for m in isolated]
            return subprocess.CompletedProcess(argv, 0, json.dumps({"nftables": [{"set": {"elem": elems}}]}), "")
        return subprocess.CompletedProcess(argv, 1, "", "")
    return run


def test_doctor_brain_host_ok_when_nothing_touches_it(tmp_path):
    doctor = doctor_root(tmp_path)
    c = doctor.check_brain_host(tmp_path, nft_and_neigh([neigh("br-srv", BRAIN_IP, BRAIN_MAC)]), is_root=True)
    assert c.level == "ok" and BRAIN_MAC in c.detail


def test_doctor_brain_host_skips_without_a_paired_brain(tmp_path):
    from swirlgate import doctor
    (tmp_path / "etc/swirlgate").mkdir(parents=True)
    (tmp_path / doctor.CONFIG_FILE).write_text(EXAMPLE.read_text() + f'\n[brain]\nlink = "lan"\nnetwork = "srv"\naddress = "{BRAIN_IP}"\n')
    assert doctor.check_brain_host(tmp_path).level == "skip"


def test_doctor_brain_host_warns_when_the_brains_address_answers_from_another_mac(tmp_path):
    doctor = doctor_root(tmp_path)
    c = doctor.check_brain_host(tmp_path, nft_and_neigh([neigh("br-srv", BRAIN_IP, ATTACKER)]))
    assert c.level == "warn" and ATTACKER in c.detail and "impersonating" in c.detail


def test_doctor_brain_host_warns_on_a_quarantine_a_feed_and_a_live_isolate(tmp_path):
    doctor = doctor_root(tmp_path, f'\n[[quarantine]]\nmac = "{BRAIN_MAC}"\nname = "oops"\n'
                                   '\n[[block_feed]]\nname = "sensor"\nurl = "https://feeds.example.com/m.txt"\nkind = "mac"\n')
    cache = tmp_path / "var/lib/swirlgate/block-feed/cache"
    cache.mkdir(parents=True)
    (cache / "sensor.list").write_text(BRAIN_MAC + "\n" + ATTACKER + "\n")
    c = doctor.check_brain_host(tmp_path, nft_and_neigh(isolated=[BRAIN_MAC]), is_root=True)
    assert c.level == "warn"
    assert "[[quarantine]] 'oops'" in c.detail and "MAC feed 'sensor'" in c.detail and "isolated now" in c.detail
    assert ATTACKER not in c.detail


def test_doctor_brain_host_warns_when_a_lan_brains_mac_is_not_known(tmp_path):
    doctor = doctor_root(tmp_path, mac=None)
    c = doctor.check_brain_host(tmp_path, nft_and_neigh())
    assert c.level == "warn" and "not known" in c.detail and "pair it again" in c.fix


def test_doctor_brain_host_on_a_direct_link_without_a_paired_mac_protects_the_wire(tmp_path):
    doctor = doctor_root(tmp_path, mac=None, link="direct")
    c = doctor.check_brain_host(tmp_path, nft_and_neigh([neigh("usb0", "198.18.0.2", LINK_MAC)]))
    assert c.level == "ok" and LINK_MAC in c.detail


# --- failing closed: a quarantine of the paired MAC, an unknown MAC, an unreadable table -------------------------

def test_a_quarantine_of_the_paired_mac_is_a_config_error(conn):
    text = (EXAMPLE.read_text() + f'\n[brain]\nlink = "lan"\nnetwork = "srv"\naddress = "{BRAIN_IP}"\n'
            f'\n[[quarantine]]\nmac = "{BRAIN_MAC}"\nname = "oops"\n')
    cfg, errors = config.loads(text)
    assert errors + config.new_mac_errors(cfg) == []                           # no brain paired yet
    pair_row(conn)
    cfg, errors = config.loads(text)
    errors += config.new_mac_errors(cfg)          # a new config's check, not validate's
    assert any("quarantine[0].mac" in str(e) and "paired brain paired from" in str(e) for e in errors), errors


def test_on_a_lan_link_without_a_known_mac_the_mac_behind_the_address_is_refused(conn):
    """Fail closed while the brain's MAC is not recorded (paired by an older version): an ARP answer that ties another
    address to the brain's MAC must not make "isolate that host" an isolation of the brain."""
    cfg = lan_cfg()
    pair_row(conn, mac=None)
    run = Neigh([neigh("br-srv", BRAIN_IP, BRAIN_MAC), neigh("br-srv", "192.168.50.66", BRAIN_MAC)])
    with pytest.raises(actions.ActionError, match="not recorded"):
        isolate(conn, cfg, BRAIN_MAC, run=run)
    assert isolate(conn, cfg, ATTACKER, run=run).target == ATTACKER


def test_on_a_direct_link_an_unreadable_neighbour_table_refuses(conn):
    cfg = direct_cfg()

    class Broken(Neigh):
        def __call__(self, argv, input=None):
            if argv[:3] == ["ip", "-j", "neigh"]:
                return subprocess.CompletedProcess(argv, 1, "", "no")
            return super().__call__(argv, input)
    with pytest.raises(actions.ActionError, match="could not be read"):
        isolate(conn, cfg, ATTACKER, run=Broken())


# --- the brain's own tool says who answers for its address -------------------------------------

DEFAULT_GRANTS = ('\n[brain.grants]\nmanagement = ["health", "alerts", "notify"]\n'
                  'monitoring = ["health", "alerts", "notify"]\ndefense = ["health", "alerts", "notify"]\n')


def answers(*rows, error=None):
    """The root helper's parsed `neighbours` answer (what mcp's _helper gets)."""
    return {"neighbours": (0, {"error": error, "neighbours": [
        {"dev": d, "address": a, "mac": m, "state": s} for d, a, m, s in rows]})}


def host_ctx(conn, cfg, priv_answers, mode="management"):
    clock = Clock(NOW)
    return make_ctx(conn, cfg, brain_client(cfg, mode), EnginePriv(conn, cfg, clock, priv_answers), clock)


def test_brain_host_names_the_impersonator_with_the_default_grants(conn):
    """With the guide's default grants (no `devices`) the brain still learns that its address answers from
    another MAC: the tool is its own (group `brain`), and it answers for that one address only."""
    cfg = lan_cfg(DEFAULT_GRANTS)
    pair_row(conn)
    ctx = host_ctx(conn, cfg, answers(("br-srv", BRAIN_IP, ATTACKER, "reachable"),
                                      ("br-srv", "192.168.50.9", "02:00:00:00:99:99", "reachable")))
    assert "brain_host" in {t.name for t in mcp.tools_for(ctx.client)}
    assert not {"neighbours", "leases"} & {t.name for t in mcp.tools_for(ctx.client)}
    assert run_tool("brain_host", ctx) == {"address": BRAIN_IP, "network": "srv", "answers_from": ATTACKER,
                                           "own": False}
    ok = host_ctx(conn, cfg, answers(("br-srv", BRAIN_IP, BRAIN_MAC, "stale")))
    assert run_tool("brain_host", ok)["own"] is True


def test_brain_host_cannot_tell_without_a_known_mac_or_an_answer(conn):
    cfg = lan_cfg(DEFAULT_GRANTS)
    pair_row(conn, mac=None)                                         # paired by an older version: no MAC known
    out = run_tool("brain_host", host_ctx(conn, cfg, answers(("br-srv", BRAIN_IP, ATTACKER, "reachable"))))
    assert out["answers_from"] == ATTACKER and out["own"] is None
    out = run_tool("brain_host", host_ctx(conn, cfg, answers(("lan", BRAIN_IP, ATTACKER, "reachable"))))
    assert out["answers_from"] is None and out["own"] is None        # another network's entry is not the brain's
    with pytest.raises(mcp.ToolError, match="root helper"):
        run_tool("brain_host", host_ctx(conn, cfg, answers(error="ip neigh did not answer")))
    with pytest.raises(mcp.ToolError, match="no brain is paired"):
        run_tool("brain_host", make_ctx(conn, cfg, None, EnginePriv(conn, cfg, Clock(NOW))))


def test_brain_host_on_a_direct_link_the_wire_is_the_brains(conn):
    cfg = direct_cfg()
    pair_row(conn, mac=None)
    dev = brain_host.device(cfg)
    out = run_tool("brain_host", host_ctx(conn, cfg, answers((dev, cfg.brain.address, LINK_MAC, "reachable"))))
    assert out["answers_from"] == LINK_MAC and out["own"] is True


# --- a new quarantine before a re-pair, and the direct link's first contact --------------------

def table(rows, error=None):
    return lambda: {"error": error, "neighbours": [
        {"address": r["dst"], "dev": r["dev"], "mac": r["lladdr"], "state": r["state"][0]} for r in rows]}


def with_quarantine(cfg_text_extra, mac):
    return f'{cfg_text_extra}\n[[quarantine]]\nmac = "{mac}"\nname = "q"\n'


def test_a_new_quarantine_of_the_wire_mac_is_refused_on_a_direct_link_with_no_mac_recorded():
    """A brain paired without a recorded MAC (brain.mac NULL) on the direct link."""
    cfg = direct_cfg(with_quarantine("", LINK_MAC))
    wire = table([neigh("usb0", "198.18.0.2", LINK_MAC)])
    errs = brain_host.quarantine_errors(cfg, None, None, wire)
    assert errs and errs[0][0] == 0 and "brain's own host" in errs[0][1]
    # the table cannot be read: not known, so not accepted (the same fail-closed case as an isolate)
    assert "could not be read" in brain_host.quarantine_errors(cfg, None, None, table([], "no netlink"))[0][1]
    # another MAC on another network is fine
    other = direct_cfg(with_quarantine("", "02:00:00:00:77:01"))
    assert brain_host.quarantine_errors(other, None, None, wire) == []
    # an entry the running config has already is left alone (boot, rollback and unrelated edits never refuse it)
    assert brain_host.quarantine_errors(cfg, None, cfg, wire) == []


def test_a_lan_link_with_no_brain_mac_known_refuses_whoever_answers_for_the_brain_and_trusts_nothing_else():
    cfg = lan_cfg(with_quarantine("", ATTACKER))
    spoofed = table([neigh("br-srv", BRAIN_IP, ATTACKER)])
    assert "pair it again" in brain_host.quarantine_errors(cfg, None, None, spoofed)[0][1]
    # with the paired MAC known, the MAC behind the address is no proof (it may be the impersonator): accepted
    assert brain_host.quarantine_errors(cfg, BRAIN_MAC, None, spoofed) == []
    assert brain_host.quarantine_errors(lan_cfg(with_quarantine("", BRAIN_MAC)), BRAIN_MAC, None, spoofed)


def test_config_errors_reads_the_table_over_the_console_helper(tmp_path, conn):
    cfg = direct_cfg(with_quarantine("", LINK_MAC))
    rows = [{"address": "198.18.0.2", "dev": "usb0", "mac": LINK_MAC, "state": "REACHABLE"}]
    asked = []

    def priv(verb, *args):
        asked.append(verb)
        return 0, {"error": None, "neighbours": rows}
    errs = brain_host.config_errors(cfg, tmp_path, None, priv)
    assert asked == ["neighbours"] and [e.path for e in errs] == ["quarantine[0].mac"]


def _beats(conn, cfg, priv, n, start=NOW, step=20.0, **kw):
    """`n` heartbeats' learning, `step` seconds apart; the MAC recorded afterwards."""
    for k in range(n):
        brain_host.learn_on_direct_link(conn, cfg, priv, now=start + k * step, **kw)
    return brain_host.paired_mac(conn)


def test_the_first_contact_on_a_direct_link_records_the_mac_and_never_on_a_lan_link(conn):
    pair_row(conn, mac=None)
    rows = [{"address": "198.18.0.2", "dev": "usb0", "mac": LINK_MAC, "state": "REACHABLE"}]
    priv = lambda verb, *a: (0, {"error": None, "neighbours": rows})          # noqa: E731
    assert _beats(conn, lan_cfg(), priv, 6) is None
    # not at the first heartbeat: LEARN_SEEN of them over LEARN_SPAN_S, the same MAC every time
    assert _beats(conn, direct_cfg(), priv, brain_host.LEARN_SEEN - 1) is None
    assert brain_host.learn_on_direct_link(conn, direct_cfg(), priv, now=NOW + 80) == LINK_MAC
    assert brain_host.paired_mac(conn) == LINK_MAC
    assert conn.execute("SELECT detail FROM audit WHERE action = 'brain.mac'").fetchone()[0].startswith(LINK_MAC)
    # once known it is never learnt again (a later MAC on the wire does not replace it)
    later = lambda verb, *a: (0, {"error": None, "neighbours": [{**rows[0], "mac": "02:00:00:00:d1:02"}]})  # noqa: E731
    assert _beats(conn, direct_cfg(), later, 6, start=NOW + 100) == LINK_MAC


IMPOSTOR = "02:00:00:00:d1:66"       # a device spliced into the direct link's cable


def _table(*macs_by_address):
    rows = [{"address": addr, "dev": "usb0", "mac": mac, "state": "REACHABLE"} for addr, mac in macs_by_address]
    return lambda verb, *a: (0, {"error": None, "neighbours": rows})


def test_an_entry_that_changed_while_the_heartbeat_was_answered_is_not_learnt(conn):
    pair_row(conn, mac=None)
    before = [{"address": "198.18.0.2", "dev": "usb0", "mac": IMPOSTOR, "state": "REACHABLE"}]
    assert _beats(conn, direct_cfg(), _table(("198.18.0.2", LINK_MAC)), 6, before=before) is None
    assert brain_host.paired_mac(conn) is None


def test_two_macs_answering_for_the_brains_address_within_the_hour_are_never_learnt_and_audited_once(conn):
    pair_row(conn, mac=None)
    cfg = direct_cfg()
    brain_host.learn_on_direct_link(conn, cfg, _table(("198.18.0.2", IMPOSTOR)), now=NOW)       # the impostor once
    assert _beats(conn, cfg, _table(("198.18.0.2", LINK_MAC)), 10, start=NOW + 20) is None       # then the brain
    assert brain_host.paired_mac(conn) is None
    rows = conn.execute("SELECT detail FROM audit WHERE action = 'brain.mac'").fetchall()
    assert [r[0] for r in rows] == [f"not learnt: {LINK_MAC}, {IMPOSTOR} answered on the direct link within the hour; "
                                    "pair the brain again"]
    # an hour later the impostor's sighting is gone: the brain's own MAC is learnt
    assert _beats(conn, cfg, _table(("198.18.0.2", LINK_MAC)), 5, start=NOW + brain_host.LEARN_KEEP_S + 30) == LINK_MAC


def test_another_mac_on_the_direct_links_wire_keeps_it_from_learning(conn):
    pair_row(conn, mac=None)
    priv = _table(("198.18.0.2", LINK_MAC), ("198.18.0.9", IMPOSTOR))
    assert _beats(conn, direct_cfg(), priv, 6) is None and brain_host.paired_mac(conn) is None


def test_only_the_authenticated_connections_own_address_counts(conn):
    pair_row(conn, mac=None)
    priv = _table(("198.18.0.2", LINK_MAC))
    assert _beats(conn, direct_cfg(), priv, 6, peer="198.18.0.9") is None
    assert _beats(conn, direct_cfg(), priv, 6, peer="::ffff:198.18.0.2", start=NOW + 200) == LINK_MAC


def test_an_impostor_that_alone_answers_for_the_address_looks_like_the_brain(conn):
    """Documented (brain guide): a device on the cable that answers for the brain's address all the time, while the
    brain itself never does, is all this end can see. Physical access to that cable is the position it needs."""
    pair_row(conn, mac=None)
    assert _beats(conn, direct_cfg(), _table(("198.18.0.2", IMPOSTOR)), 6) == IMPOSTOR


def test_apply_refuses_a_new_quarantine_of_the_brains_wire_mac(tmp_path, monkeypatch):
    from swirlgate import apply
    monkeypatch.setattr(brain_host, "_local_table", table([neigh("usb0", "198.18.0.2", LINK_MAC)]))
    paths = apply.Paths(tmp_path)
    paths.running.parent.mkdir(parents=True)
    base = EXAMPLE.read_text() + DIRECT
    paths.running.write_text(base)
    from swirlgate.addons import ai
    monkeypatch.setattr(ai, "config_errors", lambda *a, **k: [])
    with pytest.raises(apply.ApplyError, match=r"quarantine\[0\]\.mac: is the paired brain's own host"):
        apply.apply(with_quarantine(base, LINK_MAC), paths, run=lambda argv: subprocess.CompletedProcess(argv, 0, "", ""))


def test_a_heartbeat_on_a_direct_link_learns_the_mac_once(conn, monkeypatch):
    cfg = direct_cfg()
    pair_row(conn, mac=None)
    rows = [{"address": "198.18.0.2", "dev": "usb0", "mac": LINK_MAC, "state": "REACHABLE"}]
    asked = []

    def priv(verb, *a, input=None):
        asked.append(verb)
        return 0, {"error": None, "neighbours": rows}
    monkeypatch.setattr(brain_host, "LEARN_SEEN", 2)
    monkeypatch.setattr(brain_host, "LEARN_SPAN_S", 0)
    ctx = make_ctx(conn, cfg, brain_client(cfg, "management"), priv)
    run_tool("heartbeat", ctx)
    assert brain_host.paired_mac(conn) is None          # not at the first heartbeat
    run_tool("heartbeat", ctx)
    assert brain_host.paired_mac(conn) == LINK_MAC
    run_tool("heartbeat", ctx)
    assert asked == ["neighbours"] * 4                  # before and after each heartbeat; known now: not asked again


def test_sightings_far_apart_do_not_add_up(conn):
    """Four sightings spread over the hour are no four consecutive heartbeats."""
    pair_row(conn, mac=None)
    assert _beats(conn, direct_cfg(), _table(("198.18.0.2", IMPOSTOR)), 4, step=600) is None
