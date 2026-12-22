"""[sqm]: cake on the uplink's port, ingress through ifb-<network>.

overhead is optional: with a number the shaper gets `overhead N`; without one the /run file carries an
empty OVERHEAD= and packaging/lib/sqm passes cake's own `conservative` instead.
"""
import subprocess
from pathlib import Path

from swirlgate import config
from swirlgate.modules import sqm
from tests.test_pppoe import BASE, WAN

SCRIPT = Path(__file__).resolve().parents[1] / "packaging" / "lib" / "sqm"


def _cfg(text):
    cfg, errors = config.loads(text)
    assert errors == [], errors
    return cfg


def test_env_on_the_port_also_under_pppoe():
    env = sqm.MODULE.render(_cfg(BASE + WAN + '[sqm]\nnetwork = "wan"\ndownload = 940\nupload = 74\noverhead = 44\n'))
    assert env[sqm.PATH] == "DEV=lan1\nIFB=ifb-wan\nDOWN=940\nUP=74\nOVERHEAD=44\n"


def test_env_without_overhead_leaves_it_empty():
    env = sqm.MODULE.render(_cfg(BASE + WAN + '[sqm]\nnetwork = "wan"\ndownload = 940\nupload = 74\n'))
    assert env[sqm.PATH] == "DEV=lan1\nIFB=ifb-wan\nDOWN=940\nUP=74\nOVERHEAD=\n"


def test_absent_and_reload():
    assert sqm.MODULE.render(_cfg(BASE)) == {}
    assert sqm.MODULE.reload({sqm.PATH}) == [["systemctl", "restart", "swirlgate-sqm.service"]]


def test_round_trip():
    cfg = _cfg(BASE + '[sqm]\nnetwork = "lan"\ndownload = 100\nupload = 20\noverhead = 18\n')
    assert _cfg(config.dumps(cfg)).sqm == cfg.sqm


def test_dumps_leaves_out_an_absent_overhead():
    cfg = _cfg(BASE + '[sqm]\nnetwork = "lan"\ndownload = 100\nupload = 20\n')
    text = config.dumps(cfg)
    assert "overhead" not in text
    assert _cfg(text).sqm.overhead is None


def test_validation():
    def errs(body):
        return {e.path for e in config.loads(BASE + "[sqm]\n" + body)[1]}
    assert "sqm.network" in errs('network = "mars"\ndownload = 1\nupload = 1\n')
    assert "sqm.download" in errs('network = "lan"\ndownload = 0\nupload = 1\n')
    assert "sqm.upload" in errs('network = "lan"\ndownload = 1\nupload = 99999\n')
    assert "sqm.overhead" in errs('network = "lan"\ndownload = 1\nupload = 1\noverhead = -1\n')
    assert "sqm.overhead" in errs('network = "lan"\ndownload = 1\nupload = 1\noverhead = 257\n')
    assert "sqm.overhead" in errs('network = "lan"\ndownload = 1\nupload = 1\noverhead = true\n')
    assert errs('network = "lan"\ndownload = 1\nupload = 1\n') == set()      # the key is optional now
    assert errs('network = "lan"\ndownload = 1\nupload = 1\noverhead = 0\n') == set()


def _run_sqm(tmp_path, overhead):
    """Run packaging/lib/sqm start with fake tc/ip that write their argv to a log."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "argv.log"
    for name in ("tc", "ip"):
        fake = bindir / name
        fake.write_text('#!/bin/sh\nprintf "%s %s\\n" "${0##*/}" "$*" >> "$SWIRLGATE_SQM_LOG"\n')
        fake.chmod(0o755)
    envfile = tmp_path / "sqm.env"
    envfile.write_text(f"DEV=lan1\nIFB=ifb-wan\nDOWN=940\nUP=74\nOVERHEAD={overhead}\n")
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "SWIRLGATE_SQM_LOG": str(log),
           "SWIRLGATE_SQM_ENV": str(envfile), "SWIRLGATE_SQM_ACTIVE": str(tmp_path / "active")}
    r = subprocess.run(["sh", str(SCRIPT), "start"], env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return r.stdout, [l for l in log.read_text().splitlines() if "cake" in l]


def test_the_script_passes_overhead_when_the_env_has_a_number(tmp_path):
    _, cakes = _run_sqm(tmp_path, "44")
    assert len(cakes) == 2                                   # egress on the port, ingress on the ifb
    for line in cakes:
        assert " overhead 44" in line
        assert "conservative" not in line


def test_the_script_passes_conservative_when_the_env_is_empty(tmp_path):
    _, cakes = _run_sqm(tmp_path, "")
    assert len(cakes) == 2
    for line in cakes:
        assert " conservative" in line
        assert "overhead" not in line


# ---- several uplinks -------------------------------------------------------------------------------------------------

def test_each_further_uplink_gets_its_own_env_file():
    from tests.test_multiwan_config import DHCP, PPPOE, TWO, load
    text = TWO.replace("[multiwan]", '[sqm]\nnetwork = "wan1"\ndownload = 900\nupload = 100\n'
                                      '[[sqm.also]]\nnetwork = "wan2"\ndownload = 800\nupload = 50\noverhead = 22\n[multiwan]')
    cfg, errs = load(text)
    assert errs == []
    out = sqm.MODULE.render(cfg)
    assert out[sqm.PATH] == "DEV=up1\nIFB=ifb-wan1\nDOWN=900\nUP=100\nOVERHEAD=\n"
    assert out[Path("/run/swirlgate/sqm-wan2.env")] == "DEV=up2\nIFB=ifb-wan2\nDOWN=800\nUP=50\nOVERHEAD=22\n"
    assert sqm.MODULE.reload({Path("/run/swirlgate/sqm-wan2.env")}) == [["systemctl", "restart", "swirlgate-sqm.service"]]
    assert sqm.MODULE.reload({Path("/run/swirlgate/other.env")}) == []
    again, errs2 = load(config.dumps(cfg))
    assert errs2 == [] and again == cfg and "[[sqm.also]]" in config.dumps(cfg)


def test_the_further_uplinks_have_their_own_refusals():
    from tests.test_multiwan_config import BASE, DHCP, PPPOE, TWO, load
    def errs(also, base=TWO):
        t = base.replace("[multiwan]", '[sqm]\nnetwork = "wan1"\ndownload = 900\nupload = 100\n[[sqm.also]]\n' + also + "[multiwan]")
        return [str(e) for e in load(t)[1]]
    assert errs('network = "wan2"\ndownload = 800\nupload = 50\n') == []
    assert any("shaped twice" in e for e in errs('network = "wan1"\ndownload = 800\nupload = 50\n'))
    assert any("not an uplink" in e for e in errs('network = "lan"\ndownload = 800\nupload = 50\n'))
    assert any("no network named" in e for e in errs('network = "mars"\ndownload = 800\nupload = 50\n'))
    assert any("sqm.also[0].download" in e for e in errs('network = "wan2"\ndownload = 0\nupload = 50\n'))
    alone = BASE + PPPOE + '[sqm]\nnetwork = "wan1"\ndownload = 9\nupload = 9\n[[sqm.also]]\nnetwork = "lan"\ndownload = 8\nupload = 8\n'
    assert any("only with a [multiwan] section" in str(e) for e in load(alone)[1])


def test_the_script_shapes_every_env_file_and_stops_every_one(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "argv.log"
    for name in ("tc", "ip"):
        fake = bindir / name
        fake.write_text('#!/bin/sh\nprintf "%s %s\\n" "${0##*/}" "$*" >> "$SWIRLGATE_SQM_LOG"\n')
        fake.chmod(0o755)
    (tmp_path / "sqm.env").write_text("DEV=up1\nIFB=ifb-wan1\nDOWN=900\nUP=100\nOVERHEAD=\n")
    (tmp_path / "sqm-wan2.env").write_text("DEV=up2\nIFB=ifb-wan2\nDOWN=800\nUP=50\nOVERHEAD=22\n")
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "SWIRLGATE_SQM_LOG": str(log), "SWIRLGATE_SQM_ENV": str(tmp_path / "sqm.env"),
           "SWIRLGATE_SQM_ACTIVE": str(tmp_path / "swirlgate-sqm.active")}
    assert subprocess.run(["sh", str(SCRIPT), "start"], env=env, capture_output=True, text=True).returncode == 0
    cake = [line for line in log.read_text().splitlines() if "cake" in line]
    assert len(cake) == 4 and "dev up1 root cake bandwidth 100mbit" in cake[0] and "dev up2 root cake bandwidth 50mbit" in cake[2]
    assert "overhead 22" in cake[2] and "conservative" in cake[0]
    assert (tmp_path / "swirlgate-sqm.active").exists() and (tmp_path / "swirlgate-sqm-wan2.active").exists()
    log.write_text("")
    assert subprocess.run(["sh", str(SCRIPT), "stop"], env=env, capture_output=True, text=True).returncode == 0
    text = log.read_text()
    assert "qdisc del dev up1 root" in text and "qdisc del dev up2 root" in text and "link del ifb-wan2" in text
    assert not list(tmp_path.glob("*.active"))


def test_one_uplink_runs_exactly_the_commands_it_always_ran(tmp_path):
    """The script grew a loop for further uplinks; with one env file the sequence of tc and ip calls is the old one,
    and the remembered state is the same file, so a stop (also one from an older run) undoes it."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "argv.log"
    for name in ("tc", "ip"):
        fake = bindir / name
        fake.write_text('#!/bin/sh\nprintf "%s %s\\n" "${0##*/}" "$*" >> "$SWIRLGATE_SQM_LOG"\n')
        fake.chmod(0o755)
    (tmp_path / "sqm.env").write_text("DEV=lan1\nIFB=ifb-wan\nDOWN=940\nUP=74\nOVERHEAD=44\n")
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "SWIRLGATE_SQM_LOG": str(log), "SWIRLGATE_SQM_ENV": str(tmp_path / "sqm.env"),
           "SWIRLGATE_SQM_ACTIVE": str(tmp_path / "swirlgate-sqm.active")}
    assert subprocess.run(["sh", str(SCRIPT), "start"], env=env, capture_output=True, text=True).returncode == 0
    assert log.read_text().splitlines() == [
        "ip link show ifb-wan", "ip link set ifb-wan up",
        "tc qdisc replace dev lan1 root cake bandwidth 74mbit besteffort triple-isolate nat nowash split-gso overhead 44",
        "tc qdisc add dev lan1 handle ffff: ingress",
        "tc filter add dev lan1 parent ffff: matchall action mirred egress redirect dev ifb-wan",
        "tc qdisc replace dev ifb-wan root cake bandwidth 940mbit besteffort triple-isolate nat wash ingress split-gso overhead 44"]
    assert (tmp_path / "swirlgate-sqm.active").read_text() == (tmp_path / "sqm.env").read_text()
    log.write_text("")
    assert subprocess.run(["sh", str(SCRIPT), "stop"], env=env, capture_output=True, text=True).returncode == 0
    assert log.read_text().splitlines() == ["tc qdisc del dev lan1 root", "tc qdisc del dev lan1 ingress", "ip link del ifb-wan"]
    assert not (tmp_path / "swirlgate-sqm.active").exists()
