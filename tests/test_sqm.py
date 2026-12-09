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
