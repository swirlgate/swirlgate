"""[dns] log_queries → dnsmasq log-queries; swirlgate-priv dns-queries; the MCP dns_queries tool."""
import subprocess

from swirlgate import config, dns_queries
from swirlgate.modules import dhcp
from tests.conftest import EXAMPLE

LINES = """1 192.168.10.5/53001 query[A] example.com from 192.168.10.5
1 192.168.10.5/53001 forwarded example.com to 192.0.2.53
2 192.168.10.5/53002 query[AAAA] Example.com from 192.168.10.5
3 192.168.20.7/1 query[A] printer.lan from 192.168.20.7
4 [fd00::5]/1 query[A] v6.example from fd00::5
DHCPACK(lan2) 192.168.10.5 02:00:00:00:00:99 phone
""".splitlines()


def test_parse_counts_per_client():
    out = dns_queries.parse(LINES)
    assert out["queries"] == 4
    first = out["clients"][0]
    assert first == {"client": "192.168.10.5", "queries": 2,
                     "top": [{"name": "example.com", "type": "A", "count": 1},
                             {"name": "example.com", "type": "AAAA", "count": 1}]}
    assert {c["client"] for c in out["clients"]} == {"192.168.10.5", "192.168.20.7", "fd00::5"}
    assert dns_queries.parse(LINES, client="192.168.20.7")["queries"] == 1
    assert out["untrusted"] == ["clients[].top[].name"]


def test_status_runs_journalctl_for_the_unit():
    seen = []

    def run(cmd):
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "\n".join(LINES), "")
    out = dns_queries.status(run, 30)
    assert "_SYSTEMD_UNIT=swirlgate-dnsmasq.service" in seen[0] and "-30min" in seen[0]
    assert out["minutes"] == 30 and out["queries"] == 4
    assert dns_queries.status(lambda c: subprocess.CompletedProcess(c, 1, "", ""))["error"]


def test_args():
    assert dns_queries.main_args([]) == (60, None)
    assert dns_queries.main_args(["5"]) == (5, None)
    for bad in (["0"], ["1441"], ["x"], ["5", "a b"], ["5", "1.2.3.4", "x"]):
        assert dns_queries.main_args(bad) is None


def test_render_and_default():
    cfg, _ = config.loads(EXAMPLE.read_text())
    conf = next(iter(dhcp.MODULE.render(cfg).values()))
    assert "log-queries" not in conf and "log_queries" not in config.dumps(cfg)
    cfg.dns.log_queries = True
    conf = next(iter(dhcp.MODULE.render(cfg).values()))
    assert "log-queries=extra\nlog-async=50" in conf
    again, errors = config.loads(config.dumps(cfg))
    assert errors == [] and again.dns.log_queries is True
    assert any("dns.log_queries" in str(e) for e in config.loads('[dns]\nlog_queries = "yes"\n')[1])


def test_a_name_with_a_space_or_a_from_in_it_is_counted_for_the_client_that_asked():
    lines = ["1 192.168.10.5/1 query[A] a b.example from 192.168.10.5",
             "2 192.168.10.5/1 query[A] x from 192.0.2.99 from 192.168.10.5",
             f"3 192.168.10.5/1 query[TXT] {'a^I' * 100}.example from 192.168.10.5",
             "4 192.168.10.9/1 query[A] plain.example from 192.168.10.9"]
    out = dns_queries.parse(lines)
    assert out["queries"] == 4 and out["unread"] == 0
    assert {c["client"]: c["queries"] for c in out["clients"]} == {"192.168.10.5": 3, "192.168.10.9": 1}
    names = {t["name"] for t in out["clients"][0]["top"]}
    assert "a b.example" in names and "x from 192.0.2.99" in names
    assert max(len(n) for n in names) == dns_queries.NAME_MAX


def test_a_query_line_of_an_unknown_shape_is_counted_as_unread_not_dropped_silently():
    out = dns_queries.parse(["1 192.168.10.5/1 query[A] example.com from somewhere-else",
                             "1 192.168.10.5/1 forwarded example.com to 192.0.2.53"])
    assert out["queries"] == 0 and out["unread"] == 1
