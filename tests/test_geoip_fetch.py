"""Fetch the DB-IP Lite country file, filter to the configured countries, turn the ranges
into CIDRs, and keep last-good caches."""
import gzip

from swirlgate import config, geoip
from tests.conftest import EXAMPLE

CSV = """start_ip,end_ip,country
198.51.100.0,198.51.100.255,DE
198.51.101.5,198.51.101.10,DE
2001:db8:100::,2001:db8:100:ffff:ffff:ffff:ffff:ffff,DE
192.0.2.0,192.0.2.255,RU
192.168.40.0,192.168.40.255,RU
127.0.0.1,127.255.255.255,RU
169.254.5.0,169.254.5.255,RU
0.0.0.0,255.255.255.255,RU
203.0.113.0,203.0.113.255,TR
bad,row,here
198.51.102.9,198.51.102.9,ZZ
"""


def cfg_with(countries=("DE", "RU"), direction="in", every="7d"):
    text = (EXAMPLE.read_text() + "\n[geoip]\n"
            + f'countries = {list(countries)!r}\ndirection = "{direction}"\nevery = "{every}"\n')
    cfg, errors = config.loads(text)
    assert errors == [], errors
    return cfg


def gz_of(text: str) -> bytes:
    return gzip.compress(text.encode(), mtime=0)          # no clock in the header: two calls give the same bytes


def test_ranges_become_cidrs_and_only_the_chosen_countries():
    own = [ipaddress_net("192.168.40.0/24")]
    v4, v6 = geoip.wanted(CSV, {"DE"}, own)
    assert "198.51.100.0/24" in v4
    # 198.51.101.5-10 is no prefix of its own: summarize_address_range splits it
    assert {"198.51.101.5/32", "198.51.101.6/31", "198.51.101.8/31", "198.51.101.10/32"} <= v4
    assert v6 == {"2001:db8:100::/48"}
    assert not any(x.startswith("192.0.2") for x in v4)          # RU not asked for
    assert not any(x.startswith("203.0.113") for x in v4)        # TR not asked for


def test_own_networks_and_special_ranges_are_never_wanted():
    own = [ipaddress_net("192.168.40.0/24")]
    v4, v6 = geoip.wanted(CSV, {"RU"}, own)
    assert v4 == {"192.0.2.0/24"}                               # own, loopback, link-local, /0 gone
    assert v6 == set()


def ipaddress_net(text):
    import ipaddress
    return ipaddress.ip_network(text)


def test_urls_cover_this_month_and_the_two_before():
    import time
    t = time.strptime("2026-11-23", "%Y-%m-%d")
    assert geoip.urls(time.mktime(t)) == [
        geoip.BASE + "-2026-11.csv.gz", geoip.BASE + "-2026-10.csv.gz", geoip.BASE + "-2026-09.csv.gz"]
    t = time.strptime("2026-01-02", "%Y-%m-%d")                 # crossing into January
    assert geoip.urls(time.mktime(t))[1:] == [geoip.BASE + "-2025-12.csv.gz", geoip.BASE + "-2025-11.csv.gz"]


def test_update_caches_the_gz_and_only_the_chosen_countries(tmp_path):
    cfg = cfg_with(("DE", "RU"))
    cache, state = tmp_path / "c", tmp_path / "s.json"
    calls = []

    def get(url):
        calls.append(url)
        return gz_of(CSV)
    NOW = 1_764_000_000.0
    st = geoip.update(cfg, get, now=NOW, cache=cache, state=state)
    assert st["geoip"]["entries"] == 7                       # DE 5 v4 + 1 v6, RU 1 (own/lo/LL//0 gone)
    assert (cache / "dbip-country-lite.csv.gz").read_bytes() == gz_of(CSV)
    lines = (cache / "countries.list").read_text().split()
    assert "192.0.2.0/24" in lines and "2001:db8:100::/48" in lines
    assert not any(l.startswith(("192.168.40", "127.", "169.254", "0.0.0.0")) for l in lines)
    assert st["geoip"]["ok"] == int(NOW) and st["geoip"]["error"] is None
    geoip.update(cfg, get, now=NOW + 3600, cache=cache, state=state)
    assert len(calls) == 1                                      # not due yet
    geoip.update(cfg, get, now=NOW + 8 * 86400, cache=cache, state=state)
    assert len(calls) == 2                                      # `every` passed


def test_changed_countries_refilter_the_cached_gz_without_a_download(tmp_path):
    cfg = cfg_with(("DE",))
    cache, state = tmp_path / "c", tmp_path / "s.json"
    NOW = 1_764_000_000.0
    geoip.update(cfg, lambda u: gz_of(CSV), now=NOW, cache=cache, state=state)
    cfg2 = cfg_with(("DE", "RU"))
    calls = []

    def get(url):
        calls.append(url)
        raise OSError("download.db-ip.com is down")
    st = geoip.update(cfg2, get, now=NOW + 3600, cache=cache, state=state)
    assert not calls                                            # the cached file was enough
    assert st["geoip"]["entries"] == 7
    assert "192.0.2.0/24" in (cache / "countries.list").read_text()


def test_failed_fetch_keeps_the_last_good_list(tmp_path):
    cfg = cfg_with(("DE",))
    cache, state = tmp_path / "c", tmp_path / "s.json"
    NOW = 1_764_000_000.0
    geoip.update(cfg, lambda u: gz_of(CSV), now=NOW, cache=cache, state=state)

    def boom(url):
        raise OSError("404")
    st = geoip.update(cfg, boom, now=NOW + 8 * 86400, cache=cache, state=state)
    assert "404" in st["geoip"]["error"]
    assert "198.51.100.0/24" in (cache / "countries.list").read_text()
    assert (cache / "dbip-country-lite.csv.gz").exists()


def test_month_fallback(tmp_path):
    """November's file is not up yet: the opener only answers October's URL."""
    cfg = cfg_with(("DE",))
    cache, state = tmp_path / "c", tmp_path / "s.json"
    NOW = 1_764_400_000.0                                       # a date in November

    def get(url):
        if url.endswith("-11.csv.gz"):
            raise OSError("HTTP Error 404")
        assert url.endswith("-10.csv.gz")
        return gz_of(CSV)
    st = geoip.update(cfg, get, now=NOW, cache=cache, state=state)
    assert st["geoip"]["error"] is None
    assert st["geoip"]["source"].endswith("-10.csv.gz")


def test_size_cap_on_the_way_in(tmp_path):
    cfg = cfg_with(("DE",))
    cache, state = tmp_path / "c", tmp_path / "s.json"

    def too_big(url):
        return b"x" * (geoip.MAX_BYTES + 1)
    st = geoip.update(cfg, too_big, now=1_764_000_000.0, cache=cache, state=state)
    assert "larger than" in st["geoip"]["error"]
    assert not (cache / "dbip-country-lite.csv.gz").exists()
    assert not (cache / "countries.list").exists()


def test_fetch_refuses_an_oversized_body():
    class Resp:
        def read(self, cap):
            return b"y" * (geoip.MAX_BYTES + 1)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def open(req, timeout=None):
        return Resp()
    try:
        geoip.fetch(geoip.BASE + "-2026-11.csv.gz", open=open)
        raise AssertionError("the cap did not bite")
    except ValueError as e:
        assert "larger than" in str(e)


def test_fetch_reads_a_normal_body():
    class Resp:
        def read(self, cap):
            return gz_of(CSV)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    assert geoip.fetch(geoip.BASE + "-2026-11.csv.gz",
                       open=lambda req, timeout=None: Resp()) == gz_of(CSV)


def test_rows_streams_lines_and_wanted_takes_them():
    lines = geoip.rows(gz_of(CSV))
    assert not isinstance(lines, str)                            # an iterator: never the whole file at once
    assert geoip.wanted(lines, {"DE"}, []) == geoip.wanted(CSV, {"DE"}, [])


def test_wanted_stops_at_what_the_load_path_reads(monkeypatch):
    from swirlgate import blockfeed
    monkeypatch.setattr(blockfeed, "MAX_ENTRIES", 3)
    v4, v6 = geoip.wanted(CSV, {"DE"}, [])
    assert len(v4) + len(v6) == 3              # DE alone is 6 prefixes; the count is what gets loaded
