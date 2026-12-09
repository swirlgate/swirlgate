"""DNS page, local records. Routes:
  POST /dns/records/add       name (lower-cased, trailing dot dropped), ip, subdomains ("on")
  POST /dns/records/delete    name
"""
from swirlgate.config import DnsRecord
from tests.web_util import env, viewer  # noqa: F401


def test_add_list_delete(env):
    client, csrf, stage, *_ = env
    r = client.post("/dns/records/add", data={"csrf": csrf, "name": "PRINTER.lan.", "ip": "192.168.30.3"},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/dns"
    client.post("/dns/records/add", data={"csrf": csrf, "name": "example.org", "ip": "192.168.30.6",
                                           "subdomains": "on"})
    assert stage.load()[0].dns_records == [DnsRecord("printer.lan", "192.168.30.3"),
                                           DnsRecord("example.org", "192.168.30.6", True)]
    page = client.get("/dns").text
    assert "printer.lan" in page and "every name below it" in page
    assert client.post("/dns/records/delete", data={"csrf": csrf, "name": "printer.lan"},
                       follow_redirects=False).status_code == 303
    assert [r.name for r in stage.load()[0].dns_records] == ["example.org"]
    assert client.post("/dns/records/delete", data={"csrf": csrf, "name": "printer.lan"}).status_code == 400


def test_refused(env):
    client, csrf, stage, *_ = env
    for data in ({"name": "bad name", "ip": "192.168.30.3"}, {"name": "printer.lan", "ip": "300.1.1.1"}):
        assert client.post("/dns/records/add", data={"csrf": csrf} | data).status_code == 400
    client.post("/dns/records/add", data={"csrf": csrf, "name": "printer.lan", "ip": "192.168.30.3"})
    r = client.post("/dns/records/add", data={"csrf": csrf, "name": "printer.lan", "ip": "192.168.30.4"})
    assert r.status_code == 400 and "already has a record" in r.text


def test_viewer(viewer):
    client, csrf, stage = viewer
    assert 'action="/dns/records/add"' not in client.get("/dns").text
    assert client.post("/dns/records/add", data={"csrf": csrf, "name": "x.lan", "ip": "192.168.30.3"}).status_code == 403
