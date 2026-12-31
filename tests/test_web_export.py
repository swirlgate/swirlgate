"""The Export page: two forms, two status reads, and the rules about who may change what.

The status fixtures are what `swirlgate-priv netflow-status` answers for pmacctd (swirlgate/netflow_status.py):
packets received and dropped per instance, and no count of exported flows because pmacctd does not
keep one.
"""
import pytest

from swirlgate.config import Config, Netflow
from tests.web_util import env, viewer  # noqa: F401

NETFLOW = {"csrf": None, "managed": "on", "collector": "192.0.2.10:2055", "networks": ["home", "srv"]}
JOURNAL = {"csrf": None, "managed": "on", "url": "http://192.0.2.10:19532"}

FLOWS_ON = {"configured": True, "active": True, "collector": "192.0.2.10:2055",
            "instances": [{"network": "home", "interface": "br-home", "error": None,
                           "stats": {"received_by_interface": 18966, "dropped_by_interface": 0,
                                     "flows_exported": None, "records": None, "packets": None,
                                     "export_failures": None}},
                          {"network": "srv", "interface": "br-srv", "error": None,
                           "stats": {"received_by_interface": 431, "dropped_by_interface": 7,
                                     "flows_exported": None, "records": None, "packets": None,
                                     "export_failures": None}}]}


def post(client, csrf, path, **over):
    src = NETFLOW if path.endswith("netflow") else JOURNAL
    data = {**src, "csrf": csrf} | over
    return client.post(path, data=data, follow_redirects=False)


def test_both_feeds_start_off(env):
    client, csrf, stage, *_ = env
    page = client.get("/export").text
    assert "no [netflow] section" in page and "no [journal_export] section" in page
    assert 'href="/export"' in page                       # a tab of System → Maintenance


def test_the_netflow_form_stages_a_section(env):
    client, csrf, stage, *_ = env
    r = post(client, csrf, "/export/netflow")
    assert r.status_code == 303 and r.headers["location"] == "/export"
    nf = stage.load()[0].netflow
    assert (nf.collector, nf.networks) == ("192.0.2.10:2055", ["home", "srv"])   # config order
    assert "[netflow]" in client.get("/changes").text


def test_a_collector_without_a_port_is_refused_on_the_form(env):
    client, csrf, stage, *_ = env
    r = post(client, csrf, "/export/netflow", collector="192.0.2.10")
    assert r.status_code == 400 and "netflow.collector" in r.text
    assert stage.load()[0].netflow is None


def test_an_uplink_is_refused_and_the_reason_reaches_the_form(env):
    client, csrf, stage, *_ = env
    cfg = stage.load()[0]
    cfg.routes = []                                       # a pppoe wan has no 100.64.0.1 neighbour
    cfg.network("wan").address = cfg.network("wan").gateway = None
    cfg.network("wan").proto = "dhcp"
    stage.save(cfg)
    r = post(client, csrf, "/export/netflow", networks=["home", "wan"])
    assert r.status_code == 400 and "netflow.networks" in r.text and "is an uplink" in r.text
    assert stage.load()[0].netflow is None


def test_the_netflow_form_switches_the_section_back_off(env):
    client, csrf, stage, *_ = env
    post(client, csrf, "/export/netflow")
    r = client.post("/export/netflow", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and stage.load()[0].netflow is None


def test_the_journal_form_stages_and_switches_it_back_off(env):
    client, csrf, stage, *_ = env
    assert post(client, csrf, "/export/journal").status_code == 303
    assert stage.load()[0].journal_export.url == "http://192.0.2.10:19532"
    r = client.post("/export/journal", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and stage.load()[0].journal_export is None


def test_a_journal_url_with_a_name_is_accepted_and_localhost_is_not(env):
    client, csrf, stage, *_ = env
    r = post(client, csrf, "/export/journal", url="https://logs.example:19532")
    assert r.status_code == 303 and stage.load()[0].journal_export.url == "https://logs.example:19532"
    r = post(client, csrf, "/export/journal", url="http://localhost:19532")
    assert r.status_code == 400 and "another machine" in r.text


def test_the_netflow_form_takes_ipfix_and_the_two_sizes(env):
    client, csrf, stage, *_ = env
    r = post(client, csrf, "/export/netflow", collector="flows.example:4739", version="10",
             max_flows="65536", maxlife="600")
    assert r.status_code == 303
    nf = stage.load()[0].netflow
    assert (nf.collector, nf.version, nf.max_flows, nf.maxlife) == ("flows.example:4739", 10, 65536, 600)
    page = client.get("/export").text
    assert '<option value="10" selected>IPFIX' in page and 'value="65536"' in page


def test_the_netflow_form_defaults_are_todays_settings(env):
    client, csrf, stage, *_ = env
    page = client.get("/export").text
    assert '<option value="9" selected>NetFlow v9' in page and 'value="16384"' in page and 'value="300"' in page
    post(client, csrf, "/export/netflow")
    nf = stage.load()[0].netflow
    assert (nf.version, nf.max_flows, nf.maxlife) == (9, 16384, 300)


@pytest.mark.parametrize("field, value, says", [
    ("version", "5", "netflow.version"), ("max_flows", "100", "netflow.max_flows"),
    ("maxlife", "1", "netflow.maxlife"), ("maxlife", "soon", "a whole number"),
])
def test_out_of_bounds_settings_are_shown_on_the_form(env, field, value, says):
    client, csrf, stage, *_ = env
    r = post(client, csrf, "/export/netflow", **{field: value})
    assert r.status_code == 400 and says in r.text and stage.load()[0].netflow is None


def test_the_status_of_both_feeds_is_shown(env):
    client, csrf, stage, priv, *_ = env
    post(client, csrf, "/export/netflow")
    post(client, csrf, "/export/journal")
    priv.flows, priv.upload = FLOWS_ON, {
        "configured": True, "active": True, "state": "active", "substate": "running",
        "restarts": 2, "lines": ["Resumed from saved cursor."], "error": None}
    page = client.get("/export").text
    assert "Running" in page and "192.0.2.10:2055" in page
    assert "18966" in page and "431" in page              # what each interface handed pmacctd
    assert "not reported" in page                         # and what pmacctd does not count
    assert "Uploading" in page and "2 restarts" in page and "Resumed from saved cursor." in page


def test_dropped_packets_are_the_number_an_operator_looks_for(env):
    client, csrf, stage, priv, *_ = env
    post(client, csrf, "/export/netflow")
    priv.flows = FLOWS_ON
    page = client.get("/export").text
    assert '<span class="error">7</span>' in page         # the srv link is dropping
    assert page.count('<span class="error">7</span>') == 1


def test_one_instance_down_shows_its_own_words(env):
    client, csrf, stage, priv, *_ = env
    post(client, csrf, "/export/netflow")
    priv.flows = {"configured": True, "active": True, "collector": "192.0.2.10:2055",
                  "instances": [
                      {"network": "home", "interface": "br-home", "error": None,
                       "stats": FLOWS_ON["instances"][0]["stats"]},
                      {"network": "srv", "interface": "br-srv", "stats": None,
                       "error": "pmacctd wrote no pidfile for this network"}],
                  "lines": ["ERROR ( default/core ): [br-srv] pm_pcap_open(): No such device exists."]}
    page = client.get("/export").text
    assert "wrote no pidfile" in page and "No such device exists" in page
    assert "Traceback" not in page


def test_the_uploader_says_what_it_is_doing(env):
    client, csrf, stage, priv, *_ = env
    post(client, csrf, "/export/journal")
    priv.upload = {"configured": True, "active": True, "state": "active", "substate": "running",
                   "restarts": 2, "lines": ["Resumed from saved cursor."], "error": None}
    page = client.get("/export").text
    assert "Uploading" in page and "192.0.2.10:19532" in page
    assert "2 restarts" in page and "Resumed from saved cursor." in page


def test_a_down_unit_shows_its_own_words_not_a_stack_trace(env):
    client, csrf, stage, priv, *_ = env
    post(client, csrf, "/export/journal")
    priv.upload = {"configured": True, "active": False, "state": "failed", "substate": "failed",
                   "restarts": 5, "lines": ["Required --url=/-u option missing."], "error": None}
    page = client.get("/export").text
    assert "uploader is failed" in page and "Required --url=/-u option missing." in page
    assert "Traceback" not in page


def test_a_configured_netflow_whose_unit_is_not_running_says_so(env):
    client, csrf, stage, priv, *_ = env
    post(client, csrf, "/export/netflow")
    priv.flows = {"configured": True, "active": False, "collector": "192.0.2.10:2055",
                  "instances": [{"network": "home", "interface": "br-home", "stats": None,
                                 "error": "swirlgate-netflow is not running"}],
                  "lines": ["INFO ( default/core ): OK, Exiting ..."]}
    page = client.get("/export").text
    assert "swirlgate-netflow is not running" in page and "OK, Exiting" in page


def test_a_helper_that_does_not_answer_leaves_the_page_working(env):
    client, csrf, stage, priv, *_ = env
    post(client, csrf, "/export/netflow")
    post(client, csrf, "/export/journal")
    priv.flows_fail = priv.upload_fail = True
    r = client.get("/export")
    assert r.status_code == 200 and r.text.count("the root helper did not answer") == 2
    # with both sections off there is nothing to ask the helper about: the page says so plainly
    stage.save(Config())
    page = client.get("/export").text
    assert "no [netflow] section" in page and "no [journal_export] section" in page


def test_a_staged_section_that_was_never_applied_says_so(env):
    client, csrf, stage, priv, *_ = env
    post(client, csrf, "/export/journal")
    priv.upload = {"configured": False, "active": False, "state": None, "substate": None,
                   "restarts": None, "lines": [], "error": None}
    page = client.get("/export").text
    assert "Staged, but not applied yet" in page and "not running" not in page


def test_a_netflow_section_written_by_hand_survives_a_journal_save(env):
    client, csrf, stage, *_ = env
    cfg = stage.load()[0]
    cfg.netflow = Netflow(collector="192.0.2.10:2055", networks=["home"])
    stage.save(cfg)
    assert post(client, csrf, "/export/journal").status_code == 303
    kept = stage.load()[0]
    assert (kept.netflow.collector, kept.netflow.networks) == ("192.0.2.10:2055", ["home"])
    assert kept.journal_export.url == "http://192.0.2.10:19532"


def test_a_viewer_reads_it_without_forms(viewer):
    client, csrf, stage = viewer
    page = client.get("/export").text
    assert 'action="/export/journal"' not in page and 'action="/export/netflow"' not in page
    assert "Journal" in page and "Off:" in page and "NetFlow" in page


def test_a_viewer_cannot_change_it(viewer):
    client, csrf, stage = viewer
    for path in ("/export/netflow", "/export/journal"):
        r = post(client, csrf, path)
        assert r.status_code == 403
    assert stage.load()[0].journal_export is None and stage.load()[0].netflow is None


def test_the_forms_need_the_csrf_token(env):
    client, csrf, stage, *_ = env
    for path, data in (("/export/netflow", {"managed": "on", "collector": "192.0.2.10:2055",
                                            "networks": ["home"]}),
                       ("/export/journal", {"managed": "on", "url": "http://192.0.2.10:19532"})):
        r = client.post(path, data=data, follow_redirects=False)
        assert r.status_code == 403
    assert stage.load()[0].netflow is None and stage.load()[0].journal_export is None


def test_an_export_that_is_off_shows_none_of_the_uploader_s_lines(env):
    """With no [journal_export] the unit's journal only says its start was skipped: that is not news about an export."""
    client, csrf, stage, priv, *_ = env
    priv.upload = {"configured": False, "active": False, "state": "inactive", "substate": "dead", "restarts": None,
                   "lines": ["Journal Remote Upload Service skipped, unmet condition check"], "error": None}
    page = client.get("/export").text
    assert "no log lines leave the box" in page and "unmet condition" not in page
