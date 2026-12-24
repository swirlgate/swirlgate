import re
import subprocess
from pathlib import Path

from swirlgate import apply, config
from swirlgate.modules import suricata
from tests.conftest import EXAMPLE
from tests.golden_util import assert_same, golden

REPO = Path(__file__).resolve().parent.parent

ON = '\n[suricata]\nenabled = true\nnetworks = ["iot", "home", "srv"]\n'


def load(extra: str):
    cfg, errors = config.loads(EXAMPLE.read_text() + extra)
    return cfg, errors + suricata.MODULE.validate(cfg)


def test_golden():
    cfg, errors = load(ON)
    assert errors == []
    assert_same(suricata.MODULE.render(cfg), golden("suricata", "/"))


def home_net_of(include: str) -> str:
    return next(l.split(": ", 1)[1].strip('"') for l in include.splitlines() if l.strip().startswith("HOME_NET:"))


def vars_of(include: str) -> dict[str, dict[str, str]]:
    """The two-level `vars:` section of a rendered include (the only nested mapping of plain `key: "value"`
    lines in it, so no YAML parser is needed)."""
    out: dict[str, dict[str, str]] = {}
    lines = include.splitlines()
    for line in lines[lines.index("vars:") + 1:]:
        if not line.startswith("  "):
            break
        if not line.startswith("    "):
            group = out.setdefault(line.strip().rstrip(":"), {})
        else:
            key, value = line.strip().split(": ", 1)
            group[key] = value.strip('"')
    return out


def test_home_net_is_the_internal_networks_in_the_env_file_and_in_the_include():
    out = suricata.MODULE.render(load(ON)[0])
    assert "HOME_NET=[192.168.30.0/24,192.168.40.0/24,192.168.50.0/24]\n" in out[suricata.ENV]   # not the wan /30
    assert home_net_of(out[suricata.PATH]) == env_value(out[suricata.ENV], "HOME_NET")


def stock_vars() -> dict[str, dict[str, str]]:
    """The `vars:` block of Debian 13's packaged /etc/suricata/suricata.yaml (Suricata 7.0.10), as the same two-level
    mapping `vars_of` reads. Debian writes some port numbers as bare integers and some values in quotes; both are
    taken as the text of the value."""
    out: dict[str, dict[str, str]] = {}
    for line in (REPO / "tests/fixtures/debian13-suricata-vars.yaml").read_text().splitlines():
        if not line.strip() or line.strip().startswith("#") or line == "vars:":
            continue
        if not line.startswith("    "):
            group = out.setdefault(line.strip().rstrip(":"), {})
        else:
            key, value = line.strip().split(": ", 1)
            group[key] = str(value.strip('"'))
    return out


def test_the_include_carries_the_complete_variable_set():
    """An include replaces `vars:` whole, so every variable the rules name must be in it: the address groups
    and port groups of the stock configuration Debian ships, with the same names and values (HOME_NET is the
    box's inside networks instead)."""
    doc = {"vars": vars_of(suricata.MODULE.render(load(ON)[0])[suricata.PATH])}
    stock = stock_vars()
    assert list(doc["vars"]) == list(stock) == ["address-groups", "port-groups"]
    for group in stock:
        assert set(doc["vars"][group]) == set(stock[group])
        for name, value in stock[group].items():
            if name != "HOME_NET":
                assert str(doc["vars"][group][name]) == value, name


def test_every_variable_a_value_refers_to_is_defined():
    doc = vars_of(suricata.MODULE.render(load(ON)[0])[suricata.PATH])
    defined = set(doc["address-groups"]) | set(doc["port-groups"])
    for group in doc.values():
        for value in group.values():
            assert set(re.findall(r"\$([A-Z_]+)", value)) <= defined


def test_home_net_in_the_include_follows_the_inside_networks():
    one = suricata.MODULE.render(load('\n[suricata]\nenabled = true\nnetworks = ["iot"]\n')[0])
    assert home_net_of(one[suricata.PATH]) == "[192.168.30.0/24,192.168.40.0/24,192.168.50.0/24]"
    assert home_net_of(one[suricata.PATH]) == env_value(one[suricata.ENV], "HOME_NET")


def test_the_vars_block_takes_a_network_of_either_family_verbatim():
    """The config only has IPv4 inside networks today; the block does not depend on that."""
    block = suricata.vars_block(["192.0.2.0/24", "2001:db8:30::/64"])
    assert '    HOME_NET: "[192.0.2.0/24,2001:db8:30::/64]"' in block


def test_the_drop_in_for_the_released_unit_still_matches_the_unit():
    """The hand-made drop-in the guide gives (for a box on an older version) is the unit's ExecStart plus the
    three options, so it stays in step with the unit's own command line. It leaves out the command socket's
    path: the older unit runs as root and has no /run/suricata."""
    unit = next(l for l in (REPO / "packaging/systemd/swirlgate-suricata.service").read_text().splitlines()
                if l.startswith("ExecStart="))
    guide = (REPO / "docs/guides/suricata.md").read_text()
    drop_in = next(l for l in guide.splitlines() if l.startswith("ExecStart=/usr/bin/suricata"))
    socket = "--set unix-command.filename=/run/suricata/command.socket "
    assert socket in unit
    assert drop_in == unit.replace(socket, "").removesuffix("$EXCEPTIONS") + " ".join(
        f"--set {k}={v}" for k, v in suricata.EXCEPTIONS)


def test_bridge_is_captured_on_its_bridge_device():
    text = suricata.MODULE.render(load(ON)[0])[suricata.PATH]
    assert "  - interface: br-srv\n    cluster-id: 97\n" in text


def test_absent_or_disabled_renders_nothing():
    assert suricata.MODULE.render(load("")[0]) == {}
    assert suricata.MODULE.render(load('\n[suricata]\nenabled = false\nnetworks = ["iot"]\n')[0]) == {}


# --- what each mode renders, and the unit's $CAPTURE ------------------------------------------------

IPS = '\n[suricata]\nenabled = true\nnetworks = ["iot", "home"]\nmode = "ips"\n'


def test_ids_render_is_unchanged_and_carries_af_packet_and_capture(monkeypatch):
    """The ids render matches the golden tree byte for byte."""
    monkeypatch.setattr(suricata, "cpu_count", lambda: 4)
    out = suricata.MODULE.render(load(ON)[0])
    assert_same(out, golden("suricata", "/"))
    assert "af-packet:" in out[suricata.PATH] and "nfq:" not in out[suricata.PATH]
    assert out[suricata.ENV].endswith("CAPTURE=--af-packet\n")


def test_ips_renders_nfq_instead_of_af_packet(monkeypatch):
    monkeypatch.setattr(suricata, "cpu_count", lambda: 4)
    out = suricata.MODULE.render(load(IPS)[0])
    yaml = out[suricata.PATH]
    assert "af-packet:" not in yaml
    assert yaml.splitlines()[4:7] == ["nfq:", "  mode: accept", "  fail-open: yes"]
    # the rules and the eve-log are the same list ids mode writes: an --include replaces the key whole
    assert "  - /etc/swirlgate/suricata.local.rules" in yaml
    assert "types:" in yaml and "HOME_NET=[192.168.30.0/24" in out[suricata.ENV]


def test_a_mode_change_changes_both_files_so_the_unit_restarts(monkeypatch):
    monkeypatch.setattr(suricata, "cpu_count", lambda: 2)
    ids, ips = (suricata.MODULE.render(load(ON + "mode = \"%s\"\n" % m)[0]) for m in ("ids", "ips"))
    assert ids[suricata.PATH] != ips[suricata.PATH] and ids[suricata.ENV] != ips[suricata.ENV]
    assert suricata.MODULE.reload({suricata.ENV}) == [["systemctl", "restart", "swirlgate-suricata.service"]]


def test_queues_are_one_per_core_capped_at_four(monkeypatch):
    for cores, want in ((1, "-q 0"), (2, "-q 0 -q 1"), (8, "-q 0 -q 1 -q 2 -q 3")):
        monkeypatch.setattr(suricata, "cpu_count", lambda c=cores: c)
        assert suricata.MODULE.render(load(IPS)[0])[suricata.ENV].endswith(f"CAPTURE={want}\n")
        assert suricata.queue_count() == want.count("-q")


def test_the_unit_uses_the_env_file_split_on_spaces():
    """systemd splits an unquoted $VAR on spaces: `$CAPTURE` is the capture arguments, `${CAPTURE}`
    would be one argument holding a space, which suricata would refuse."""
    text = (REPO / "packaging" / "systemd" / "swirlgate-suricata.service").read_text()
    execstart = [l for l in text.splitlines() if l.startswith("ExecStart=")][0]
    assert execstart.endswith("$CAPTURE $EXCEPTIONS")
    assert "${CAPTURE}" not in execstart and "${EXCEPTIONS}" not in execstart
    assert "--af-packet" not in execstart                  # it comes from the env file
    assert "EnvironmentFile=/run/swirlgate/suricata.env" in text


# --- what a restart does to the flows that are open, in ips mode ----------------------------------

POLICY_SETS = ("stream.midstream-policy=pass-flow", "stream.memcap-policy=pass-flow",
               "stream.reassembly.memcap-policy=pass-flow")


def env_value(text: str, name: str) -> str | None:
    return next((l.split("=", 1)[1] for l in text.splitlines() if l.startswith(name + "=")), None)


def test_ips_sets_the_exception_policies_through_the_command_line(monkeypatch):
    """A flow whose start Suricata did not see is passed, not dropped; a full stream or reassembly memory
    passes the flow instead of dropping it. They go through `--set` (a per-key override) because an
    --include replaces whole top-level keys and would reset Debian's other stream settings."""
    monkeypatch.setattr(suricata, "cpu_count", lambda: 2)
    out = suricata.MODULE.render(load(IPS)[0])
    assert env_value(out[suricata.ENV], "EXCEPTIONS") == " ".join(f"--set {s}" for s in POLICY_SETS)
    for key in ("stream", "exception-policy", "flow:", "defrag", "app-layer", "midstream"):
        assert key not in out[suricata.PATH]


def test_ips_golden(monkeypatch):
    monkeypatch.setattr(suricata, "cpu_count", lambda: 4)
    assert_same(suricata.MODULE.render(load(IPS)[0]), golden("suricata_ips", "/"))


def test_ids_renders_no_exception_policy():
    out = suricata.MODULE.render(load(ON)[0])
    assert env_value(out[suricata.ENV], "EXCEPTIONS") is None
    assert "policy" not in out[suricata.ENV]


def test_the_other_exception_policies_stay_what_the_engine_chooses():
    """Only a drop that is the box's own limit or a lost start is turned into a pass: decode errors, defrag
    and flow limits, application errors, invalid streams keep the engine's inline default."""
    got = suricata.MODULE.render(load(IPS)[0])[suricata.ENV]
    for kept in ("defrag", "flow.memcap", "app-layer", "error-policy", "exception-policy", "drop-invalid",
                 "midstream=true", "stream.midstream "):
        assert kept not in got


def test_the_exception_policies_follow_the_mode_only():
    """The same section in ips mode always renders the same policies, whatever the networks."""
    a = suricata.MODULE.render(load(IPS)[0])[suricata.ENV]
    b = suricata.MODULE.render(load('\n[suricata]\nenabled = true\nnetworks = ["srv"]\nmode = "ips"\n')[0])[suricata.ENV]
    assert env_value(a, "EXCEPTIONS") == env_value(b, "EXCEPTIONS")


# --- restart versus reload: what restarts the engine and what does not --------------------------------

def test_only_a_change_of_the_rendered_files_restarts_the_engine():
    """The engine's own files are the one restart trigger in the apply: new rules, new sources and new tuning
    lists are handed over by a rule reload."""
    restart = [["systemctl", "restart", "swirlgate-suricata.service"]]
    assert suricata.MODULE.reload({suricata.PATH}) == restart
    assert suricata.MODULE.reload({suricata.ENV}) == restart
    for changed in ({suricata.SOURCES_LIST}, set(suricata.CONF.values()), {suricata.CONF["drop"]}):
        assert ["systemctl", "restart", "swirlgate-suricata.service"] not in suricata.MODULE.reload(changed)


def test_the_rule_update_path_reloads_and_never_restarts():
    """The daily update, the sources helper and the unit all hand a new ruleset over with the reload signal
    (USR2), which keeps the engine's flow table."""
    unit = (REPO / "packaging/systemd/swirlgate-suricata.service").read_text()
    assert "ExecReload=/bin/kill -USR2 $MAINPID" in unit
    for name in ("packaging/systemd/swirlgate-suricata-update.service", "packaging/systemd/swirlgate-suricata-update.timer",
                 "packaging/lib/suricata-sources"):
        code = [l for l in (REPO / name).read_text().splitlines() if not l.lstrip().startswith("#")]
        assert not [l for l in code if "restart" in l], name
    update = (REPO / "packaging/systemd/swirlgate-suricata-update.service").read_text()
    assert "systemctl reload swirlgate-suricata.service" in update


def test_validation():
    def errs(extra):
        return [str(e) for e in load(extra)[1]]
    assert "suricata.networks: no network named 'mars'" in errs('\n[suricata]\nenabled = true\nnetworks = ["mars"]\n')
    assert "suricata.networks: pick at least one network to watch" in errs('\n[suricata]\nenabled = true\nnetworks = []\n')
    assert "suricata.colour: unknown key" in errs('\n[suricata]\ncolour = "red"\n')
    assert "suricata.enabled: true or false" in errs('\n[suricata]\nenabled = "yes"\nnetworks = ["iot"]\n')
    assert "suricata.networks: a network is listed twice" in errs('\n[suricata]\nenabled = true\nnetworks = ["iot", "iot"]\n')


# --- the mode key ----------------------------------------------------------------------------------

def test_mode_ids_is_the_default_and_ips_is_accepted():
    for extra in ('\n[suricata]\nenabled = true\nnetworks = ["iot"]\n',
                  '\n[suricata]\nenabled = true\nnetworks = ["iot"]\nmode = "ids"\n',
                  '\n[suricata]\nenabled = true\nnetworks = ["iot"]\nmode = "ips"\n'):
        cfg, errors = load(extra)
        assert errors == [], errors
        assert suricata.mode(cfg) == ("ips" if "ips" in extra else "ids")
        assert suricata.ips_on(cfg) == ("ips" in extra)


def test_an_unknown_mode_is_refused():
    errors = [str(e) for e in load('\n[suricata]\nenabled = true\nnetworks = ["iot"]\nmode = "inline"\n')[1]]
    assert "suricata.mode: one of ids, ips" in errors


def test_ips_still_needs_a_network_and_off_still_needs_nothing():
    assert "suricata.networks: pick at least one network to watch" in [
        str(e) for e in load('\n[suricata]\nenabled = true\nnetworks = []\nmode = "ips"\n')[1]]
    cfg, errors = load('\n[suricata]\nenabled = false\nmode = "ips"\n')
    assert errors == [] and not suricata.ips_on(cfg)      # an off section never queues


def test_ips_on_is_false_without_a_section():
    cfg, errors = load("")
    assert errors == [] and suricata.mode(cfg) == "ids" and not suricata.ips_on(cfg)


# --- the tuning lists (drop / disable / enable) ---------------------------------------------------

def test_the_three_lists_are_accepted_in_both_modes():
    """The lists are inert in ids mode (nothing drops there), but they are valid anyway: an owner
    tunes the ruleset once and flips the mode later."""
    for mode in ("ids", "ips"):
        cfg, errors = load('\n[suricata]\nenabled = true\nnetworks = ["iot"]\nmode = "%s"\n'
                           'drop = [2024279]\ndisable = ["group:emerging-scan.rules", "re:ET POLICY"]\n'
                           'enable = [2024279]\n' % mode)
        assert errors == [], errors
    cfg, _ = load('\n[suricata]\nenabled = true\nnetworks = ["iot"]\n')
    assert suricata.matchers(cfg, "drop") == [] and suricata.matchers(cfg, "enable") == []


def test_every_matcher_shape_is_accepted():
    for m in ('2010935',                    # an int SID
              '"2010935"',                  # or the same digits as a string
              '"group:emerging-scan.rules"',
              '"group:local"',
              '"re:ET.*POLICY"',
              '"re:^SID 2024279$"'):
        cfg, errors = load(f'\n[suricata]\nenabled = true\nnetworks = ["iot"]\ndrop = [{m}]\n')
        assert errors == [], f"{m}: {errors}"


def test_a_bad_matcher_is_refused():
    def errs(key, value):
        return " | ".join(str(e) for e in load(f'\n[suricata]\nenabled = true\nnetworks = ["iot"]\n{key} = {value}\n')[1])
    assert "suricata.drop: 0: a rule SID must be a positive number" in errs("drop", "[0]")
    assert "suricata.drop: -5: a rule SID must be a positive number" in errs("drop", "[-5]")
    assert "suricata.drop: True: a rule SID" in errs("drop", "[true]")
    assert "suricata.drop: 'sid:2010935': a rule SID" in errs("drop", '["sid:2010935"]')
    assert "group: takes a rule file name" in errs("disable", '["group:emerging scan"]')
    assert "group: takes a rule file name" in errs("disable", '["group:"]')
    assert "re: takes a regex Python can compile" in errs("enable", '["re:([a-z"]')
    assert "suricata.drop: a list of rule SIDs" in errs("drop", '"2010935"')


def test_a_matcher_in_both_drop_and_disable_is_refused():
    errors = " | ".join(str(e) for e in load('\n[suricata]\nenabled = true\nnetworks = ["iot"]\n'
                                             'drop = [2024279, "re:SCAN"]\ndisable = ["2024279", "re:SCAN"]\n')[1])
    assert "suricata.disable: 2024279 is in both drop and disable" in errors
    assert "suricata.disable: re:SCAN is in both drop and disable" in errors
    # enable beside drop is the same wish twice, and beside another matcher of disable it is the owner's call
    _, errors = load('\n[suricata]\nenabled = true\nnetworks = ["iot"]\n'
                     'drop = [2024279]\nenable = [2024279, "group:local"]\ndisable = ["group:other"]\n')
    assert errors == []


def test_a_matcher_in_both_enable_and_disable_is_refused_naming_both():
    errors = " | ".join(str(e) for e in load('\n[suricata]\nenabled = true\nnetworks = ["iot"]\n'
                                             'enable = [2210020, "group:stream-events.rules"]\n'
                                             'disable = ["2210020", "group:stream-events.rules"]\n')[1])
    assert "suricata.disable: 2210020 is in both enable and disable" in errors
    assert "suricata.disable: group:stream-events.rules is in both enable and disable" in errors


def test_an_unknown_key_is_still_refused():
    assert "suricata.thresh: unknown key" in [
        str(e) for e in load('\n[suricata]\nenabled = true\nnetworks = ["iot"]\nthresh = [1]\n')[1]]


# --- the three files suricata-update reads, and the reload that makes them bite -------------------

TUNE = ('\n[suricata]\nenabled = true\nnetworks = ["iot", "home", "srv"]\n'
        'drop = [2024279, "group:emerging-scan.rules", "re:ET SCAN"]\n'
        'disable = [2024554, "re:ET INFO"]\nenable = [2024279]\n')


def test_tuning_golden():
    """A config with all three lists, byte for byte, next to the ids render it does not change."""
    cfg, errors = load(TUNE)
    assert errors == []
    assert_same(suricata.MODULE.render(cfg), golden("suricata_tuning", "/"))


def test_the_lists_are_written_whenever_the_section_names_them():
    """The files belong to the [suricata] section, not to ips mode: an ids box gets them too (they
    only bite once the mode is ips, but the ruleset is built the same way either way)."""
    for extra in ('\n[suricata]\nenabled = true\nnetworks = ["iot"]\ndrop = [1]\n',
                  '\n[suricata]\nenabled = true\nnetworks = ["iot"]\nmode = "ips"\ndrop = [1]\n'):
        out = suricata.MODULE.render(load(extra)[0])
        assert out[suricata.CONF["drop"]] == (
            "# Generated by swirlgate from /etc/swirlgate/swirlgate.toml. Do not edit: changes are lost on the next apply.\n"
            "# Rules suricata-update rewrites to `drop` in the ruleset it builds (they bite in ips mode).\n1\n")


def test_a_list_that_becomes_empty_leaves_a_header_only_file():
    """An empty list is not "say nothing": the file is rendered with just its header, so a drop the
    owner removed cannot keep cutting traffic from an old line on disk."""
    out = suricata.MODULE.render(load('\n[suricata]\nenabled = true\nnetworks = ["iot"]\ndrop = []\ndisable = []\n')[0])
    text = out[suricata.CONF["drop"]]
    assert [l for l in text.splitlines() if not l.startswith("#")] == []
    # disable.conf keeps the product's default even when the owner's list is empty
    assert [l for l in out[suricata.CONF["disable"]].splitlines() if not l.startswith("#")] == [suricata.STREAM_GROUP]
    assert suricata.CONF["enable"] not in out      # a key the config never names: not our file


def test_a_section_with_no_lists_renders_no_conf_file():
    out = suricata.MODULE.render(load(ON)[0])
    assert set(out) == {suricata.PATH, suricata.ENV, suricata.CONF["disable"]}     # disable.conf: the product's default


def test_a_changed_list_updates_the_ruleset_then_reloads_the_engine():
    """swirlgate starts the update unit (a oneshot `systemctl start` waits for it), and
    the unit itself does the reload: one rule load, and it still works when the engine
    is stopped. swirlgate adds no second reload of its own."""
    conf = suricata.CONF["drop"]
    assert suricata.MODULE.reload({conf}) == [["systemctl", "start", "swirlgate-suricata-update.service"]]
    # a mode change restarts the unit (both /run files changed); the update still comes first, so
    # the restarted engine reads the new ruleset on its way up.
    both = suricata.MODULE.reload({conf, suricata.PATH})
    assert both == [["systemctl", "start", "swirlgate-suricata-update.service"],
                    ["systemctl", "restart", "swirlgate-suricata.service"]]
    # the reload is in the update unit's ExecStart, which runs it only when the ruleset changed
    # (tests/test_rule_update_reloads_only_on_change.py)
    text = (REPO / "packaging" / "systemd" / "swirlgate-suricata-update.service").read_text()
    assert "|| /bin/systemctl reload swirlgate-suricata.service || true'" in text
    # a Suricata that is not running is not asked: systemd would log the refused reload as an error
    assert "|| ! /bin/systemctl -q is-active swirlgate-suricata.service ||" in text


def test_the_three_conf_files_are_managed_outside_run(tmp_path):
    """They live under /etc, so apply must know them to sweep them — but only its own: a hand-written
    /etc/suricata/drop.conf (suricata-update's default name) is the owner's and never deleted."""
    from swirlgate import apply
    paths = apply.Paths(tmp_path)
    files = suricata.MODULE.render(load(TUNE)[0])
    confs = {suricata.CONF[k]: files[suricata.CONF[k]] for k in suricata.TUNING}
    changed, _ = apply.install(files, paths)
    assert changed == set(files)
    for key in suricata.TUNING:                       # empty lists: the files go away again
        files.pop(suricata.CONF[key])
    _, removed = apply.install(files, paths)
    assert removed == set(confs)
    for path in confs:
        assert not (tmp_path / str(path)).exists()


def test_a_hand_written_conf_file_is_left_alone(tmp_path):
    from pathlib import Path
    from swirlgate import apply
    paths = apply.Paths(tmp_path)
    own = tmp_path / "etc/suricata/drop.conf"
    own.parent.mkdir(parents=True)
    own.write_text("2010935\n")                      # the owner's, no swirlgate header
    _, removed = apply.install({Path("/run/swirlgate/other"): "x"}, paths)
    assert removed == set() and own.is_file()


def test_reload_and_removal():
    assert suricata.MODULE.reload({suricata.PATH}) == [["systemctl", "restart", "swirlgate-suricata.service"]]
    assert suricata.MODULE.reload({suricata.ENV}) == [["systemctl", "restart", "swirlgate-suricata.service"]]
    assert ["systemctl", "stop", "swirlgate-suricata.service"] in apply.reload_commands({}, set(), {suricata.PATH}, modules=[])


def test_apply_refuses_when_suricata_is_missing():
    import pytest

    def run(argv):
        if argv[0] == "suricata":
            raise FileNotFoundError("suricata")
        import subprocess
        return subprocess.CompletedProcess(argv, 0, "", "")
    with pytest.raises(apply.ApplyError, match="install the add-on first"):
        apply.check({suricata.PATH: "x"}, run)


# --- the sources list (names, the et/pro pair, which ones need a code) ---------------------------

def test_the_sources_key_is_accepted_and_read():
    cfg, errors = load('\n[suricata]\nenabled = true\nnetworks = ["iot"]\n'
                       'sources = ["et/open", "oisf/trafficid", "scwx/ti", "tgreen/hunting"]\n')
    assert errors == [], errors
    assert suricata.sources(cfg) == ["et/open", "oisf/trafficid", "scwx/ti", "tgreen/hunting"]
    cfg, errors = load('\n[suricata]\nenabled = true\nnetworks = ["iot"]\n')
    assert errors == [] and suricata.sources(cfg) == []      # absent: the tool's default, ET Open alone


def test_a_source_name_that_is_not_the_tools_own_shape_is_refused():
    def errs(value):
        return " | ".join(str(e) for e in load(f'\n[suricata]\nenabled = true\nnetworks = ["iot"]\nsources = {value}\n')[1])
    for bad in ('"ET/Open"', '"et"', '"open"', '"et/open "', '"et/open extra"', '"et/open/x"', '""',
                '"et/open."', '"1"', 'true'):
        assert "suricata.sources:" in errs(f"[{bad}]"), bad
    assert "suricata.sources: a source name as suricata-update list-sources prints it" in errs('"et/open"')
    assert "suricata.sources: 'Et/Open'" in errs('["Et/Open"]')


def test_et_pro_next_to_et_open_is_refused_and_alone_is_not():
    errors = [str(e) for e in load('\n[suricata]\nenabled = true\nnetworks = ["iot"]\n'
                                   'sources = ["et/open", "oisf/trafficid", "et/pro"]\n')[1]]
    assert "suricata.sources: et/pro replaces et/open" in errors
    for one in ("et/pro", "et/open"):
        _, errors = load(f'\n[suricata]\nenabled = true\nnetworks = ["iot"]\nsources = ["{one}"]\n')
        assert errors == [], (one, errors)


def test_a_source_listed_twice_is_refused():
    errors = [str(e) for e in load('\n[suricata]\nenabled = true\nnetworks = ["iot"]\n'
                                   'sources = ["et/open", "et/open"]\n')[1]]
    assert "suricata.sources: a source is listed twice" in errors


def test_which_sources_need_a_secret_code():
    for paid in ("et/pro", "scwx/ti", "scwx/open"):
        assert suricata.needs_secret(paid), paid
    for free in ("et/open", "oisf/trafficid", "sslbl/emerging-cc", "tgreen/hunting", "stamus/lateral"):
        assert not suricata.needs_secret(free), free


def test_a_sources_list_does_not_need_the_section_to_be_on():
    """Validation is validation: an off section with a bad name is still a bad name."""
    errors = [str(e) for e in load('\n[suricata]\nenabled = false\nsources = ["ET/Open"]\n')[1]]
    assert "suricata.sources:" in " | ".join(errors)


# --- the rendered list, and the reload that makes it real ---------------------------------------

SRC = '\n[suricata]\nenabled = true\nnetworks = ["iot"]\nsources = ["et/open", "oisf/trafficid"]\n'


def test_the_wanted_sources_are_rendered_one_per_line(tmp_path, monkeypatch):
    monkeypatch.setattr(suricata, "SECRETS_ROOT", tmp_path)
    cfg, errors = load(SRC)
    assert errors == []
    out = suricata.MODULE.render(cfg)
    assert out[suricata.SOURCES_LIST] == "et/open\noisf/trafficid\n"


def test_a_config_that_never_names_sources_renders_no_list():
    """The enabled set stays the owner's (or the tool's default) until the config claims it."""
    cfg, _ = load('\n[suricata]\nenabled = true\nnetworks = ["iot"]\n')
    assert suricata.SOURCES_LIST not in suricata.MODULE.render(cfg)


def test_an_empty_sources_list_renders_an_empty_file(tmp_path, monkeypatch):
    """`sources = []` is a decision, not an absence: the enabled set becomes empty, so the file is
    written with nothing in it and the helper disables whatever was enabled."""
    monkeypatch.setattr(suricata, "SECRETS_ROOT", tmp_path)
    cfg, errors = load('\n[suricata]\nenabled = true\nnetworks = ["iot"]\nsources = []\n')
    assert errors == []
    out = suricata.MODULE.render(cfg)
    assert out[suricata.SOURCES_LIST] == ""


def test_a_paid_source_without_a_secret_is_left_out_of_the_list(tmp_path, monkeypatch):
    """The code is the owner's to store; without it suricata-update could not fetch et/pro at all, so
    the source is skipped and doctor says why instead of the apply failing."""
    monkeypatch.setattr(suricata, "SECRETS_ROOT", tmp_path)
    cfg, errors = load('\n[suricata]\nenabled = true\nnetworks = ["iot"]\n'
                       'sources = ["et/pro", "oisf/trafficid", "scwx/ti"]\n')
    assert errors == []
    assert suricata.missing_secrets(cfg) == ["et/pro", "scwx/ti"]
    assert suricata.wanted_sources(cfg) == ["oisf/trafficid"]
    assert suricata.MODULE.render(cfg)[suricata.SOURCES_LIST] == "oisf/trafficid\n"


def test_a_paid_source_with_a_stored_code_is_in_the_list(tmp_path, monkeypatch):
    monkeypatch.setattr(suricata, "SECRETS_ROOT", tmp_path)
    d = tmp_path / "etc/swirlgate/sources/suricata"
    d.mkdir(parents=True)
    (d / "et_pro.secret").write_text("a-code\n")
    cfg, _ = load('\n[suricata]\nenabled = true\nnetworks = ["iot"]\nsources = ["et/pro", "scwx/ti"]\n')
    assert suricata.missing_secrets(cfg) == ["scwx/ti"]
    assert suricata.MODULE.render(cfg)[suricata.SOURCES_LIST] == "et/pro\n"


def test_the_list_is_written_even_when_the_paid_source_is_skipped(tmp_path, monkeypatch):
    """A section that names sources still owns the enabled set, even if every one of them needs a code
    the owner has not stored: the file is there and empty, so the helper clears the set."""
    monkeypatch.setattr(suricata, "SECRETS_ROOT", tmp_path)
    cfg, _ = load('\n[suricata]\nenabled = true\nnetworks = ["iot"]\nsources = ["et/pro"]\n')
    assert suricata.MODULE.render(cfg)[suricata.SOURCES_LIST] == ""


def test_a_changed_source_list_runs_the_helper_once_not_the_update_unit_twice():
    """The helper enables/disables and then starts the update unit itself. A second `systemctl start`
    in the same reload would build the ruleset twice."""
    assert suricata.MODULE.reload({suricata.SOURCES_LIST}) == [[suricata.HELPER]]
    # a tuning list changed as well: still one path to a rebuilt ruleset
    changed = {suricata.SOURCES_LIST, suricata.CONF["drop"]}
    assert suricata.MODULE.reload(changed) == [[suricata.HELPER]]
    # only a tuning list changed: the update unit on its own
    assert suricata.MODULE.reload({suricata.CONF["disable"]}) == [["systemctl", "start", suricata.UPDATE_UNIT]]


def test_a_removed_list_file_rebuilds_the_rules_once():
    """The config stopped naming sources: the sweep leaves here, and the helper alone is right — it
    finds no list, clears the enabled set and starts one rules rebuild."""
    assert suricata.MODULE.reload({suricata.SOURCES_LIST}) == [[suricata.HELPER]]
    cmds = apply.reload_commands({}, set(), {suricata.SOURCES_LIST}, modules=[suricata.MODULE])
    assert cmds.count([suricata.HELPER]) == 1
    assert ["systemctl", "start", suricata.UPDATE_UNIT] not in cmds


def test_a_removed_list_file_does_not_stop_the_engine():
    """Only the suricata.yaml going with it stops the engine (the section switched off)."""
    cmds = apply.reload_commands({}, set(), {suricata.SOURCES_LIST}, modules=[suricata.MODULE])
    assert ["systemctl", "stop", "swirlgate-suricata.service"] not in cmds


def test_the_helper_script_is_installed_where_the_reload_calls_it():
    """build-deb installs it, and the module's path is the one in the package."""
    from pathlib import Path as P
    text = (P(__file__).resolve().parents[1] / "packaging" / "build-deb.sh").read_text()
    assert f'install -m 755 packaging/lib/suricata-sources "$ROOT{suricata.HELPER}"' in text


def test_the_helper_script_is_posix_sh():
    """The package runs it with /bin/sh."""
    from pathlib import Path as P
    src = P(__file__).resolve().parents[1] / "packaging" / "lib" / "suricata-sources"
    r = subprocess.run(["sh", "-n", str(src)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert src.read_text().splitlines()[0] == "#!/bin/sh"


def test_the_suricata_unit_restart_still_follows_the_config_files():
    """A sources change does not restart the engine (the rules move, the capture does not), a mode
    change still does."""
    assert suricata.MODULE.reload({suricata.SOURCES_LIST, suricata.PATH}) == \
        [[suricata.HELPER], ["systemctl", "restart", suricata.UNIT]]


# --- the helper script itself, against a fake suricata-update -----------------------------------

SCRIPT = Path(__file__).resolve().parents[1] / "packaging" / "lib" / "suricata-sources"

# The fake keeps the enabled set in one file and every enable-source argv in another, so the tests
# see both what ended up enabled and how it was asked for (the code included, for the test to check
# the script did not invent it).
FAKE = """#!/bin/sh
printf '%s %s\\n' suricata-update "$*" >> "$FAKE_ARGV"
case "$1" in
  list-enabled-sources) [ -f "$FAKE_STATE" ] && cat "$FAKE_STATE" ;;
  enable-source)  printf '%s\\n' "$2" >> "$FAKE_STATE"; \\
                  [ -t 0 ] || { read -r code; printf '%s\\n' "$code" >> "$FAKE_STDIN"; } ;;
  disable-source) grep -vxF "$2" "$FAKE_STATE" > "$FAKE_STATE.new" 2>/dev/null; \\
                    mv "$FAKE_STATE.new" "$FAKE_STATE" ;;
esac
exit 0
"""


def run_helper(tmp_path, wanted, enabled_now, secrets=None):
    """Run the script with the list, the secrets dir and a fake suricata-update/systemctl under tmp_path."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    for name in ("suricata-update", "systemctl"):
        fake = bindir / name
        fake.write_text(FAKE if name == "suricata-update" else
                        '#!/bin/sh\nprintf "%s %s\\n" systemctl "$*" >> "$FAKE_ARGV"\nexit 0\n')
        fake.chmod(0o755)
    lst = tmp_path / "list"
    if wanted is not None:
        lst.write_text("\n".join(wanted) + ("\n" if wanted else ""))
    state = tmp_path / "enabled"
    state.write_text("\n".join(enabled_now) + ("\n" if enabled_now else ""))
    argvlog = tmp_path / "argv"
    argvlog.write_text("")
    secrets_dir = tmp_path / "secrets"
    if secrets:
        secrets_dir.mkdir(parents=True, exist_ok=True)
        for name, code in secrets.items():
            (secrets_dir / (name.replace("/", "_") + ".secret")).write_text(code + "\n")
    stdin_log = tmp_path / "stdin"
    stdin_log.write_text("")
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "FAKE_ARGV": str(argvlog), "FAKE_STATE": str(state),
           "FAKE_STDIN": str(stdin_log), "SWIRLGATE_UPDATE_SOURCES_DIR": str(tmp_path / "sources"),
           "SWIRLGATE_SOURCES_LIST": str(lst), "SWIRLGATE_SECRETS_DIR": str(secrets_dir),
           "SWIRLGATE_SURICATA_UPDATE_UNIT": "swirlgate-suricata-update.service"}
    r = subprocess.run(["sh", str(SCRIPT)], env=env, capture_output=True, text=True,
                       stdin=subprocess.DEVNULL)
    calls = [c.split() for c in argvlog.read_text().splitlines()]
    now = state.read_text().split()
    run_helper.stdin = stdin_log.read_text().split()
    return r, calls, now


def test_the_helper_enables_what_the_list_wants_and_starts_the_update(tmp_path):
    r, calls, now = run_helper(tmp_path, ["et/open", "oisf/trafficid"], [])
    assert r.returncode == 0, r.stderr
    assert sorted(now) == ["et/open", "oisf/trafficid"]
    assert ["suricata-update", "enable-source", "et/open"] in calls
    assert ["suricata-update", "enable-source", "oisf/trafficid"] in calls
    assert calls[-1] == ["systemctl", "start", "swirlgate-suricata-update.service"]


def test_the_helper_disables_what_the_list_no_longer_wants(tmp_path):
    """The whole point of the helper: the enabled set ends equal to the config, not merely bigger."""
    r, calls, now = run_helper(tmp_path, ["et/open"], ["et/open", "oisf/trafficid"])
    assert r.returncode == 0, r.stderr
    assert now == ["et/open"]
    assert ["suricata-update", "disable-source", "oisf/trafficid"] in calls


def test_the_helper_takes_a_paid_code_from_the_secret_file(tmp_path):
    r, calls, now = run_helper(tmp_path, ["et/pro"], [], secrets={"et/pro": "Act1vati0nCode"})
    assert r.returncode == 0, r.stderr
    assert now == ["et/pro"]
    assert ["suricata-update", "enable-source", "et/pro"] in calls
    # On stdin, never on the command line: an argument is in `ps` for every local user.
    assert not any("Act1vati0nCode" in " ".join(c) for c in calls)
    assert "Act1vati0nCode" in run_helper.stdin
    assert "Act1vati0nCode" not in r.stdout + r.stderr      # the script never prints the code


def test_a_disabled_copy_of_a_paid_source_is_dropped_so_the_stored_code_is_asked_for(tmp_path):
    """enable-source re-enables a .yaml.disabled without asking, keeping the code it had then."""
    old = tmp_path / "sources" / "et-pro.yaml.disabled"
    old.parent.mkdir(parents=True)
    old.write_text("source: et/pro\nparams: {secret-code: OldC0de}\n")
    r, calls, now = run_helper(tmp_path, ["et/pro"], [], secrets={"et/pro": "NewC0de99"})
    assert r.returncode == 0, r.stderr
    assert not old.exists()
    assert "NewC0de99" in run_helper.stdin


def test_a_paid_source_with_no_code_is_left_alone_and_says_what_to_do(tmp_path):
    """The render already skips it; the helper's own second look names the fix without touching the code."""
    r, calls, now = run_helper(tmp_path, ["et/pro", "et/open"], [])
    assert r.returncode == 1
    assert now == ["et/open"]
    assert not any(c[:2] == ["suricata-update", "enable-source"] and c[2] == "et/pro" for c in calls)
    assert "swirlgate suricata-source-secret et/pro" in r.stderr


def test_no_list_file_clears_the_enabled_set(tmp_path):
    """The config stopped naming sources and the sweep removed the file: the helper disables what it
    had enabled and leaves the tool's default (nothing enabled) behind."""
    r, calls, now = run_helper(tmp_path, None, ["oisf/trafficid"])
    assert r.returncode == 0, r.stderr
    assert now == []
    assert ["suricata-update", "disable-source", "oisf/trafficid"] in calls


def test_an_already_enabled_source_is_not_enabled_again(tmp_path):
    r, calls, now = run_helper(tmp_path, ["et/open"], ["et/open"])
    assert r.returncode == 0, r.stderr
    assert ["suricata-update", "enable-source", "et/open"] not in calls
    assert now == ["et/open"]


def test_check_creates_the_local_rules_file_before_the_first_test(tmp_path, monkeypatch):
    """The config names swirlgate's local rules file, which the unit only creates when it starts:
    without it, the first apply's `suricata -T` on a fresh box fails on the missing file.
    The check creates it first, as the unit would."""
    local = tmp_path / "etc/swirlgate/suricata.local.rules"
    monkeypatch.setattr(suricata, "LOCAL_RULES", str(local))
    seen = []

    def run(argv):
        seen.append(local.exists())
        return subprocess.CompletedProcess(argv, 0, "", "")
    apply.check({suricata.PATH: "x"}, run)
    assert seen == [True] and local.read_text() == ""


# --- Suricata's stream-engine event rules are off unless the owner turns them on ----------------------

SEC = '\n[suricata]\nenabled = true\nnetworks = ["iot"]\n'


def lines(cfg_text):
    text = suricata.MODULE.render(load(cfg_text)[0])[suricata.CONF["disable"]]
    return [l for l in text.splitlines() if not l.startswith("#")]


def test_the_stream_group_is_off_by_default_in_both_modes():
    assert lines(SEC) == [suricata.STREAM_GROUP] == ["group:stream-events.rules"]
    assert lines(SEC + 'mode = "ips"\n') == [suricata.STREAM_GROUP]
    cfg = load(SEC)[0]
    assert "disable" not in cfg.extra["suricata"]            # the default is not in the owner's config


def test_the_owners_disable_follows_the_default_without_repeating_it():
    assert lines(SEC + 'disable = [2024554, "group:stream-events.rules"]\n') == [
        suricata.STREAM_GROUP, "2024554"]


def test_enabling_the_group_leaves_nothing_off_by_default():
    assert lines(SEC + 'enable = ["group:stream-events.rules"]\n') == []
    assert lines(SEC + 'enable = ["group:stream-events.rules"]\ndisable = [2024554]\n') == ["2024554"]


def test_enabling_one_sid_writes_the_group_out_as_its_sids_without_that_one():
    got = lines(SEC + "enable = [2210020]\n")
    assert "2210020" not in got and "2210000" in got and "2210999" in got and len(got) == 999
    assert suricata.STREAM_GROUP not in got
    assert "2210020" not in lines(SEC + 'enable = ["2210020"]\n')         # a SID in quotes means the same


def test_an_enable_outside_the_stream_block_changes_nothing():
    assert lines(SEC + "enable = [2024279]\n") == [suricata.STREAM_GROUP]


def test_a_drop_of_a_stream_rule_turns_it_on_and_it_is_dropped():
    for mode in ('', 'mode = "ips"\n'):
        text = SEC + mode + "drop = [2210045]\n"
        out = suricata.MODULE.render(load(text)[0])
        assert "2210045" not in lines(text) and len(lines(text)) == 999
        assert out[suricata.CONF["drop"]].splitlines()[-1] == "2210045"
    assert lines(SEC + 'drop = ["group:stream-events.rules"]\n') == []


def test_a_drop_of_a_stream_rule_is_not_a_contradiction_with_the_default():
    assert load(SEC + 'mode = "ips"\ndrop = [2210045]\n')[1] == []


def test_the_default_does_not_touch_what_ips_mode_drops_by_itself():
    """The stream engine's inline policy is engine settings (--set), not rules: the default of the alert
    rules leaves EXCEPTIONS, the include and the env file as they were."""
    base = suricata.MODULE.render(load(SEC + 'mode = "ips"\n')[0])
    on = suricata.MODULE.render(load(SEC + 'mode = "ips"\nenable = ["group:stream-events.rules"]\n')[0])
    assert base[suricata.PATH] == on[suricata.PATH] and base[suricata.ENV] == on[suricata.ENV]
    assert suricata.CONF["drop"] not in base                 # no drop list, so no default turns a rule into a drop


def test_disable_conf_header_says_the_first_lines_are_the_default():
    text = suricata.MODULE.render(load(SEC)[0])[suricata.CONF["disable"]]
    assert "off by default" in text
    assert "off by default" not in suricata.MODULE.render(
        load(SEC + 'enable = ["group:stream-events.rules"]\n')[0])[suricata.CONF["disable"]]


def test_a_changed_default_reloads_through_the_update_unit():
    assert suricata.MODULE.reload({suricata.CONF["disable"]}) == [["systemctl", "start", suricata.UPDATE_UNIT]]


def test_a_hand_written_disable_conf_is_kept_aside_before_it_is_replaced(tmp_path):
    from swirlgate import apply
    paths = apply.Paths(tmp_path)
    own = tmp_path / "etc/suricata/disable.conf"
    own.parent.mkdir(parents=True)
    own.write_text("2010935\n")
    files = suricata.MODULE.render(load(SEC)[0])
    apply.install(files, paths)
    assert (tmp_path / "etc/suricata/disable.conf.before-swirlgate").read_text() == "2010935\n"
    assert own.read_text() == files[suricata.CONF["disable"]]
    own.write_text(files[suricata.CONF["disable"]] + "2\n")      # swirlgate's own file changed later: no new copy
    apply.install(files, paths)
    assert (tmp_path / "etc/suricata/disable.conf.before-swirlgate").read_text() == "2010935\n"
