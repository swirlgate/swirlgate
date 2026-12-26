"""Swirlgate/egress.py loads each single-port network's egress chain on its own."""
import json
import subprocess
from pathlib import Path

from swirlgate import config, egress
from swirlgate.modules import firewall

CFG = '''
[[port]]
name = "up"
mac = "02:00:00:00:00:01"
[[port]]
name = "a1"
mac = "02:00:00:00:00:02"
[[port]]
name = "a2"
mac = "02:00:00:00:00:03"
[[zone]]
name = "wan"
[[zone]]
name = "lan"
[[network]]
name = "wan"
ports = ["up"]
proto = "dhcp"
zone = "wan"
[[network]]
name = "x"
ports = ["a1"]
address = "192.168.10.1/24"
zone = "lan"
[[network]]
name = "y"
ports = ["a2"]
address = "192.168.11.1/24"
zone = "lan"
'''


class Nft:
    """`nft -f -` records the script (fails when `fail` is in it); `nft -j list chains netdev` answers `chains`
    (device -> the `dev` field: a name, a list, or None for a detached chain); None: the listing fails."""

    def __init__(self, fail=None, chains=(), table=True):
        self.scripts, self.fail, self.chains, self.lists, self.table = [], fail, {} if chains == () else chains, 0, table

    def __call__(self, argv, input=None):
        if argv[1:3] == ["list", "table"]:
            return subprocess.CompletedProcess(argv, 0 if self.table else 1, "", "")
        if "-j" in argv:
            self.lists += 1
            if self.chains is None:
                return subprocess.CompletedProcess(argv, 1, "", "Error: no netlink")
            items = [{"chain": {"family": "netdev", "table": "swirlgate", "name": f"egress_{d}",
                                **({} if dev is None else {"dev": dev})}} for d, dev in self.chains.items()]
            return subprocess.CompletedProcess(argv, 0, json.dumps({"nftables": [{"metainfo": {}}, *items]}), "")
        self.scripts.append(input)
        if self.fail and self.fail in (input or ""):
            return subprocess.CompletedProcess(argv, 1, "", "Error: No such file or directory")
        return subprocess.CompletedProcess(argv, 0, "", "")


def box(tmp_path, devices=("a1", "a2")):
    cfg, errors = config.loads(CFG)
    assert errors == []
    out = firewall.MODULE.render(cfg)
    rendered, path = tmp_path / "nftables.nft", tmp_path / "egress.nft"
    rendered.write_text(out[firewall.PATH])
    path.write_text(out[firewall.EGRESS])
    sys_net = tmp_path / "sys"
    for n, d in enumerate(devices, start=2):
        (sys_net / d).mkdir(parents=True)
        (sys_net / d / "ifindex").write_text(f"{n}\n")
    return dict(path=path, rendered=rendered, sys_net=sys_net, bound=tmp_path / "bound.json", lock=tmp_path / "lock")


def test_each_existing_device_is_loaded_in_a_transaction_of_its_own(tmp_path):
    run = Nft()
    done, absent, refused = egress.attach(run=run, **box(tmp_path))
    assert (done, absent, refused) == (["a1", "a2"], [], [])
    assert len(run.scripts) == 2
    assert run.scripts[0].startswith('add chain netdev swirlgate egress_a1 { type filter hook egress device "a1" ')
    assert "flush chain netdev swirlgate egress_a1\n" in run.scripts[0] and "egress_a2" not in run.scripts[0]


def test_a_device_that_is_not_there_yet_is_skipped_not_an_error(tmp_path):
    run = Nft()
    assert egress.attach(run=run, **box(tmp_path, devices=("a2",))) == (["a2"], ["a1"], [])
    assert len(run.scripts) == 1


def test_a_refused_chain_does_not_stop_the_others(tmp_path):
    done, absent, refused = egress.attach(run=Nft(fail="egress_a1"), **box(tmp_path))
    assert done == ["a2"] and [d for d, _ in refused] == ["a1"] and "No such file" in refused[0][1]


def test_one_device_by_name_selects_only_its_block(tmp_path):
    """udev's call: the name only selects a block of the rendered file, it never reaches nft text."""
    run = Nft()
    kw = box(tmp_path)
    assert egress.attach("a2", run=run, **kw) == (["a2"], [], [])
    assert egress.attach('a1"; flush ruleset', run=run, **kw) == ([], [], [])
    assert len(run.scripts) == 1


def test_no_netdev_table_in_the_ruleset_attaches_nothing(tmp_path):
    kw = box(tmp_path)
    kw["rendered"].write_text("table inet swirlgate {\n}\n")
    run = Nft()
    assert egress.attach(run=run, **kw) == ([], [], []) and run.scripts == []


def test_main_exits_1_only_when_nft_refused_a_block(tmp_path, monkeypatch):
    kw = box(tmp_path)
    monkeypatch.setattr(egress, "EGRESS", kw["path"])
    monkeypatch.setattr(egress, "PATH", kw["rendered"])
    monkeypatch.setattr(egress, "SYS_NET", kw["sys_net"])
    monkeypatch.setattr(egress.attach, "__defaults__", None, raising=False) if False else None
    real = egress.attach

    def attach(device=None, **k):
        return real(device, run=k["run"], **kw)
    monkeypatch.setattr(egress, "attach", attach)
    assert egress.main(["attach"], run=Nft()) == 0
    assert egress.main(["attach"], run=Nft(fail="egress_a2")) == 1
    assert egress.main(["bogus"], run=Nft()) == 2


def test_a_clean_reload_command_makes_the_first_look_of_the_boot(monkeypatch):
    from swirlgate import actions
    looked = []
    monkeypatch.setattr(actions, "look_after_refill", lambda: looked.append(1))
    monkeypatch.setattr(egress, "reload", lambda **k: [])
    assert egress.main(["reload"], run=None) == 0 and looked == [1]
    monkeypatch.setattr(egress, "reload", lambda **k: ["nft refused the ruleset: x"])
    assert egress.main(["reload"], run=None) == 1 and looked == [1]


def test_loaded_reads_the_kernels_egress_chains():
    listing = {"nftables": [{"metainfo": {}}, {"chain": {"family": "netdev", "table": "swirlgate", "name": "egress_a1",
                                                         "dev": "a1"}},
                            {"chain": {"family": "netdev", "table": "swirlgate", "name": "egress_a2"}},
                            {"chain": {"family": "netdev", "table": "swirlgate", "name": "egress_a3",
                                       "dev": ["a3", "x"]}},
                            {"chain": {"family": "netdev", "table": "other", "name": "egress_zz", "dev": "zz"}}]}
    run = lambda argv, input=None: subprocess.CompletedProcess(argv, 0, json.dumps(listing), "")     # noqa: E731
    assert egress.loaded(run) == {"a1", "a2", "a3"}
    assert egress.chains(run) == {"a1": ["a1"], "a2": [], "a3": ["a3", "x"]}
    assert egress.loaded(lambda argv, input=None: subprocess.CompletedProcess(argv, 1, "", "")) is None


def test_the_units_and_udev_attach_the_chains():
    root = Path(__file__).resolve().parent.parent
    unit = (root / "packaging/systemd/swirlgate-firewall.service").read_text()
    lines = [line for line in unit.splitlines() if line.startswith("ExecStart=")]
    assert lines == ["ExecStart=/usr/sbin/nft -f /run/swirlgate/nftables.nft",
                     "ExecStart=-/usr/bin/python3 -m swirlgate.egress attach",     # after the ruleset, never instead of it
                     "ExecStart=-/usr/bin/python3 -m swirlgate.canary load",
                     "ExecStart=-/usr/bin/python3 -m swirlgate.brain_egress load"]
    rule = (root / "packaging/udev/90-swirlgate-egress.rules").read_text()
    assert 'ACTION=="add|move", SUBSYSTEM=="net", RUN+="/usr/bin/python3 -m swirlgate.egress attach"' in rule
    assert "90-swirlgate-egress.rules" in (root / "packaging/build-deb.sh").read_text()


def test_attach_runs_nft_by_its_path_with_no_path_in_the_environment(tmp_path, monkeypatch):
    """A udev RUN program gets no PATH, so `nft` by name would be a FileNotFoundError on every event. The
    entry point udev calls, with an empty environment: every program it starts is named by an absolute path."""
    kw = box(tmp_path)
    monkeypatch.setattr(egress.attach, "__kwdefaults__", {**egress.attach.__kwdefaults__, **kw})
    for key in list(__import__("os").environ):
        monkeypatch.delenv(key)
    started = []

    def fake_run(argv, **k):
        started.append(argv)
        if not argv[0].startswith("/"):
            raise FileNotFoundError(2, "No such file or directory", argv[0])
        return subprocess.CompletedProcess(argv, 0, json.dumps({"nftables": []}) if "-j" in argv else "", "")
    monkeypatch.setattr(egress.subprocess, "run", fake_run)
    assert egress.main(["attach"]) == 0
    assert started and all(argv[0] == "/usr/sbin/nft" for argv in started)


def test_no_module_udev_reaches_names_a_program_bare():
    """What a udev RUN of `python3 -m swirlgate.egress` executes starts nothing by a bare name (it uses only file
    readers of modules/firewall.py, whose reload list runs under apply's environment)."""
    import ast
    import inspect
    for mod in (egress,):
        for node in ast.walk(ast.parse(inspect.getsource(mod))):
            if isinstance(node, ast.List) and node.elts and isinstance(node.elts[0], ast.Constant) \
                    and node.elts[0].value in ("nft", "ip", "bridge", "sysctl", "tc"):
                raise AssertionError(f"{mod.__name__}: {node.elts[0].value!r} by name at line {node.lineno}")


# --- attach re-binds -------------------------------------------------------------------------

def test_a_detached_chain_is_deleted_and_made_again_in_one_transaction(tmp_path):
    """A device deleted and created again leaves its chain as `hook egress priority filter` with no device."""
    kw = box(tmp_path)
    kw["bound"].write_text(json.dumps({"a1": 2, "a2": 3}))
    run = Nft(chains={"a1": "a1", "a2": None})
    assert egress.attach(run=run, **kw) == (["a1", "a2"], [], [])
    assert len(run.scripts) == 1                                     # a1 is bound (and recorded): not touched
    script = run.scripts[0].splitlines()
    assert script[:3] == ["flush chain netdev swirlgate egress_a2", "delete chain netdev swirlgate egress_a2",
                          'add chain netdev swirlgate egress_a2 { type filter hook egress device "a2" priority filter; '
                          'policy accept; }']
    assert "egress_a1" not in run.scripts[0]
    assert json.loads(kw["bound"].read_text()) == {"a1": 2, "a2": 3}


def test_a_missing_chain_is_added_without_a_delete(tmp_path):
    kw = box(tmp_path)
    run = Nft(chains={})
    assert egress.attach(run=run, **kw)[0] == ["a1", "a2"]
    assert all(not s.startswith(("flush", "delete")) for s in run.scripts) and len(run.scripts) == 2


def test_a_chain_on_another_device_or_on_an_earlier_device_of_the_name_is_made_again(tmp_path):
    kw = box(tmp_path)
    kw["bound"].write_text(json.dumps({"a1": 2, "a2": 7}))           # a2 was attached when its ifindex was 7
    run = Nft(chains={"a1": ["a1", "zz"], "a2": "a2"})
    assert egress.attach(run=run, **kw)[0] == ["a1", "a2"]
    assert [s.splitlines()[1] for s in run.scripts] == ["delete chain netdev swirlgate egress_a1",
                                                        "delete chain netdev swirlgate egress_a2"]
    assert json.loads(kw["bound"].read_text()) == {"a1": 2, "a2": 3}


def test_a_bound_chain_with_no_record_is_made_again_and_recorded(tmp_path):
    """The record, not the name, proves the chain is on this device (kernel 6.12 lists a renamed device under its new
    name, but nothing in the listing says the device was not made again): a chain attached with no record is made
    again once, then recorded and left alone."""
    kw = box(tmp_path)
    run = Nft(chains={"a1": "a1", "a2": "a2"})
    assert egress.attach(run=run, **kw) == (["a1", "a2"], [], [])
    assert [x.splitlines()[1] for x in run.scripts] == ["delete chain netdev swirlgate egress_a1",
                                                         "delete chain netdev swirlgate egress_a2"]
    assert json.loads(kw["bound"].read_text()) == {"a1": 2, "a2": 3}
    run = Nft(chains={"a1": "a1", "a2": "a2"})
    assert egress.attach(run=run, **kw) == (["a1", "a2"], [], []) and run.scripts == []     # idempotent


def test_a_renamed_device_then_a_new_device_of_the_name_is_never_adopted(tmp_path):
    """With the listing a kernel that kept the old name would give: a2 renamed away (its hook goes with it, the
    listing still says a2), a "move" event, then another device takes the name a2: the record says GONE, so the
    chain is made again for the new device. Kernel 6.12's own listing: the next test."""
    import shutil
    kw = box(tmp_path)
    kw["bound"].write_text(json.dumps({"a1": 2, "a2": 3}))
    shutil.rmtree(kw["sys_net"] / "a2")
    assert egress.attach(run=Nft(chains={"a1": "a1", "a2": "a2"}), **kw) == (["a1"], ["a2"], [])
    assert json.loads(kw["bound"].read_text())["a2"] == egress.GONE
    (kw["sys_net"] / "a2").mkdir()
    (kw["sys_net"] / "a2" / "ifindex").write_text("4\n")
    run = Nft(chains={"a1": "a1", "a2": "a2"})
    assert egress.verdicts(path=kw["path"], sys_net=kw["sys_net"], bound=kw["bound"], run=run)["a2"] == "stale"
    egress.attach(run=run, **kw)
    assert len(run.scripts) == 1 and "delete chain netdev swirlgate egress_a2" in run.scripts[0]
    assert json.loads(kw["bound"].read_text()) == {"a1": 2, "a2": 4}


def test_on_kernel_6_12_a_renamed_devices_chain_lists_its_new_name_and_moves_to_the_new_device(tmp_path):
    """After `ip link set a2 name a2x` the chain egress_a2 lists `"dev": "a2x"`. While no a2 exists nothing happens (the record says GONE after the move event); a new a2 finds
    the chain `elsewhere`: it is deleted and made for the new device (the renamed one has none then)."""
    import shutil
    kw = box(tmp_path)
    kw["bound"].write_text(json.dumps({"a1": 2, "a2": 3}))
    shutil.rmtree(kw["sys_net"] / "a2")
    run = Nft(chains={"a1": "a1", "a2": "a2x"})
    assert egress.attach(run=run, **kw) == (["a1"], ["a2"], []) and run.scripts == []
    (kw["sys_net"] / "a2").mkdir()
    (kw["sys_net"] / "a2" / "ifindex").write_text("4\n")
    assert egress.verdicts(path=kw["path"], sys_net=kw["sys_net"], bound=kw["bound"], run=run)["a2"] == "elsewhere"
    egress.attach(run=run, **kw)
    assert len(run.scripts) == 1 and "delete chain netdev swirlgate egress_a2" in run.scripts[0]
    assert json.loads(kw["bound"].read_text()) == {"a1": 2, "a2": 4}


def test_a_refusal_with_no_netdev_table_in_the_kernel_is_nothing(tmp_path):
    """udev at boot before the firewall unit: the rendered file is there, the kernel table is not."""
    kw = box(tmp_path)
    assert egress.attach(run=Nft(fail="egress_", table=False), **kw) == ([], [], [])


def test_attach_never_touches_a_device_that_was_not_asked_for(tmp_path):
    kw = box(tmp_path)
    run = Nft(chains={"a1": None, "a2": None})
    assert egress.attach("a2", run=run, **kw) == (["a2"], [], [])
    assert len(run.scripts) == 1 and "egress_a1" not in run.scripts[0]


def test_a_device_gone_while_it_is_attached_is_absent_not_refused(tmp_path):
    kw = box(tmp_path)

    class Gone(Nft):
        def __call__(self, argv, input=None):
            if input and "egress_a2" in input:                       # udev's next event removes it meanwhile
                import shutil
                shutil.rmtree(kw["sys_net"] / "a2")
                return subprocess.CompletedProcess(argv, 1, "", "Error: No such file or directory")
            return super().__call__(argv, input)
    kw["bound"].write_text(json.dumps({"a2": 3}))
    assert egress.attach(run=Gone(chains={"a2": None}), **kw) == (["a1"], ["a2"], [])
    assert json.loads(kw["bound"].read_text()) == {"a1": 2, "a2": egress.GONE}


def test_a_device_replaced_while_it_is_attached_is_not_recorded(tmp_path):
    """The chain bound whichever device had the name at the commit: no proof, so the next look makes it again."""
    kw = box(tmp_path)

    class Replaced(Nft):
        def __call__(self, argv, input=None):
            if input and "egress_a1" in input:
                (kw["sys_net"] / "a1" / "ifindex").write_text("9\n")
            return super().__call__(argv, input)
    egress.attach(run=Replaced(chains={}), **kw)
    assert json.loads(kw["bound"].read_text()) == {"a1": egress.GONE, "a2": 3}
    run = Nft(chains={"a1": "a1", "a2": "a2"})
    egress.attach(run=run, **kw)
    assert len(run.scripts) == 1 and "delete chain netdev swirlgate egress_a1" in run.scripts[0]


def test_without_a_listing_every_block_is_loaded_as_it_is(tmp_path):
    """nft could not list the chains: each block loads with its own `add chain … device` (kernel 6.12 re-binds a
    detached chain with it) and never a delete."""
    kw = box(tmp_path)
    run = Nft(chains=None)
    assert egress.attach(run=run, **kw)[0] == ["a1", "a2"]
    assert len(run.scripts) == 2 and all(s.startswith("add chain") for s in run.scripts)


def test_attach_takes_the_lock(tmp_path, monkeypatch):
    kw = box(tmp_path)
    taken = []
    real = egress.fcntl.flock
    monkeypatch.setattr(egress.fcntl, "flock", lambda fd, op: (taken.append(op), real(fd, op)))
    egress.attach(run=Nft(), **kw)
    assert taken == [egress.fcntl.LOCK_EX | egress.fcntl.LOCK_NB] and kw["lock"].exists()


def test_a_lock_held_too_long_is_given_up(tmp_path, monkeypatch):
    kw = box(tmp_path)
    monkeypatch.setattr(egress, "LOCK_WAIT_S", 0)

    def busy(fd, op):
        raise BlockingIOError
    monkeypatch.setattr(egress.fcntl, "flock", busy)
    assert egress.attach(run=Nft(), **kw)[0] == ["a1", "a2"]


def test_verdicts_name_each_existing_devices_state(tmp_path):
    kw = box(tmp_path, devices=("a1", "a2"))
    kw["bound"].write_text(json.dumps({"a2": 5}))
    run = Nft(chains={"a2": "a2"})
    assert egress.verdicts(path=kw["path"], sys_net=kw["sys_net"], bound=kw["bound"], run=run) == {
        "a1": "missing", "a2": "stale"}
    run = Nft(chains={"a1": None, "a2": "zz"})
    assert egress.verdicts(path=kw["path"], sys_net=kw["sys_net"], bound=kw["bound"], run=run) == {
        "a1": "detached", "a2": "elsewhere"}
    assert egress.verdicts(path=kw["path"], sys_net=kw["sys_net"], bound=kw["bound"], run=Nft(chains=None)) is None


def test_reload_is_one_transaction_with_the_chains_and_the_refills(tmp_path):
    """The ruleset's replacement removes the chains and empties the sets; loaded in steps, there is a moment
    with neither. One transaction: the ruleset, the chain of each device that exists, then the sets' refills."""
    kw = box(tmp_path, devices=("a1",))
    (tmp_path / "bound.json").write_text('{"a1": 9, "a2": 3}\n')     # an earlier attach's record
    run = Nft()
    sets = [("blockfeed", lambda: "flush set inet swirlgate block_v4\n"),
            ("actions", lambda: "add element inet swirlgate act_isolate { 02:00:00:00:00:99 timeout 600s }\n")]
    assert egress.reload(run=run, sets=sets, **kw) == []
    assert len(run.scripts) == 1
    script = run.scripts[0]
    assert script.startswith(kw["rendered"].read_text())
    assert 'add chain netdev swirlgate egress_a1 { type filter hook egress device "a1"' in script
    assert "egress_a2" not in script                                # its device does not exist
    tail = script[len(kw["rendered"].read_text()):]
    assert tail.index("egress_a1") < tail.index("flush set inet swirlgate block_v4") < tail.index("act_isolate {")
    # bound now at the ifindex it was loaded at; a2's old chain went with the old table
    assert egress.bound_record(kw["bound"]) == {"a1": 2, "a2": egress.GONE}
    assert egress.verdicts(run=Nft(chains={"a1": "a1"}), path=kw["path"], sys_net=kw["sys_net"],
                           bound=kw["bound"]) == {"a1": "bound"}


REFILL = "add element inet swirlgate act_isolate { 02:00:00:00:00:99 timeout 600s }\n"


class Kernel:
    """`nft -f -` as the kernel takes it: a transaction is refused whole (nothing changes) when `refuse(script)`
    says why; a taken one that replaces the ruleset is recorded with whether it carried the refill, so a test can
    tell whether the sets were ever loaded empty under the new ruleset."""

    def __init__(self, ruleset, refuse, chains=()):
        self.ruleset, self.refuse, self.scripts, self.taken = ruleset, refuse, [], []
        self.chains = {} if chains == () else chains

    def __call__(self, argv, input=None):
        if argv[1:3] == ["list", "table"]:
            return subprocess.CompletedProcess(argv, 0, "", "")
        if "-j" in argv:
            items = [{"chain": {"family": "netdev", "table": "swirlgate", "name": f"egress_{d}", "dev": d}}
                     for d in self.chains]
            return subprocess.CompletedProcess(argv, 0, json.dumps({"nftables": items}), "")
        self.scripts.append(input)
        why = self.refuse(input or "")
        if why:
            return subprocess.CompletedProcess(argv, 1, "", why)
        self.taken.append(input)
        return subprocess.CompletedProcess(argv, 0, "", "")

    def replacements(self):
        return [t for t in self.taken if t.startswith(self.ruleset)]


def _gone(kw, dev):
    import shutil
    shutil.rmtree(kw["sys_net"] / dev)


def test_a_device_that_vanishes_once_is_left_out_and_the_one_transaction_retried(tmp_path):
    """A VLAN device deleted between the reload's look and its load makes nft refuse the whole transaction. Falling
    back to steps would leave a window with every isolation open, so the reload looks again and retries."""
    kw = box(tmp_path)
    ruleset = kw["rendered"].read_text()

    def refuse(script):
        if 'device "a2"' in script:
            _gone(kw, "a2")                             # it went away while nft was loading
            return ("Error: Could not process rule: No such file or directory\n"
                    'add chain netdev swirlgate egress_a2 { type filter hook egress device "a2" priority filter; }')
        return None
    run = Kernel(ruleset, refuse)
    assert egress.reload(run=run, sets=[("actions", lambda: REFILL)], **kw) == []
    assert len(run.scripts) == 2 and len(run.taken) == 1             # refused once, then the one transaction
    taken = run.taken[0]
    assert taken.startswith(ruleset) and "egress_a1" in taken and "egress_a2" not in taken and REFILL in taken
    assert egress.bound_record(kw["bound"]) == {"a1": 2}


def test_a_device_that_keeps_vanishing_ends_in_steps_that_never_empty_the_sets(tmp_path):
    """A device made again with a new ifindex at every try: the tries run out, then the steps. The first step is the
    ruleset with its refills (no chain), so no taken ruleset ever lacks the sets' contents; the chains after."""
    kw = box(tmp_path)
    ruleset = kw["rendered"].read_text()
    n = [10]

    def refuse(script):
        if 'device "a2"' in script:
            n[0] += 1
            (kw["sys_net"] / "a2" / "ifindex").write_text(f"{n[0]}\n")     # deleted and made again meanwhile
            return "Error: Could not process rule: No such file or directory\negress_a2"
        return None
    run = Kernel(ruleset, refuse)
    problems = egress.reload(run=run, sets=[("actions", lambda: REFILL)], **kw)
    assert problems[0].startswith("the ruleset with its egress chains and sets in one transaction was refused")
    assert problems[0].endswith("loaded in steps")
    tries = [s for s in run.scripts if s.startswith(ruleset) and "egress_" in s]
    assert len(tries) == egress.RELOAD_TRIES                          # bounded
    assert run.replacements() and all(REFILL in t for t in run.replacements())    # never an empty set
    assert all("egress_" not in t for t in run.replacements())        # the step: the ruleset + sets, no chain
    assert any("egress_a1" in t and not t.startswith(ruleset) for t in run.taken)  # the chains after it
    assert any("egress_a2 was not loaded" in p for p in problems)    # still refused on its own: said


def test_a_transaction_refused_for_another_reason_is_not_retried_and_the_steps_keep_what_fits(tmp_path):
    """A refusal that names no chain and where no device moved (a refill that does not fit the new ruleset): no
    pointless retries; the ruleset with the refills that fit, the others on their own (and refused: said)."""
    kw = box(tmp_path)
    ruleset = kw["rendered"].read_text()
    bad = "add element inet swirlgate block_v4 { 192.0.2.1 }\n"
    run = Kernel(ruleset, lambda s: "Error: No such file or directory\nblock_v4" if bad in s else None)
    problems = egress.reload(run=run, sets=[("blockfeed", lambda: bad), ("actions", lambda: REFILL)], **kw)
    assert len([s for s in run.scripts if s.startswith(ruleset) and "egress_" in s]) == 1
    assert problems[0].endswith("loaded in steps")
    assert run.replacements() and all(REFILL in t and bad not in t for t in run.replacements())
    assert any(p.startswith("blockfeed: nft refused the refill") for p in problems)
    assert egress.bound_record(kw["bound"]) == {"a1": 2, "a2": 3}


def test_a_chain_refused_while_its_device_is_there_is_dropped_not_the_transaction(tmp_path):
    """A chain nft names in its refusal, its device still there: the ruleset and sets go in one transaction
    without it, the chain on its own after; a problem says so (not "in steps": the sets were never empty)."""
    kw = box(tmp_path)
    ruleset = kw["rendered"].read_text()
    run = Kernel(ruleset, lambda s: "Error: Could not process rule: Device or resource busy\negress_a2 { ..."
                 if 'device "a2"' in s else None)
    problems = egress.reload(run=run, sets=[("actions", lambda: REFILL)], **kw)
    assert len(run.replacements()) == 1
    t = run.replacements()[0]
    assert REFILL in t and "egress_a1" in t and "egress_a2" not in t
    assert len(problems) == 1 and "egress_a2 was refused in the reload's transaction" in problems[0]
    assert "not loaded on its own either" in problems[0] and "steps" not in problems[0]
    assert egress.bound_record(kw["bound"]) == {"a1": 2, "a2": egress.GONE}


def test_a_ruleset_refused_in_every_form_leaves_the_old_one_whole(tmp_path):
    kw = box(tmp_path)
    ruleset = kw["rendered"].read_text()
    run = Kernel(ruleset, lambda s: "Error: syntax error" if s.startswith(ruleset) else None)
    problems = egress.reload(run=run, sets=[("actions", lambda: REFILL)], **kw)
    assert run.taken == []                                            # nothing loaded: the old ruleset stands
    assert problems[0].endswith("loaded in steps") and problems[-1] == "nft refused the ruleset: Error: syntax error"


def test_a_device_refused_by_name_only_in_its_device_field_goes_straight_to_steps(tmp_path):
    # the refusal names no chain and no device moved: straight to the steps, the refill with the ruleset
    kw = box(tmp_path)
    run = Nft(fail='device "a2"')
    problems = egress.reload(run=run, sets=[("actions", lambda: REFILL)], **kw)
    assert problems[0].endswith("loaded in steps")
    assert run.scripts[1] == kw["rendered"].read_text() + REFILL      # the ruleset and its refill
    assert any("egress_a2 was not loaded" in p for p in problems)
    assert egress.bound_record(kw["bound"]).get("a1") == 2


def test_a_refill_that_cannot_be_built_loads_its_carry_over_instead(tmp_path):
    """When the ledger cannot be read, the part's carry-over (the kernel's current elements) goes into the same
    transaction instead of leaving every act_isolate empty, and the problem says so."""
    kw = box(tmp_path)
    ruleset = kw["rendered"].read_text()

    def broken():
        raise RuntimeError("database is locked")
    kept = "add element inet swirlgate act_isolate { 02:00:00:00:00:98 timeout 1500s }\n"
    run = Kernel(ruleset, lambda s: None)
    problems = egress.reload(run=run, sets=[("actions", broken, lambda e: (kept, f"kept ({e})"))], **kw)
    assert len(run.taken) == 1 and kept in run.taken[0]
    assert problems == ["actions: kept (database is locked)"]


def test_the_problem_says_both_without_a_carry_over_too(tmp_path):
    kw = box(tmp_path)

    def broken():
        raise RuntimeError("database is locked")

    def no_carry(e):
        raise RuntimeError("no table")
    problems = egress.reload(run=Nft(), sets=[("actions", broken, no_carry)], **kw)
    assert problems == ["actions: its sets were not refilled: database is locked; and their current contents "
                        "could not be kept: no table"]


def test_a_refill_that_cannot_be_built_does_not_cost_the_ruleset(tmp_path):
    kw = box(tmp_path)

    def broken():
        raise ValueError("database is locked")
    run = Nft()
    problems = egress.reload(run=run, sets=[("actions", broken)], **kw)
    assert len(run.scripts) == 1 and "egress_a1" in run.scripts[0]
    assert problems == ["actions: its sets were not refilled: database is locked"]


def test_the_firewall_reload_list_is_the_one_transaction():
    assert firewall.MODULE.reload({firewall.PATH}) == [["python3", "-m", "swirlgate.egress", "reload"]]
    assert firewall.MODULE.reload({firewall.EGRESS}) == [["python3", "-m", "swirlgate.egress", "reload"]]
    assert firewall.MODULE.reload(set()) == []
