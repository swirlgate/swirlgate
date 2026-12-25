"""Which `swirlgate-priv` verbs read standard input is a fact of the verb table (`swirlgate/verbs.py`).

`swirlgate priv` hands the caller's input on by that table, `swirlgate-priv` reads stdin only for the verbs it
marks, and every verb that takes a secret refuses no input and, where it cannot clear, an empty value: a pipe
that came up empty must never remove or replace a stored secret by nothing."""
import ast
import contextlib
import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

from swirlgate import cli, config, priv, privsock, verbs
from swirlgate.apply import Paths
from tests.test_brain_model import GRANTS, LAN_BRAIN

NOTIFY = '\n[[notify]]\nname = "phone"\nkind = "telegram"\nchat = "100200300"\n'
TUNNEL = ('\n[[ipsec]]\nname = "office"\nzone = "lab"\nremote = "203.0.113.9"\n'
          'local_subnets = ["192.168.40.0/24"]\nremote_subnets = ["10.20.0.0/24"]\n')
MODEL = '\n[brain.model]\napi = "anthropic"\nurl = "https://api.example.net/v1"\nmodel = "big-one"\nallow_external = true\n'
PPPOE = ('\n[[port]]\nname = "lan7"\nmac = "02:00:00:00:00:07"\n'
         '\n[[port]]\nname = "lan8"\nmac = "02:00:00:00:00:08"\n'
         '\n[[network]]\nname = "wana"\nports = ["lan7"]\nproto = "pppoe"\nusername = "a@isp.example"\nzone = "wan"\n'
         '\n[[network]]\nname = "wanb"\nports = ["lan8"]\nproto = "pppoe"\nusername = "b@isp.example"\nzone = "wan"\n'
         '\n[multiwan]\n')
PROVIDER = next(iter(config.ACME_PROVIDERS))

# verb → (arguments, a value the verb stores)
SECRET_VERBS = {
    "notify-secret": (["phone"], "123456:FAKE-token_for-tests"),
    "brain-model-key": ([], "test-key-NOT-a-real-secret-0123"),
    "acme-secret": ([PROVIDER], "token-for-tests-0123456"),
    "ddns-secret": ([], "ddns-token-for-tests-0123456"),
    "ups-secret": ([], "nut-password-for-tests"),
    "ipsec-psk": (["office"], "a-long-enough-pre-shared-key-2026"),
    "pppoe-password": ([], "pw-for-tests"),
    "pppoe-network-password": (["wanb"], "pw-for-tests"),
    "suricata-source-secret": (["et/pro"], "https://example.com/activate/AbC123"),
    "crowdsec-enroll": ([], "enrollment-key-for-tests"),
}
STORING = [v for v in SECRET_VERBS if v != "crowdsec-enroll"]      # enrol needs a running engine: nothing stored
CLEARING = [v for v in SECRET_VERBS if verbs.VERBS[v].clears]
NOT_CLEARING = [v for v in SECRET_VERBS if not verbs.VERBS[v].clears]


class Runner:
    def __call__(self, argv, **kw):
        return subprocess.CompletedProcess(argv, 0, "", "")


@pytest.fixture
def box(tmp_path):
    p = Paths(root=tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(LAN_BRAIN + GRANTS + MODEL + NOTIFY + TUNNEL + PPPOE)
    return p


def ask(box, verb, text, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(text))
    args = SECRET_VERBS[verb][0]
    code = priv.main([verb, *args], paths=box, run=Runner())
    return code, capsys.readouterr().out


def tree(box):
    return {str(p.relative_to(box.root)): p.read_bytes() for p in box.root.rglob("*")
            if p.is_file() and p != box.running}


def seed(box, verb, monkeypatch, capsys):
    value = SECRET_VERBS[verb][1]
    assert ask(box, verb, value + "\n", monkeypatch, capsys)[0] == 0
    return tree(box)


# --- the table is the one list ---------------------------------------------------------------

def test_the_secret_verbs_here_are_every_verb_the_table_marks_as_taking_a_secret():
    assert {n for n, v in verbs.VERBS.items() if v.stdin == verbs.STDIN_SECRET} == set(SECRET_VERBS)


def test_a_verb_that_says_stdin_in_its_description_is_marked():
    assert [n for n, v in verbs.VERBS.items() if "STDIN" in v.desc and not v.stdin] == []


def test_only_a_secret_verb_can_clear():
    assert [n for n, v in verbs.VERBS.items() if v.clears and v.stdin != verbs.STDIN_SECRET] == []


BY_VARIABLE = {"_rollback": priv.ROLLBACK_VERBS, "_accept": ("doctor-accept", "doctor-withdraw"),
               "_pairing_actor": ("addon-install", "addon-remove")}


def test_the_helper_reads_stdin_in_one_place_and_only_for_the_marked_verbs():
    """Every `sys.stdin` in priv.py is inside `_stdin`, and the verbs named at its call sites are the table's
    marked ones: a verb added with a read the table does not know of fails here, and at run time in `_stdin`.
    Three functions serve several verbs and pass the verb on as a variable; BY_VARIABLE names theirs."""
    tree_ = ast.parse(Path(priv.__file__).read_text())
    outside, named = [], set()
    stdin_fn = next(n for n in ast.walk(tree_) if isinstance(n, ast.FunctionDef) and n.name == "_stdin")
    inside = {id(n) for n in ast.walk(stdin_fn)}
    owner = {id(n): fn.name for fn in ast.walk(tree_) if isinstance(fn, ast.FunctionDef) for n in ast.walk(fn)}
    for n in ast.walk(tree_):
        if isinstance(n, ast.Attribute) and n.attr == "stdin" and isinstance(n.value, ast.Name) \
                and n.value.id == "sys" and id(n) not in inside:
            outside.append(n.lineno)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("_stdin", "_actor", "_secret"):
            first = n.args[0]
            if isinstance(first, ast.Constant):
                named.add(first.value)
            else:
                assert isinstance(first, ast.Name) and first.id == "verb", ast.dump(n)
                if owner[id(n)] in ("_actor", "_secret"):       # the wrappers: their own callers are judged
                    continue
                assert owner[id(n)] in BY_VARIABLE, f"{owner[id(n)]} passes a verb on: name its verbs in BY_VARIABLE"
                named |= set(BY_VARIABLE[owner[id(n)]])
    assert outside == []
    assert named == {n for n, v in verbs.VERBS.items() if v.stdin}


def test_an_unmarked_verb_may_not_read_stdin():
    with pytest.raises(RuntimeError, match="does not say so"):
        priv._stdin("state")


# --- the helper: a secret verb refuses no input, and nothing it stores is touched ------------------

@pytest.mark.parametrize("verb", STORING)
def test_no_input_changes_nothing_and_says_so(box, verb, monkeypatch, capsys):
    before = seed(box, verb, monkeypatch, capsys)
    code, out = ask(box, verb, "", monkeypatch, capsys)
    assert code == 2 and "got no input" in json.loads(out)["error"]
    assert "nothing was changed" in out and SECRET_VERBS[verb][1] not in out
    assert tree(box) == before


@pytest.mark.parametrize("verb", NOT_CLEARING)
def test_an_empty_line_is_refused_where_nothing_can_be_cleared(box, verb, monkeypatch, capsys):
    before = seed(box, verb, monkeypatch, capsys) if verb in STORING else None
    code, out = ask(box, verb, "\n", monkeypatch, capsys)
    assert code == 2 and "empty value" in json.loads(out)["error"]
    if before is not None:
        assert tree(box) == before


@pytest.mark.parametrize("verb", CLEARING)
def test_an_empty_line_removes_where_the_table_says_it_clears(box, verb, monkeypatch, capsys):
    seed(box, verb, monkeypatch, capsys)
    code, out = ask(box, verb, "\n", monkeypatch, capsys)
    assert code == 0 and json.loads(out)["set"] is False
    assert tree(box) == {}
    assert "send an empty line" in json.loads(ask(box, verb, "", monkeypatch, capsys)[1])["error"]


def test_the_refusal_of_no_input_comes_before_any_other_check(box, monkeypatch, capsys):
    code, out = ask(box, "crowdsec-enroll", "", monkeypatch, capsys)
    assert code == 2 and "got no input" in json.loads(out)["error"]


# --- `swirlgate priv`: the caller's input follows the table ------------------------------------

class Helper:
    """privsock.request replaced: records (argv, input), answers like the helper does."""
    def __init__(self, monkeypatch, code=0, out="{}", err=""):
        self.calls, self.answer = [], (code, out, err)
        monkeypatch.setattr(privsock, "request", self)
        monkeypatch.setattr("os.geteuid", lambda: 0)

    def __call__(self, argv, input=""):
        self.calls.append((argv, input))
        return self.answer


def typed(monkeypatch, text):
    monkeypatch.setattr("sys.stdin", io.StringIO(text))


@pytest.mark.parametrize("verb", [v for v in SECRET_VERBS if verbs.VERBS[v].console])
def test_the_typed_secret_reaches_the_helper(verb, monkeypatch, capsys):
    h = Helper(monkeypatch, out='{"set": true}')
    typed(monkeypatch, "typed-value-0000\n")
    assert cli.main(["priv", verb, *SECRET_VERBS[verb][0]]) == 0
    assert h.calls == [([verb, *SECRET_VERBS[verb][0]], "typed-value-0000\n")]
    assert "typed-value-0000" not in capsys.readouterr().out


@pytest.mark.parametrize("verb", [v for v in SECRET_VERBS if verbs.VERBS[v].console])
def test_no_input_is_refused_before_the_helper_is_asked(verb, monkeypatch, capsys):
    h = Helper(monkeypatch)
    typed(monkeypatch, "")
    assert cli.main(["priv", verb, *SECRET_VERBS[verb][0]]) == 2
    assert h.calls == [] and "got none" in capsys.readouterr().err


@pytest.mark.parametrize("verb", [v for v in NOT_CLEARING if verbs.VERBS[v].console])
def test_an_empty_line_is_refused_by_a_verb_that_cannot_clear(verb, monkeypatch, capsys):
    h = Helper(monkeypatch)
    typed(monkeypatch, "\n")
    assert cli.main(["priv", verb, *SECRET_VERBS[verb][0]]) == 2
    assert h.calls == [] and "empty value" in capsys.readouterr().err


@pytest.mark.parametrize("verb", CLEARING)
def test_an_empty_line_goes_on_where_it_clears(verb, monkeypatch):
    h = Helper(monkeypatch, out='{"set": false}')
    typed(monkeypatch, "\n")
    assert cli.main(["priv", verb, *SECRET_VERBS[verb][0]]) == 0
    assert h.calls == [([verb, *SECRET_VERBS[verb][0]], "\n")]


def test_a_verb_the_console_may_not_ask_for_reads_nothing(monkeypatch):
    """The socket refuses it; reading a secret first would only lose what was typed."""
    h = Helper(monkeypatch, code=2, err="swirlgate-priv: refused: verb not allowed here: 'suricata-source-secret'\n")

    class Untouched(io.StringIO):
        def read(self, *a):
            raise AssertionError("stdin was read")
    monkeypatch.setattr("sys.stdin", Untouched("x\n"))
    assert cli.main(["priv", "suricata-source-secret", "et/pro"]) == 2
    assert h.calls == [(["suricata-source-secret", "et/pro"], "")]


def test_a_verb_that_reads_no_stdin_is_not_given_any(monkeypatch):
    h = Helper(monkeypatch)

    class Untouched(io.StringIO):
        def read(self, *a):
            raise AssertionError("stdin was read")
    monkeypatch.setattr("sys.stdin", Untouched("x\n"))
    assert cli.main(["priv", "state"]) == 0
    assert h.calls == [(["state"], "")]


def test_a_request_verb_gets_the_json_typed_in(monkeypatch):
    h = Helper(monkeypatch, out='{"action": {}}')
    body = '{"kind": "block_ip", "target": "203.0.113.7"}'
    typed(monkeypatch, body)
    assert cli.main(["priv", "action-add"]) == 0
    assert h.calls == [(["action-add"], body)]


@pytest.mark.parametrize("argv", [["action-release", "4"], ["snapshots-rollback", "3"], ["snapshots-rollback-cancel"],
                                  ["snapshots-drop-old-root", "old"]])
def test_an_actor_verb_names_who_asked(argv, monkeypatch):
    h = Helper(monkeypatch)
    monkeypatch.setattr(cli, "_who", lambda: "root")
    typed(monkeypatch, "")
    cli.main(["priv", *argv])
    assert h.calls == [(argv, "root\n")]


def test_a_cursor_comes_from_a_pipe_and_not_from_a_terminal(monkeypatch):
    h = Helper(monkeypatch)
    typed(monkeypatch, "s=abc;i=1\n")
    cli.main(["priv", "ssh-failures"])

    class Tty(io.StringIO):
        def isatty(self):
            return True
    monkeypatch.setattr("sys.stdin", Tty("never read\n"))
    cli.main(["priv", "ssh-failures"])
    assert h.calls == [(["ssh-failures"], "s=abc;i=1\n"), (["ssh-failures"], "")]


# --- the two ends together: what the admin typed is what the helper stores ----------------------

def through_the_helper(box):
    """privsock.request that runs swirlgate-priv in this process, the input on its stdin."""
    def request(argv, input=""):
        out, old = io.StringIO(), sys.stdin
        sys.stdin = io.StringIO(input)
        try:
            with contextlib.redirect_stdout(out):
                code = priv.main(argv, paths=box, run=Runner())
        finally:
            sys.stdin = old
        return code, out.getvalue(), ""
    return request


def test_a_secret_typed_after_swirlgate_priv_is_the_one_stored(box, monkeypatch, capsys):
    """The report that started this: with the input lost, `swirlgate priv notify-secret` removed the secret."""
    monkeypatch.setattr(privsock, "request", through_the_helper(box))
    stored = box.root / "etc/swirlgate/notify/phone.secret"
    for text, expect in (("first-secret-0123\n", "first-secret-0123\n"), ("second-secret-0123\n", "second-secret-0123\n")):
        monkeypatch.setattr("sys.stdin", io.StringIO(text))
        assert cli.main(["priv", "notify-secret", "phone"]) == 0
        assert stored.read_text() == expect
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert cli.main(["priv", "notify-secret", "phone"]) == 2
    assert stored.read_text() == "second-secret-0123\n"
    monkeypatch.setattr("sys.stdin", io.StringIO("\n"))
    assert cli.main(["priv", "notify-secret", "phone"]) == 0
    assert not stored.exists()


def test_the_socket_carries_the_input_of_every_marked_verb():
    for name, v in verbs.VERBS.items():
        if v.stdin and v.console:
            argv = [name, *(["x"] * v.args)]
            assert privsock.check_request(json.dumps({"argv": argv, "input": "i\n"}).encode(),
                                          read_only=v.read_only)[1] == "i\n"


def test_a_session_password_is_refused_for_a_network_that_is_not_one_of_several(box, monkeypatch, capsys):
    """pppoe-network-password is for a box that runs several PPPoE sessions: a name that is no PPPoE network, and any
    name on a box with one session, are refused and nothing is stored."""
    for name in ("wan", "nosuch"):
        monkeypatch.setattr("sys.stdin", io.StringIO("pw-for-tests\n"))
        code = priv.main(["pppoe-network-password", name], paths=box, run=Runner())
        assert code == 2 and "no PPPoE network of that name" in capsys.readouterr().out
    box.running.write_text(LAN_BRAIN + GRANTS + MODEL + NOTIFY + TUNNEL)
    monkeypatch.setattr("sys.stdin", io.StringIO("pw-for-tests\n"))
    assert priv.main(["pppoe-network-password", "wana"], paths=box, run=Runner()) == 2
    assert not list((box.root / "etc/swirlgate").glob("pppoe-*.secret"))
