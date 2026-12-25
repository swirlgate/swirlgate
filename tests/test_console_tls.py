"""[console]: the config keys, the rendered settings, and the certificate logic of
swirlgate/console_cert.py — issuing, renewing and deploying — against a temp tree and a fake certbot."""
import json
import subprocess
from pathlib import Path

import pytest

from swirlgate import acme_secret, apply, config, console_cert
from swirlgate.modules import console_tls
from tests.golden_util import assert_same, golden


def _errors(text: str) -> list[str]:
    cfg, errors = config.loads(text)
    return [str(e) for e in errors if str(e).startswith("console")]


ACME = '[console]\ntls = "acme"\nname = "fw.example.net"\n'


# --- config ------------------------------------------------------------------------------------

def test_no_section_is_self_signed_and_renders_no_settings():
    cfg, errors = config.loads("")
    assert errors == [] and cfg.console is None
    assert set(console_tls.MODULE.render(cfg)) == {console_tls.NAMES}


def test_acme_needs_a_name_and_the_defaults_are_the_production_ca():
    assert _errors('[console]\ntls = "acme"\n') == ["console.name: required when tls = \"acme\": the name the certificate is issued for"]
    cfg, errors = config.loads(ACME)
    assert errors == []
    c = cfg.console
    assert (c.provider, c.staging, c.email) == ("cloudflare", False, None)


@pytest.mark.parametrize("name", ["fw", "Fw.example.net", "fw.example.net.", "*.example.net", "a b.example.net",
                                  "fw.example.net/x", "192.0.2.1"])
def test_name_must_be_a_lower_case_fqdn(name):
    assert _errors(f'[console]\ntls = "acme"\nname = "{name}"\n')


def test_keys_belong_to_their_mode():
    assert _errors('[console]\ntls = "banana"\n')
    assert _errors('[console]\ntls = "self-signed"\nstaging = true\n')
    assert _errors('[console]\ntls = "file"\nname = "fw.example.net"\ncert = "/c.pem"\nkey = "/k.pem"\nemail = "a@example.net"\n')
    assert _errors(ACME + 'cert = "/srv/c.pem"\n')
    assert _errors(ACME + 'provider = "nonesuch"\n')
    assert _errors(ACME + 'email = "not an address"\n')
    assert _errors('[console]\ntls = "file"\n')                              # cert and key required
    assert _errors('[console]\ntls = "file"\ncert = "rel.pem"\nkey = "/k.pem"\n')
    assert _errors('[console]\ntls = "file"\ncert = "/same.pem"\nkey = "/same.pem"\n')
    assert _errors(ACME + 'staging = true\nemail = "ops@example.net"\n') == []


def test_unknown_key_is_refused():
    assert _errors('[console]\ntls = "self-signed"\nport = 9\n') == ["console.port: unknown key"]


def test_round_trip_keeps_defaults_out_of_the_file():
    cfg, _ = config.loads(ACME)
    text = config.dumps(cfg)
    assert 'provider' not in text and 'staging' not in text
    assert config.loads(text)[0].console == cfg.console
    cfg2, _ = config.loads(ACME + 'staging = true\nemail = "ops@example.net"\n')
    again = config.loads(config.dumps(cfg2))[0].console
    assert again.staging is True and again.email == "ops@example.net"


# --- the module --------------------------------------------------------------------------------

def test_render_has_no_secret_and_reload_starts_the_unit_without_waiting():
    cfg, _ = config.loads(ACME + 'staging = true\n')
    files = console_tls.MODULE.render(cfg)
    doc = json.loads(files[console_tls.PATH])
    assert doc == {"tls": "acme", "name": "fw.example.net", "provider": "cloudflare", "staging": True, "email": None}
    assert console_tls.MODULE.reload({console_tls.PATH}) == [["systemctl", "start", "--no-block", "swirlgate-cert.service"]]
    assert console_tls.MODULE.reload(set()) == []


ADDRESSED = """
[system]
hostname = "gw"
[[port]]
name = "lan1"
mac = "02:00:5e:00:53:01"
[[port]]
name = "wan1"
mac = "02:00:5e:00:53:02"
[[zone]]
name = "lan"
[[zone]]
name = "wan"
[[network]]
name = "wan"
ports = ["wan1"]
proto = "dhcp"
zone = "wan"
[[network]]
name = "lan"
ports = ["lan1"]
address = "192.0.2.1/24"
ipv6 = "static"
address6 = "2001:db8:0:10::1/64"
zone = "lan"
[[wireguard]]
name = "wg0"
address = "198.51.100.1/24"
address6 = "2001:db8:0:20::1/64"
listen_port = 51820
zone = "lan"
"""


@pytest.mark.parametrize("console", ["", ACME, '[console]\ntls = "file"\ncert = "/c.pem"\nkey = "/k.pem"\n'])
def test_every_mode_renders_the_names_the_config_gives_the_box(console):
    cfg, errors = config.loads(ADDRESSED + console)
    assert errors == []
    doc = json.loads(console_tls.MODULE.render(cfg)[console_tls.NAMES])
    assert doc == {"host": "gw", "addresses": ["192.0.2.1", "2001:db8:0:10::1", "198.51.100.1", "2001:db8:0:20::1"]}


def test_a_config_without_a_host_name_leaves_it_to_the_box():
    """A render says the same on every machine, so it does not look the host name up."""
    cfg, _ = config.loads("")
    assert json.loads(console_tls.MODULE.render(cfg)[console_tls.NAMES]) == {"host": None, "addresses": []}


def test_an_address_is_named_once_and_the_first_64_are_kept():
    cfg = config.Config()
    cfg.wireguard = [config.Wireguard(name=f"wg{i}", address=f"198.51.100.{i // 2 + 1}/32", zone="lan", listen_port=1)
                     for i in range(140)]
    assert len(console_tls.addresses_of(cfg)) == 70
    doc = json.loads(console_tls.MODULE.render(cfg)[console_tls.NAMES])
    assert doc["addresses"] == [f"198.51.100.{i}" for i in range(1, 65)]


def test_changed_names_start_the_unit_without_waiting():
    assert console_tls.MODULE.reload({console_tls.NAMES}) == [["systemctl", "start", "--no-block", "swirlgate-cert.service"]]
    assert len(console_tls.MODULE.reload({console_tls.NAMES, console_tls.PATH})) == 1


def test_the_reference_layout_renders_its_golden_names(home):
    assert_same(console_tls.MODULE.render(home), golden("home", "/run/swirlgate/console-names"))


def _openssl(d: Path, name: str, cn: str = "fw.example.net", days: int = 90) -> tuple[Path, Path]:
    crt, key = d / f"{name}.crt", d / f"{name}.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-days", str(days), "-subj", f"/CN={cn}", "-addext", f"subjectAltName=DNS:{cn}",
                    "-keyout", str(key), "-out", str(crt)], check=True, capture_output=True)
    return crt, key


def test_file_mode_is_checked_at_apply(tmp_path, monkeypatch):
    monkeypatch.setattr(console_tls, "_judges", lambda: True)           # apply runs as root
    crt, key = _openssl(tmp_path, "a")
    other_crt, _ = _openssl(tmp_path, "b")
    ok, _ = config.loads(f'[console]\ntls = "file"\ncert = "{crt}"\nkey = "{key}"\n')
    assert console_tls.MODULE.validate(ok) == []
    missing, _ = config.loads(f'[console]\ntls = "file"\ncert = "{tmp_path}/nope.pem"\nkey = "{key}"\n')
    assert "does not exist" in str(console_tls.MODULE.validate(missing)[0])
    mismatch, _ = config.loads(f'[console]\ntls = "file"\ncert = "{other_crt}"\nkey = "{key}"\n')
    assert "not a matching certificate and key" in str(console_tls.MODULE.validate(mismatch)[0])
    junk = tmp_path / "junk.pem"
    junk.write_text("not pem")
    bad, _ = config.loads(f'[console]\ntls = "file"\ncert = "{junk}"\nkey = "{key}"\n')
    assert console_tls.MODULE.validate(bad)
    monkeypatch.setattr(console_tls, "_judges", lambda: False)          # the console stages as `swirlgate`
    assert console_tls.MODULE.validate(missing) == []
    monkeypatch.setattr(console_tls, "_judges", lambda: True)
    # and apply.render refuses it with the rest of the problems
    with pytest.raises(apply.ApplyError, match="console.cert"):
        apply.render(bad, [console_tls.MODULE])


def test_the_module_is_registered():
    from swirlgate.modules import all_modules
    assert console_tls.MODULE in all_modules()


# --- the certificate logic ---------------------------------------------------------------------

class Box:
    """A temp root with the console's directory, an install-time certificate, and a fake certbot."""

    def __init__(self, tmp: Path):
        self.root = tmp / "root"
        self.src = tmp / "src"
        self.src.mkdir()
        self.console = self.root / console_cert.CONSOLE_DIR
        self.console.mkdir(parents=True)
        crt, key = _openssl(self.src, "install", cn="box")
        (self.console / "tls.crt").write_bytes(crt.read_bytes())
        (self.console / "tls.key").write_bytes(key.read_bytes())
        self.acme = self.root / console_cert.ACME_DIR
        self.cert_days = 90                 # what the fake CA signs for
        self.csr_keys_match: list[bool] = []
        self.calls: list[list[str]] = []
        self.certbot_rc = 0
        self.certbot_out = ""
        self.generation = 0
        self.installed = True

    def settings(self, **kw):
        doc = {"tls": "acme", "name": "fw.example.net", "provider": "cloudflare", "staging": False, "email": None} | kw
        p = self.root / str(console_cert.SETTINGS).lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(doc))

    def token(self, provider="cloudflare", token="tok-1234567890"):
        acme_secret.write(self.root, provider, token)

    def _sign(self, argv):
        """What certbot does with --csr: sign the request's public key (here: with that same key, the
        way a CA's output is simply a certificate for it) and write the three files it was told to."""
        csr = Path(argv[argv.index("--csr") + 1])
        key = console_cert.console_key(self.root)
        want = subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout"], capture_output=True, text=True).stdout
        got = subprocess.run(["openssl", "req", "-in", str(csr), "-noout", "-pubkey"], capture_output=True, text=True).stdout
        self.csr_keys_match.append(want == got and want != "")
        out = Path(argv[argv.index("--fullchain-path") + 1])
        # certbot 4.0 refuses an output path that already exists (FileExistsError), so a renewal must
        # clear the files of the previous issue first
        for flag in ("--fullchain-path", "--cert-path", "--chain-path"):
            if flag in argv and Path(argv[argv.index(flag) + 1]).exists():
                raise FileExistsError(argv[argv.index(flag) + 1])
        subprocess.run(["openssl", "x509", "-req", "-in", str(csr), "-signkey", str(key), "-days", str(self.cert_days),
                        "-copy_extensions", "copy", "-out", str(out)], check=True, capture_output=True)

    def run(self, argv):
        self.calls.append(argv)
        if argv[0] == "dpkg-query":
            return subprocess.CompletedProcess(argv, 0 if self.installed else 1,
                                               "install ok installed" if self.installed else "", "")
        if argv[0] == "certbot":
            if self.certbot_rc == 0 and argv[1] == "certonly":
                try:
                    self._sign(argv)
                except FileExistsError as e:
                    return subprocess.CompletedProcess(argv, 1, "", f"An unexpected error occurred: FileExistsError: {e}")
            return subprocess.CompletedProcess(argv, self.certbot_rc, "", self.certbot_out)
        if argv[0] == "openssl":
            return subprocess.run(argv, capture_output=True, text=True)
        return subprocess.CompletedProcess(argv, 0, "", "")

    def served(self) -> bytes:
        return (self.console / "tls.crt").read_bytes()

    def restarts(self) -> int:
        return sum(1 for c in self.calls if c[0] == "systemd-run")


@pytest.fixture
def box(tmp_path):
    return Box(tmp_path)


def test_first_issue_gets_a_certificate_serves_it_and_restarts_the_console_once(box):
    box.settings()
    box.token()
    before = box.served()
    key_before = (box.console / "tls.key").read_bytes()
    out = console_cert.renew(box.root, box.run)
    assert out == {"ok": True, "action": "issued", "error": None}
    issue = next(c for c in box.calls if c[:2] == ["certbot", "certonly"])
    assert "--dns-cloudflare" in issue and "--csr" in issue and "-d" not in issue and "--cert-name" not in issue
    assert box.csr_keys_match == [True]                    # the request is made from the console's own key
    assert "--staging" not in issue and "--register-unsafely-without-email" in issue
    assert issue[issue.index("--dns-cloudflare-credentials") + 1].endswith("etc/swirlgate/acme.secret")
    assert box.served() == (box.acme / "fullchain.pem").read_bytes() != before
    assert (box.console / "tls.key").read_bytes() == key_before              # the key never changed
    assert box.restarts() == 1
    systemd_run = next(c for c in box.calls if c[0] == "systemd-run")
    assert systemd_run[-3:] == ["systemctl", "restart", "swirlgate-web.service"]
    # the install-time pair is kept, for the way back
    assert (box.root / console_cert.KEEP_DIR / "selfsigned.crt").read_bytes() == before
    st = console_cert.read_state(box.root)
    assert st["ok"] is True and st["action"] == "issued" and st["issued_for"]["name"] == "fw.example.net"


def test_staging_email_and_the_token_never_on_the_command_line(box):
    box.settings(staging=True, email="ops@example.net")
    box.token(token="sekret-token-value")
    console_cert.renew(box.root, box.run)
    issue = next(c for c in box.calls if c[:2] == ["certbot", "certonly"])
    assert "--staging" in issue and issue[issue.index("--email") + 1] == "ops@example.net"
    assert not any("sekret-token-value" in " ".join(c) for c in box.calls)


def test_a_second_run_with_nothing_due_changes_nothing(box):
    box.settings()
    box.token()
    console_cert.renew(box.root, box.run)
    box.calls.clear()
    out = console_cert.renew(box.root, box.run)
    assert out["action"] == "current" and out["ok"]
    assert not any(c[0] == "certbot" for c in box.calls) and box.restarts() == 0


def test_a_certificate_with_under_30_days_left_is_renewed_with_the_same_key(box):
    box.settings()
    box.token()
    box.cert_days = 20                           # what the fake CA signs is already inside the renewal window
    console_cert.renew(box.root, box.run)
    first, key = box.served(), (box.console / "tls.key").read_bytes()
    box.cert_days = 90
    box.calls.clear()
    out = console_cert.renew(box.root, box.run)
    assert out["action"] == "renewed"
    assert box.served() != first and box.served() == (box.acme / "fullchain.pem").read_bytes()
    assert (box.console / "tls.key").read_bytes() == key                    # same key: a paired brain stays paired
    assert box.csr_keys_match == [True, True] and box.restarts() == 1
    box.calls.clear()
    assert console_cert.renew(box.root, box.run)["action"] == "current"     # 90 days now: nothing due
    assert not any(c[0] == "certbot" for c in box.calls)


def test_the_key_is_the_same_across_issue_renewal_the_switch_to_file_and_back_to_self_signed(box):
    import hashlib
    def pub(crt):
        k = subprocess.run(["openssl", "x509", "-in", str(crt), "-pubkey", "-noout"], capture_output=True, text=True).stdout
        return hashlib.sha256(k.encode()).hexdigest()
    install_pub = pub(box.console / "tls.crt")
    box.settings()
    box.token()
    box.cert_days = 20
    console_cert.renew(box.root, box.run)                                   # issue
    assert pub(box.console / "tls.crt") == install_pub
    console_cert.renew(box.root, box.run)                                   # renewal (inside the window)
    assert pub(box.console / "tls.crt") == install_pub
    # a file of the admin's own: another key, on purpose
    crt, key = _openssl(box.src, "own")
    (box.root / "srv").mkdir()
    (box.root / "srv/c.pem").write_bytes(crt.read_bytes())
    (box.root / "srv/k.pem").write_bytes(key.read_bytes())
    box.settings(tls="file", cert="/srv/c.pem", key="/srv/k.pem")
    console_cert.renew(box.root, box.run)
    assert pub(box.console / "tls.crt") != install_pub
    # ... and acme again gets the console's own key back, not the admin's
    box.settings()
    box.cert_days = 90
    console_cert.renew(box.root, box.run)
    assert pub(box.console / "tls.crt") == install_pub
    assert box.csr_keys_match[-1] is True
    (box.root / str(console_cert.SETTINGS).lstrip("/")).unlink()            # back to self-signed
    console_cert.renew(box.root, box.run)
    assert pub(box.console / "tls.crt") == install_pub
    assert "subject=CN=box" in subprocess.run(["openssl", "x509", "-in", str(box.console / "tls.crt"), "-noout", "-subject"],
                                              capture_output=True, text=True).stdout.replace(" = ", "=")


def test_failure_keeps_the_served_pair_and_says_why(box):
    box.settings()
    box.token(token="sekret-token-value")
    before = box.served()
    box.certbot_rc, box.certbot_out = 1, "Some challenges have failed. token sekret-token-value rejected"
    out = console_cert.renew(box.root, box.run)
    assert out["ok"] is False and out["action"] == "failed"
    assert "sekret-token-value" not in out["error"] and "***" in out["error"]
    assert box.served() == before and box.restarts() == 0
    st = console_cert.read_state(box.root)
    assert st["ok"] is False and "sekret" not in json.dumps(st)


def test_failure_after_a_success_keeps_the_last_good_time(box):
    box.settings()
    box.token()
    console_cert.renew(box.root, box.run)
    ok_at = console_cert.read_state(box.root)["ok_at"]
    box.certbot_rc, box.certbot_out = 1, "rate limited"
    box.cert_days = 20
    (box.acme / "fullchain.pem").unlink()           # (so that it has to ask again)
    console_cert.renew(box.root, box.run)
    st = console_cert.read_state(box.root)
    assert st["ok"] is False and st["ok_at"] == ok_at


def test_missing_token_and_missing_packages_are_said_before_certbot_runs(box):
    box.settings()
    assert "token is not set" in console_cert.renew(box.root, box.run)["error"]
    box.token()
    box.installed = False
    err = console_cert.renew(box.root, box.run)["error"]
    assert "certbot" in err and "python3-certbot-dns-cloudflare" in err
    assert not any(c[0] == "certbot" for c in box.calls)
    box.installed = True
    (box.root / acme_secret.SECRET).write_text("dns_other_token = abcdefghij\n")
    assert "token is not set" in console_cert.renew(box.root, box.run)["error"]   # a line no provider owns


def test_a_changed_name_or_staging_flag_asks_for_a_new_certificate_with_the_same_key(box):
    box.settings()
    box.token()
    console_cert.renew(box.root, box.run)
    key = (box.console / "tls.key").read_bytes()
    box.settings(staging=True)
    box.calls.clear()
    out = console_cert.renew(box.root, box.run)
    assert out["action"] == "issued"
    assert [c[1] for c in box.calls if c[0] == "certbot"] == ["certonly"] and "--staging" in next(c for c in box.calls if c[0] == "certbot")
    assert (box.console / "tls.key").read_bytes() == key


def test_a_failed_new_request_keeps_the_certificate_the_box_had(box):
    box.settings()
    box.token()
    console_cert.renew(box.root, box.run)
    serving = box.served()
    box.settings(name="other.example.net")
    box.certbot_rc, box.certbot_out = 1, "DNS problem"
    assert console_cert.renew(box.root, box.run)["ok"] is False
    assert box.served() == serving and (box.acme / "fullchain.pem").exists()


def test_back_to_self_signed_restores_the_install_pair(box):
    box.settings()
    box.token()
    original = box.served()
    console_cert.renew(box.root, box.run)
    assert box.served() != original
    (box.root / str(console_cert.SETTINGS).lstrip("/")).unlink()
    box.calls.clear()
    out = console_cert.renew(box.root, box.run)
    assert out["action"] == "none" and box.served() == original and box.restarts() == 1
    assert console_cert.renew(box.root, box.run)["action"] == "none" and box.restarts() == 1


def test_a_fresh_self_signed_box_is_left_alone(box):
    before = box.served()
    assert console_cert.renew(box.root, box.run)["action"] == "none"
    assert box.served() == before and box.calls == []
    assert not (box.root / console_cert.KEEP_DIR / "selfsigned.crt").exists()


def test_file_mode_deploys_and_follows_the_admins_renewals(box):
    crt, key = _openssl(box.src, "own", cn="fw.example.net")
    # the paths are absolute on a real box; here root is a prefix, so point them inside it
    own = box.root / "srv"
    own.mkdir()
    (own / "c.pem").write_bytes(crt.read_bytes())
    (own / "k.pem").write_bytes(key.read_bytes())
    box.settings(tls="file", cert="/srv/c.pem", key="/srv/k.pem")
    out = console_cert.renew(box.root, box.run)
    assert out["action"] == "deployed" and box.served() == crt.read_bytes() and box.restarts() == 1
    assert console_cert.renew(box.root, box.run)["action"] == "current" and box.restarts() == 1
    crt2, key2 = _openssl(box.src, "own2", cn="fw.example.net")
    (own / "c.pem").write_bytes(crt2.read_bytes())
    (own / "k.pem").write_bytes(key2.read_bytes())
    assert console_cert.renew(box.root, box.run)["action"] == "deployed" and box.restarts() == 2


def test_file_mode_with_a_broken_pair_keeps_what_is_served(box):
    crt, _ = _openssl(box.src, "own")
    _, other_key = _openssl(box.src, "own2")
    own = box.root / "srv"
    own.mkdir()
    (own / "c.pem").write_bytes(crt.read_bytes())
    (own / "k.pem").write_bytes(other_key.read_bytes())
    box.settings(tls="file", cert="/srv/c.pem", key="/srv/k.pem")
    before = box.served()
    out = console_cert.renew(box.root, box.run)
    assert out["ok"] is False and box.served() == before and box.restarts() == 0


def test_a_run_while_another_is_running_is_refused(box):
    from swirlgate import fsio
    box.settings()
    box.token()
    with fsio.locked(box.root / console_cert.LOCK):
        out = console_cert.renew(box.root, box.run)
    assert out["ok"] is False and "already running" in out["error"]


def test_cert_info_reads_names_and_expiry(box):
    crt, _ = _openssl(box.src, "x", cn="fw.example.net", days=10)
    info = console_cert.cert_info(crt, box.run)
    assert info["names"] == ["fw.example.net"] and info["self_signed"] is True
    assert info["days_left"] in (9, 10)
    assert console_cert.cert_info(box.src / "missing.pem", box.run) is None
    assert console_cert.name_matches("fw.example.net", ["fw.example.net"])
    assert console_cert.name_matches("fw.example.net", ["*.example.net"])
    assert not console_cert.name_matches("a.b.example.net", ["*.example.net"])
    assert not console_cert.name_matches("other.example.net", ["fw.example.net"])


def test_status_shape_has_no_token(box):
    box.settings()
    box.token(token="sekret-token-value")
    st = console_cert.status(box.root, box.run)
    assert st["mode"] == "acme" and st["secret_set"] and st["secret_provider"] == "cloudflare"
    assert st["cert"]["names"] == ["box"] and st["missing"] == []
    assert "sekret-token-value" not in json.dumps(st)


# --- the token file ----------------------------------------------------------------------------

def test_acme_secret_is_a_root_only_credentials_line(tmp_path):
    p = acme_secret.write(tmp_path, "cloudflare", "abcDEF_123-xyz")
    assert p.read_text() == "dns_cloudflare_api_token = abcDEF_123-xyz\n"
    assert oct(p.stat().st_mode & 0o777) == "0o600"
    assert acme_secret.is_set(tmp_path) and acme_secret.provider_of(tmp_path) == "cloudflare"
    for bad in ("short", "has space in it", 'quo"te12345', "new\nline12345", "x" * 300):
        with pytest.raises(acme_secret.SecretError):
            acme_secret.write(tmp_path, "cloudflare", bad)
    with pytest.raises(acme_secret.SecretError):
        acme_secret.write(tmp_path, "nonesuch", "abcdefghij")
    assert acme_secret.remove(tmp_path) and not acme_secret.is_set(tmp_path)


def test_apply_refuses_acme_without_certbot_before_installing_anything(tmp_path):
    cfg, _ = config.loads(ACME)
    files, _owner = apply.render(cfg, [console_tls.MODULE])
    gone = lambda argv: subprocess.CompletedProcess(argv, 1, "", "")  # noqa: E731
    with pytest.raises(apply.ApplyError, match="apt install certbot python3-certbot-dns-cloudflare"):
        apply.check(files, gone)
    present = lambda argv: subprocess.CompletedProcess(argv, 0, "install ok installed", "")  # noqa: E731
    apply.check(files, present)


# --- the root helper's verbs -------------------------------------------------------------------

def _priv(argv, box, stdin="", monkeypatch=None):
    import io
    from swirlgate import priv
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    return priv.main(argv, paths=apply.Paths(root=box.root), run=box.run)


def test_verbs_are_rows_in_the_table():
    from swirlgate import privsock, verbs
    assert "cert-status" in verbs.READ_ONLY_VERBS and "cert-status" in privsock.CONSOLE_VERBS
    assert "acme-secret" in privsock.NAMED_VERBS and "cert-renew" in privsock.CONSOLE_VERBS
    assert "cert-activate" not in privsock.CONSOLE_VERBS          # root at a shell, certbot's hook, a unit
    assert privsock.timeout_for("cert-renew") == 300


def test_acme_secret_verb_reads_stdin_and_never_prints_the_token(box, monkeypatch, capsys):
    assert _priv(["acme-secret", "cloudflare"], box, "abcdefghij-123\n", monkeypatch) == 0
    out = capsys.readouterr()
    assert json.loads(out.out) == {"set": True, "provider": "cloudflare"} and "abcdefghij" not in out.out + out.err
    assert (box.root / acme_secret.SECRET).read_text() == "dns_cloudflare_api_token = abcdefghij-123\n"
    assert _priv(["acme-secret", "cloudflare", "inline"], box, "", monkeypatch) == 2        # no free argument
    assert _priv(["acme-secret", "nonesuch"], box, "abcdefghij\n", monkeypatch) == 2
    assert _priv(["acme-secret", "cloudflare"], box, "bad token\n", monkeypatch) == 2
    assert "bad token" not in capsys.readouterr().out
    assert _priv(["acme-secret", "cloudflare"], box, "\n", monkeypatch) == 0                # empty line removes it
    assert json.loads(capsys.readouterr().out.splitlines()[-1]) == {"set": False, "removed": True}
    assert not acme_secret.is_set(box.root)


def test_cert_status_verb(box, monkeypatch, capsys):
    box.settings()
    box.token(token="sekret-token-value")
    assert _priv(["cert-status"], box, "", monkeypatch) == 0
    out = capsys.readouterr().out
    st = json.loads(out)
    assert st["mode"] == "acme" and st["secret_set"] is True and "sekret-token-value" not in out


def test_cert_renew_and_activate_verbs(box, monkeypatch, capsys):
    box.settings()
    box.token()
    assert _priv(["cert-renew"], box, "", monkeypatch) == 0
    assert json.loads(capsys.readouterr().out)["action"] == "issued"
    assert _priv(["cert-activate"], box, "", monkeypatch) == 0              # nothing new to put in front of it
    assert json.loads(capsys.readouterr().out) == {"changed": False, "error": None}
    box.certbot_rc, box.certbot_out = 1, "boom"
    box.cert_days = 20
    (box.acme / "fullchain.pem").unlink()
    assert _priv(["cert-renew"], box, "", monkeypatch) == 2
    assert json.loads(capsys.readouterr().out)["ok"] is False


# --- the units ---------------------------------------------------------------------------------

PACKAGING = Path(__file__).resolve().parent.parent / "packaging"


def test_the_renewal_unit_runs_a_verb_that_exists_and_the_timer_is_enabled_by_the_package():
    from swirlgate import verbs
    unit = (PACKAGING / "systemd/swirlgate-cert.service").read_text()
    exec_line = next(ln for ln in unit.splitlines() if ln.startswith("ExecStart="))
    assert exec_line == "ExecStart=/usr/sbin/swirlgate-priv cert-renew" and "cert-renew" in verbs.VERBS
    assert "ConditionPathExists" not in unit        # the unit also puts the self-signed pair back
    timer = (PACKAGING / "systemd/swirlgate-cert.timer").read_text()
    assert "OnCalendar=daily" in timer and "RandomizedDelaySec=" in timer and "Persistent=true" in timer
    assert timer.count("[Install]") == 1 and "WantedBy=timers.target" in timer
    postinst = (PACKAGING / "debian/postinst").read_text()
    assert "systemctl enable" in postinst and postinst.count("swirlgate-cert.timer") == 2
    assert console_cert.UNIT == "swirlgate-cert.service"


def test_every_start_of_the_console_runs_the_certificate_step_beside_it():
    # a fresh install serves the package's certificate, which names no address, until this step has run once
    web = (PACKAGING / "systemd/swirlgate-web.service").read_text()
    head = web[:web.index("[Service]")].splitlines()
    assert f"Wants={console_cert.UNIT}" in head
    assert not any(ln.startswith(("After=", "Requires=", "BindsTo=")) and console_cert.UNIT in ln for ln in head)


def test_certbot_is_suggested_not_required():
    build = (PACKAGING / "build-deb.sh").read_text()
    suggests = next(line for line in build.splitlines() if line.startswith("Suggests:"))
    assert {"certbot", "python3-certbot-dns-cloudflare"} <= {p.strip() for p in suggests.split(":", 1)[1].split(",")}
    depends = build[build.index("Depends:"):build.index("Section: net")]
    assert "certbot" not in depends


def test_the_console_unit_still_loads_the_pair_this_module_writes():
    unit = (PACKAGING / "systemd/swirlgate-web.service").read_text()
    crt, key = console_cert.paths_of("/")
    assert f"--ssl-certfile {crt}" in unit and f"--ssl-keyfile {key}" in unit
    assert "ReadWritePaths=/var/lib/swirlgate/console" in unit


def test_a_key_change_is_recorded_for_doctor_and_a_renewal_with_the_same_key_is_not(box):
    box.settings()
    box.token()
    console_cert.renew(box.root, box.run)
    assert "key_changed_at" not in console_cert.read_state(box.root)
    crt, key = _openssl(box.src, "own")
    (box.root / "srv").mkdir()
    (box.root / "srv/c.pem").write_bytes(crt.read_bytes())
    (box.root / "srv/k.pem").write_bytes(key.read_bytes())
    box.settings(tls="file", cert="/srv/c.pem", key="/srv/k.pem")
    console_cert.renew(box.root, box.run)
    assert isinstance(console_cert.read_state(box.root)["key_changed_at"], int)
    st = console_cert.status(box.root, box.run)
    assert st["mode"] == "file" and st["own_key"] is False         # the page says a paired brain must pair again


def test_a_file_that_holds_the_consoles_own_key_is_not_a_key_change(box):
    key = box.console / "tls.key"
    crt = box.src / "same.crt"
    subprocess.run(["openssl", "req", "-x509", "-days", "30", "-subj", "/CN=fw.example.net", "-key", str(key),
                    "-addext", "subjectAltName=DNS:fw.example.net", "-out", str(crt)], check=True, capture_output=True)
    (box.root / "srv").mkdir()
    (box.root / "srv/c.pem").write_bytes(crt.read_bytes())
    (box.root / "srv/k.pem").write_bytes(key.read_bytes())
    box.settings(tls="file", cert="/srv/c.pem", key="/srv/k.pem")
    console_cert.renew(box.root, box.run)
    assert "key_changed_at" not in console_cert.read_state(box.root)
    assert console_cert.status(box.root, box.run)["own_key"] is True
