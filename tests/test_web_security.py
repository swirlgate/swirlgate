"""The Security page: the doctor table from the root helper, and SSH keys staged like any section."""
from swirlgate.web.pages_security import login_users
from tests.ssh_test_keys import ED, ED_FP, R2, R3
from tests.web_util import env, viewer  # noqa: F401


def passwd(root, text):
    (root / "etc/passwd").write_text(text)


def test_the_page_shows_the_checks_and_sits_in_the_system_menu(env):
    client, csrf, stage, priv, _ = env
    page = client.get("/security").text
    assert "34 settings in effect" in page and "turn Secure Boot on" in page
    assert 'class="warn">Warning' in page and 'href="/security"' in page
    assert "doctor" in priv.calls


def test_a_helper_that_fails_is_said_plainly(env):
    client, csrf, stage, priv, _ = env
    priv.doctor_fail = True
    page = client.get("/security").text
    assert "The checks could not run: the helper died" in page


def test_adding_a_key_stages_it_normalised(env):
    client, csrf, stage, *_ = env
    r = client.post("/security/keys/add", data={"csrf": csrf, "user": "admin", "key": "  " + ED + "\n"},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/security"
    cfg, errors = stage.load()
    assert not errors and [(k.user, k.key) for k in cfg.ssh_keys] == [("admin", ED)]
    page = client.get("/security").text
    assert ED_FP in page and "admin@laptop" in page


def test_a_weak_key_is_refused_with_the_reason_and_the_text_kept(env):
    client, csrf, stage, *_ = env
    r = client.post("/security/keys/add", data={"csrf": csrf, "user": "admin", "key": R2})
    assert r.status_code == 400 and "2048 bits" in r.text and R2.split()[1][:30] in r.text
    assert stage.load()[0].ssh_keys == []


def test_root_is_refused(env):
    client, csrf, stage, *_ = env
    r = client.post("/security/keys/add", data={"csrf": csrf, "user": "root", "key": ED})
    assert r.status_code == 400 and "not root" in r.text


def test_removing_goes_by_user_and_fingerprint(env):
    client, csrf, stage, *_ = env
    for k in (ED, R3):
        client.post("/security/keys/add", data={"csrf": csrf, "user": "admin", "key": k})
    r = client.post("/security/keys/remove", data={"csrf": csrf, "user": "admin", "fingerprint": ED_FP},
                    follow_redirects=False)
    assert r.status_code == 303
    assert [k.key for k in stage.load()[0].ssh_keys] == [R3]
    r = client.post("/security/keys/remove", data={"csrf": csrf, "user": "admin", "fingerprint": ED_FP})
    assert r.status_code == 400 and "not in the config" in r.text


def test_csrf_is_required(env):
    client, csrf, stage, *_ = env
    r = client.post("/security/keys/add", data={"csrf": "nope", "user": "admin", "key": ED})
    assert r.status_code == 403 and stage.load()[0].ssh_keys == []


def test_a_viewer_sees_but_cannot_change(viewer):
    client, csrf, stage = viewer
    page = client.get("/security").text
    assert "34 settings in effect" in page and "Add key" not in page
    r = client.post("/security/keys/add", data={"csrf": csrf, "user": "admin", "key": ED})
    assert r.status_code == 403 and stage.load()[0].ssh_keys == []


def test_the_user_choices_are_people_not_system_accounts(env, tmp_path):
    passwd(tmp_path, "root:x:0:0::/root:/bin/bash\nswirlgate:x:998:998::/var/lib/swirlgate:/usr/sbin/nologin\n"
                     "admin:x:1000:1000::/home/admin:/bin/bash\nops:x:1001:1001::/home/ops:/bin/zsh\n"
                     "svc:x:1002:1002::/:/usr/sbin/nologin\nnobody:x:65534:65534::/:/usr/sbin/nologin\n")
    assert login_users(tmp_path) == ["admin", "ops"]
    client, *_ = env
    page = client.get("/security").text
    assert "<option>admin</option>" in page and "<option>svc</option>" not in page


def test_no_passwd_falls_back_to_a_text_field(env):
    client, *_ = env
    assert 'input name="user" required' in client.get("/security").text


def test_the_packages_check_renders_as_a_warning_with_its_hint(env):
    client, csrf, stage, priv, _ = env
    priv.doctor = {"checks": [{"name": "packages", "level": "warn", "fix": "sudo dpkg --configure -a",
                               "detail": "dpkg has not finished: crowdsec 1.8.3 (half-configured); every update run fails until it is finished"}]}
    page = client.get("/security").text
    assert "<td>packages</td>" in page and "crowdsec 1.8.3 (half-configured)" in page
    assert "sudo dpkg --configure -a" in page and 'class="warn">Warning' in page
