from tests.web_util import env, viewer  # noqa: F401


def test_on_off_and_refused(env):
    client, csrf, stage, *_ = env
    r = client.post("/backup", data={"csrf": csrf, "enabled": "on", "dir": "/srv/backup/swirlgate", "keep": "7"},
                    follow_redirects=False)
    assert r.status_code == 303 and stage.load()[0].backup.keep == 7
    assert "/srv/backup/swirlgate" in client.get("/backup").text
    for data in ({"dir": "/etc/swirlgate"}, {"dir": "/srv/b", "keep": "x"}, {"dir": "/srv/b", "keep": "0"}):
        assert client.post("/backup", data={"csrf": csrf, "enabled": "on"} | data).status_code == 400
    client.post("/backup", data={"csrf": csrf, "dir": "/srv/backup/swirlgate"})
    assert stage.load()[0].backup is None


def test_the_hour_is_on_the_page(env):
    client, csrf, stage, *_ = env
    assert 'name="time" value="03:10"' in client.get("/backup").text
    form = {"csrf": csrf, "enabled": "on", "dir": "/srv/b"}
    assert client.post("/backup", data=form | {"time": "23:30"}, follow_redirects=False).status_code == 303
    assert stage.load()[0].backup.time == "23:30" and 'name="time" value="23:30"' in client.get("/backup").text
    assert client.post("/backup", data=form | {"time": "25:00"}).status_code == 400


UUID = "4A21-9C07"
USB = {"place": "usb", "usb_uuid": UUID, "enabled": "on"}


def post(env, **data):
    client, csrf, *_ = env
    return client.post("/backup", data={"csrf": csrf} | data, follow_redirects=False)


def test_each_place_is_staged_with_its_own_keys_only(env):
    client, csrf, stage, *_ = env
    assert post(env, enabled="on", dir="/srv/b").status_code == 303
    # the form still shows the old directory: choosing the disk replaces it
    assert post(env, **USB, dir="/srv/b", folder="gw").status_code == 303
    b = stage.load()[0].backup
    assert (b.target, b.usb_uuid, b.folder, b.dir) == ("usb", UUID, "gw", None)
    assert post(env, enabled="on", place="nfs", usb_uuid=UUID, folder="gw", nfs_server="NAS.example.org",
                nfs_export="/export/b").status_code == 303
    b = stage.load()[0].backup
    assert (b.target, b.nfs_server, b.usb_uuid) == ("nfs", "nas.example.org", None)
    assert post(env, enabled="on", place="dir", dir="/srv/b", folder="gw", nfs_server="nas.example.org",
                nfs_export="/export/b").status_code == 303
    b = stage.load()[0].backup
    assert (b.target, b.dir, b.nfs_server, b.folder) == (None, "/srv/b", None, None)


def test_a_field_typed_for_another_place_is_refused_with_both_named(env):
    r = post(env, **USB, nfs_server="nas.example.org")
    assert r.status_code == 400 and "backup.nfs_server" in r.text and "backup.target" in r.text
    assert env[2].load()[0].backup is None
    assert post(env, enabled="on", place="tape", dir="/srv/b").status_code == 400


def test_nfs_without_its_client_is_refused_and_the_page_leads_to_the_add_on(env, addon_files):
    addon_files.missing = {"nfs-client"}
    r = post(env, enabled="on", place="nfs", nfs_server="nas.example.org", nfs_export="/export/b")
    assert r.status_code == 400 and "addon-install nfs-client" in r.text
    assert "Install the NFS client add-on first" in env[0].get("/backup").text
    env[3].backup_state["nfs_client"] = True
    assert "Install the NFS client add-on first" not in env[0].get("/backup").text


def test_the_page_warns_that_the_archive_holds_secrets_and_leaves_the_box(env):
    text = env[0].get("/backup").text
    assert "hold every secret of this box" in text and "they leave the box" in text and "not encrypted" in text


def test_the_last_run_is_shown_and_back_up_now_starts_the_service(env):
    client, csrf, stage, priv, _ = env
    assert 'action="/backup/run"' not in client.get("/backup").text                 # nothing applied
    assert client.post("/backup/run", data={"csrf": csrf}).status_code == 400
    priv.backup_state |= {"applied": True, "state": {
        "last": {"at": 1790000000, "ok": False, "error": "the disk <b>is full", "archive": None}, "good": None, "archives": []}}
    text = client.get("/backup").text
    assert "the disk &lt;b&gt;is full" in text and 'action="/backup/run"' in text
    assert client.post("/backup/run", data={"csrf": csrf}, follow_redirects=False).status_code == 303
    assert "backup-run" in priv.calls and client.post("/backup/run", data={"csrf": "x"}).status_code == 403
    priv.backup_state["running"] = True
    assert 'action="/backup/run"' not in client.get("/backup").text


def test_the_page_says_when_the_directory_is_on_the_boxs_own_disk(env):
    client, _, _, priv, _ = env
    st = {"last": {"at": 1790000000, "ok": True, "error": None, "archive": "a.tar.gz"}, "good": 1790000000, "archives": []}
    for own, shown in ((True, True), (False, False), (None, False)):
        priv.backup_state |= {"applied": True, "state": st | {"own_disk": own}}
        assert "a.tar.gz &lt;stays" not in client.get("/backup").text
        assert ("The directory is on the box&#39;s own disk" in client.get("/backup").text.replace("'", "&#39;")) is shown
    priv.backup_state["state"] = st | {"last": st["last"] | {"warning": "a.tar.gz <stays"}}
    assert "a.tar.gz &lt;stays" in client.get("/backup").text


def test_a_helper_that_does_not_answer_leaves_the_form(env, monkeypatch):
    priv = env[3]
    original = type(priv).__call__
    monkeypatch.setattr(type(priv), "__call__", lambda self, verb, *a, input=None: (
        (1, {"error": "x"}) if verb == "backup-status" else original(self, verb, *a, input=input)))
    r = env[0].get("/backup")
    assert r.status_code == 200 and 'name="nfs_server"' in r.text


def test_viewer(viewer):
    client, csrf, stage = viewer
    assert 'action="/backup"' not in client.get("/backup").text
    assert client.post("/backup", data={"csrf": csrf, "enabled": "on", "dir": "/srv/b"}).status_code == 403
    assert client.post("/backup/run", data={"csrf": csrf}).status_code == 403
