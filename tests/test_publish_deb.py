"""tools/publish-deb.sh: one run uploads both dist/swirlgate_<v>_all.deb and
dist/swirlagent_<v>_all.deb to the same registry. A fake curl first on PATH records every call it is
given and answers with fixed text, so no test ever reaches a registry. The script runs in a copy of
itself inside a temp "repo" (its own pyproject.toml and dist/), because the real dist/ is build
output and git-ignored."""
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "publish-deb.sh"

REGISTRY = "https://forge.example/api/packages/owner/debian"
UPLOAD_URL = f"{REGISTRY}/pool/trixie/main/upload"

FAKE_CURL = """#!/bin/sh
# One line per curl call (its arguments) into $FAKE_CALLS. The Packages index answers with
# $PACKAGES_TEXT; an upload answers with $FAKE_CODE (201 unless the test says otherwise).
printf '%s\\n' "$*" >> "$FAKE_CALLS"
case " $* " in
  *" --upload-file "*) echo "${FAKE_CODE:-201}" ;;
  *) printf '%s\\n' "$PACKAGES_TEXT" ;;
esac
exit 0
"""


def make_repo(tmp_path, packages=("swirlgate", "swirlagent"), version="9.9.9"):
    """A temp repo: the script, a pyproject.toml at `version`, dist/ with the named .deb files."""
    repo = tmp_path / "repo"
    (repo / "tools").mkdir(parents=True)
    (repo / "dist").mkdir()
    script = repo / "tools" / "publish-deb.sh"
    script.write_text(SCRIPT.read_text())
    script.chmod(0o755)
    (repo / "pyproject.toml").write_text(f'[project]\nname = "swirlgate"\nversion = "{version}"\n')
    for pkg in packages:
        (repo / "dist" / f"{pkg}_{version}_all.deb").write_text("deb")
    env = tmp_path / "publish.env"
    env.write_text(f'REGISTRY="{REGISTRY}"\nDIST=trixie\nCOMPONENT=main\n')
    return repo, script, env


def run(tmp_path, repo, script, env, published="", code=""):
    """Run the script with the fake curl first on PATH. `published` is the Packages index text,
    `code` the HTTP code an upload gets. Returns (completed run, the curl calls it made)."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    fake = bindir / "curl"
    fake.write_text(FAKE_CURL)
    fake.chmod(0o755)
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    (home / "token").write_text("sekret-token\n")
    calls = tmp_path / "calls.txt"
    calls.write_text("")
    r = subprocess.run(["sh", str(script)], cwd=repo, capture_output=True, text=True, env={
        "PATH": f"{bindir}:/usr/bin:/bin",
        "PUBLISH_ENV": str(env),
        "TOKEN_FILE": str(home / "token"),
        "FAKE_CALLS": str(calls),
        "FAKE_CODE": code,
        "PACKAGES_TEXT": published,
        "HOME": str(home),
    })
    return r, [ln for ln in calls.read_text().splitlines() if ln]


def uploads(calls):
    return [c for c in calls if "--upload-file" in c]


def test_both_packages_are_uploaded(tmp_path):
    repo, script, env = make_repo(tmp_path)
    r, calls = run(tmp_path, repo, script, env)
    assert r.returncode == 0, r.stderr
    assert uploads(calls) == [f"-sS -o /dev/null -w %{{http_code}} -H @- --upload-file "
                              f"dist/swirlgate_9.9.9_all.deb {UPLOAD_URL}",
                              f"-sS -o /dev/null -w %{{http_code}} -H @- --upload-file "
                              f"dist/swirlagent_9.9.9_all.deb {UPLOAD_URL}"]
    assert "+ swirlgate 9.9.9" in r.stdout and "+ swirlagent 9.9.9" in r.stdout


def test_missing_agent_deb_names_the_agent_build_script(tmp_path):
    repo, script, env = make_repo(tmp_path, packages=("swirlgate",))
    r, calls = run(tmp_path, repo, script, env)
    assert r.returncode == 1
    assert "dist/swirlagent_9.9.9_all.deb is missing" in r.stderr
    assert "packaging/build-agent-deb.sh" in r.stderr
    assert uploads(calls) == []          # nothing uploaded when a package is missing


def test_missing_swirlgate_deb_names_the_gate_build_script(tmp_path):
    repo, script, env = make_repo(tmp_path, packages=("swirlagent",))
    r, calls = run(tmp_path, repo, script, env)
    assert r.returncode == 1
    assert "dist/swirlgate_9.9.9_all.deb is missing" in r.stderr
    assert "packaging/build-deb.sh" in r.stderr
    assert uploads(calls) == []


def test_already_published_swirlgate_does_not_skip_the_agent(tmp_path):
    repo, script, env = make_repo(tmp_path)
    r, calls = run(tmp_path, repo, script, env,
                   published="Package: swirlgate\nVersion: 9.9.9\n")
    assert r.returncode == 0, r.stderr
    assert "= swirlgate 9.9.9 already published" in r.stdout
    assert "+ swirlagent 9.9.9" in r.stdout
    assert len(uploads(calls)) == 1      # only the agent went up


def test_both_already_published_uploads_nothing(tmp_path):
    repo, script, env = make_repo(tmp_path)
    r, calls = run(tmp_path, repo, script, env,
                   published="Package: swirlgate\nVersion: 9.9.9\n"
                             "Package: swirlagent\nVersion: 9.9.9\n")
    assert r.returncode == 0, r.stderr
    assert uploads(calls) == []
    assert r.stdout.count("already published") == 2


def test_a_published_version_is_matched_exactly(tmp_path):
    """A published 9.9.9 must not count as our 9.9 (grep -x, not a substring match)."""
    repo, script, env = make_repo(tmp_path, version="9.9")
    r, calls = run(tmp_path, repo, script, env,
                   published="Package: swirlgate\nVersion: 9.9.9\n"
                             "Package: swirlagent\nVersion: 9.9.9\n")
    assert r.returncode == 0, r.stderr
    assert len(uploads(calls)) == 2


def test_upload_failure_is_reported(tmp_path):
    repo, script, env = make_repo(tmp_path)
    r, calls = run(tmp_path, repo, script, env, code="409")
    assert r.returncode == 1
    assert "upload of dist/swirlgate_9.9.9_all.deb failed: HTTP 409" in r.stderr
    assert len(uploads(calls)) == 1      # stopped at the first failure, the agent never tried


def test_token_never_reaches_the_command_line(tmp_path):
    repo, script, env = make_repo(tmp_path)
    r, calls = run(tmp_path, repo, script, env)
    assert r.returncode == 0, r.stderr
    assert calls                          # the fake curl did run
    assert "sekret-token" not in "\n".join(calls)
    assert "swirlagent_9.9.9_all.deb" in "\n".join(calls)


def test_no_env_file_fails_clearly(tmp_path):
    repo = tmp_path / "repo"
    (repo / "tools").mkdir(parents=True)
    script = repo / "tools" / "publish-deb.sh"
    script.write_text(SCRIPT.read_text())
    r = subprocess.run(["sh", str(script)], cwd=repo, capture_output=True, text=True,
                       env={"PATH": "/usr/bin:/bin", "PUBLISH_ENV": str(tmp_path / "none.env"),
                            "HOME": str(tmp_path)})
    assert r.returncode == 1
    assert "REGISTRY=" in r.stderr
