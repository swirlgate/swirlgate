"""Tests for tools/check-signoff.sh."""

import os
import subprocess
from pathlib import Path

from tests.conftest import ROOT

SCRIPT = ROOT / "tools" / "check-signoff.sh"


def _run_signoff(base: str, head: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(SCRIPT), base, head],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )


def test_check_signoff_all_signed_and_unsigned_and_note_and_merge(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()

    env = os.environ.copy()
    env["GIT_AUTHOR_NAME"] = "Alice Developer"
    env["GIT_AUTHOR_EMAIL"] = "alice@example.org"
    env["GIT_COMMITTER_NAME"] = "Alice Developer"
    env["GIT_COMMITTER_EMAIL"] = "alice@example.org"

    def git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True)

    git("init", "-b", "main")
    git("commit", "--allow-empty", "-m", "Initial commit\n\nSigned-off-by: Alice Developer <alice@example.org>")

    git("checkout", "-b", "feature")
    git("commit", "--allow-empty", "-m", "Signed feature commit\n\nSigned-off-by: Alice Developer <alice@example.org>")

    # 1. All commits signed -> exit 0
    res1 = _run_signoff("main", "feature", cwd=repo)
    assert res1.returncode == 0, res1.stderr
    assert "ok: 1 commit(s), each signed off" in res1.stdout

    # 2. Unsigned commit -> exit 1, MISSING line names it
    git("commit", "--allow-empty", "-m", "Unsigned commit")
    res2 = _run_signoff("main", "feature", cwd=repo)
    assert res2.returncode == 1
    assert "MISSING" in res2.stdout
    assert "Unsigned commit" in res2.stdout
    assert "1 of 2 commit(s) have no Signed-off-by line" in res2.stdout

    # 3. Sign-off with different address -> exit 0, note line
    git("checkout", "main")
    git("commit", "--allow-empty", "-m", "Main update\n\nSigned-off-by: Alice Developer <alice@example.org>")

    git("checkout", "feature")
    git("reset", "--hard", "HEAD~1")
    git("commit", "--allow-empty", "-m", "Bob signed commit\n\nSigned-off-by: Bob Maintainer <bob@example.org>")

    res3 = _run_signoff("main", "feature", cwd=repo)
    assert res3.returncode == 0, res3.stderr
    assert "note" in res3.stdout
    assert "signed off, but not with the author's address" in res3.stdout

    # 4. Merge commit is skipped and does not require sign-off
    git("merge", "--no-ff", "main", "-m", "Merge main into feature")
    res4 = _run_signoff("main", "feature", cwd=repo)
    assert res4.returncode == 0, res4.stderr
    assert "ok:" in res4.stdout
