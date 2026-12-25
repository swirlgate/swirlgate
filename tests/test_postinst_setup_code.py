"""apt keeps what a package script prints (/var/log/apt/term.log, readable by the adm group), and the setup code makes
the console's first administrator: the script says where to read the code and never prints it."""
import subprocess
from pathlib import Path

import pytest

POSTINST = Path(__file__).resolve().parent.parent / "packaging/debian/postinst"
CODE = "FAKE-CODE-1234"


def setup_code_step() -> str:
    lines = POSTINST.read_text().splitlines()
    first = next(i for i, x in enumerate(lines) if "swirlgate setup-code" in x and "runuser" in x)
    return "\n".join(lines[first:lines.index("fi", first)])


@pytest.mark.parametrize("no_account", [True, False])
def test_the_script_says_where_the_setup_code_is_and_not_what_it_is(tmp_path, no_account):
    fake = tmp_path / "runuser"
    fake.write_text(f"#!/bin/sh\necho {CODE}\necho {CODE} >&2\nexit {0 if no_account else 2}\n")
    fake.chmod(0o755)
    r = subprocess.run(["sh", "-e", "-c", f"C={tmp_path}\n{setup_code_step()}\necho end"], capture_output=True, text=True,
                       env={"PATH": f"{tmp_path}:/usr/bin:/bin"})
    assert r.returncode == 0 and r.stdout.endswith("end\n") and CODE not in r.stdout + r.stderr
    assert ("sudo swirlgate setup-code" in r.stdout) is no_account
