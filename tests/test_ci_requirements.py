"""The pull-request checks run on what a box runs: the workflows install the .deb's Python packages from Debian, and the
requirements files name the tools Debian has no package of and nothing else. CONTRIBUTING.md describes it."""
import re
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github/workflows"
JOBS = ("test.yml", "fuzz.yml")
FILES = {p.name: p.read_text() for p in sorted((ROOT / ".github").glob("requirements*"))}
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
PIN = re.compile(r"^(?P<name>[A-Za-z0-9._-]+)==(?P<version>\S+)(?P<hashes>(?: \\\n    --hash=sha256:[0-9a-f]{64})+)$", re.M)

# What the .deb depends on and no test calls: the tests give each of these programs a stand-in.
NOT_IN_THE_CHECK = {"dnsmasq-base", "dnscrypt-proxy", "pmacct", "systemd-journal-remote", "wireguard-tools", "chrony", "ppp",
                    "unattended-upgrades", "console-setup", "miniupnpd-nftables", "conntrack", "adduser"}
# Every Debian image has it: dpkg will not let it go.
IN_THE_IMAGE = {"util-linux"}


def plain(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def depends() -> set[str]:
    """The package names in the .deb's `Depends:`."""
    text = (ROOT / "packaging/build-deb.sh").read_text()
    field = re.search(r"^Depends: (.*(?:\n .*)*)", text, re.M).group(1)
    return {re.sub(r"\s*\(.*?\)", "", part).strip() for part in field.split(",")}


def apt_installs(workflow: str) -> set[str]:
    text = (WORKFLOWS / workflow).read_text().replace("\\\n", " ")
    (line,) = re.findall(r"apt-get install (.*)", text)
    return {word for word in line.split() if not word.startswith("-")}


def pins() -> dict[str, str]:
    return {plain(m["name"]): name for name, text in FILES.items() for m in PIN.finditer(text)}


@pytest.mark.parametrize("workflow", JOBS)
def test_the_workflows_install_every_python_package_the_deb_depends_on(workflow):
    python = {p for p in depends() if p.startswith("python3")}
    assert "python3-fastapi" in python                       # the field was read
    assert python <= apt_installs(workflow), f"add to .github/workflows/{workflow}: {python - apt_installs(workflow)}"


def test_every_other_package_the_deb_depends_on_is_installed_or_named_as_left_out():
    rest = {p for p in depends() if not p.startswith("python3")}
    assert rest - apt_installs("test.yml") == NOT_IN_THE_CHECK | IN_THE_IMAGE, \
        "install the package in .github/workflows/test.yml, or say here that no test needs it"


def test_no_library_a_box_takes_from_debian_is_in_a_requirements_file():
    """A scanner reads a pin to Debian's version number as the PyPI release of that number, without Debian's fixes."""
    from_debian = {plain(p.removeprefix("python3-")) for p in depends() if p.startswith("python3-")}
    extras = PROJECT["optional-dependencies"]
    asked = {plain(re.split(r"[><=!~\[; ]", r)[0]) for r in PROJECT["dependencies"] + extras["web"] + extras["dev"]}
    assert {"fastapi", "python-multipart"} <= from_debian and {"starlette", "pydantic", "pytest"} <= asked
    assert not pins().keys() & (from_debian | asked)


def test_a_requirements_file_holds_one_tool_with_its_hashes():
    """One line each, so that Dependabot's change of version and hashes is all there is to change: a tool that brings
    dependencies along needs them here as well, and Dependabot does not work those out."""
    assert pins() == {"ruff": "requirements-ci.txt", "atheris": "requirements-fuzz.txt"}
    for name, text in FILES.items():
        rest = [line for line in PIN.sub("", text).splitlines() if line and not line.startswith("#")]
        assert rest == [], name                              # no package index, no unpinned or unhashed line


def test_pyproject_pins_no_version():
    """`==` in pyproject.toml is a pin a scanner reads too; the bounds are what the code needs."""
    extras = PROJECT["optional-dependencies"]
    asked = [*PROJECT["dependencies"], *(r for extra in extras.values() for r in extra)]
    assert asked and [r for r in asked if not re.fullmatch(r"[a-z0-9-]+>=[0-9.]+", r)] == []
    tools = {plain(re.split(r">=", r)[0]) for r in asked}
    assert not tools & pins().keys()                         # a tool's version stands in one file


@pytest.mark.parametrize("workflow,file", zip(JOBS, ("requirements-ci.txt", "requirements-fuzz.txt")))
def test_pip_installs_from_the_hashed_file_only(workflow, file):
    installs = re.findall(r"pip install (.*)", (WORKFLOWS / workflow).read_text())
    fetched = [i for i in installs if not i.startswith("--no-index ")]        # that one is swirlgate, from the checkout
    assert len(fetched) == 1 and fetched[0].startswith("--require-hashes ")
    assert fetched[0].endswith(f"-r .github/{file}")


def test_the_jobs_run_in_one_debian_image_named_by_digest():
    images = {re.search(r"^      image: (\S+)$", (WORKFLOWS / w).read_text(), re.M).group(1) for w in JOBS}
    assert len(images) == 1 and re.fullmatch(r"debian:13@sha256:[0-9a-f]{64}", images.pop())
    assert not [w for w in JOBS if "setup-python" in (WORKFLOWS / w).read_text()]


def test_a_missing_library_or_nft_fails_the_check_instead_of_skipping_tests():
    text = (WORKFLOWS / "test.yml").read_text()
    assert 'SWIRLGATE_REQUIRE_WEB: "1"' in text and 'SWIRLGATE_REQUIRE_NFT: "1"' in text


def test_dependabot_looks_where_the_requirements_files_are():
    """From "/" it finds the files and reads none of them: its search for *.txt passes over names that start with a dot."""
    text = (ROOT / ".github/dependabot.yml").read_text()
    pip = text[text.index("package-ecosystem: pip"):]
    assert re.search(r"^    directory: (\S+)$", pip, re.M).group(1) == "/.github"
    assert "ignore:" not in pip
