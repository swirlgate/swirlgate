"""Compare a module's render() with the golden tree tests/golden/<case>/ (absolute paths below it)."""
import re
from pathlib import Path

GOLDEN = Path(__file__).resolve().parent / "golden"


def golden(case: str, under: str) -> dict[Path, str]:
    """Every golden file of `case` whose absolute path starts with `under`."""
    root = GOLDEN / case
    out = {}
    for f in sorted(root.rglob("*")):
        if f.is_file():
            abs_path = Path("/") / f.relative_to(root)
            if str(abs_path).startswith(under):
                out[abs_path] = f.read_text()
    return out


def assert_same(rendered: dict[Path, str], expected: dict[Path, str]) -> None:
    assert sorted(map(str, rendered)) == sorted(map(str, expected))
    for path, text in expected.items():
        assert rendered[path] == text, f"{path} differs"


def chain_body(text: str, name: str) -> str:
    """The body of one chain. nft lines contain braces ({ "a1", "a2" }), so a chain ends at the
    first line that is a lone tab-indented "}", not at the first "}" character."""
    m = re.search(rf"\tchain {re.escape(name)} {{\n(.*?)\n\t}}\n", text, re.S)
    assert m, f"no chain {name}"
    return m.group(1) + "\n"
