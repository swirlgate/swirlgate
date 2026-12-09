"""What the package may be made of."""
import ast
import sys
from pathlib import Path

import swirlagent

PKG = Path(swirlagent.__file__).parent
FILES = sorted(PKG.glob("*.py"))
# in the standard library of newer Pythons but not of 3.10
NEWER_THAN_310 = {"tomllib"}
SERVER_CALLS = {"bind", "listen", "accept", "serve_forever", "start_server", "create_server",
                "HTTPServer", "TCPServer", "ThreadingHTTPServer"}


def trees():
    for f in FILES:
        yield f, ast.parse(f.read_text(), filename=str(f), feature_version=(3, 10))


def imported(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                yield a.name, 0
        elif isinstance(node, ast.ImportFrom):
            yield node.module or "", node.level


def test_the_package_has_files():
    assert PKG / "__init__.py" in FILES


def test_imports_are_the_standard_library_or_the_package_itself():
    for f, tree in trees():
        for name, level in imported(tree):
            if level:                                  # from . import x: this package
                continue
            top = name.split(".")[0]
            assert top != "swirlgate", f"{f.name} imports the firewall's package: {name}"
            assert top == "swirlagent" or top in sys.stdlib_module_names, f"{f.name} imports {name}"
            assert top not in NEWER_THAN_310, f"{f.name} imports {name}, which Python 3.10 lacks"


def test_the_syntax_is_python_3_10():
    for f in FILES:
        ast.parse(f.read_text(), feature_version=(3, 10))      # raises on syntax newer than 3.10


def test_the_package_docstring_says_python_3_10():
    assert "3.10" in swirlagent.__doc__


def test_the_package_never_binds_or_listens():
    for f, tree in trees():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn = node.func
                name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
                assert name not in SERVER_CALLS, f"{f.name} calls {name}"
        for name, _level in imported(tree):
            assert name not in {"socketserver", "http.server"}, f"{f.name} imports {name}"


def test_the_package_version_is_a_string():
    assert isinstance(swirlagent.__version__, str) and swirlagent.__version__
