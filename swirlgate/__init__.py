"""swirlgate — a Debian-based firewall with one declarative config and a web console."""
from importlib.metadata import PackageNotFoundError, version as _version

try:
    __version__ = _version("swirlgate")           # pyproject.toml is the single source
except PackageNotFoundError:                  # a bare source checkout, not installed
    __version__ = "0.0.0+dev"
