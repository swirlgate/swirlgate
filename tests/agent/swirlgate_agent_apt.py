"""Test helper: write the apt proxy file the way `swirlagent apply-apt` does (into SWIRLAGENT_APT_CONF)."""
from swirlagent import aptproxy, paths


def write_proxy(url: str = "https://198.51.100.1:8443", port: int = 3128) -> None:
    paths.apt_proxy_file().parent.mkdir(parents=True, exist_ok=True)
    paths.apt_proxy_file().write_text(aptproxy.render(url, port))
