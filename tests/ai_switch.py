"""Whether the AI add-on is installed, for one test (the `ai_addon` fixture in conftest.py).

The core asks `swirlgate.addons.ai.installed` (the marker file on a real box) and the console's fake root
helper (tests/web_util.py) answers `addons` from the same switch, so a test turns the whole add-on off
with `ai_addon.on = False`. A module of its own: pytest loads conftest.py under another name than
`tests.conftest`, and both must see one switch."""
from swirlgate.addons import ai


class AiSwitch:
    on = True


AI = AiSwitch()


class SquidSwitch:
    """Whether squid is on the box (the `squid` fixture); the fake root helper's brain-proxy-install turns it on."""
    on = True


SQUID = SquidSwitch()
from swirlgate.modules import brain_proxy as _bp  # noqa: E402
REAL_SQUID_INSTALLED = _bp.squid_installed     # the file check itself, taken before the `squid` fixture replaces it
REAL_INSTALLED = ai.installed           # the marker check itself, taken before any fixture replaces it


class AddonSwitch:
    """Which file-probed add-ons (suricata, zeek, crowdsec, openvpn, unbound) the box lacks (the `addon_files` fixture)."""
    missing: set = set()


ADDON_FILES = AddonSwitch()
