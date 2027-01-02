# Contributing an add-on

This page is for a person who wants to add an application to swirlgate as an add-on, and for the maintainer
who reviews it. It says what an add-on is here, what is accepted, how to propose one, and which pieces a
finished add-on has, in the order to write them.

It lives in `dev/` and not on the docs site because it names source files, symbols and tests that change with
the code; the site's pages are for people who run a box. The user's page is [Add-ons](../docs/guides/addons.md).
Read [`CONTRIBUTING.md`](../CONTRIBUTING.md) first: this page adds to it and does not repeat it.

## What an add-on is here, and what it is not

An add-on is an application swirlgate knows how to install, configure and remove. The firewall is complete
without any of them. Today there are eleven: IPsec, Suricata, Zeek, CrowdSec, OpenVPN, UPS, Unbound, Prometheus metrics, the NFS client, AI and the brain (AI
is built in and has no package; the brain's package, `swirlagent`, is built from this tree and comes from the source `swirlgate` comes from; the NFS client has no section and no page of its own, `[backup] target = "nfs"` asks for it).

**An add-on is part of the source tree, and a new one arrives as a pull request.** There is no plugin API, and
there is no way to add an add-on to a running box from outside the tree. This is deliberate:

- The console never sends a package name. It sends an add-on's name, and the root helper looks up what to
  install in the registry (`swirlgate/addons/__init__.py:REGISTRY`) that is inside the signed swirlgate package.
  A stolen console session can therefore ask for an add-on swirlgate already knows, and for nothing else.
  An install path that took a package name, a repository or a script from outside the package would remove this.
- An add-on is more than a package. It renders a config, changes the firewall, adds a page, adds checks and
  runs units next to a box's router. Every one of those parts is reviewed with the rest.

So "community add-on" means an add-on contributed by pull request, reviewed and shipped by the project like
the built-in ones. This page does not promise a plugin system, and nothing here says that one is planned.

## What is accepted

These are the rules a pull request is held to. Each says where it comes from or what checks it. "Review" means
the maintainer checks it by reading; the other checks are tests or the code itself.

| Rule | What it means | Checked by |
|---|---|---|
| Software from Debian stable | The packages come from Debian's archive, at Debian's version. | [`CONTRIBUTING.md`](../CONTRIBUTING.md); review |
| A vendor repository only when Debian cannot serve | Allowed when the software is not in Debian, or Debian's version is too old to use (CrowdSec's is, see `dev/NOTES-crowdsec.md`). It must be the project's own signed repository, over https, for Debian 13 and x86-64. | `swirlgate/addons/__init__.py:Source`; review |
| The key is pinned and the repository is boxed in | `key_fingerprint` is the full fingerprint; the key is refused when it differs. The source file trusts only that key, and an apt preference lets the host supply only the packages in `packages`. List every package that only the vendor has. | `swirlgate/addons/install.py:add_source`, `swirlgate/addons/install.py:pin`; `tests/test_addons.py:test_vendor_source_pins_key_and_packages`, `tests/test_addons.py:test_wrong_key_fingerprint_stops_everything` |
| The key survives the vendor extending it | `swirlgate-addon-keys.timer` refreshes the keyring, and only for the same fingerprint. Nothing to write, but a vendor that rotates fingerprints is a cost to name in the proposal. | `swirlgate/addons/install.py:refresh_keys`; `tests/test_addons.py:test_refresh_keys_refuses_a_new_fingerprint` |
| Nothing runs with the package's defaults | The distribution's own unit is masked before the install (`mask`), and swirlgate's own unit starts only when a rendered file exists (`ConditionPathExists=` in the unit). Where masking breaks the package (CrowdSec's postinst unmasks its unit, and its bouncer's unit is a conffile), use a drop-in with `ConditionPathExists=` instead and say why. | `swirlgate/addons/install.py:_install_packages`; `tests/test_addons.py:test_suricata_masks_the_debian_unit_before_installing`; `dev/NOTES-crowdsec.md` |
| Every setting is in `swirlgate.toml` | One table, `[name]`, owned by the add-on's module and checked by its `validate` before anything is applied. No setting lives only in a file under `/etc`. | `swirlgate/modules/__init__.py:Module`; `tests/test_docs_reference.py:test_every_config_key_has_a_description_and_none_is_stale` |
| Applied with confirm and rollback | Rendering is a pure function of the config, into `/run/swirlgate/`, so the core's apply, confirm window and rollback cover the add-on with no code of its own. Anything that cannot be taken back during a trial (a revoked certificate) waits for the confirm. | `swirlgate/apply.py:apply`; `swirlgate/modules/openvpn.py` (module docstring) |
| Secrets never in the config file | A secret is made on the box or stored by a root verb that reads it from stdin, never from an argument, and lives under `/etc/swirlgate/` where the backup takes it. The console's preview and diff never show it. | `swirlgate/ipsec_psk.py`, `swirlgate/modules/openvpn_pki.py:ensure`; review |
| A server-rendered page | A Jinja template and a `register(app)` function. No JavaScript framework, no build step, no web fonts. A page that is not installed leads back to Add-ons. | [`CONTRIBUTING.md`](../CONTRIBUTING.md); `tests/test_web_openvpn.py:test_not_installed_goes_to_install` |
| Texts can be translated | Every sentence in the template is in `{% trans %}`, so the Turkish catalogue can carry it. A string with no catalogue entry shows in English. | `tests/test_web_i18n.py:test_every_msgid_in_the_tr_catalog_is_used` |
| A doctor check | `swirlgate doctor` says whether what the config promises is true: running, not about to expire. It skips when the add-on is not configured. | `swirlgate/doctor.py:check_openvpn`; `tests/test_doctor.py:test_a_hardened_box_is_all_ok` |
| Clean removal | Taking the add-on out stops its units, removes its packages and drops its vendor source, key and apt preference, and leaves nothing running or blocking. A config that still names a removed add-on is refused with a message. See "Where today's add-ons fall short" below. | `swirlgate/addons/install.py:remove`; `tests/test_addons.py:test_remove_drops_the_source`; `tests/test_addon_remove.py`; proposal |
| The firewall is x86-64 and Debian only | No ARM builds of the firewall, no other distribution. | [`CONTRIBUTING.md`](../CONTRIBUTING.md) |
| Licence | The add-on's software is installed by apt and never copied into swirlgate's tree. Its licence must let it run next to GPL-3.0-or-later code, and it gets a row in the add-ons table of the third-party page. | [`docs/explanation/third-party.md`](../docs/explanation/third-party.md); proposal |
| The cost is stated | The proposal gives the memory and CPU it adds. An add-on that reads every packet gets a scenario for the sizing tool (`tools/sizing/scenarios/zeek.toml` is the smallest) and a line on the [hardware page](../docs/explanation/hardware.md). | proposal |
| It works with zones | Anything the add-on creates (an interface, a port) belongs to a zone the config names, and the firewall module opens ports on the uplinks only when asked. Traffic from a new interface is judged by the zone's rules like any other. | `swirlgate/config.py:Config.devices_in`, `swirlgate/modules/firewall.py`; `tests/test_openvpn_render.py:test_ovpn0_is_in_its_zone_and_antispoofed` |
| Off by default | After the install nothing is configured, nothing is rendered and no port is open. The add-on does something only when its table is in the config. | `tests/test_openvpn_render.py:test_nothing_openvpn_without_the_section` |
| No default that suits one network | No address, host name, provider or port that only fits one home. Defaults and examples use the documentation ranges. | [`CONTRIBUTING.md`](../CONTRIBUTING.md) |
| Docs are part of done | A guide in the docs site's nav, the console's Docs link, and the generated reference. | [`AGENTS.md`](../AGENTS.md) |

## What makes a good candidate

A good candidate is generic (a home, a small office and a lab all have a use for it), maintained upstream,
packaged in Debian or in the project's own signed repository, and something that the one config file can
describe completely. The existing add-ons are all of that kind: a daemon with a clear on and off, a few
settings and a status that can be read.

Out of scope, for the reasons the project already gives:

- Software that needs a newer library than Debian stable ships, or that has no maintained package.
- Anything that cannot be described by `swirlgate.toml` and applied with confirm and rollback.
- Agents of one vendor's cloud service, and anything that only makes sense with one provider.
- Anything that needs a graphical or JavaScript front end of its own, or ships web fonts.
- Software for other architectures or other distributions.

## The process

1. **Open an issue first** with the "Add-on proposal" template (`.github/ISSUE_TEMPLATE/addon.md`) and wait for a
   go, as [`CONTRIBUTING.md`](../CONTRIBUTING.md) asks for every code change. The proposal says:
   - **What** it is and who needs it.
   - **Packages and source:** Debian, or the vendor's repository, its URL, suite and key fingerprint, and why
     Debian is not enough.
   - **Config:** the table and its keys, with defaults.
   - **Console:** what the page shows and lets a person do.
   - **Cost:** memory and CPU at rest and under load, and what you measured it on.
   - **Removal:** what stops, what the packages leave behind, what the config does afterwards.
   - **Licence** of the software and of everything it pulls in.
   - **Who maintains it** on the project's side, and what upstream's release rhythm is.
2. **Write it** with the checklist below. One pull request, one add-on.
3. **Sign off every commit** (`git commit -s`) and say if an AI tool helped: both rules are in
   [`CONTRIBUTING.md`](../CONTRIBUTING.md#sign-your-commits-off).
4. **Review.** The maintainer reads it, runs the suite and the bench (see "Testing an add-on"), and can decline
   a change that works. An add-on is something to keep working on every box for years.

## The checklist, in the order to write it

OpenVPN is the cleanest package add-on to copy: one Debian package, a masked distribution unit, one module, one
page. Open these files beside your own. Zeek is the one to copy when the package comes from a vendor's
repository, and CrowdSec when the package's own scripts fight the install. The last column is the test that
fails when the piece is missing or does not match; "review" means no test catches it.

Words used: a **module** turns a config table into files and the commands that make the system pick them up. The
**root helper** is `swirlgate-priv`; it does the parts that need root, and the console reaches it only through
a fixed list of verbs.

### 1. The registry entry

| Piece | File and what to copy | Fails without it |
|---|---|---|
| The entry | `swirlgate/addons/__init__.py:REGISTRY`, the `"openvpn"` entry: `name`, `title`, `summary`, `packages`, `mask` (the distribution's unit), `units` (swirlgate's own unit, enabled for boot and never started by the install), `timers` if any, `keeps` (where its settings and data live: removal leaves them and names them; "Delete its data" deletes exactly these, so every secret swirlgate stores for the add-on must lie under one), `package_units` (units of the package itself that would stay failed once it is gone). Adding the entry puts the add-on on **Add-ons → Install** and makes `[name]` a known section (`swirlgate/addons/__init__.py:SECTIONS`). | `tests/test_priv.py:test_addons_lists_the_registry` pins the list, so add yours there |
| A vendor source | `swirlgate/addons/__init__.py:Source`, as in the `"zeek"` entry: `uri`, `suite` (`"/"` for a flat repository), `key_url`, `key_fingerprint` (uppercase, no spaces), `components`. Comment where the fingerprint came from and the date you checked it. | `tests/test_addons.py:test_zeek_manifest_pins_obs_and_core_packages` is the model for your own |
| After-install steps | `after_install`, a tuple of argv tuples run as root once the packages are in. Keep them short and offline; a step that needs the add-on's own service to answer can hang the install. Ship the script in `packaging/lib/` and add it to `packaging/build-deb.sh`, as `zeek-setup` is. | `tests/test_addons.py:test_suricata_masks_the_debian_unit_before_installing` shows how an install is traced |
| Debconf answers | `debconf`, lines fed to `debconf-set-selections` before apt runs (CrowdSec uses it to refuse registering with the vendor's service). | `tests/test_crowdsec.py` |

The install itself is `swirlgate/addons/install.py:install`, and it needs no change: it masks `mask`, adds the
source and its apt preference, runs `apt-get update`, then `apt-get install --no-install-recommends`, then
`after_install`, then enables the units.

### 2. The unit

| Piece | File and what to copy | Fails without it |
|---|---|---|
| swirlgate's own unit | `packaging/systemd/swirlgate-openvpn.service`. Run the distribution's binary on the file the module renders. `ConditionPathExists=` the rendered file and the binary, so a box without the config runs nothing. Sandbox it (`CapabilityBoundingSet`, `ProtectSystem`, `DeviceAllow`). The build picks up every unit in that directory by glob. | review; the bench catches a unit that is missing, because `systemctl enable` fails on the install |
| A drop-in instead of a mask | `packaging/systemd/crowdsec.service.d/50-swirlgate.conf`, added to the loop in `packaging/build-deb.sh`. | `tests/test_crowdsec.py` |
| Listed for the MCP `services` tool | `swirlgate/services_status.py:UNITS` | `tests/test_services_status.py` (the list is fixed, so add yours there if you want it shown) |

### 3. The module: config table to files

| Piece | File and what to copy | Fails without it |
|---|---|---|
| The module | `swirlgate/modules/openvpn.py`: a class with `name`, `validate(cfg)`, `render(cfg)` and `reload(changed)`, and `MODULE = Class()` at the end. The table is `cfg.extra["name"]`, a plain dict the module owns. `validate` returns `ConfigError("name.key", "what is wrong")` for each problem and names unknown keys. `render` returns absolute paths under `/run/swirlgate/<name>/` and returns `{}` when the table is absent or off. `reload` returns argv lists; when the file goes away it must stop the unit (OpenVPN does it in one `sh -c`). | `tests/test_openvpn_config.py:test_each_mistake_on_its_path`, `tests/test_openvpn_render.py:test_udp_exact_text`, `tests/test_openvpn_render.py:test_reload_restarts_or_stops` |
| A key list | `KEYS`, a tuple or set of the table's keys. The reference generator reads it. | `tests/test_docs_reference.py:test_every_config_key_has_a_description_and_none_is_stale` |
| Registered | `swirlgate/modules/__init__.py:all_modules`: import the module and put `MODULE` in the list. The order matters when one module needs another's files first; comment why. | the module's own tests call `MODULE` directly, so they do not notice a module that is not registered; check by hand that `swirlgate validate` reports your table's mistakes |
| Missing add-on | A table that needs the add-on is refused with the install command when the package is absent: add the add-on to `swirlgate/addons/needs.py` (`PROBES`, `wanted`), so `swirlgate validate`, apply and the console list it with the others. A switched-off table needs nothing. | `tests/test_addon_needs.py` |
| Golden files | A fixed config rendered and compared with `tests/golden/<case>/`, as `tests/test_zeek.py:test_golden` does. | the golden test itself |
| Files that are not under `/run/swirlgate/` | Only `/run/swirlgate/` is swept when a file is no longer rendered. A file anywhere else must be listed in `swirlgate/apply.py:Paths.managed`, as IPsec's and CrowdSec's are. | `tests/test_zeek.py:test_files_in_the_subdirectory_are_managed_and_reload` shows what to assert |
| The add-on is missing | The core refuses an apply that renders for a program that is not installed: `swirlgate/apply.py:check` has a branch for `/run/swirlgate/openvpn/server.conf`. Copy it. | `tests/test_openvpn_render.py:test_apply_refuses_without_the_addon` |
| Interfaces in a zone | If the add-on adds an interface, add it to `swirlgate/config.py:Config.devices_in` and to the firewall module's anti-spoof list, as `ovpn0` is. | `tests/test_openvpn_render.py:test_ovpn0_is_in_its_zone_and_antispoofed` |
| A port on the uplink | `swirlgate/modules/firewall.py` opens OpenVPN's port on the uplinks only. Do the same for a port people reach from outside, and add it to `swirlgate/addon_summary.py:box_service_ports` so a probe of it is not counted as a scan. | `tests/test_openvpn_render.py:test_firewall_opens_the_port_on_the_uplink_only` |
| Logs that grow with traffic | `swirlgate/modules/logs.py:ADDON_LOGS`, so the log policy can keep them in RAM or trim them. | `tests/test_storage.py` |

### 4. Secrets

A secret is never in `swirlgate.toml`. Two shapes exist. OpenVPN's keys are made at apply time under
`/etc/swirlgate/openvpn/` (`swirlgate/modules/openvpn_pki.py:ensure`, called from `swirlgate/apply.py`). IPsec's
pre-shared key is typed once and stored by a root verb that reads it from stdin
(`swirlgate/ipsec_psk.py`, verb `ipsec-psk`, `swirlgate/cli.py`). Either way the file is root's, mode 0600 or
0640, and the backup takes `etc/swirlgate/` with it (`swirlgate/backup.py`). Deleting a secret is never done
during a trial, because a rollback cannot bring it back (`swirlgate/apply.py:prune_secrets`).

| Fails without it |
|---|
| `tests/test_openvpn_render.py:test_no_secret_and_no_weak_option`, `tests/test_ipsec_psk.py` |

### 5. Reading the add-on's state (root helper verbs)

If the page or the doctor needs what only root can read, add a status reader and a verb. A verb is one row.

| Piece | File and what to copy | Fails without it |
|---|---|---|
| Reader | `swirlgate/addons/openvpn_status.py:status` (or `zeek_status.py:status`): returns names, states and counts, never a key or a log's contents. | `tests/test_openvpn_status.py:test_status`, `tests/test_zeek_status.py:test_status_lists_log_sizes_not_contents` |
| The verb's row | `swirlgate/verbs.py`: `_ro("name-status")` for a read, `_admin(...)` for something that changes the box. | `tests/test_verbs.py:test_every_verb_has_a_branch_in_swirlgate_priv` |
| Handled and documented | `swirlgate/priv.py`: a branch in `main` and a line in the module docstring's list. | `tests/test_verbs.py:test_every_verb_is_documented_in_swirlgate_priv` |
| The console's list | The console may ask only for verbs in a fixed set that a test pins; a new one is added there on purpose. | `tests/test_privsock.py:test_the_console_verbs_are_exactly_the_pinned_set` |

### 6. The doctor check

| Piece | File and what to copy | Fails without it |
|---|---|---|
| The check | `swirlgate/doctor.py:check_openvpn`: `skip` when the add-on is not configured, `warn` when the promise is not kept, `ok` with a short detail. Add it to `swirlgate/doctor.py:run_all`. | `tests/test_doctor.py:test_a_hardened_box_is_all_ok` lists every check by name |
| Its description | `tools/doctor-checks.toml`: `what`, `why`, `fix`. | `tests/test_docs_reference.py:test_every_doctor_check_is_described_and_nothing_else` |
| Listeners | If the add-on listens, teach `swirlgate/doctor.py:check_listen` its process and port, or the check warns about it. | `tests/test_openvpn_status.py:test_doctor_listen_accepts_openvpn_on_its_port` |
| The checks of this add-on | `tests/test_openvpn_status.py:test_doctor` | the test you write |

### 7. The console page

| Piece | File and what to copy | Fails without it |
|---|---|---|
| The page | `swirlgate/web/pages_zeek.py:register` (the small one) or `swirlgate/web/pages_openvpn.py:register`: a GET that goes back to Add-ons when `h["installed_addons"]()` does not list the add-on, and POSTs that change the staged config through `editor(app)`, which runs every module's `validate` before staging. Admin-only for changes, CSRF on every POST. | `tests/test_web_zeek.py:test_not_installed`, `tests/test_web_zeek.py:test_viewer` |
| Registered | `swirlgate/web/pages.py`: import and `register(app)`. | the page's own tests |
| The template | `swirlgate/web/templates/zeek.html`, extending `base.html`; every sentence in `{% trans %}`. No script, no external file. | `tests/test_web_i18n.py:test_the_openvpn_page_wraps_its_own_words` is the model for a page of your own |
| Menu and group | `swirlgate/web/templates/base.html`: the add-on's page in `SUBNAV["addons"]`, or as a tab in `TABS` when it belongs with pages of another menu (OpenVPN and IPsec are under Network → VPN), and in `ADDON_OF` (so it is hidden until installed); `swirlgate/web/app.py:GROUP_OF`. | model: `tests/test_web_addons.py:test_submenu_with_none_one_and_all_installed` |
| The search | `swirlgate/web/search.py:PAGES`: the page's template, the words a person would type for it, its section. | `tests/test_web_search.py:test_every_page_of_the_menu_has_a_row_and_every_row_is_a_page` |
| The Docs link | `swirlgate/web/app.py:DOCS_OF`: the page's prefix and its guide. | `tests/test_web_nav.py:test_every_docs_target_is_a_page_in_the_docs_nav` |
| Turkish | `swirlgate/web/locale/tr/LC_MESSAGES/swirlgate.po`: an entry per sentence if you can write Turkish, and a line in the pull request if you cannot. The test that lists the pages the catalogue is checked against (`tests/test_web_i18n.py:test_every_msgid_in_the_tr_catalog_is_used`) must reach your page, so extend its page list (it calls `_openvpn_pages` for OpenVPN). | `tests/test_web_i18n.py:test_every_msgid_in_the_tr_catalog_is_used` fails on an entry no page prints |
| The fake helper | `tests/web_util.py:FakePriv` lists the add-ons by hand. Add yours, so the page tests can install and remove it. | your page tests |
| The demo | `tools/devserver.py:DemoPriv`, so the demo console shows the page (`make dev`). | review (`tests/test_devserver.py` renders the demo's pages) |

### 8. Documentation

| Piece | File and what to copy | Fails without it |
|---|---|---|
| A guide | `docs/guides/openvpn.md`, and its entry in the nav in `zensical.toml`. Follow the Markdown rules in [`AGENTS.md`](../AGENTS.md). | `tests/test_web_nav.py:test_every_docs_target_is_a_page_in_the_docs_nav`; `make docs` fails on a broken link |
| The add-ons page | A row in the table in `docs/guides/addons.md`. | review |
| The config reference | `tools/gen_docs.py:ADDONS` (the section and its `KEYS`), `tools/config-keys.toml` (a text per key and for the table), then run `python3 tools/gen_docs.py`. | `tests/test_docs_reference.py:test_every_addon_section_is_in_the_reference`, `tests/test_docs_reference.py:test_the_committed_reference_pages_are_up_to_date` |
| Licence | A row in the add-ons table of `docs/explanation/third-party.md`. | review |
| Cost | The hardware page and, for an add-on that reads traffic, a scenario in `tools/sizing/scenarios/`. | review |

### 9. The bench suite

`tests/vm/bench.sh` has one suite per add-on (`bench.sh openvpn`): install, configure, a real client or a real
log, the status, the doctor, removal. The unit tests cannot show that the unit starts, that the package's own
service stayed off, or that removal leaves the box as it was. The maintainer runs it; if you cannot, say in the
pull request what you did run, and the maintainer will.

`tests/test_ssh_failures_cursor_argument.py` already walks every name in the registry through the helper's socket, so
a new entry is covered there without a line from you.

## What a vendor repository adds

Zeek is the model. The differences from OpenVPN:

- The registry entry has a `Source`, and `install` fetches the key, compares its fingerprint, writes
  `/etc/apt/sources.list.d/swirlgate-<name>.sources`, `/usr/share/keyrings/swirlgate-<name>.gpg` and
  `/etc/apt/preferences.d/swirlgate-<name>`, and `remove` deletes all three.
- The vendor's packages are not Debian's origins, so the nightly unattended run does not install them
  ([OS updates](../docs/guides/updates.md)). Say in the proposal how a new version reaches the box and who
  looks at it.
- A package that installs under `/opt` (Zeek) is wired to the rendered files by a script in `packaging/lib/`
  (`zeek-setup`) that links the vendor's config paths to `/run/swirlgate/<name>/`. The script must be safe to
  run twice and must keep the vendor's own file as `.dist`. A link must point at a file whenever the package is
  installed, the add-on on or off: the vendor's maintainer scripts act on what it points at, and a dangling link
  leaves the package half-configured. The module renders a placeholder while off, and a marker file that exists
  only while on gates the unit.

## A worked skeleton

This is a sketch of a made-up add-on, "example": a daemon with one unit and two settings. It is not shipped
code. The registry entry and the module below were run against the real `Addon` dataclass and `Config`; the
other pieces are described, not shown, because each is a copy of the piece named in the checklist.

The registry entry, in `swirlgate/addons/__init__.py`:

```python
# sketch: registry
"example": Addon(
    name="example",
    title="Example daemon",
    summary="A made-up daemon with one unit and two settings.",
    packages=("example-daemon",),
    mask=("example-daemon.service",),          # Debian's unit must never run on its defaults
    units=("swirlgate-example.service",),      # ours: enabled by the install, started by a config
),
```

The module, `swirlgate/modules/example.py`:

```python
# sketch: module
from pathlib import Path

from swirlgate.config import Config, ConfigError

CONF = Path("/run/swirlgate/example/example.conf")
UNIT = "swirlgate-example.service"
KEYS = ("enabled", "port")


class Example:
    name = "example"

    def validate(self, cfg: Config) -> list[ConfigError]:
        s = cfg.extra.get("example")
        if not isinstance(s, dict):
            return []
        e = [ConfigError(f"example.{k}", "unknown key") for k in sorted(set(s) - set(KEYS))]
        port = s.get("port", 9000)
        if not isinstance(port, int) or isinstance(port, bool) or not 1024 <= port <= 65535:
            e.append(ConfigError("example.port", "1024-65535"))
        return e

    def render(self, cfg: Config) -> dict[Path, str]:
        s = cfg.extra.get("example")
        if not s or not s.get("enabled"):
            return {}
        return {CONF: f"listen 127.0.0.1:{s.get('port', 9000)}\n"}

    def reload(self, changed: set[Path]) -> list[list[str]]:
        if CONF not in changed:
            return []
        return [["sh", "-c", f"if [ -f {CONF} ]; then systemctl restart {UNIT}; else systemctl stop {UNIT}; fi"]]


MODULE = Example()
```

The rest, each a few lines copied from the named piece:

| File | Sketch |
|---|---|
| `swirlgate/modules/__init__.py` | import `example` and put `example.MODULE` in the list `all_modules` returns |
| `packaging/systemd/swirlgate-example.service` | `[Unit]` with `ConditionPathExists=/run/swirlgate/example/example.conf`; `[Service]` with `ExecStart=/usr/sbin/example-daemon --config /run/swirlgate/example/example.conf`, `Restart=on-failure`, `ProtectSystem=true`; `[Install]` with `WantedBy=multi-user.target` |
| `swirlgate/addons/example_status.py` | `def status(run)` returns `{"running": bool, "port": int}` from `systemctl is-active` and the running config |
| `swirlgate/verbs.py` | `_ro("example-status")` |
| `swirlgate/priv.py` | in `main`, `if verb == "example-status":` import `example_status`, print `json.dumps(example_status.status(run))`; one line in the docstring |
| `swirlgate/doctor.py` | `check_example(root, run)` returns a `Check("example", ...)`: `skip` without `[example]`, `warn` when the unit is not active; added to `run_all` |
| `tools/doctor-checks.toml` | an `[example]` table with `what`, `why`, `fix` |
| `swirlgate/web/pages_example.py` | `register(app)` with `GET /example` (back to `/addons` when not installed) and `POST /example` that sets `cfg.extra["example"]` through `editor(app)` |
| `swirlgate/web/templates/example.html` | a form with the two settings; texts in `{% trans %}` |
| `swirlgate/web/templates/base.html`, `swirlgate/web/app.py` | `("/example", "Example")` in `SUBNAV["addons"]` and `ADDON_OF`; `("/example", "addons")` in `GROUP_OF`; `("/example", "guides/example/")` in `DOCS_OF` |
| `swirlgate/web/search.py` | `"/example": Page("example.html", "what a person would type", ("example",))` in `PAGES` |
| `tools/gen_docs.py`, `tools/config-keys.toml` | `("example", example.KEYS)` in `ADDONS`; a text for `enabled`, `port` and the table; run the generator |
| `docs/guides/example.md`, `zensical.toml`, `docs/guides/addons.md`, `docs/explanation/third-party.md` | the guide, its nav entry, a row in each table |
| `tests/` | `test_example_config.py` (each mistake on its path), `test_example_render.py` (the exact text, off renders nothing, reload restarts or stops), `test_web_example.py` (not installed, save, refused input, viewer), a golden case if it renders several files; the pinned lists in `tests/test_priv.py`, `tests/test_privsock.py`, `tests/test_doctor.py` |

When these pieces are in place the Add-ons page lists "Example daemon", the install masks Debian's unit, the
page appears only when it is installed, and an Apply with `[example]` renders the file, restarts the unit and
rolls back with the rest of the config if it is not confirmed.

## Testing an add-on

- `WEB=1 make test` runs the whole suite and takes a quarter of an hour; `WEB=1 make test T=test_example_render`
  runs one file. The suite needs no root, no apt and no network: the install is tested by replacing the
  command runner (`tests/test_addons.py:Runner`), the page by a fake root helper (`tests/web_util.py:FakePriv`).
- `make dev` starts the console on made-up data (`tools/devserver.py`, `http://127.0.0.1:8000`) so you can look
  at your page. Its helper is `tools/devserver.py:DemoPriv`; apply and confirm there only flip a flag.
- `make docs` builds the documentation strictly: a broken link or anchor fails. `python3 tools/gen_docs.py`
  rewrites the generated reference pages.
- Test values come from the documentation ranges and `02:…` MAC addresses, never from a real network.

What cannot be tested without a box: that the package installs and its own unit stays off, that your unit starts
on the rendered file, that the firewall rule lets the traffic through, that removal leaves nothing behind, and
what the add-on costs. That is the bench: a Debian 13 VM that [`dev/BENCH.md`](BENCH.md) describes, driven by
`tests/vm/bench.sh`. It is the maintainer's. Expect the reviewer to run the whole suite, `make docs`,
`sudo swirlgate doctor` on a bench box with the add-on installed and then removed, and the add-on's bench suite.

## Where today's add-ons fall short

Aim for the rules above. These are the places where the existing add-ons do not fully meet them, read from the
code, so a new add-on should not copy them:

- **Removal is `apt remove`, not purge, on purpose.** `swirlgate/addons/install.py:remove` stops and disables the
  units, removes the packages, drops the vendor's source, key and preference, unmasks what the install masked
  (`mask`) and clears the failed state of the package's own units (`package_units`). It keeps the package's
  settings, data and databases (CrowdSec's hub, database and credentials, OpenVPN's CA under
  `/etc/swirlgate/openvpn`, IPsec's key files, Suricata's rules, Zeek's logs), and says which of them exist on the
  box (`keeps`, the answer's `kept`, the Add-ons page). Packages that came in as dependencies stay until the owner
  runs `apt autoremove`. A new add-on lists its own `keeps` and `package_units`, and states in its proposal what
  else it leaves.
- **The refusal of a config whose add-on is missing is in three places.** `swirlgate/addons/needs.py` holds the general check, with a
  list kept by hand (`PROBES`, `TITLES`, `wanted`); `swirlgate/apply.py:check` refuses some add-ons again when their program does
  not start, and IPsec asks in its own module. A new add-on goes into `needs.py`. A removed Zeek or CrowdSec that the
  running config still names does not hold up an unrelated change; the doctor says what is missing.
- **Not every add-on has a doctor check for "is it running".** Suricata's checks look at its inline mode, its drops and its rule
  sources, and the NFS client has none of its own.
- **The vendor repository's packages are not updated by the nightly run.** Zeek and CrowdSec come from a vendor,
  and Debian's unattended upgrades do not touch them.

## Honest limits of today's structure

An add-on is spread over many files: Suricata touches about three dozen source files and OpenVPN and IPsec
about two dozen, among the registry, a module, the config checks, the page and its template, a status reader,
the doctor, the helper's verbs, the units and scripts in `packaging/`, the translations, the guide and the tests.
Several lists have to be kept in step by hand (the menu, the Docs links, the generator's list, the helper's
verbs, the demo and the test fakes), and a test catches most but not all of them.

A later release may gather an add-on's pieces in one place so that a new one is a smaller change. That is a
candidate, not a promise. Until then, the checklist above is the way, and a proposal that is clear about which
pieces it needs is easier to say yes to.
