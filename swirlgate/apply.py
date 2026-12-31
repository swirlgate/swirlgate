"""Render, install, reload, and roll back unless confirmed.

States (state.json): `idle` or `pending`. Files:
  /etc/swirlgate/swirlgate.toml          the running config; `confirm` writes it, and so do the steps that keep it
                                         the confirmed one (a rollback that puts it back, an upgrade's rewrite)
  /var/lib/swirlgate/confirmed.toml  the last confirmed config, root-only: what a rollback and a boot that
                                         interrupts a trial go back to, whatever /etc holds by then
  /var/lib/swirlgate/pending.toml    the config being tried; exists only while pending
  /var/lib/swirlgate/history/        every confirmed config, by time
  /run/systemd/network/*swirlgate-*  rendered by the network module
  /etc/systemd/network/10-swirlgate-*.link  port names (must reach the initramfs, see modules/network.py)
  /run/swirlgate/*                   rendered by the other modules
  /etc/swirlgate/wireguard/*.key     private WireGuard keys, generated on the box (modules/wireguard_keys)
  /etc/swirlgate/wireguard/*.psk     the peers' preshared keys, same rule

`apply` arms `swirlgate-rollback.timer` with systemd-run, outside the web process: if the console dies
with the network, the timer still fires. A reboot before `confirm` boots /etc/swirlgate/swirlgate.toml,
the old config, because pending never reached /etc; if that file was edited by hand and the trial was applying it,
`boot_state` puts the confirmed config back as a rollback would (`_settle_confirmed`) and drops the record of the trial
(pending.toml, state `pending`) only after that: a boot cut short in the middle is done again by the next one. Which text
is the confirmed one is `_basis`. State keys besides `state`: `confirming` (a digest, while a confirm is writing),
`unsettled` (the box runs something other than the confirmed config, and why), `boot_fallback`, `config_refused`.

A config that this code cannot render (an older package over a config with a key it does not know, a file
cut short by a power failure) would leave the box with no network at all. `boot` then renders nothing and
leaves a marker in /run; `boot_state`, once the history is mounted, activates the newest confirmed config in
the history that this code does render, says so (state.json `boot_fallback`, the journal, a notification) and
leaves /etc/swirlgate/swirlgate.toml untouched. It is for that boot only: a change the owner stages or
confirms is never replaced, and installing a version that reads the config again ends it (`reactivate`).

Boot is two steps. `boot` renders /etc into /run before udev and networkd, so it runs before
local-fs.target, and /var/lib/swirlgate is its own btrfs subvolume, not mounted yet: anything `boot`
wrote there would land under the mount point and be hidden, and a stale pending.toml would outlive every
reboot and be promoted by a later `confirm`. So `boot` only renders, and `boot_state`
(swirlgate-boot-state.service, after the mount) forgets the unconfirmed change and brings the initramfs
in line with the confirmed port names.

The initramfs carries the .link files (modules/network.py). It is rebuilt at `confirm`, never at
`apply`: an initramfs built for a change that was then rebooted away would keep its cloned MACs from the
old config. `sync_initramfs` compares a digest of the installed .link files with the one stored when the
initramfs was last built, so `boot_state` also mends a box left behind by an older swirlgate.

Everything takes a `Paths` (a root to prefix, so tests run in a temp dir) and a `run` callable
(argv -> CompletedProcess), so the logic is tested without root and without touching the system."""
from __future__ import annotations

import hashlib
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from swirlgate import blocklist, brain_egress, brain_model, config, console_cert, fsio, notify_secret, pending_secrets, private_files, source_secret, suricata_prep
from swirlgate.config import Config, ConfigError
from swirlgate.modules import Module, all_modules, backup, crowdsec, ipsec, metrics, suricata, unbound, wireguard_keys

Run = Callable[[list[str]], subprocess.CompletedProcess]
ROLLBACK_UNIT = "swirlgate-rollback"
DEFAULT_WINDOW = 90


def system_run(argv: list[str]) -> subprocess.CompletedProcess:
    # update-initramfs takes most of a minute on a small box; the ceiling must also outlast the
    # blocklist unit's TimeoutStartSec (360 s), or a slow run looks like a crash.
    # A command that drops to another user (setpriv) runs that user's code: no input of root's and a session
    # of its own, so it cannot read from or type into the terminal this was started on.
    apart = {"stdin": subprocess.DEVNULL, "start_new_session": True} if argv[0] == "setpriv" else {}
    return subprocess.run(argv, capture_output=True, text=True, timeout=380, **apart)


class ApplyError(Exception):
    """Refused before anything was installed: the running system is untouched."""


class NoPortMatches(ApplyError):
    """The config's ports are all NICs this machine does not have: a file made for another box. `ports` and `nics`
    are the lists the message prints, as data for the console (`name`, `mac`; `nic`, `mac`, `link`, `driver`)."""

    def __init__(self, message: str, ports: list[dict], nics: list[dict]):
        super().__init__(message)
        self.ports, self.nics = ports, nics


class RunningMoved(ApplyError):
    """The running config is not the one the staged copy was made from: applying it would put back whatever
    changed in between."""


@dataclass(frozen=True)
class Paths:
    root: Path = Path("/")

    def _p(self, s: str) -> Path:
        return self.root / s.lstrip("/")

    @property
    def running(self) -> Path:
        return self._p("/etc/swirlgate/swirlgate.toml")

    @property
    def state_dir(self) -> Path:
        return self._p("/var/lib/swirlgate")

    @property
    def pending(self) -> Path:
        return self.state_dir / "pending.toml"

    @property
    def initramfs_stamp(self) -> Path:
        return self._p("/etc/swirlgate/initramfs-links")

    @property
    def state_file(self) -> Path:
        return self.state_dir / "state.json"

    @property
    def boot_failed(self) -> Path:
        """Left by `boot` when the running config could not be rendered, read and removed by `boot_state`.
        In /run directly: whatever sits in /run/swirlgate is swept by every apply."""
        return self._p("/run/swirlgate-boot-failed")

    @property
    def lock(self) -> Path:
        """Held by apply, confirm, rollback, reactivate and boot_state (fsio.locked)."""
        return self.state_dir / "apply.lock"

    @property
    def history(self) -> Path:
        return self.state_dir / "history"

    @property
    def confirmed(self) -> Path:
        """The last confirmed config, a private copy: a rollback goes back to this text, never to whatever the file in
        /etc holds by then (a person may edit it). Written under the apply lock, 0600, in a directory only root can
        write; the console's user has no path to it."""
        return self.state_dir / "confirmed.toml"

    @property
    def set_aside(self) -> Path:
        """Where a text goes that a rollback or a boot took out of /etc without having been confirmed (a hand edit)."""
        return self.state_dir / "set-aside"

    @property
    def progress(self) -> Path:
        """What a running apply is doing now, for the console. World-readable: the name of a step, no value of a
        configuration."""
        return self.state_dir / "apply-progress.json"

    @property
    def suricata_checked(self) -> Path:
        """The inputs of the last `suricata -T` that passed (see check)."""
        return self.state_dir / "suricata-checked"

    def real(self, rendered: Path) -> Path:
        """Where a module's absolute path lands under this root."""
        return self._p(str(rendered))

    def crowdsec_overrides(self) -> list[Path]:
        """The two `.local` files CrowdSec reads next to its own, as they are on disk now."""
        return [p for p in (self._p(str(crowdsec.LOCAL)), self._p(str(crowdsec.BOUNCER_LOCAL))) if p.is_file()]

    def managed(self) -> list[Path]:
        """Every file swirlgate installed earlier (so stale ones can be removed)."""
        out = []
        net = self._p("/run/systemd/network")
        if net.is_dir():
            out += [p for p in net.iterdir() if "-swirlgate-" in p.name]
        links = self._p("/etc/systemd/network")
        if links.is_dir():
            out += [p for p in links.iterdir() if p.name.startswith("10-swirlgate-") and p.suffix == ".link"]
        # CrowdSec reads its overrides only next to its own files, and a person may have written one of the
        # two: only a file with swirlgate's header is swirlgate's to remove.
        out += [p for p in self.crowdsec_overrides() if crowdsec.is_generated(p)]
        for chrony in ("/etc/chrony/sources.d/swirlgate.sources", "/etc/chrony/conf.d/swirlgate.conf"):
            if self._p(chrony).is_file():
                out.append(self._p(chrony))
        # suricata's rule tuning: swirlgate writes these three when [suricata] names the list. They
        # carry suricata-update's own default names, so a hand-written one is not ours to delete:
        # only a file with swirlgate's header goes, when the config stops naming that list.
        for conf in ("/etc/suricata/drop.conf", "/etc/suricata/disable.conf", "/etc/suricata/enable.conf"):
            p = self._p(conf)
            if p.is_file() and p.read_text().startswith(suricata.GENERATED):
                out.append(p)
        # the journal uploader's drop-ins: systemd reads these under /run exactly as it reads the
        # ones under /etc, and nothing else here would ever remove them again.
        for drop in ("/run/systemd/journal-upload.conf.d/swirlgate.conf", "/run/systemd/networkd.conf.d/swirlgate.conf",
                     "/run/systemd/system/systemd-journal-upload.service.d/swirlgate.conf", str(NO_UPLINK_WAIT),
                     *map(str, backup.DROP_INS), str(brain_egress.DROPIN)):
            if self._p(drop).is_file():
                out.append(self._p(drop))
        # IPsec: strongSwan reads its connections from /etc, so the rendered file lives there too and
        # only this list knows it is swirlgate's to remove. The secrets file next to it is written at
        # apply by modules/ipsec, and removed the same way.
        for swan in ("/etc/swanctl/conf.d/swirlgate.conf",):
            if self._p(swan).is_file():
                out.append(self._p(swan))
        run = self._p("/run/swirlgate")
        if run.is_dir():
            # Files that belong to something running, not to the render, are not swept:
            # - the uplink's DNS servers (uplink_dns.OUT, kept by swirlgate-uplink-dns) and pppd's
            #   ip-up hook files: swept on every apply, a DHCP or PPPoE uplink without DoH would lose
            #   its DNS until the next lease. Nothing below the hooks' directory is touched: pppd may write there, and a
            #   directory it swaps for a link would have the sweep delete what the link leads to.
            # - the per-uplink servers file (uplink_dns.SERVERS) that dnsmasq's config names with servers-file=, and the
            #   multi-uplink service's state: swept, dnsmasq would be left pointing at a file nobody makes again until
            #   an uplink's servers change.
            # - the PPPoE sessions the last run acted on (ppp_state.SEEN): swept, every apply would restart the
            #   [upnp] engine at the next change of any uplink.
            # - storage.json, written by logs-tune (the facts it read).
            # - the egress chains' ifindex record and their lock (swirlgate/egress.py): swept, every
            #   apply (a no-op too) would leave the doctor unable to prove a chain that is still bound.
            # - the brain's Suricata severity-1 index and its lock (the `suricata-window` helper's):
            #   swept, every apply would cost a cold start of up to 512 MiB and lose the rows only it held.
            # - the CrowdSec Central API answer the page keeps: swept, every apply would cost one more
            #   CAPI login.
            # - what the name of the brain's model answered with (swirlgate/brain_egress.py): swept, every apply would
            #   leave the agent without its model until the name is looked up again.
            from swirlgate import egress, multiwan, ppp_state, storage, uplink_dns
            from swirlgate.addons import crowdsec_status, suricata_alerts
            keep_dir = self._p(str(ppp_state.DIR))
            index = suricata_alerts.INDEX
            keep = [self._p(str(k)) for k in (uplink_dns.OUT, uplink_dns.SERVERS, ppp_state.SEEN, multiwan.STATE, storage.STATE, egress.BOUND, egress.LOCK, brain_egress.ANSWERS, index,
                                              index.with_name(index.name + ".lock"), crowdsec_status.CAPI_CACHE)]

            def kept(p: Path) -> bool:
                # the file, or a temp file fsio.atomic_write is writing for it (".<name>.<random>.tmp"; an older
                # writer used "<name>.tmp")
                return any(p.parent == k.parent and (p.name == k.name or p.name == k.name + ".tmp"
                                                     or (p.name.startswith(f".{k.name}.") and p.suffix == ".tmp"))
                           for k in keep)
            out += [p for p in _files_under(run)
                    if keep_dir not in p.parents and p.is_file() and not kept(p)]
        return out


def _files_under(top: Path) -> list[Path]:
    """Every file under `top`, never inside a mount point below it (a btrfs top-level mount left
    mounted by an interrupted operation, or any other) and never through a symlink to a directory
    (os.walk does not follow them; a symlink itself is listed, and unlinking it leaves its target alone)."""
    out = []
    for d, dirs, files in os.walk(top, followlinks=False):
        dirs[:] = [n for n in dirs if not os.path.ismount(os.path.join(d, n))]
        out += [Path(d) / n for n in files]
    return out



def render(cfg: Config, modules: list[Module] | None = None, root: Path = Path("/")) -> tuple[dict[Path, str], dict[Path, Module]]:
    """All files for this config, and which module owns each. Refuses an invalid config. `root` is
    the tree the config is checked against: a time zone is only real if its tzdata file is there."""
    modules = modules if modules is not None else all_modules()
    errors: list[ConfigError] = config.validate(cfg, root)
    for m in modules:
        errors += m.validate(cfg)
    if errors:
        raise ApplyError("config is invalid:\n" + "\n".join(f"  {e}" for e in errors))
    files: dict[Path, str] = {}
    owner: dict[Path, Module] = {}
    for m in modules:
        for path, text in m.render(cfg).items():
            if path in files:
                raise ApplyError(f"{path} rendered by two modules ({owner[path].name}, {m.name})")
            files[path] = text
            owner[path] = m
    return files, owner


# What `suricata -T` reads besides the rendered file: Debian's main config, the rule files the
# update unit writes, swirlgate's local rules and the binary itself. A test that passed with the same
# rendered file, HOME_NET and these is not run again: it loads every rule (53 000 with ET Open, ~17 s
# on a small x86 box), and most applies do not touch Suricata at all.
SURICATA_INPUTS = ("/etc/suricata/suricata.yaml", "/var/lib/suricata/rules", "/usr/bin/suricata")
SURICATA_RULES = "/var/lib/suricata/rules/suricata.rules"


def _suricata_env(files: dict[Path, str], name: str) -> str | None:
    """One variable of the rendered env file (the unit hands them to Suricata the same way)."""
    return next((line.split("=", 1)[1] for line in files.get(suricata.ENV, "").splitlines()
                 if line.startswith(name + "=")), None)


def _suricata_home(files: dict[Path, str]) -> str | None:
    """HOME_NET as the rendered env file sets it."""
    return _suricata_env(files, "HOME_NET")


def _rebuilds_suricata_rules(argv: list[str]) -> bool:
    """The reload commands that rebuild the ruleset (modules/suricata.py `reload`)."""
    return argv == ["systemctl", "start", suricata.UPDATE_UNIT] or argv == [suricata.HELPER]


def _carry_suricata_stamp(files: dict[Path, str], stamp: Path | None, before: str | None) -> None:
    """A rules rebuild that apply itself started moves the rules' mtimes, so the next apply's key would
    miss and `suricata -T` would load every rule again, against the ruleset the engine had just loaded
    (~20 s each time on a small box). The rebuild already tested its ruleset (suricata-update's own
    test) and the engine loaded it with this rendered file, so the stamp moves on to the new rules, only
    when it held this same rendered file before the rebuild. A rules update from the timer is not
    carried: the next apply tests it."""
    if stamp is None or before is None or suricata.PATH not in files:
        return
    try:
        if stamp.read_text() != before:
            return
        stamp.write_text(_suricata_key(files[suricata.PATH], _suricata_home(files), _suricata_env(files, "EXCEPTIONS")))
    except OSError:
        pass


def _suricata_key(text: str, home: str | None, exceptions: str | None = None) -> str:
    h = hashlib.sha256(text.encode() + b"\0" + (home or "").encode())
    if exceptions:
        h.update(b"\0exceptions:" + exceptions.encode())
    # swirlgate's own local rules by content: the unit touches the file at every start, so its
    # mtime always moves and no test would ever be skipped
    try:
        h.update(b"\0local:" + Path(suricata.LOCAL_RULES).read_bytes())
    except OSError:
        h.update(b"\0local:-")
    for name in SURICATA_INPUTS:
        p = Path(name)
        for f in sorted(p.iterdir()) if p.is_dir() else [p]:
            try:
                st = f.stat()
                h.update(f"\0{f}:{st.st_size}:{st.st_mtime_ns}".encode())
            except OSError:
                h.update(f"\0{f}:-".encode())
    return h.hexdigest()


def _test_suricata(text: str, home: str | None, exceptions: str | None, run: Run) -> subprocess.CompletedProcess:
    """`suricata -T` with the rendered file, as the user the engine runs as.

    That user's updater writes the rules, and a rule can name a file for Suricata to save a dataset in, which the end
    of a test does too. With a link planted there, a test run as root would overwrite any file. The log directory is a
    private one: the test must not write into the engine's. Without that user (the add-on has never run) nobody but
    root has written the rules, and the test runs as the caller.

    A pipe or a device in place of the ruleset would keep the test reading until its time limit, and the console gives
    up on an apply before that and could not say why. So that is refused first; a rule that names such a file still
    runs into the limit."""
    try:
        mode = os.stat(SURICATA_RULES).st_mode
    except OSError:
        mode = None                                      # missing: Suricata says so itself
    if mode is not None and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
        raise ApplyError(f"{SURICATA_RULES} is not a file, so Suricata's rules cannot be tested: "
                         f"sudo systemctl start {suricata.UPDATE_UNIT} puts a new ruleset there, then apply again")
    try:
        user = pwd.getpwnam(suricata_prep.USER)
    except KeyError:
        user = None
    with tempfile.TemporaryDirectory(prefix="swirlgate-check-") as tmp:
        f, logs = Path(tmp) / "suricata.yaml", Path(tmp) / "log"
        f.write_text(text)
        logs.mkdir(0o700)
        argv = ["suricata", "-T", "-c", "/etc/suricata/suricata.yaml", "--include", str(f), "-l", str(logs)]
        if home:
            argv += ["--set", f"vars.address-groups.HOME_NET={home}"]
        if exceptions:
            argv += exceptions.split()
        if user is not None:
            os.chmod(tmp, 0o711)                         # root's, so the user can reach its files and add none
            f.chmod(0o644)
            os.chown(logs, user.pw_uid, user.pw_gid)
            local = Path(suricata.LOCAL_RULES)           # the administrator may have saved it for root only
            if local.exists() and local.stat().st_mode & 0o044 != 0o044:
                local.chmod(local.stat().st_mode & 0o777 | 0o044)
            argv = ["setpriv", f"--reuid={suricata_prep.USER}", f"--regid={suricata_prep.USER}", "--clear-groups",
                    "--no-new-privs", "--bounding-set=-all", "--inh-caps=-all", *argv]
        try:
            r = run(argv)
            if user is not None and r.returncode == 127:            # setpriv found no such program
                raise FileNotFoundError
            return r
        except FileNotFoundError:
            raise ApplyError("suricata is not installed: install the add-on first") from None
        except subprocess.TimeoutExpired:
            raise ApplyError("suricata did not finish testing its config and rules; look for a file in "
                             "/var/lib/suricata/rules that is no regular file") from None


def check(files: dict[Path, str], run: Run, progress: Callable[..., None] = lambda *a: None,
          stamp: Path | None = None) -> None:
    """Ask the tools themselves before installing anything. Raises ApplyError with their output.
    `stamp`: where the inputs of the last passing Suricata test are kept (none: always test)."""
    with tempfile.TemporaryDirectory(prefix="swirlgate-check-") as tmp:
        for path, text in files.items():
            if path.name == "nftables.nft":
                f = Path(tmp) / "nftables.nft"
                f.write_text(text)
                r = run(["nft", "-c", "-f", str(f)])
                if r.returncode != 0:
                    raise ApplyError(f"nft refused the ruleset:\n{r.stderr.strip()}")
            elif path == Path(suricata.PATH):          # not CrowdSec's acquis.d/suricata.yaml
                home = _suricata_home(files)
                # The config names swirlgate's local rules file; the unit's preparation step creates it before
                # every start, but this test runs before the first start, and Suricata fails a
                # test whose rule file is missing, so the first apply with [suricata] on a fresh box would
                # be refused. Create it the same way the unit would.
                local = Path(suricata.LOCAL_RULES)
                if not local.exists():
                    try:
                        local.parent.mkdir(parents=True, exist_ok=True)
                        local.touch()
                    except OSError:
                        pass                     # not root (a test): Suricata says what is missing
                exceptions = _suricata_env(files, "EXCEPTIONS")
                key = _suricata_key(text, home, exceptions)
                try:
                    if stamp is not None and stamp.read_text() == key:
                        continue                 # the same test passed before: nothing it reads changed
                except OSError:
                    pass
                progress("check-suricata")
                r = _test_suricata(text, home, exceptions, run)
                if r.returncode != 0:
                    out = (r.stderr or r.stdout).strip()
                    raise ApplyError("suricata refused its config (is the add-on installed?):\n" + out[-1500:])
                if stamp is not None:
                    try:
                        stamp.parent.mkdir(parents=True, exist_ok=True)
                        stamp.write_text(key)
                    except OSError:
                        pass
            elif path == Path("/run/swirlgate/openvpn/server.conf"):
                # the add-on, not the config, is what is missing: say so before the CA is made
                try:
                    run(["openvpn", "--version"])     # exits 1 on some versions; only presence counts
                except FileNotFoundError:
                    raise ApplyError("openvpn is not installed: install the OpenVPN add-on first") from None
            elif path == Path("/run/swirlgate/ups/upsmon.conf"):
                try:
                    run(["/usr/lib/nut/upsmon", "-V"])
                except FileNotFoundError:
                    raise ApplyError("NUT is not installed: install the UPS add-on first") from None
            elif path == unbound.CONF:
                # A file Unbound refuses is a box with no DNS at all. The root key's own copy is made when the unit
                # starts, and the check insists that the file named is there: it is given the one Debian ships.
                f = Path(tmp) / "unbound.conf"
                f.write_text(text.replace(unbound.ANCHOR, unbound.PACKAGED_ANCHOR))
                try:
                    r = run(["unbound-checkconf", str(f)])
                except FileNotFoundError:
                    raise ApplyError("unbound is not installed: install the Unbound add-on first") from None
                if r.returncode != 0:
                    raise ApplyError("unbound refused its config:\n" + (r.stderr or r.stdout).strip()[-1500:])
            elif path == metrics.LISTEN:
                try:
                    run([str(metrics.NODE_BIN), "--version"])
                except FileNotFoundError:
                    raise ApplyError("prometheus-node-exporter is not installed: install the Prometheus metrics add-on "
                                     "first") from None
            elif path == Path("/run/swirlgate/console-tls.json"):
                # certbot and the provider's plugin are Debian packages the box may not have; say so
                # before anything is installed, not as a unit that fails in the background.
                doc = json.loads(text)
                missing = console_cert.missing_packages(run, doc["provider"]) if doc.get("tls") == "acme" else []
                if missing:
                    raise ApplyError("the certificate for the console needs " + ", ".join(missing)
                                     + ": apt install " + " ".join(missing))
            elif path.name == "pppoe.options" or (path.name.startswith("pppoe-") and path.name.endswith(".options")):
                # Debian's cloud kernel has no PPP at all: pppd would only loop on "Couldn't open the
                # /dev/ppp device". Refuse before anything is installed.
                try:
                    r = run(["modprobe", "-n", "-q", "pppoe"])
                except FileNotFoundError:
                    r = None
                if r is not None and r.returncode != 0:
                    raise ApplyError("this kernel has no PPPoE support (module pppoe not found); "
                                     "a cloud kernel lacks it — install linux-image-amd64")
            elif path.name == "dnsmasq.conf":
                f = Path(tmp) / "dnsmasq.conf"
                f.write_text(text)
                r = run(["dnsmasq", "--test", f"--conf-file={f}"])
                if r.returncode != 0:
                    raise ApplyError(f"dnsmasq refused its config:\n{(r.stderr or r.stdout).strip()}")
            elif path.name == "dnscrypt-proxy.toml":
                # A stamp dnscrypt-proxy cannot read is a box with no DNS at all: ask the proxy
                # before installing anything.
                f = Path(tmp) / "dnscrypt-proxy.toml"
                f.write_text(text)
                try:
                    r = run(["dnscrypt-proxy", "-config", str(f), "-check"])
                except FileNotFoundError:
                    raise ApplyError("dnscrypt-proxy is not installed: install it before turning DoH on") from None
                if r.returncode != 0:
                    raise ApplyError("dnscrypt-proxy refused its config:\n" + (r.stderr or r.stdout).strip()[-1500:])


def install(files: dict[Path, str], paths: Paths, keep: frozenset[Path] = frozenset()) -> tuple[set[Path], set[Path]]:
    """Write what differs, delete what is no longer rendered. Returns (changed, removed), as
    module paths (absolute, without the root). `keep`: files that are not rendered but must survive this sweep."""
    changed: set[Path] = set()
    for path, text in files.items():
        target = paths.real(path)
        if target.exists() and target.read_text() == text:
            continue
        # A tuning file suricata-update reads by its default name may be the administrator's own: the one
        # that is always written (disable.conf) keeps their copy before the first overwrite.
        if path == suricata.CONF["disable"] and target.is_file():
            old = target.read_text()
            aside = target.with_name(target.name + ".before-swirlgate")
            if not old.startswith(suricata.GENERATED) and not aside.exists():
                fsio.atomic_write(aside, old)
        fsio.atomic_write(target, text)
        changed.add(path)
    wanted = {paths.real(p) for p in files} | {paths.real(p) for p in keep}
    removed: set[Path] = set()
    for target in paths.crowdsec_overrides():
        if target not in wanted and not crowdsec.is_generated(target):
            print(f"swirlgate: {Path('/') / target.relative_to(paths.root)} was not written by swirlgate and is left "
                  "alone (CrowdSec reads it as it is)", file=sys.stderr)
    for target in paths.managed():
        if target not in wanted:
            target.unlink()
            removed.add(Path("/") / target.relative_to(paths.root))
    return changed, removed


UNIT_DIRS = ("/run/systemd/system/", "/etc/systemd/system/")
DAEMON_RELOAD = ["systemctl", "daemon-reload"]


def reload_commands(owner: dict[Path, Module], changed: set[Path], removed: set[Path],
                    modules: list[Module] | None = None) -> list[list[str]]:
    modules = modules if modules is not None else all_modules()
    touched = changed | removed
    cmds: list[list[str]] = []
    for path in sorted(removed):
        # networkd never deletes a netdev whose file vanished; a stale bridge would keep its ports.
        if path.suffix == ".netdev" and "-swirlgate-" in path.name:
            cmds.append(["networkctl", "delete", path.stem.split("-swirlgate-", 1)[1]])
    for m in modules:
        cmds += m.reload(touched)
    stops: list[list[str]] = []
    if Path("/run/swirlgate/dnsmasq.conf") in removed:
        stops.append(["systemctl", "stop", "swirlgate-dnsmasq.service"])
    if Path("/run/swirlgate/dnscrypt-proxy.toml") in removed and Path("/run/swirlgate/dnscrypt-proxy.toml") not in changed:
        stops.append(["systemctl", "stop", "swirlgate-doh.service"])
    if Path("/run/swirlgate/suricata.yaml") in removed and Path("/run/swirlgate/suricata.yaml") not in changed:
        stops.append(["systemctl", "stop", "swirlgate-suricata.service"])
    if Path("/run/swirlgate/zeek/on") in removed:
        stops.append(["systemctl", "stop", "swirlgate-zeek.service"])
    # A module restarts its unit for any touched file, a removed one included; a unit that is stopped here is not
    # started or restarted first.
    gone = {c[-1] for c in stops}
    cmds = [c for c in cmds if not (c[:2] in (["systemctl", "restart"], ["systemctl", "try-restart"]) and c[-1] in gone)]
    cmds += stops
    if Path("/run/swirlgate/nftables.nft") in removed:
        # The kernel keeps a loaded table after its file is gone.
        cmds.append(["nft", "delete", "table", "inet", "swirlgate"])
        # and the bridge table, which only a config with a multi-port bridge has (destroy: no error without it)
        cmds.append(["nft", "destroy", "table", "bridge", "swirlgate"])
        # and the netdev table with its egress chains (only single-port inside networks have one)
        cmds.append(["nft", "destroy", "table", "netdev", "swirlgate"])
    # A unit file or drop-in that goes keeps shaping the loaded unit until systemd reads its units again (an
    # `ExecStart=` override would stay in force to the next boot). One reload, ahead of the rest, unless a module's
    # own reload commands already have it.
    if any(str(p).startswith(UNIT_DIRS) for p in removed) and DAEMON_RELOAD not in cmds:
        cmds.insert(0, list(DAEMON_RELOAD))
    return cmds


def _unit_of(argv: list[str]) -> str:
    """The unit a reload command acts on, for the console's progress line (else the command)."""
    return next((a for a in reversed(argv) if a.endswith((".service", ".timer", ".target", ".socket"))), "")


def _run_all(cmds: list[list[str]], run: Run, progress: Callable[..., None] = lambda *a: None) -> list[str]:
    """Run every command even if one fails (a half-reloaded box is worse); return the failures."""
    failures = []
    for argv in cmds:
        if argv[:2] == ["systemctl", "reset-failed"]:
            run(argv)       # housekeeping before a restart: not a step to show, and nothing to fail about
            continue
        if _rebuilds_suricata_rules(argv):
            progress("suricata-rules")      # not "Restarting swirlgate-suricata-update.service"
        else:
            progress("restart", _unit_of(argv))
        r = run(argv)
        if r.returncode != 0:
            failures.append(f"{' '.join(argv)}: {(r.stderr or r.stdout).strip()}")
    return failures


def _key_runner(run: Run) -> Callable[..., subprocess.CompletedProcess]:
    """wireguard_keys reads stdin (wg pubkey takes the key); the apply runner only takes argv, so
    wrap subprocess.run the same way system_run does — capture_output, text, a short timeout."""
    def wrapped(argv: list[str], input: str | None = None) -> subprocess.CompletedProcess:
        if input is None:
            return run(argv)
        return subprocess.run(argv, input=input, capture_output=True, text=True, timeout=60)
    return wrapped


def _make_wireguard_keys(cfg: Config, paths: Paths, run: Run) -> None:
    """Every interface in the config gets a private key before its unit is installed, and every peer
    that asks for one a preshared key. On a real box these belong to networkd: root:systemd-network,
    group-readable 0640 (see modules/wireguard_keys.py)."""
    made, made_psk = wireguard_keys.ensure(cfg, paths.root, _key_runner(run))
    if (made or made_psk) and os.geteuid() == 0:
        new = [wireguard_keys.key_path(name, paths.root) for name in made]
        new += [wireguard_keys.psk_path(iface, peer, paths.root) for iface, peer in made_psk]
        for path in new:
            shutil.chown(path.parent, user="root", group="systemd-network")
            shutil.chown(path, user="root", group="systemd-network")


def activate(cfg: Config, paths: Paths, run: Run, modules: list[Module] | None = None,
             checked: bool = False, progress: Callable[..., None] = lambda *a: None,
             keep: frozenset[Path] = frozenset()) -> list[str]:
    """`checked`: the caller (apply) already ran check on the same files — it is not run twice. `keep`: see `install`."""
    files, owner = render(cfg, modules, paths.root)
    if not checked:
        check(files, run, stamp=paths.suricata_checked)
    progress("install")
    _make_wireguard_keys(cfg, paths, run)
    _make_openvpn_pki(cfg, paths, run)
    _make_ups_password(cfg, paths)
    # networkd never applies a .netdev to a netdev that already exists (a new WireGuard peer, a new
    # key, a bridge option): when the file is new or changed and the device is there, delete the
    # device first and `networkctl reload` creates it again from the file.
    def stale(p: Path, text: str) -> bool:
        name = p.stem.split("-swirlgate-", 1)[1]
        differs = not paths.real(p).exists() or paths.real(p).read_text() != text
        return differs and paths.real(Path("/sys/class/net") / name).exists()
    recreate = [p for p, text in files.items()
                if p.suffix == ".netdev" and "-swirlgate-" in p.name and stale(p, text)]
    changed, removed = install(files, paths, keep)
    _open_ovpn_dirs(files, paths)
    _open_ups_dir(files, paths)
    _remember_drivers(cfg, paths)
    # A client's file left the server's allow-list (openvpn.CCD): the server must restart to end the session
    # that client may still have open. A file that appeared needs nothing: OpenVPN reads it at the next connection.
    from swirlgate.modules import openvpn
    ovpn_restart = any(p.parent == openvpn.CCD for p in removed)
    # No secret is pruned here: activate runs for a change on trial too, and a rollback cannot bring a
    # deleted file back (a trial apply without [brain.model] would cost the model's key). See prune_secrets.
    # IPsec: the secrets file is not a rendered file. It is written here, from the .psk files
    # under /etc/swirlgate/ipsec/, so a key never reaches the console's preview or diff, the config
    # history or a backup of swirlgate.toml. A tunnel with no key is left out of both swanctl files
    # and reported once, like a failed reload.
    psk_problems, secrets_changed = ipsec.write_secrets(cfg, paths.root)
    if secrets_changed:
        changed.add(ipsec.SECRETS)
    # The block list is not a rendered file, but a changed allow/feed list must still take effect
    # on Apply: rebuild it from the per-feed caches (never the network) and restart dnsmasq if the
    # result differs and the dhcp module's own reload did not cover it. A failure here is reported
    # like a failed reload: it must not break apply or rollback (the rollback timer must stay usable).
    note = None
    try:
        bl_changed = blocklist.update(cfg, out=paths.real(blocklist.OUT),
                                      cache=paths.real(blocklist.CACHE_DIR),
                                      state=paths.real(blocklist.STATE), fetch=False, log=lambda m: None)
    except OSError as e:
        bl_changed, note = False, f"blocklist rebuild from caches failed: {e}"
    cmds = [["networkctl", "delete", p.stem.split("-swirlgate-", 1)[1]] for p in sorted(recreate)]
    extra = reload_commands(owner, changed, removed, modules)
    if crowdsec.MARKER in files and not any(c[:3] == ["python3", "-m", "swirlgate.crowdsec_sync"] for c in extra):
        # Nothing CrowdSec reads changed, so its sync does not run: the bouncer's registration is still checked
        # (a box whose bouncer never got its key is repaired by any Apply that leaves [crowdsec] on).
        extra.append(["python3", "-m", "swirlgate.crowdsec_sync", "--bouncer-key"])
    if bl_changed and Path("/run/swirlgate/dnsmasq.conf") not in (changed | removed):
        extra.append(["systemctl", "try-restart", "swirlgate-dnsmasq.service"])
    try:                                          # the policies' lists, the same way
        for name in blocklist.policies(cfg, out_dir=paths.real(blocklist.POLICY_DIR),
                                       cache=paths.real(blocklist.CACHE_DIR), fetch=False, log=lambda m: None):
            if Path(f"/run/swirlgate/dnsmasq-policy-{name}.conf") not in (changed | removed):
                extra.append(["systemctl", "try-restart", f"swirlgate-dnsmasq-policy@{name}.service"])
    except OSError as e:
        note = (note + "; " if note else "") + f"policy blocklist rebuild failed: {e}"
    if ovpn_restart and not any("swirlgate-openvpn.service" in " ".join(c) for c in extra):
        extra.append(["systemctl", "try-restart", "swirlgate-openvpn.service"])
    rebuild = [c for c in extra if _rebuilds_suricata_rules(c)]
    stamp = paths.suricata_checked
    before = (_suricata_key(files[suricata.PATH], _suricata_home(files), _suricata_env(files, "EXCEPTIONS"))
              if rebuild and suricata.PATH in files else None)
    failures = _run_all(cmds + extra, run, progress)
    # Nothing is carried if any Suricata command failed: a failed restart of the engine in the same
    # apply (a new rendered file) leaves that file and the new rules never loaded together.
    suricata_cmds = [c for c in cmds + extra if _rebuilds_suricata_rules(c) or suricata.UNIT in c]
    if rebuild and not any(f.startswith(" ".join(c) + ":") for c in suricata_cmds for f in failures):
        _carry_suricata_stamp(files, stamp, before)
    failures += psk_problems
    if note:
        failures.append(note)
    return failures


def _remember_drivers(cfg: Config, paths: Paths) -> None:
    """The NICs exist by now: write down their drivers, which the early boot's render cannot see yet (modules/network).
    A box where /etc cannot be written renders from what it has."""
    from swirlgate.modules import network
    try:
        network.remember_drivers(cfg, paths.real(network.DRIVERS_FILE))
    except OSError:
        pass


Audit = Callable[[str, str], object]


def prune_secrets(cfg: Config, paths: Paths, audit: Audit | None = None) -> list[str]:
    """The secrets of sections the *confirmed* config no longer has (a [[notify]] channel's, a
    [[block_feed]]'s, a [[zeek.intel]] feed's, the model's API key), with one audit row each. Called by confirm and reactivate only, never for a change on trial: until the
    change is confirmed a rollback must find every secret where it was. Returns what went, in words."""
    keep = pending_secrets.protected(paths)      # the one rule: a secret stays while any configuration still names it
    try:
        gone = []
        if keep is not None:
            gone = [("notify.secret", f"{name} (removed: the channel left the configuration)")
                    for name in notify_secret.prune(paths.root, cfg, frozenset(
                        n for k, n in keep if k == pending_secrets.NOTIFY))]
            gone += [("block_feed.secret", f"{name} (removed: the feed, or its auth, left the configuration)")
                     for name in source_secret.prune_feeds(paths.root, {
                         n for k, n in keep if k == pending_secrets.BLOCK_FEED})]
            gone += [("zeek.intel.secret", f"{name} (removed: the feed, or its auth, left the configuration)")
                     for name in source_secret.prune_feeds(paths.root, {
                         n for k, n in keep if k == pending_secrets.ZEEK_INTEL}, source_secret.ZEEK_INTEL)]
            if brain_model.prune(paths.root, cfg, (pending_secrets.MODEL_KEY, "") in keep):
                gone.append(("brain.model.key", "removed: [brain.model] left the configuration"))
    except OSError as e:        # the change is confirmed already: a file that would not go must not undo that
        return [f"a secret could not be removed: {e.strerror or e}"]
    for action, detail in gone:
        if audit is not None:
            audit(action, detail)
    return [f"{action} {detail}" for action, detail in gone] + pending_secrets.sweep(paths, audit)


def _restart_brain_without_key(removed: list[str], run: Run) -> None:
    """The brain's agent was handed the model's key when it started, and holds it until it starts again. `removed`: the
    lines of prune_secrets and pending_secrets.sweep (a key stored for a model that never reached the configuration)."""
    if any(line.startswith(("brain.model.key ", pending_secrets.MODEL_KEY_GONE)) for line in removed):
        from swirlgate.addons import install
        install.restart_brain(run)


def _open_ovpn_dirs(files: dict[Path, str], paths: Paths) -> None:
    """OpenVPN reads its allow-list (openvpn.CCD) as `nobody`, after it dropped root; with ccd-exclusive a
    directory it cannot read refuses every client. mkdir's mode is cut by the umask of whoever ran the helper,
    so insist on 0755 for the two directories, as openvpn_pki does for its own (0711)."""
    from swirlgate.modules import openvpn
    if openvpn.CONF not in files:
        return
    for d in (openvpn.DIR, openvpn.CCD):
        if paths.real(d).is_dir():
            paths.real(d).chmod(0o755)


def _open_ups_dir(files: dict[Path, str], paths: Paths) -> None:
    """NUT's services read their rendered files as the user `nut` (no password is in them: modules/ups.py)."""
    from swirlgate.modules import ups
    if ups.UPSMON_CONF in files and paths.real(ups.DIR).is_dir():
        paths.real(ups.DIR).chmod(0o755)


def _make_ups_password(cfg: Config, paths: Paths) -> None:
    """The password between upsd and upsmon, before their units start (swirlgate/ups_secret.py). Made in both shapes of
    [ups]: the monitor's unit loads the directory it is in."""
    from swirlgate import ups_secret
    from swirlgate.modules import ups
    if ups.settings(cfg) is not None:
        ups_secret.ensure(paths.root)


def _make_openvpn_pki(cfg: Config, paths: Paths, run: Run) -> None:
    """The CA, the server's and every new client's certificate before the server's config is
    installed (modules/openvpn_pki.py). Nothing is revoked here: activate also runs for a change on trial,
    and the server's allow-list shuts a removed client out until revoke_openvpn runs."""
    from swirlgate.modules import openvpn, openvpn_pki
    st = openvpn.settings(cfg)
    if st is None:
        return
    try:
        openvpn_pki.ensure(st, paths.root, run)
    except openvpn_pki.PkiError as e:
        raise ApplyError(f"openvpn: {e}") from None


def revoke_openvpn(cfg: Config, paths: Paths, run: Run, audit: Audit | None, why: str) -> tuple[list[str], list[str]]:
    """Revoke the client certificates a *confirmed* config does not list (confirm: the text being
    confirmed; rollback and reactivate: the running config), one audit row each (`openvpn.revoke`,
    `<name> (<why>)`). Never for a change on trial: a revocation cannot be taken back, and the rollback would
    have to hand the client a new profile. No [openvpn] in that config: nothing (the server is off; the same
    names put back get their same profiles back). Returns (what went, in words; problems): a failure is
    reported, never raised, because the confirm or rollback is done already and the allow-list keeps the client out."""
    from swirlgate.modules import openvpn, openvpn_pki
    st = openvpn.settings(cfg)
    if st is None:
        return [], []
    try:
        revoked, problems = openvpn_pki.revoke_unlisted(st, paths.root, run)
    except OSError as e:
        return [], [f"openvpn: a certificate could not be revoked: {e.strerror or e}"]
    rows = [("openvpn.revoke", f"{cn} ({why})") for cn in revoked]
    for action, detail in rows:
        if audit is not None:
            audit(action, detail)
    return [f"{action} {detail}" for action, detail in rows], [f"openvpn: {p}" for p in problems]



def read_state(paths: Paths) -> dict:
    try:
        return json.loads(paths.state_file.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return {"state": "idle"}


KEPT_KEYS = ("boot_fallback", "config_refused", "unsettled")


def _write_state(paths: Paths, **state) -> None:
    """Replace state.json. `boot_fallback` (see boot_state) and `config_refused` (swirlgate/configcheck.py) stay
    through every write that does not name them; a value of None leaves a key out."""
    for key in KEPT_KEYS:
        if key not in state and (kept := read_state(paths).get(key)):
            state[key] = kept
    private_files.write(paths.state_file, json.dumps({k: v for k, v in state.items() if v is not None}))


def _etc_config(paths: Paths) -> Config:
    if not paths.running.exists():
        return Config()
    cfg, errors = config.load(paths.running)
    if errors:
        raise ApplyError("the running config is invalid:\n" + "\n".join(f"  {e}" for e in errors))
    return cfg


def _fallback_config(paths: Paths) -> Config | None:
    """The config this boot runs instead of the one in /etc, when boot_state chose one (see there)."""
    used = (read_state(paths).get("boot_fallback") or {}).get("used")
    if not isinstance(used, str) or not HISTORY_NAME.match(used):
        return None
    try:
        cfg, errors = config.loads((paths.history / used).read_text())
    except (OSError, ValueError):
        return None
    return None if errors else cfg


def _running_config(paths: Paths) -> Config:
    """The confirmed config: /etc's, or, on a boot that fell back (boot_state), the history entry that was
    activated in its place for as long as /etc's cannot be read by this code."""
    try:
        return _etc_config(paths)
    except (ApplyError, ValueError):
        if (fallback := _fallback_config(paths)) is not None:
            return fallback
        raise


def _read_bytes(path: Path) -> bytes | None:
    """The bytes of `path`, None where they cannot be read. For what is only shown or kept; a decision about which
    config counts goes through `_basis`, which tells a file that is not there from one that cannot be read."""
    try:
        return path.read_bytes()
    except OSError:
        return None


def _loads(raw: bytes | None) -> str | None:
    """`raw` as config text when this code accepts it, else None."""
    if raw is None:
        return None
    try:
        text = raw.decode()
        _, errors = config.loads(text)
    except (UnicodeDecodeError, ValueError):
        return None
    return None if errors else text


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class Probe:
    """What reading one config file showed. `kind`: "ok" (read, and this code loads it: `text`), "absent" (the file does
    not exist: nothing else says that), "unreadable" (any other failure to read it, a missing permission included) or
    "unloadable" (read, but this version does not accept it). `why` is the sentence for the last two."""
    kind: str
    raw: bytes | None = None
    text: str | None = None
    why: str = ""


def _probe(path: Path, what: str) -> Probe:
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return Probe("absent")
    except OSError as e:
        return Probe("unreadable", why=f"{what} could not be read ({e.strerror or type(e).__name__})")
    text = _loads(raw)
    if text is None:
        return Probe("unloadable", raw, why=f"{what} is not a config this version of swirlgate accepts")
    return Probe("ok", raw, text)


def _history_listing(directory: Path) -> list[str]:
    """`history_names_in`, except that a directory that cannot be listed raises OSError: a missing one is empty."""
    try:
        found = [p.name for p in directory.iterdir() if HISTORY_NAME.match(p.name)]
    except FileNotFoundError:
        return []
    seq = _index_in(directory)["seq"]
    return sorted(found, key=lambda n: (1, seq[n], n) if n in seq else (0, 0, n))


def _probe_history(paths: Paths) -> tuple[str | None, bool, str]:
    """(the newest history entry this code accepts, whether the history is provably empty, why nothing was found when
    that is not the same thing as empty). An entry that cannot be read or loaded is skipped for an older one."""
    try:
        names = _history_listing(paths.history)
    except OSError as e:
        return None, False, f"the history could not be listed ({e.strerror or type(e).__name__})"
    if not names:
        return None, True, ""
    why = ""
    for name in reversed(names):
        probe = _probe(paths.history / name, f"the history entry {name}")
        if probe.kind == "ok":
            return probe.text, False, ""
        why = why or probe.why
    return None, False, why


def newest_history(paths: Paths) -> str | None:
    """The text of the newest history entry this code accepts, or None."""
    return _probe_history(paths)[0]


class NothingProven(ApplyError):
    """A rollback found nothing it can show to be the last confirmed config, and did nothing."""


@dataclass(frozen=True)
class Basis:
    """Which text counts as the last confirmed config. `kind`:
    "copy"     the private copy `confirm` keeps;
    "adopt"    no copy and /etc loads: /etc is the confirmed config (the copy is made from it);
    "history"  no usable copy and /etc is no answer: the newest history entry this code accepts;
    "etc"      a copy that cannot be used: /etc is the best that can be shown, and nothing is written;
    "never"    positively nothing was ever confirmed: the box goes back to having no config;
    "unproven" none of these can be shown (`why` lists what could not be read): nothing is changed."""
    kind: str
    text: str | None = None
    why: tuple[str, ...] = ()


def _basis(paths: Paths, trial: bytes | None = None, trial_unreadable: bool = False) -> Basis:
    """The one rule of which text is the last confirmed config. /etc is it unless a trial says otherwise: the copy
    `confirm` keeps wins whenever it reads; where there is none, a loadable /etc is adopted (a file placed or edited by
    hand and booted IS what runs and what a rollback has always returned to), the history answers only where /etc
    does not, and "never confirmed" is concluded from positive evidence alone: no copy, a history that lists as empty,
    and a /etc that is missing, does not load, or is the very text on trial. `trial`: the text of the change on trial
    (or about to be); /etc holding exactly it says nothing about what was confirmed. A change on trial does not alter
    the rule: a trial does not write /etc, so a file there that is not the trial text is what the box confirmed.
    `trial_unreadable`: a change is on trial and its record cannot be read, so it cannot be told whether /etc holds that
    text: /etc is then no answer (a copy or the history is, else nothing is proven)."""
    copy = _probe(paths.confirmed, "the confirmed copy")
    if copy.kind == "ok":
        return Basis("copy", copy.text)
    etc = _probe(paths.running, "the file in /etc")
    text, empty, history_why = _probe_history(paths)
    usable = etc.kind == "ok" and not trial_unreadable and (trial is None or etc.raw != trial)
    why = tuple(w for w in ((copy.why if copy.kind != "absent" else ""), (etc.why if etc.kind == "unreadable" else ""),
                            history_why, ("the text of the change on trial could not be read"
                                          if trial_unreadable and etc.kind == "ok" else "")) if w)
    if copy.kind != "absent":                       # a copy that is there and cannot be used
        if usable:
            return Basis("etc", etc.text, why)
        return Basis("history", text, why) if text is not None else Basis("unproven", None, why)
    if usable:
        return Basis("adopt", etc.text)
    if text is not None:
        return Basis("history", text)
    if not why and empty and (etc.kind in ("absent", "unloadable") or (trial is not None and etc.raw == trial)):
        return Basis("never")
    return Basis("unproven", None, why or ("what the box confirmed cannot be told from what is here",))


def record_confirmed(paths: Paths, text: str) -> None:
    """Make `text` the last confirmed config. Called under the lock, after /etc holds `text` (see `_confirm_locked`
    for the order)."""
    private_files.write_root(paths.confirmed, text)


def _keep_in_history(paths: Paths, text: str) -> None:
    """`text` becomes the newest history entry unless it already is: whatever is made the confirmed copy outside a
    confirm goes into the history first, so that a boot fallback never lands on something older than what last ran."""
    if newest_history(paths) != text:
        write_history(paths, text)


def confirmed_copy_problem(paths: Paths) -> str | None:
    """Why the private copy cannot be used when it is there and cannot (an I/O error, a text this version does not
    accept), else None. A copy that is not there, or that this process may not read because it is not root, is no
    finding."""
    try:
        raw = paths.confirmed.read_bytes()
    except (FileNotFoundError, PermissionError):
        return None
    except OSError as e:
        return f"the confirmed copy could not be read ({e.strerror or type(e).__name__})"
    return None if _loads(raw) is not None else "the confirmed copy is not a config this version of swirlgate accepts"


def _replace_unusable_copy(paths: Paths, etc: "Probe") -> None:
    """An idle boot rendered /etc and the copy next to it cannot be used: the copy is set aside (when it can be read),
    /etc's text takes its place in the history and as the copy, and the owner is told."""
    problem = confirmed_copy_problem(paths) or "the confirmed copy could not be used"
    raw = _read_bytes(paths.confirmed)
    kept = set_aside(paths, raw) if raw else None
    _keep_in_history(paths, etc.text)
    record_confirmed(paths, etc.text)
    try:
        from swirlgate import notify
        notify.emit("system", "warn", "The copy of the confirmed config was replaced",
                    f"{problem[0].upper()}{problem[1:]}. The box booted with /etc/swirlgate/swirlgate.toml, which now "
                    "counts as the confirmed config, and a rollback returns to it."
                    + (f" The unusable copy is kept in {kept}." if kept else ""))
    except Exception:                         # noqa: BLE001 — a notification must not fail the boot
        pass


def _adopt_edited(paths: Paths, text: str, previous: str | None) -> None:
    """An idle boot rendered a file in /etc that nobody applied: it is the confirmed config now. History entry first,
    then the copy (a cut between them redoes both at the next boot). `previous`, the copy it replaces, is kept in the
    history too when the history does not already hold it, and the owner is told where it is. With no `previous` there
    was no copy to replace (a box that never kept one): the entry is written and nothing is announced."""
    where = ""
    if previous is not None:
        _keep_in_history(paths, previous)
        names = history_names(paths)
        held = next((n for n in reversed(names) if _loads(_read_bytes(paths.history / n)) == previous), None)
        where = f" The previous confirmed text is kept in {paths.history / held}." if held else ""
    _keep_in_history(paths, text)
    record_confirmed(paths, text)
    if previous is None:
        return
    try:
        from swirlgate import notify
        notify.emit("system", "warn", "The box runs a config file that was edited outside apply",
                    "The box booted with /etc/swirlgate/swirlgate.toml edited outside apply and now treats it as the "
                    "confirmed config, so a rollback returns to it." + where)
    except Exception:                         # noqa: BLE001 — a notification must not fail the boot
        pass


def bootstrap_copy(paths: Paths, applying: bytes | None = None) -> None:
    """A box with no private copy (it ran an earlier version, or never confirmed under this one) gets one, from the
    same rule a rollback and a boot use (`_basis`): a loadable /etc, else the newest history entry. Called under the lock
    while nothing is on trial. `applying`: the text about to be tried, which /etc may already hold (a file edited in
    place and applied): that text is no answer to what was confirmed. Nothing is made when nothing is shown, and a
    copy that is there is never touched."""
    if _probe(paths.confirmed, "the confirmed copy").kind != "absent":
        return
    basis = _basis(paths, trial=applying)
    if basis.kind in ("adopt", "history"):
        try:
            record_confirmed(paths, basis.text)
        except OSError:
            pass


def edited_in_place(paths: Paths) -> bool:
    """/etc/swirlgate/swirlgate.toml holds something other than the last confirmed config. False where that cannot be
    shown: no copy, a copy this process may not read (it is root's), a missing file, or a box on a fallback or with a
    refused config, whose owner is mending that very file."""
    state = read_state(paths)
    if state.get("boot_fallback") or state.get("config_refused"):
        return False
    copy, etc = _probe(paths.confirmed, "the confirmed copy"), _probe(paths.running, "the file in /etc")
    return copy.kind == "ok" and etc.raw is not None and etc.raw != copy.raw


SET_ASIDE_KEEP = 20


def set_aside(paths: Paths, raw: bytes) -> Path:
    """Keep `raw`, a text that was taken out of /etc and was never confirmed, where nobody rewrites it. One file per
    call (named by the time, the next second's name when taken; none when the newest one already holds this very
    text, so a retried rollback does not push older texts out), the newest SET_ASIDE_KEEP kept. The order is the order
    of writing, not the name: a box that booted with its clock behind names a file earlier than the ones before it, and
    that file is the newest. The one just written is never the one removed."""
    paths.set_aside.mkdir(parents=True, exist_ok=True, mode=0o700)
    held = [p for p in paths.set_aside.iterdir() if HISTORY_NAME.match(p.name)]
    if held and (last := max(held, key=lambda p: (p.stat().st_mtime_ns, p.name))).read_bytes() == raw:
        return last                    # a retried rollback sets the same text aside again: once is enough
    at = int(time.time())
    while True:
        target = paths.set_aside / time.strftime("%Y%m%d-%H%M%S.toml", time.localtime(at))
        if not target.exists():
            break
        at += 1
    others = [p for p in paths.set_aside.iterdir() if HISTORY_NAME.match(p.name)]
    newest = max((p.stat().st_mtime_ns for p in others), default=0)
    fsio.atomic_write(target, raw, mode=0o600)
    stamp = max(time.time_ns(), newest + 1)
    os.utime(target, ns=(stamp, stamp))
    for old in sorted(others, key=lambda p: (p.stat().st_mtime_ns, p.name))[:max(0, len(others) + 1 - SET_ASIDE_KEEP)]:
        old.unlink(missing_ok=True)
    return target


def _put_etc_back(paths: Paths, confirmed: str | None) -> dict:
    """Make /etc/swirlgate/swirlgate.toml the last confirmed config again, keeping what was there. Returns
    {"set_aside": path} when a text was taken out (a hand edit, or a file placed by hand that was never confirmed).
    `confirmed` None: nothing was ever confirmed, the file goes and the box has none. A box that runs a boot fallback
    or whose config was refused after an upgrade is left alone: its owner is mending that very file."""
    state = read_state(paths)
    if state.get("boot_fallback") or state.get("config_refused"):
        return {}
    etc = _probe(paths.running, "the file in /etc")
    if etc.kind == "unreadable":
        raise NothingProven(etc.why + ": nothing was changed")
    if confirmed is None:
        if etc.raw is None:
            return {}
        kept = set_aside(paths, etc.raw)
        paths.running.unlink()
        fsio.fsync_dir(paths.running.parent)
        return {"set_aside": str(kept), "no_confirmed": True}
    if etc.raw == confirmed.encode():
        return {}
    kept = set_aside(paths, etc.raw) if etc.raw else None
    private_files.write(paths.running, confirmed)
    return {"set_aside": str(kept)} if kept else {}


class RepairFailed(ApplyError):
    """The confirmed config was activated, and /etc could not be made to hold it again."""


def _repair_etc(paths: Paths, target: "Target", before: dict, on_trial: bool, activated: bool = True,
                rest: bool = False, at_boot: bool = False) -> dict:
    """Put /etc and the private copy right after a rollback has activated `target` (see `_put_etc_back`). A failure
    here leaves the box running the confirmed config with a file in /etc that is not it: on a change on trial that is
    recorded (`unsettled`, `repair`: the doctor fails on it, a notification goes out once) and the change stays
    pending, so that the next try repairs the file without activating again and a boot before then puts it back.
    `rest`: the add-ons of `target` still wait for the unit that starts them (the record keeps that); `at_boot`: it is a
    boot that settles a trial it did not run, not a rollback of this boot's own."""
    try:
        kept: dict = {}
        if target.kind in ("copy", "history"):
            kept = _put_etc_back(paths, target.text)
        elif target.kind == "never":
            kept = _put_etc_back(paths, None)
        if target.kind in ("adopt", "history") and _probe(paths.confirmed, "").kind == "absent":
            try:
                record_confirmed(paths, target.text)           # the next rollback finds it; this one does not depend on it
            except OSError:
                pass
        return kept
    except (OSError, ApplyError) as e:
        why = f"the confirmed config runs, but /etc/swirlgate/swirlgate.toml could not be put back ({e})"
        if on_trial:
            first = not (before.get("unsettled") or {}).get("repair")
            _unsettled(paths, why, rest=rest, repair=activated)
            if first and at_boot:
                _tell_unsettled(f"{why}. The change on trial is not confirmed and is rolled back as soon as the file can be "
                                "written; until then a restart renders the text of that change. Run `sudo swirlgate doctor`.",
                                repair=True)
            elif first:
                _tell_unsettled(f"{why}. The change on trial was rolled back, but the file in /etc still holds its text: the "
                                "rollback is tried again by itself, and until the file can be written a restart renders "
                                "that text. Run `sudo swirlgate doctor`.", repair=True)
        raise RepairFailed(why) from e


@dataclass(frozen=True)
class Target:
    """What a rollback activates (`cfg`, with `modules` and `keep` for `activate`) and where it came from: `kind` is a
    `Basis` kind, or "before" for the config a box on a fallback ran before the trial. `text` is the config's text
    (None: nothing was ever confirmed, or "before")."""
    cfg: Config
    text: str | None
    kind: str
    modules: list | None = None
    keep: frozenset = frozenset()
    why: tuple[str, ...] = ()


def _before_the_trial(paths: Paths, modules: list[Module] | None) -> Target:
    """A box on a boot fallback or with a refused config: the config it ran before the trial, as it was chosen for it
    (the history entry the fallback activated, the newest one this code renders, the management network). The private
    copy is not consulted: it is parse-checked only, and the reason the box is here is often that a text cannot be
    rendered. /etc is not touched: its owner is mending it."""
    fb = read_state(paths).get("boot_fallback") or {}
    if fb.get("locked"):
        raise NothingProven("the box is locked: no configuration was activated on this boot, so there is none to go back "
                            "to. Nothing was changed")
    if fb.get("used") and (cfg := _fallback_config(paths)) is not None:
        return Target(cfg, None, "before", modules)
    want_lifeline = bool(fb.get("lifeline"))
    for record, cfg in _fallback_candidates(paths, modules):
        if bool(record.get("lifeline")) == want_lifeline or not fb:
            if record.get("lifeline"):
                return Target(cfg, None, "before", _fallback_modules(modules), frozenset({NO_UPLINK_WAIT}))
            return Target(cfg, None, "before", modules)
    raise NothingProven("the box runs on a fallback and no configuration it could go back to can be rendered: "
                        "nothing was changed")


def _rollback_target(paths: Paths, modules: list[Module] | None = None, trial: bytes | None = None,
                     on_trial: bool = False) -> Target:
    """The config a rollback activates. On a fallback or a refused config: the one the box ran before the trial. Else
    `_basis`, and where that shows nothing the rollback refuses (NothingProven) instead of choosing: it never empties
    a box because a read failed. The ladder, for a change on trial: the copy; where it cannot be used, /etc unless it
    is the text on trial; then the newest history entry; then nothing is changed and the owner is told."""
    state = read_state(paths)
    if state.get("boot_fallback") or state.get("config_refused"):
        return _before_the_trial(paths, modules)
    basis = _basis(paths, trial=trial, trial_unreadable=on_trial and trial is None)
    if basis.kind == "unproven":
        raise NothingProven("no rollback target could be shown, so nothing was changed: " + "; ".join(basis.why))
    if basis.kind == "never":
        return Target(Config(), None, "never", modules)
    cfg, _ = config.loads(basis.text)
    return Target(cfg, basis.text, basis.kind, modules, why=basis.why)


def apply(text: str, paths: Paths, run: Run = system_run, window: int = DEFAULT_WINDOW,
          modules: list[Module] | None = None, base: str | None = None,
          allow_unmatched_ports: bool = False, tell: Callable[[str], None] = lambda line: None) -> dict:
    """Try `text` as the new config. Raises ApplyError if refused before install. `base`: the fingerprint
    (swirlgate/baseline.py) of the running config `text` was made from; checked here, under the lock, so that no
    other apply or confirm can land between the check and the act (RunningMoved). `allow_unmatched_ports`: go on
    when no port of the config is a NIC of this machine (see `check_ports_against_hardware`). `tell(line)` gets what
    the person should read before the box changes: a PPPoE uplink that will have no password."""
    try:
        with fsio.locked(paths.lock, wait=False):
            if base is not None:
                from swirlgate import baseline
                try:
                    now = paths.running.read_text()
                except FileNotFoundError:
                    now = ""
                if baseline.digest(now) != base:
                    raise RunningMoved("the running configuration changed after this change was staged, so nothing "
                                       "was applied")
            return _apply_locked(text, paths, run, window, modules, allow_unmatched_ports, tell)
    except fsio.Busy:
        raise ApplyError("another change is being applied or confirmed right now; "
                         "wait for it to finish") from None


def _apply_locked(text: str, paths: Paths, run: Run, window: int,
                  modules: list[Module] | None, allow_unmatched_ports: bool = False,
                  tell: Callable[[str], None] = lambda line: None) -> dict:
    if read_state(paths)["state"] == "pending":
        raise ApplyError("another change is waiting for confirmation; confirm or roll it back first")
    try:
        cfg, errors = config.loads(text)
    except tomllib.TOMLDecodeError as e:                 # a message, not a traceback
        raise ApplyError(config.syntax_error(e)) from None
    from swirlgate.addons import ai
    try:
        running = _running_config(paths)
    except ApplyError:
        running = None
    errors += ai.config_errors(cfg, paths.root, running)  # a new config only (not boot, rollback, reactivate)
    if errors:
        raise ApplyError("config is invalid:\n" + "\n".join(f"  {e}" for e in errors))
    if cfg.normalised:
        text = config.dumps(cfg)      # a confirm then writes the plain form of what an earlier release accepted
    missing = check_ports_against_hardware(cfg, paths, allow_unmatched_ports)
    bootstrap_copy(paths, text.encode())     # a box with no copy gets one before anything of the new config is installed
    _drop_stale_progress(paths)
    progress = _progress_writer(paths)
    had = {str(q.mac).lower() for q in running.quarantine} if running is not None else set()
    fresh = sorted({str(q.mac).lower() for q in cfg.quarantine} - had)
    from swirlgate import pppoe_secret
    copies = pppoe_secret.plan(paths.root, running, cfg, pending_secrets.typed_pppoe(paths.root))
    silent = pppoe_secret.warnings(paths.root, cfg, copies)

    def carry() -> None:
        pppoe_secret.carry(paths.root, running, cfg, copies)
        for w in silent:
            tell(pppoe_secret.sentence(w))
    try:
        return {**_apply(cfg, text, paths, run, window, modules, progress, fresh, missing, silent, carry),
                **({"port_warnings": missing} if missing else {}),
                **({"pppoe_warnings": silent} if silent else {})}
    finally:
        paths.progress.unlink(missing_ok=True)


def check_ports_against_hardware(cfg: Config, paths: Paths, allow: bool = False) -> list[dict]:
    """The ports of a config that is about to be applied by a person and are no wired NIC of this machine, as
    `{"name", "mac"}`. Raises NoPortMatches when none of them is (a file made for another machine: the NICs of this
    one would get no address and only the rollback would bring the box back) unless `allow`; a port or two that are
    missing (a spare for a NIC not fitted yet, a USB NIC unplugged) are returned for the caller to say, and the
    apply goes on. Where the hardware cannot be read (no /sys/class/net: a container) nothing is compared.

    Only `apply` calls this. The boot path and `reactivate` render the confirmed config whatever the machine has
    (a NIC that died must not stop the box from coming up), and `rollback` puts back a config that ran here."""
    if not cfg.ports or not paths.real(Path("/sys/class/net")).is_dir():
        return []
    from swirlgate import factory, status
    nics = factory.wired(paths.root)
    gone = factory.unmatched_ports(cfg, nics)
    missing = [{"name": p.name, "mac": p.mac.lower()} for p in gone]
    if len(gone) < len(cfg.ports) or allow:
        return missing
    cards = [{"nic": r["nic"], "mac": r["mac"], "link": status.link_text(r), "driver": r["driver"]}
             for r in status.nic_rows(paths.root, None, nics)]
    lines = ["no port of this configuration matches a wired network card of this machine, so nothing was applied. "
             "The file looks like it was made for another machine.",
             "The configuration's ports:"] + [f"  {p['name']}  {p['mac']}" for p in missing]
    lines.append("This machine's wired network cards (`swirlgate ports` lists them):" if cards
                 else "This machine has no wired network card.")
    lines += [f"  {c['nic']}  {c['mac']}  {c['link']}  {c['driver'] or '-'}" for c in cards]
    lines.append("Check the MAC addresses of the [[port]] entries. To apply it anyway: "
                 "swirlgate apply --allow-unmatched-ports FILE")
    raise NoPortMatches("\n".join(lines), missing, cards)


def _drop_stale_progress(paths: Paths, older: float = 60.0) -> None:
    """A crash during an apply can leave `.apply-progress.json.<rand>.tmp` behind (fsio.atomic_write's
    temp file). Applies run one at a time: an older one is nobody's. Never raises."""
    try:
        now = time.time()
        for f in paths.progress.parent.glob(f".{paths.progress.name}.*.tmp"):
            if now - f.stat().st_mtime > older:
                f.unlink(missing_ok=True)
    except OSError:
        pass


def _progress_writer(paths: Paths) -> Callable[..., None]:
    """The console shows what a long apply is doing (Suricata loading its rules, Zeek starting) from
    this file: the web process cannot ask the helper while the helper is busy with the apply."""
    def write(step: str, detail: str = "") -> None:
        try:
            fsio.atomic_write(paths.progress, json.dumps({"step": step, "detail": detail, "at": int(time.time())}))
        except OSError:
            pass
    return write


BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
RETRY_SECONDS = 60          # a rollback that failed asks the timer again after this long


def _boot_id(paths: Paths) -> str:
    """This boot's id: a trial's monotonic deadline means nothing in another boot. "" where it cannot be read."""
    try:
        return paths.real(BOOT_ID).read_text().strip()
    except OSError:
        return ""


def _arm_rollback_timer(paths: Paths, run: Run, seconds: int, unit: str = ROLLBACK_UNIT) -> subprocess.CompletedProcess:
    """(Re)start the transient timer that calls `rollback-due` after `seconds`."""
    run(["systemctl", "stop", f"{unit}.timer"])
    # A rollback that failed once leaves its transient units loaded in "failed", and systemd-run
    # refuses the same name again ("was already loaded or has a fragment file"): every later apply
    # would be refused. Forget them first; on a clean box this is a no-op.
    run(["systemctl", "reset-failed", f"{unit}.service", f"{unit}.timer"])
    return run(["systemd-run", f"--unit={unit}", f"--on-active={seconds}s",
                "--timer-property=AccuracySec=1s", "/usr/sbin/swirlgate-priv", "rollback-due"])


def _stop_rollback_timers(run: Run) -> None:
    """The change on trial is settled: its timer and any retry timer go (a retry timer never outlives it)."""
    run(["systemctl", "stop", f"{ROLLBACK_UNIT}.timer"])
    run(["systemctl", "stop", f"{ROLLBACK_UNIT}-retry-*.timer"])


def _forget_retry_units(run: Run) -> None:
    """A trial that is settled (confirmed, or rolled back) leaves no failed retry unit behind: attempts that failed
    before the owner settled it by hand would stay in `systemctl --failed` and say nothing true any more."""
    run(["systemctl", "reset-failed", f"{ROLLBACK_UNIT}-retry-*.service", f"{ROLLBACK_UNIT}-retry-*.timer"])


def _trial_clock(paths: Paths, window: int) -> dict:
    """The deadline of a trial, as both clocks know it. `deadline` is the wall clock, for the console's
    countdown; `deadline_mono` is on CLOCK_MONOTONIC, which the rollback timer runs on, and with this boot's
    id it is what decides that the trial is over: the wall clock can be set back inside the window (a
    box with no battery, an NTP step), and a deadline kept only in wall time would then say "not yet" for
    ever. Taken before the timer is armed, so the timer never fires ahead of it."""
    return {"deadline": int(time.time()) + window, "deadline_mono": time.monotonic() + window,
            "boot_id": _boot_id(paths)}


def trial_over(paths: Paths, st: dict) -> bool:
    """Whether a pending change has run out its window. By the monotonic deadline of this boot when the state
    has one; by the wall clock too (the state of an older version has only that, and a clock that jumped
    forward past the deadline only brings a rollback the timer has fired for anyway). Another boot's state has
    no trial in it."""
    mono = st.get("deadline_mono")
    if isinstance(mono, (int, float)) and not isinstance(mono, bool):
        if st.get("boot_id", "") != _boot_id(paths) or time.monotonic() >= mono:
            return True
    return int(st.get("deadline", 0)) <= int(time.time())


def _apply(cfg: Config, text: str, paths: Paths, run: Run, window: int,
           modules: list[Module] | None, progress: Callable[..., None], quarantined: list[str] = (),
           ports_missing: list[dict] = (), pppoe_silent: list[dict] = (),
           carry: Callable[[], None] = lambda: None) -> dict:
    """`carry` puts the stored PPPoE passwords where this config's sessions read them and names the uplinks without
    one. It runs once the rollback is armed, before any session is restarted."""
    progress("check")
    files, _ = render(cfg, modules, paths.root)
    check(files, run, progress, stamp=paths.suricata_checked)   # refuse before arming anything
    # 0600: the config names the PPPoE user, peers, keys' owners
    fsio.atomic_write(paths.pending, text, mode=0o600)
    clock = _trial_clock(paths, window)
    # Arm first: if installing cuts us off halfway, the rollback still comes.
    r = _arm_rollback_timer(paths, run, window)
    if r.returncode != 0:
        paths.pending.unlink(missing_ok=True)
        raise ApplyError(f"could not arm the rollback timer, nothing applied:\n{r.stderr.strip()}")
    started = int(time.time())
    # `unsettled` describes one trial or one boot. The apply activates every module, so what a settled boot left to start
    # is started by it, and a trial must not inherit a refusal to be confirmed that was recorded for an earlier one.
    said = {"ports_missing": list(ports_missing) or None, "pppoe_silent": list(pppoe_silent) or None}
    _write_state(paths, state="pending", started=started, unsettled=None, **said, **clock)
    try:
        carry()
        failures = []
    except OSError as e:
        failures = [f"the stored PPPoE password could not be copied for its new session: {e.strerror or e}"]
    failures += activate(cfg, paths, run, modules, checked=True, progress=progress)
    # A newly quarantined MAC loses its neighbour entries at once, as an isolated one does
    # (actions.forget_neighbours): otherwise an impersonator could keep another device's address until the entry aged out.
    if quarantined:
        from swirlgate import actions
        for mac in quarantined:
            actions.forget_neighbours(mac, run)
    # The countdown is for the person to check the change, not for the restarts: Suricata loading
    # its rules and Zeek starting can take 27 s of 90. Restarting the timer starts its OnActiveSec
    # again (the transient unit stays); if that fails, the first countdown still runs and the page
    # shows its deadline.
    if int(time.time()) > started:
        later = _trial_clock(paths, window)
        r = run(["systemctl", "restart", f"{ROLLBACK_UNIT}.timer"])
        if r.returncode == 0:
            clock = later
            _write_state(paths, state="pending", started=started, **said, **clock)
    return {"state": "pending", "deadline": clock["deadline"], "failures": failures}


CONFIRM_BUSY = "an apply or a rollback is running right now; confirm again in a moment"
APPLY_PROGRESS_FRESH = 600      # seconds: a progress file older than this is the leftover of a killed apply


ROLLBACK_STEP = "rollback"       # the step the progress file names while a rollback runs


def _progress_record(paths: Paths, now: float | None = None) -> dict | None:
    """The progress file's content when it is there and fresh, else None. A record older than
    APPLY_PROGRESS_FRESH is what a killed process left, and counts as nothing. A file that cannot be parsed
    is still a record (it says an apply is at work)."""
    try:
        age = (time.time() if now is None else now) - paths.progress.stat().st_mtime
    except OSError:
        return None
    if age >= APPLY_PROGRESS_FRESH:
        return None
    try:
        rec = json.loads(paths.progress.read_text())
    except (OSError, ValueError):
        return {}
    return rec if isinstance(rec, dict) else {}


def apply_running(paths: Paths, now: float | None = None) -> bool:
    """Whether an apply is still at work, read from its world-readable progress file (the lock itself is root's, and
    the console cannot open it). The file is there from the first check until the apply returns; one older than
    APPLY_PROGRESS_FRESH is what a killed process left. A rollback writes the same file with its own step and is
    not an apply: see `rollback_running`. A hint for the page only: `confirm` decides under the lock."""
    rec = _progress_record(paths, now)
    return rec is not None and rec.get("step") != ROLLBACK_STEP


def rollback_running(paths: Paths, now: float | None = None) -> bool:
    """Whether a rollback of a change on trial is at work (the person's, or the timer's), by the same file and the
    same staleness limit as `apply_running`."""
    rec = _progress_record(paths, now)
    return rec is not None and rec.get("step") == ROLLBACK_STEP


def confirm(paths: Paths, run: Run = system_run, audit: Audit | None = None) -> dict:
    """Make the change on trial the running config. Refused, not queued, while an apply is still
    restarting services: the person sees why and presses again. `audit(action, detail)` writes the rows of
    the secrets that go with it (prune_secrets)."""
    try:
        with fsio.locked(paths.lock, wait=False):
            return _confirm_locked(paths, run, audit)
    except fsio.Busy:
        raise ApplyError(CONFIRM_BUSY) from None


def _write_confirmed(paths: Paths, text: str) -> None:
    """The writes of a confirm, in the order a power cut can be read from. The state first says that a confirm of
    this text began (`confirming`, a digest); then /etc, which is the commit point: it is what the next boot renders;
    then the private copy; then the history entry. A cut before /etc leaves everything as it was and the boot undoes
    the trial; a cut after it leaves /etc holding the text the state names, and the boot finishes the rest
    (`_settle_confirmed`). Only that state, never the equality of /etc with a history entry, says a confirm was under
    way. A write that fails (a full disk) is taken back as far as it got, so the owner's confirm either happened or
    did not: the change stays on trial and the timer rolls it back to the old copy."""
    before = read_state(paths)
    _write_state(paths, **{**before, "confirming": _digest(text.encode())})
    etc, copy = _probe(paths.running, "the file in /etc"), _probe(paths.confirmed, "the confirmed copy")
    undo: list[Callable[[], None]] = []
    try:
        private_files.write(paths.running, text)
        undo.append(lambda: _put_back(paths.running, etc.raw, private_files.write))
        record_confirmed(paths, text)
        undo.append(lambda: _put_back(paths.confirmed, copy.raw, private_files.write_root))
        write_history(paths, text)
    except Exception:
        for step in reversed(undo):
            try:
                step()
            except OSError:
                pass
        try:
            _write_state(paths, **before)
        except OSError:
            pass
        raise


def _put_back(path: Path, raw: bytes | None, write: Callable[[Path, bytes], None]) -> None:
    if raw is None:
        path.unlink(missing_ok=True)
    else:
        write(path, raw)


NOT_CONFIRMABLE = ("This change was on trial when the box restarted, and a restart does not confirm it: this boot never "
                   "ran it. Roll it back (sudo swirlgate rollback, or Roll back now in the console), then apply it again.")
NOT_CONFIRMABLE_UNDONE = ("This change was rolled back, but the file in /etc/swirlgate/swirlgate.toml could not be put "
                          "back, so confirming would keep a change the box no longer runs. Finish the rollback (sudo "
                          "swirlgate rollback, or Roll back now in the console), then apply it again.")


NO_ROLLBACK_TIMER = ("Nothing will roll this change back by itself any more. Roll it back now (sudo swirlgate rollback, or "
                     "Roll back now in the console), or confirm it from the command line (sudo swirlgate confirm).")


def not_confirmable(paths: Paths, st: dict) -> str | None:
    """The sentence that says why the change on trial cannot be confirmed, None when it can. After a restart that could
    not settle it (`unsettled`), or for a trial begun in another boot, confirming would write a text to /etc, the copy
    and the history that nothing on this boot activated. A trial of this boot whose rollback already ran but could not
    put /etc back (`unsettled` with `repair`) is not kept either: the box no longer runs it. A state with no boot id (an
    older version's) or a boot id that cannot be read says nothing about the boot."""
    then, now = st.get("boot_id"), _boot_id(paths)
    other_boot = bool(then and now and then != now)
    un = st.get("unsettled")
    if other_boot or (un and not un.get("repair")):
        return NOT_CONFIRMABLE
    return NOT_CONFIRMABLE_UNDONE if un else None


def _confirm_locked(paths: Paths, run: Run, audit: Audit | None = None) -> dict:
    st = read_state(paths)
    was_red = _was_red(st)
    if st["state"] != "pending" or not paths.pending.exists():
        raise ApplyError("nothing is waiting for confirmation")
    if (why := not_confirmable(paths, st)) is not None:
        raise ApplyError(why)
    text = paths.pending.read_text()
    # The confirmed copy, not /etc: a file edited in place and then applied already holds the new text.
    was = _probe(paths.confirmed, "the confirmed copy").text
    _write_confirmed(paths, text)
    from swirlgate import lifeline
    lifeline.remember(paths, text)
    paths.pending.unlink()
    _write_state(paths, state="idle", confirmed=int(time.time()), boot_fallback=None,
                 config_refused=None, unsettled=None)   # /etc is the owner's again
    # Only now: a crash before the record is complete leaves the change pending WITH its timer, which then
    # settles it. (A timer that fires meanwhile waits on the lock this holds and finds the state idle.)
    _stop_rollback_timers(run)
    _forget_retry_units(run)
    cfg, errors = config.loads(text)
    if not errors:
        # At the confirm, not at the apply: a release cannot be taken back, so a change that is rolled back must not
        # have let an isolated device out. Before the slow steps below: the device is cut off until then.
        from swirlgate import actions
        actions.release_newly_protected(cfg, config.loads(was)[0] if was is not None else None,
                                        actions.nft_run if run is system_run else run, paths.root)
    failures = [f] if (f := sync_initramfs(paths, run)) else []
    removed = prune_secrets(cfg, paths, audit) if not errors else []
    _restart_brain_without_key(removed, run)
    if not errors:
        gone, problems = revoke_openvpn(cfg, paths, run, audit, "the client left [openvpn] clients")
        removed += gone
        failures += problems
    if not errors:
        # After the confirm, like the secrets: a rollback of a change on trial must find the leases of the
        # network it removed. A box with no DHCP anywhere keeps no file worth editing.
        from swirlgate import leases
        gone, problems = leases.prune(cfg, paths.root, run)
        if gone:
            ips = [line.split()[2] for line in gone]
            removed.append(f"dropped {len(ips)} DHCP lease{'s' if len(ips) != 1 else ''} of a network that is no "
                           f"longer configured: {', '.join(ips[:10])}{', …' if len(ips) > 10 else ''}")
        failures += problems
    _reset_boot_units_when_settled(paths, run, was_red, failures)
    prune_history(paths)           # last: the confirm is done, housekeeping must not be able to undo it
    return {"state": "idle", "failures": failures, "removed": removed}


HISTORY_NAME = re.compile(r"^(\d{8})-\d{6}\.toml\Z")
HISTORY_INDEX = "index.json"


def _history_index(paths: Paths) -> dict:
    return _index_in(paths.history)


def _index_in(directory: Path) -> dict:
    """`index.json` beside the history: the order in which entries were written (`seq`, entry name to number) and
    the number the next one takes. A file name is the wall clock at the confirm, which a box that booted with its
    clock behind writes out of order; the number is not. Unreadable or missing, it says nothing and the names
    decide, as they did before the index existed."""
    try:
        data = json.loads((directory / HISTORY_INDEX).read_text())
        seq = {k: v for k, v in data["seq"].items() if isinstance(k, str) and isinstance(v, int) and v > 0}
        nxt = data["next"] if isinstance(data["next"], int) else 1
        return {"next": max([nxt, *[v + 1 for v in seq.values()]]), "seq": seq}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {"next": 1, "seq": {}}


def history_names(paths: Paths) -> list[str]:
    """The names of the confirmed configs in the history, oldest first. An entry the index numbers is newer than
    every one it does not (those were written before the index, in name order)."""
    return history_names_in(paths.history)


def history_names_in(directory: Path) -> list[str]:
    """`history_names` for a history directory: the one order every reader of the history uses (the boot fallback,
    the console's History page, the MCP tool). Empty when the directory cannot be read."""
    try:
        seq = _index_in(directory)["seq"]
        names = [p.name for p in directory.iterdir() if HISTORY_NAME.match(p.name)]
    except OSError:
        return []
    return sorted(names, key=lambda n: (1, seq[n], n) if n in seq else (0, 0, n))


def write_history(paths: Paths, text: str) -> str:
    """Add `text` to the history as the newest entry and return its name. The index is written before the entry:
    a power cut between the two leaves a number with no file, which nothing reads, instead of a newest entry the
    order does not know. A second confirm in the same second takes the next second's name."""
    paths.history.mkdir(parents=True, exist_ok=True)
    index = _history_index(paths)
    at = int(time.time())
    while True:
        name = time.strftime("%Y%m%d-%H%M%S.toml", time.localtime(at))
        if not (paths.history / name).exists():
            break
        at += 1
    index["seq"][name] = index["next"]
    private_files.write(paths.history / HISTORY_INDEX, json.dumps({"next": index["next"] + 1, "seq": index["seq"]}))
    private_files.write(paths.history / name, text)
    return name


def prune_history(paths: Paths, keep: int = 50) -> list[Path]:
    """Thin out /var/lib/swirlgate/history/ (called under the apply lock after a confirm): the newest
    `keep` files stay, and of the older ones the oldest of each calendar month, so a long-lived box
    keeps a sparse trail back to its first config without the directory growing for ever. Only names
    of the exact `YYYYmmdd-HHMMSS.toml` shape are touched. A file that cannot be deleted is skipped:
    a full or odd disk must not fail a confirm. Returns what was deleted."""
    names = history_names(paths)
    older = names[:-keep] if keep > 0 else names
    seen_months: set[str] = set()
    deleted: list[Path] = []
    for name in older:                      # oldest first: the first of a month is its oldest
        month = name[:6]
        if month not in seen_months:
            seen_months.add(month)
            continue
        try:
            (paths.history / name).unlink()
        except OSError:
            continue
        deleted.append(paths.history / name)
    if deleted:
        try:
            index = _history_index(paths)
            gone = {p.name for p in deleted}
            private_files.write(paths.history / HISTORY_INDEX, json.dumps(
                {"next": index["next"], "seq": {k: v for k, v in index["seq"].items() if k not in gone}}))
            fsio.fsync_dir(paths.history)
        except OSError:
            pass
    return deleted


def rollback(paths: Paths, run: Run = system_run, modules: list[Module] | None = None,
             only_if_due: bool = False, audit: Audit | None = None, restore_file: bool = False) -> dict:
    """Put the running config back. Safe to call when nothing is pending (re-activates the confirmed config).
    Waits for a running apply instead of refusing: the timer's rollback must happen.

    `only_if_due` is the timer's call (`swirlgate-priv rollback-due`). The timer can fire while the
    apply is still restarting services; its rollback then waits on the lock, and the apply ends by
    restarting the countdown. Once the lock is free that rollback would undo a change whose new
    window has just begun, so it stands down unless the change is still pending and its deadline
    has passed. A confirmed change (state idle) is not rolled back either. The person's own
    rollback, from the console or the CLI, always runs.

    With nothing on trial, a file in /etc that differs from the confirmed config is a change nobody applied; putting
    the confirmed text over it takes the person's edit out of /etc (it is kept), so that is done only with
    `restore_file`, which the caller sets after the owner said so.

    Where the box goes back to is `_rollback_target`: the confirmed config, whatever /etc holds by then; on a boot
    fallback or after a refused config, what the box ran before the trial. Where that cannot be shown the rollback
    changes nothing, tells the owner, and the trial stays (a change on trial gets a retry timer).

    After the running config is back, an OpenVPN certificate it does not list (issued for the change
    that is rolled back) is revoked, with an audit row: no profile could have been downloaded for it, since
    the download reads the running config."""
    with fsio.locked(paths.lock):
        if only_if_due:
            st = read_state(paths)
            if st["state"] != "pending" or not trial_over(paths, st):
                return {"state": st["state"], "skipped": True, "failures": []}
        _drop_stale_progress(paths)
        progress = _progress_writer(paths)
        progress(ROLLBACK_STEP)       # the console says a rollback is at work, not an apply
        try:
            before = read_state(paths)
            on_trial = before["state"] == "pending"
            was_red = _was_red(before, paths)
            if not on_trial and not restore_file and edited_in_place(paths):
                raise ApplyError("the file in /etc/swirlgate/swirlgate.toml differs from the confirmed config and nothing is "
                                 "on trial: rolling back would replace it (what it holds is kept in "
                                 f"{paths.set_aside}); ask for that explicitly")
            _stop_rollback_timers(run)
            try:
                # The confirmed config is activated first: it is the safety net, and it must not depend on a write to /etc
                # (a disk that cannot be read or written is when it is needed). /etc is put back after it; a power cut in
                # between leaves the trial pending, and the next boot puts the file back (`_settle_confirmed`).
                target = _rollback_target(paths, modules, _read_bytes(paths.pending) if on_trial else None, on_trial)
                running = target.cfg
                un = before.get("unsettled") or {}
                active = on_trial and bool(un.get("repair")) and not un.get("rest")      # an earlier try got this far
                failures = [] if active else activate(running, paths, run, target.modules, keep=target.keep)
                kept = _repair_etc(paths, target, before, on_trial)
                if kept:       # the state remembers where the text went
                    _write_state(paths, **{**read_state(paths), "set_aside": kept["set_aside"]})
            except BaseException as e:
                # The timer is stopped and a transient timer fires once: without another one a change on trial
                # would stay until a reboot. Ask again shortly; the state still says pending.
                if read_state(paths)["state"] == "pending":
                    if isinstance(e, NothingProven):
                        _tell_nothing_proven(paths, str(e))
                    _retry_rollback(paths, run)
                raise
            paths.pending.unlink(missing_ok=True)
            _write_state(paths, state="idle", rolled_back=int(time.time()), rollback_attempts=None, unsettled=None,
                         set_aside=kept.get("set_aside") or (before.get("set_aside") if on_trial else None))
            _forget_retry_units(run)
            removed, problems = revoke_openvpn(running, paths, run, audit, "the change that listed it was rolled back")
            failures += problems
            _reset_boot_units_when_settled(paths, run, was_red, failures)
            removed += pending_secrets.sweep(paths, audit)      # a secret stored for a record the rolled-back change added
            _restart_brain_without_key(removed, run)
            if only_if_due:            # nobody confirmed in time: tell the owner
                from swirlgate import notify
                notify.emit("system", "warn", "Configuration rolled back",
                            "The config was rolled back because the change was not confirmed in time."
                            + (" " + rollback_note(kept) if kept else ""))
            return {"state": "idle", "failures": failures, "removed": removed, "was_on_trial": on_trial, **kept}
        finally:
            paths.progress.unlink(missing_ok=True)


def _what_to_do(paths: Paths) -> str:
    """The way out of a change that is still on trial: roll it back, or confirm it where a confirm would be accepted,
    else why it cannot be."""
    refusal = not_confirmable(paths, read_state(paths))
    return refusal or "Run `sudo swirlgate rollback` to undo it, or `sudo swirlgate confirm` to keep it."


def _tell_nothing_proven(paths: Paths, why: str) -> None:
    """A rollback that could not choose leaves the change on trial: say so where the owner will see it."""
    try:
        from swirlgate import notify
        notify.emit("system", "urgent", "A rollback could not tell what to go back to",
                    f"{why}. The change stays on trial and /etc/swirlgate/swirlgate.toml was not touched. Read what failed "
                    f"(sudo swirlgate doctor), then: {_what_to_do(paths)}")
    except Exception:                     # noqa: BLE001 — a notification must not hide the rollback's own error
        pass


def rollback_note(kept: dict) -> str:
    """The sentence that says what happened to a text a rollback took out of /etc (empty when none was)."""
    where = kept.get("set_aside")
    if not where:
        return ""
    if kept.get("no_confirmed"):
        return (f"No configuration was ever confirmed on this box, so /etc/swirlgate/swirlgate.toml was moved to {where} "
                "and the box has none now; put the file back from there and apply it when it is the one to keep.")
    return (f"/etc/swirlgate/swirlgate.toml held a text that was never confirmed; it is kept in {where}, and the file "
            "has the last confirmed config again. To try that text again: sudo swirlgate apply " + where)


MAX_ROLLBACK_RETRIES = 5


def _retry_rollback(paths: Paths, run: Run) -> None:
    """Arm the rollback timer again after a rollback that could not finish, under a unit name of its own: the
    rollback that just failed may be running inside `swirlgate-rollback.service`, and systemd refuses a transient
    unit whose name is still loaded. Each attempt has its own name (`swirlgate-rollback-retry-N`), at most
    MAX_ROLLBACK_RETRIES of them; a timer that cannot be armed, or an attempt that is the last, is written to the
    journal and sent as a notification, so a change that stays on trial is never silent. Never raises."""
    try:
        attempts = int(read_state(paths).get("rollback_attempts") or 0) + 1
        if attempts > MAX_ROLLBACK_RETRIES:
            _rollback_stuck(paths, f"the automatic rollback failed {MAX_ROLLBACK_RETRIES} times in a row")
            return
        clock = _trial_clock(paths, RETRY_SECONDS)
        done = _arm_rollback_timer(paths, run, RETRY_SECONDS, f"{ROLLBACK_UNIT}-retry-{attempts}")
        if done.returncode != 0:
            _rollback_stuck(paths, "the timer for another try could not be armed: "
                                   f"{(done.stderr or done.stdout or '').strip()[-200:] or 'no reason given'}")
            return
        _write_state(paths, **{**read_state(paths), **clock, "rollback_attempts": attempts})
    except Exception as e:                # noqa: BLE001 — the failure being reported is the rollback's own
        _rollback_stuck(paths, f"the retry could not be set up ({type(e).__name__}: {e})")


def _rollback_stuck(paths: Paths, why: str) -> None:
    """A change on trial that no timer will roll back: the state says so (`no_timer`, which the doctor fails on and a
    new trial or a settled one drops), and the owner is told once where they will see it."""
    st = read_state(paths)
    first = not st.get("no_timer")
    try:
        _write_state(paths, **{**st, "no_timer": why})
    except OSError:
        pass
    text = f"A configuration change is on trial and nothing will roll it back by itself: {why}. {_what_to_do(paths)}"
    print(f"swirlgate: {text}", file=sys.stderr)
    if not first:
        return
    try:
        from swirlgate import notify
        notify.emit("system", "urgent", "A change on trial has no rollback timer", text)
    except Exception:                     # noqa: BLE001 — a notification must not hide the rollback's own error
        pass


BOOT_UNITS = ("swirlgate-render.service", "swirlgate-boot-state.service", "swirlgate-firewall.service")
"""The units of a boot's own chain: the one that ends red when the config could not be rendered (boot-state), and the
ones in front of it that a boot without a renderable config can leave failed too."""


def _was_red(st: dict, paths: Paths | None = None) -> bool:
    """Whether the state before a settling step says that a boot unit may have ended red: a boot fallback, a boot that
    could not settle a trial, or a config the boot refused. With `paths`, also a trial begun in another boot that
    nothing settled in this one: the unit that settles it ended red without writing a marker."""
    if st.get("boot_fallback") or st.get("unsettled") or st.get("config_refused"):
        return True
    if paths is None or st.get("state") != "pending":
        return False
    then, now = st.get("boot_id"), _boot_id(paths)
    return bool(then and now and then != now)


def _reset_boot_units_when_settled(paths: Paths, run: Run, was_red: bool, failures: list[str]) -> None:
    """After a rollback, a confirm or the retry of one: the boot units that ended red say nothing true once the box
    is idle on its confirmed config with nothing unsettled, and would stay failed until the next boot. While a
    fallback, a refusal, an unsettled record or a failure of the step itself remains they are the signal and stay."""
    if not was_red or failures:
        return
    st = read_state(paths)
    if st["state"] != "idle" or _was_red(st) or st.get("no_timer"):
        return
    _run_all([["systemctl", "reset-failed", u] for u in BOOT_UNITS], run)


def _note_reactivate_refusal(paths: Paths, why: str) -> None:
    """The reason a run of `reactivate` left the box on its boot fallback, kept in the record so the doctor can show it
    (the package's own step prints nothing the owner would read later)."""
    st = read_state(paths)
    if isinstance(st.get("boot_fallback"), dict):
        st["boot_fallback"] = {**st["boot_fallback"], "reactivate_refused": " ".join(why.split())[:300]}
        _write_state(paths, **st)


def reactivate(paths: Paths, run: Run = system_run, modules: list[Module] | None = None,
               audit: Audit | None = None) -> dict:
    """After a package upgrade: the confirmed config, rendered by the new code and reloaded where a
    file changed. A new swirlgate can render the same config differently, and without this that would wait
    for a reboot. Nothing while a change waits for confirmation: re-rendering /etc then would undo the
    change on trial; the confirm or the rollback timer settles it, and the next boot renders the new way.

    A box that runs a boot fallback leaves it only when everything has worked: the checks of every file come first
    (they touch nothing), the NICs are renamed to the config's port names after them, and the marker in state.json
    is cleared after the activation. A refusal at any point leaves the box on its fallback with the marker kept, so
    the next run does the whole of it again, and says so (ApplyError); an activation that fails after the NICs were
    renamed puts the names back first."""
    with fsio.locked(paths.lock):
        fell_back = bool(read_state(paths).get("boot_fallback"))
        try:
            _etc_config(paths)
            etc_reads = True
        except (ApplyError, ValueError) as e:
            etc_reads = False                         # still unreadable: the fallback config is what is activated
            unreadable = str(e)
        if read_state(paths)["state"] == "pending":
            return {"state": "pending", "skipped": True, "failures": []}
        running = _running_config(paths)
        files, _ = render(running, modules, paths.root)
        try:
            check(files, run, stamp=paths.suricata_checked)
        except ApplyError as e:
            if fell_back:
                _note_reactivate_refusal(paths, str(e))
                reason = str(e).rstrip()
                raise ApplyError(f"{reason if reason.endswith(('.', '!', '?')) else reason + '.'}\nNothing was changed: "
                                 "the box still runs its boot fallback, and this is tried "
                                 "again by the next upgrade or `swirlgate config repair`") from None
            raise
        # A box that ran on a fallback has its NICs under the names of that boot: until the next boot the port
        # names of the config that runs now match none of them, and no address would come up.
        moves = _port_moves(running, paths) if fell_back else []
        failures = _run_all(_rename_cmds(moves), run)
        try:
            failures += activate(running, paths, run, modules, checked=True)
        except Exception as e:                        # noqa: BLE001 — put the NICs back before reporting
            if fell_back:
                _note_reactivate_refusal(paths, f"activating failed after its checks passed: {type(e).__name__}: {e}")
            back = _run_all(_rename_cmds([(want, now) for now, want in moves], up=True) + [["networkctl", "reload"]]
                            if moves else [], run)
            raise ApplyError(f"activating the configuration failed after its checks passed ({type(e).__name__}: {e}); "
                             + ("the network cards were given back their names of this boot and the box still runs its "
                                "boot fallback" if moves else "the box still runs what it ran before")
                             + (f" ({'; '.join(back)})" if back else "")) from e
        if fell_back and etc_reads:                   # the fallback is over: /etc's config runs now
            _write_state(paths, **{**read_state(paths), "boot_fallback": None})
            if (text := _loads(_read_bytes(paths.running))) is not None:
                _keep_in_history(paths, text)
                record_confirmed(paths, text)
            # the boot units that ended red because of the fallback say nothing true any more; they would stay
            # failed until the next boot
            _run_all([["systemctl", "reset-failed", u] for u in BOOT_UNITS], run)
        kept = None
        if fell_back and not etc_reads:
            kept = f"the config in /etc still cannot be read by this version, so the boot fallback stays: {unreadable}"
            _note_reactivate_refusal(paths, kept)
        if read_state(paths).get("unsettled"):        # what it activated is what /etc holds
            _write_state(paths, **{**read_state(paths), "unsettled": None})
        removed = prune_secrets(running, paths, audit)      # the confirmed config: what it no longer has goes
        _restart_brain_without_key(removed, run)
        gone, problems = revoke_openvpn(running, paths, run, audit, "not in the running [openvpn] clients")
        removed += gone
        failures += problems
        return {"state": "idle", "skipped": False, "failures": failures, "removed": removed,
                **({"fallback_kept": kept} if kept else {})}


def boot(paths: Paths, modules: list[Module] | None = None, run: Run | None = None,
         notes: list[str] | None = None) -> list[str]:
    """Early boot: render the running config into /run. No reloads — services start after us — and
    nothing under /var/lib/swirlgate, which may not be mounted yet (see the module docstring).
    One exception: /etc/hostname. systemd read it before we ran, so a host name an unconfirmed
    change wrote would stay live for this whole boot; the helper puts the confirmed one back.

    A config that cannot be rendered renders nothing (render checks everything before it writes) and is
    reported in `notes`, for the journal, but is not a failure of this step: `boot_state` then falls back, once
    the history can be read, and is the one unit that ends red for it (two red units for one cause would make
    every monitor report it twice). Which config is right is not decided here: this runs before the history
    is mounted."""
    try:
        files, _ = render(_etc_config(paths), modules)
    except Exception as e:                # an unknown key, a value out of range, a file cut short, a module's bug
        why = " ".join(str(e).split())[:500] or type(e).__name__
        try:
            fsio.atomic_write(paths.boot_failed, why + "\n")
        except OSError:
            pass
        try:                              # swirlgate-firewall.service loads it before the network exists
            from swirlgate.modules import firewall
            fsio.atomic_write(paths.real(firewall.PATH), firewall.LOCKED)
        except OSError:
            pass
        if notes is not None:
            notes.append(f"the running config could not be rendered, nothing was written: {why}")
        return []
    changed, _ = install(files, paths)
    _open_ovpn_dirs(files, paths)
    _open_ups_dir(files, paths)
    from swirlgate.modules import hostname
    if run is None:                       # the real box runs the helper; a test root only if asked to
        run = system_run if paths.root == Path("/") else None
    if run is None:
        return []
    cmds = [[hostname.HELPER]] if hostname.HOSTNAME in changed else []
    return _run_all(cmds + _restore_macs(paths), run)


FALLBACK_FIRST = ("hostname", "timezone", "keymap", "network", "firewall", "doh", "unbound", "dhcp", "ntp", "pppoe",
                  "ssh_keys", "console_tls")
"""The modules whose files bring the box back: ports and networks, the firewall, DNS and DHCP, the clock, the SSH keys
and the console's certificate. A fallback activates these inside the boot unit; everything else (add-ons, flow export,
the log tuning that restarts journald) follows in a unit of its own, where no start timeout of the boot reaches."""


NO_UPLINK_WAIT = Path("/run/systemd/system/systemd-networkd-wait-online.service.d/60-swirlgate-no-uplink.conf")


def _stop_waiting_for_an_uplink(paths: Paths, run: Run) -> list[str]:
    """A boot whose network is the management network only, or none at all, has no uplink by design, and the packaged
    systemd-networkd-wait-online would wait for one until its timeout, holding multi-user.target (and every unit ordered
    after network-online.target) for minutes. For this boot that unit does nothing; the file is in /run and goes with
    the boot, and the next apply sweeps it (Paths.managed). The boot's own activation of the management network
    keeps it (`keep` of install): it renders nothing of it."""
    target = paths.real(NO_UPLINK_WAIT)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        fsio.atomic_write(target, "[Service]\nExecStart=\nExecStart=/bin/true\n", mode=0o644)
    except OSError as e:
        return [f"the wait for an uplink could not be ended: {e}"]
    return _run_all([["systemctl", "daemon-reload"],
                     ["systemctl", "try-restart", "--no-block", "systemd-networkd-wait-online.service"]], run)


def _fallback_modules(modules: list[Module] | None) -> list[Module] | None:
    return modules if modules is not None else [m for m in all_modules() if m.name in FALLBACK_FIRST]


FALLBACK_TRIES = 5
"""How many confirmed configs from the history a boot tries to activate, newest first, before it goes to the
management network. Each try is the module checks of FALLBACK_FIRST (one `nft -c`, a `dnsmasq --test` where DHCP is
on, and so on: a few short processes, about a second), so the whole walk adds seconds, not minutes, to the boot unit
whose start timeout is five minutes."""


def _fallback_record(paths: Paths) -> dict:
    try:
        why = paths.boot_failed.read_text().strip()
    except OSError:
        why = ""
    return {"used": None, "why": why, "at": int(time.time())}


def _fallback_candidates(paths: Paths, modules: list[Module] | None, history_tries: int | None = None):
    """The configs a boot can run instead of the one in /etc, in the order to try them, each as (the record for
    state.json, the config): the confirmed configs of the history that this code renders, newest first (at most
    `history_tries`), then the management network of swirlgate/lifeline.py. Lazy: a later one is read only when the
    earlier ones were refused. Record: `used` (the history file, or None), `why` (what `boot` could not render),
    `lifeline` (where the management network came from). Nothing is activated or written: the owner's /etc file and
    the history stay as they are."""
    given = 0
    for name in reversed(history_names(paths)):
        if history_tries is not None and given >= history_tries:
            break
        try:
            cfg, errors = config.loads((paths.history / name).read_text())
            if errors:
                continue
            render(cfg, modules, paths.root)
        except Exception:                 # not readable, not TOML, or this code refuses it as well: the next older one
            continue
        given += 1
        yield {**_fallback_record(paths), "used": name}, cfg
    from swirlgate import lifeline
    try:
        found = lifeline.derive(paths, paths.real(lifeline.SYSFS))
        if found is not None:
            text, source, where = found
            cfg, _ = config.loads(text)
            cfg.networks[0].management_only = True      # not a config key: only the last resort sets it (see modules/network.py)
            yield {**_fallback_record(paths), "lifeline": {"source": source, "where": where,
                                                           "device": cfg.networks[0].device}}, cfg
    except Exception:                     # noqa: BLE001 — the last resort must not take the rest of the boot down
        pass


def _activatable(cfg: Config, paths: Paths, run: Run, modules: list[Module] | None) -> None:
    """Raises when activating `cfg` would be refused: the checks `activate` runs first, before anything on the box
    is touched (a NIC renamed, a file installed)."""
    files, _ = render(cfg, modules, paths.root)
    check(files, run, stamp=paths.suricata_checked)


def _refusals_sentence(record: dict) -> str:
    refused = record.get("refused") or []
    if not refused:
        return ""
    names = ", ".join(r["name"] for r in refused[:3]) + (f" and {len(refused) - 3} more" if len(refused) > 3 else "")
    return f" {len(refused)} other way(s) to bring the box back were refused when they were tried ({names}): see state.json."


def _tell_boot_fallback(record: dict) -> list[str]:
    """The journal line (through the failures the verb prints) and the notification."""
    cause = (f"The configuration in /etc/swirlgate/swirlgate.toml could not be rendered by this version of swirlgate "
             f"({record['why'] or 'no reason recorded'})")
    if record["used"]:
        text = (f"{cause}. The box runs the confirmed configuration {record['used']} "
                "from the history instead, until the file is fixed or a version that reads it is installed.")
        title = "Booted on an earlier configuration"
    elif record.get("lifeline"):
        text = (f"{cause}, and no confirmed configuration in the history can be "
                f"rendered and activated either. The box runs a management network only ({record['lifeline']['where']}, "
                f"taken from {record['lifeline']['source']}): the console and SSH answer there and nothing is routed, "
                "served or filtered otherwise. Repair the configuration (swirlgate doctor names the key), then apply it.")
        title = "Booted with a management network only"
    elif record.get("refused"):
        text = (f"{cause}, and nothing that could stand in for it was accepted: the box is locked. Everything but the "
                "loopback is dropped, so the console and SSH do not answer; only the box's own screen and keyboard "
                "do. Run swirlgate doctor there and repair the configuration, or install the version that wrote it.")
        title = "Booted locked: no configuration could be activated"
    else:
        text = (f"{cause}, and no confirmed configuration in the history can be "
                "rendered either, and none names a management network to bring up: the box has no network "
                "configuration.")
        title = "No configuration could be rendered at boot"
    text += _refusals_sentence(record)
    from swirlgate import notify
    try:
        notify.emit("system", "urgent", title, text)       # the box runs other rules than its owner applied
    except Exception:                     # a notification must not fail the boot
        pass
    return [text]


def _restore_macs(paths: Paths) -> list[list[str]]:
    """A port the config does not clone goes back to its permanent MAC. A warm reboot does not always
    reset one (virtio can keep a clone across `systemctl reboot`), and udev's
    default policy never puts it back. RESTORE_MAC skips a NIC that is not there yet or already
    right, so boot runs it for the NICs the initramfs brought up and boot_state, after udev, for
    the rest."""
    from swirlgate.modules import network
    out = []
    for f in sorted(paths.real(network.LINK_DIR).glob(LINK_GLOB)):
        try:
            text = f.read_text()
        except OSError:
            continue
        if "MACAddress=" not in text.replace("PermanentMACAddress=", ""):
            out.append(["sh", "-c", network.RESTORE_MAC.format(link=network.LINK_DIR / f.name)])
    return out


def _run_fallback(paths: Paths, run: Run, modules: list[Module] | None, failures: list[str],
                  save: Callable[[dict | None], None]) -> tuple[dict, bool]:
    """Activate the first of `_fallback_candidates` that is accepted: the newest confirmed config of the history,
    else (when its checks refuse it, or its activation raises) the next older one, at most FALLBACK_TRIES of them,
    else the management network. `save` writes the record into state.json before each try, so a boot that is killed
    in the middle still says what it was running; when every candidate was refused the record says so (`locked`,
    `refused`: each name with the reason) and the locked ruleset stays. Returns (the final record, whether one was
    activated)."""
    refused: list[dict] = []
    no_uplink_done = False

    def no_uplink() -> None:              # a boot with a management network only, or none, has no uplink by design
        nonlocal no_uplink_done
        if not no_uplink_done:
            no_uplink_done = True
            failures.extend(_stop_waiting_for_an_uplink(paths, run))
    for record, cfg in _fallback_candidates(paths, modules, FALLBACK_TRIES):
        name = record["used"] or "the management network"
        if refused:
            record["refused"] = list(refused)
        save(record)
        keep = frozenset()
        if not record["used"]:
            no_uplink()
            keep = frozenset({NO_UPLINK_WAIT})
        mods = _fallback_modules(modules)
        try:
            _activatable(cfg, paths, run, mods)
            failures.extend(align_port_names(cfg, paths, run))
            failures.extend(activate(cfg, paths, run, mods, checked=True, keep=keep))
        except Exception as e:            # noqa: BLE001 — refused: the next candidate, or the locked ruleset
            why = " ".join(f"{type(e).__name__}: {e}".split())[:300]
            refused.append({"name": name, "why": why})
            failures.append(f"activating the fallback configuration failed ({name}): {why}")
            continue
        return record, True
    record = {**_fallback_record(paths), "locked": True}
    if refused:
        record["refused"] = refused
    save(record)
    no_uplink()
    return record, False


def _trial_at_shutdown(paths: Paths) -> tuple[bool, bytes | None]:
    """(whether a change was on trial when the box went down, its text). Read before the pending file is forgotten."""
    return (read_state(paths)["state"] == "pending" or paths.pending.exists()), _read_bytes(paths.pending)


def _unsettled(paths: Paths, why: str, rest: bool = False, repair: bool = False) -> None:
    """Record that the box runs something other than the confirmed config (`unsettled` in state.json: the doctor fails on
    it, the login screen and a notification say it). `rest`: only the add-ons still wait for the unit that starts them.
    `repair`: the confirmed config is active and only the file in /etc is still wrong."""
    try:
        _write_state(paths, **{**read_state(paths), "unsettled": {"why": why, "at": int(time.time()), "rest": rest,
                                                                    **({"repair": True} if repair else {})}})
    except OSError:
        pass


def _settle_later(paths: Paths, run: Run, was_pending: bool) -> None:
    """A boot that could not settle a change on trial leaves it pending: ask for the rollback the way a rollback that
    failed asks again (a timer a minute on, a few times, then a notification that nothing will), so that a read that
    works later settles it and the trial does not wait for the next boot."""
    if was_pending:
        _retry_rollback(paths, run)


def _finish_confirm(paths: Paths, etc: Probe) -> None:
    """A confirm was cut after /etc was written (the state names its digest): the copy and the history entry it had
    left to write are written now. /etc was rendered by this boot, so nothing is activated."""
    record_confirmed(paths, etc.text)
    if newest_history(paths) != etc.text:
        write_history(paths, etc.text)
    from swirlgate import lifeline
    lifeline.remember(paths, etc.text)


def _settle_confirmed(paths: Paths, trial: tuple[bool, bytes | None], run: Run, modules: list[Module] | None,
                      booted: int) -> tuple[list[str], bool]:
    """After a boot that rendered /etc: which text counts as the last confirmed one now. Called under the lock, only
    when /etc was rendered (a boot that fell back confirms nothing). Returns (failures, settled); the trial's record
    (pending.toml, state `pending`) is dropped by the caller only when `settled`, so that anything cut short here is
    done again by the next boot and a text nobody confirmed is never mistaken for a confirmed one. The rule is
    `_basis`:

    * a confirm cut after it wrote /etc (the state holds its digest and /etc is that text): finished, the new text is the
      confirmed one.
    * no change was on trial: the boot rendered /etc and it runs, so it becomes the confirmed text (a file placed or edited
      by hand, the way back after a purge, the factory config an installer wrote); that is also what a box with no copy
      gets.
    * a change was on trial: a reboot does not confirm it. /etc equal to the confirmed text: nothing to put back. Else
      the confirmed text goes back into /etc (what was there is kept), and the confirmed config is activated: the
      modules of FALLBACK_FIRST in this unit, the rest in the unit that follows, so that the unit's start timeout holds.
      With no copy the newest history entry is the confirmed text; with neither, /etc was the trial itself and nothing
      was ever confirmed: the file is set aside and the box runs nothing.
    * nothing can be shown (a read failed): nothing is changed, the trial's record stays, and the box says that it
      cannot tell."""
    was_pending, pending_raw = trial
    etc = _probe(paths.running, "the file in /etc")
    if etc.kind == "absent":
        return [], True
    if etc.kind == "unreadable":
        _unsettled(paths, etc.why + "; the boot could not tell whether a change on trial was confirmed")
        _settle_later(paths, run, was_pending)
        return [etc.why], False
    if etc.kind != "ok":
        return [], True
    st = read_state(paths)
    if was_pending and st.get("confirming") == _digest(etc.raw):
        try:
            _finish_confirm(paths, etc)
        except OSError as e:
            _unsettled(paths, f"a confirm was cut short and its last writes failed ({e})")
            _rollback_stuck(paths, f"the confirm that was cut short could not be finished ({e}) and no retry is armed")
            return [f"the confirm that was cut short could not be finished: {e}"], False
        return [], True
    basis = _basis(paths, trial=pending_raw if was_pending else None,
                   trial_unreadable=was_pending and pending_raw is None)
    if basis.kind == "unproven":
        why = "; ".join(basis.why)
        _unsettled(paths, f"a change was on trial at shutdown and what was confirmed could not be shown ({why})")
        _tell_unsettled(f"The box was restarted while a change was on trial, and it could not be told which config was "
                        f"confirmed last ({why}). Nothing was changed: the config in /etc runs.")
        _settle_later(paths, run, was_pending)
        return [f"nothing was changed at boot: {why}"], False
    try:
        if basis.kind == "copy" and not was_pending and etc.raw != basis.text.encode():
            _adopt_edited(paths, etc.text, basis.text)        # what was edited and booted
            return [], True
        if basis.kind == "adopt":
            if newest_history(paths) not in (None, etc.text):
                _adopt_edited(paths, etc.text, None)          # the history is of a box that was edited since
            else:
                record_confirmed(paths, etc.text)
            return [], True
        if basis.kind == "etc" and not was_pending:
            _replace_unusable_copy(paths, etc)
            return [], True
        if basis.kind == "etc" or not was_pending or (basis.kind == "copy" and etc.raw == basis.text.encode()):
            return [], True
    except (OSError, ApplyError) as e:
        _unsettled(paths, f"the confirmed config could not be recorded ({e})")
        _rollback_stuck(paths, f"the confirmed config could not be recorded ({e}) and no retry is armed")
        return [f"the box could not be put back to its last confirmed config: {e}"], False
    # The confirmed config is activated before /etc is touched: the activation is the safety net and must not depend on
    # a housekeeping write. The boot rendered /etc, so a cut in between is finished by the next boot.
    cfg = Config() if basis.kind == "never" else config.loads(basis.text)[0]
    failures: list[str] = []
    rest, why = False, ""
    try:
        mods = _fallback_modules(modules)
        failures = activate(cfg, paths, run, mods)
        rest = mods is not modules and basis.kind != "never"
    except Exception as e:                    # noqa: BLE001 — the boot's other steps still have to run
        why = f"{type(e).__name__}: {e}"
    try:
        kept = _repair_etc(paths, Target(cfg, basis.text, basis.kind), st, True, activated=not why and not rest,
                           rest=rest, at_boot=True)
    except RepairFailed as e:
        _settle_later(paths, run, was_pending)
        return failures + [f"the box could not be put back to its last confirmed config: {e}"], False
    if why:
        _unsettled(paths, f"the confirmed config could not be activated after a change on trial was dropped ({why})")
        _tell_unsettled("The box was restarted while a change was on trial and the change was dropped, but the confirmed "
                        f"config could not be activated ({why}). The box runs a config that is NOT the confirmed one; "
                        "/etc holds the confirmed text again, so the next boot runs it. Run `sudo swirlgate doctor`.")
        return [f"the box could not be put back to its last confirmed config: {why}"], True
    if rest:
        _unsettled(paths, "the add-ons of the confirmed config are still being started", rest=True)
    if kept:
        _write_state(paths, **{**read_state(paths), "rolled_back": int(time.time()), "set_aside": kept["set_aside"]})
    note = ("The box was restarted while a change was on trial, so the change is gone and the last confirmed config runs. "
            + rollback_note(kept)).strip()
    print(f"swirlgate: {note}", file=sys.stderr)
    try:
        from swirlgate import notify
        notify.emit("system", "warn", "Configuration rolled back", note)
    except Exception:                         # noqa: BLE001 — a notification must not fail the boot
        pass
    return failures, True


def _tell_unsettled(text: str, repair: bool = False) -> None:
    """`repair`: the confirmed config runs and only the file in /etc is wrong."""
    try:
        from swirlgate import notify
        notify.emit("system", "urgent", "The file in /etc does not hold the confirmed configuration" if repair
                    else "The box does not run its confirmed configuration", text)
    except Exception:                         # noqa: BLE001 — a notification must not fail the boot
        pass


def boot_state(paths: Paths, run: Run = system_run, modules: list[Module] | None = None) -> list[str]:
    """After /var/lib/swirlgate is mounted: a change nobody confirmed before the reboot is gone (the
    boot rendered /etc), so its pending file and state go too; then the initramfs catches up.

    When `boot` could not render the config in /etc (it left `paths.boot_failed`), the newest confirmed config
    in the history that this code does render is activated now and recorded in state.json as `boot_fallback`
    (the console's banner and the doctor read it) and reported as a failure, so the unit shows red in the
    journal. This is for the boot only: it never touches /etc, never confirms anything, and a change on trial
    does not exist here (the line above forgot it). Whoever fixes the file, applies a new config or installs a
    version that reads the old one ends it (`confirm`, `reactivate`).

    The unit has a start timeout and the console waits for it, so the fallback is bounded: the record is written
    first, then only the modules in FALLBACK_FIRST are activated (the checks of a Suricata or Zeek config and the
    restarts of the add-ons are not among them), and the rest is started in a unit of its own
    (`boot-fallback-rest`). Whatever goes wrong on the way, the state is written: an exception in one step is a
    failure line, never a state that still says `pending`."""
    failures: list[str] = []
    rest = False
    with fsio.locked(paths.lock):
        trial = _trial_at_shutdown(paths)
        record, activated = None, False
        booted = int(time.time())

        def save(rec: dict | None) -> None:
            try:
                _write_state(paths, state="idle", booted=booted, boot_fallback=rec, unsettled=None)
            except OSError as e:
                failures.append(f"state.json could not be written: {e}")
        failures += [f"the mode could not be set: {p}" for p in private_files.settle(paths.root)[1]]
        if paths.boot_failed.exists():
            try:                          # a boot that fell back confirms nothing, and forgets the trial
                paths.pending.unlink(missing_ok=True)
            except OSError as e:
                failures.append(f"the unconfirmed change could not be forgotten: {e}")
            try:
                record, activated = _run_fallback(paths, run, modules, failures, save)
            except Exception as e:        # noqa: BLE001 — the box still needs its state and the loud signals
                record = {**_fallback_record(paths), "locked": True}
                failures.append(f"choosing a configuration to fall back to failed: {type(e).__name__}: {e}")
                save(record)
            failures += _tell_boot_fallback(record)
            rest = activated and modules is None
        else:
            # The trial's record (pending.toml, the state) stays until the confirmed config is back in /etc: a boot
            # cut short in here is done again by the next one, and never takes the text of a trial for a confirmed one.
            try:
                st = read_state(paths)
                _write_state(paths, **{k: v for k, v in st.items() if k not in ("boot_fallback", "config_refused",
                                                                                   "unsettled", "set_aside", "rolled_back",
                                                                                   "rollback_attempts", "no_timer")},
                             boot_fallback=None, config_refused=None, unsettled=None)
            except OSError as e:
                failures.append(f"state.json could not be written: {e}")
            try:
                more, settled = _settle_confirmed(paths, trial, run, modules, booted)
            except Exception as e:        # noqa: BLE001 — an unexpected failure is a line, never a state that forgets the trial
                more, settled = [f"settling the confirmed config failed: {type(e).__name__}: {e}"], False
                _unsettled(paths, more[0])
            failures += more
            if settled:
                try:
                    paths.pending.unlink(missing_ok=True)
                except OSError as e:
                    failures.append(f"the unconfirmed change could not be forgotten: {e}")
                else:
                    try:
                        now = read_state(paths)
                        _write_state(paths, state="idle", booted=booted,
                                     **{k: now[k] for k in ("rolled_back", "set_aside") if k in now})
                    except OSError as e:
                        failures.append(f"state.json could not be written: {e}")
            rest = bool((read_state(paths).get("unsettled") or {}).get("rest")) and modules is None
        if record is not None:
            # The sender's timer first runs a minute into the boot. Start it now, once the management network has been
            # handed to networkd: the message does not wait for the timer, and the sender itself retries a few
            # times while the address is still coming up.
            failures += _run_all([["systemctl", "start", "--no-block", "swirlgate-notify.service"]], run)
        paths.boot_failed.unlink(missing_ok=True)
    if rest:
        r = run(["systemd-run", "--no-block", "--collect", "--unit=swirlgate-boot-fallback-rest",
                 "/usr/sbin/swirlgate-priv", "boot-fallback-rest"])
        if r.returncode != 0:
            rest = False                  # nobody else will rebuild the initramfs
            failures.append(f"the add-ons of the fallback configuration could not be started: "
                            f"{(r.stderr or r.stdout or '').strip()[-200:]}")
    try:
        _remember_drivers(_etc_config(paths), paths)
    except Exception:                            # noqa: BLE001 — no readable config, or nothing to write to: nothing to remember
        pass
    failures += _run_all(_restore_macs(paths), run)
    if any(paths.real(p).exists() for p in (*backup.DROP_INS, brain_egress.DROPIN)):
        # The early boot wrote them after systemd had read its units. swirlgate-backup.service and swirlagent.service
        # wait for this unit.
        failures += _run_all([DAEMON_RELOAD], run)
    if paths.root == Path("/"):                  # journald, mount options, add-on log caps
        from swirlgate import storage
        failures += storage.tune(run, wait=False)
    if rest:        # a rebuild takes seconds and only matters for the next boot: not in the unit the console waits for
        return failures
    return failures + ([f] if (f := sync_initramfs(paths, run)) else [])


def _port_moves(cfg: Config, paths: Paths) -> list[tuple[str, str]]:
    """(the name a NIC carries now, the name the config calls its port) for each NIC that has to be renamed."""
    from swirlgate import lifeline
    names = lifeline.current_names(paths.real(lifeline.SYSFS))
    moves: list[tuple[str, str]] = []
    for port in cfg.ports:
        for mac in (port.mac, port.clone_mac):
            now = names.get(mac.lower()) if mac else None
            if now is not None:
                if now != port.name:
                    moves.append((now, port.name))
                break
    return moves


def _rename_cmds(moves: list[tuple[str, str]], up: bool = False) -> list[list[str]]:
    """The commands that rename NICs while they are down; two that swap names go through a temporary one. `up`: bring
    each one up again under its new name."""
    cmds: list[list[str]] = []
    for i, (now, _) in enumerate(moves):
        cmds += [["ip", "link", "set", "dev", now, "down"], ["ip", "link", "set", "dev", now, "name", f"swgtmp{i}"]]
    for i, (_, want) in enumerate(moves):
        cmds.append(["ip", "link", "set", "dev", f"swgtmp{i}", "name", want])
        if up:
            cmds.append(["ip", "link", "set", "dev", want, "up"])
    return cmds


def align_port_names(cfg: Config, paths: Paths, run: Run) -> list[str]:
    """Give each NIC the name the config calls its port, now. A normal boot has the port names before udev names the
    NICs (`boot` writes the .link files first); a fallback writes them after, so the NICs carry the names of the
    config that could not be read and the .network files, which match by name, would find nothing. A NIC is renamed
    while it is down (the fallback runs before anything has configured it); two that swap names go through a
    temporary one. Returns the failures."""
    return _run_all(_rename_cmds(_port_moves(cfg, paths)), run)


def _finish_rest_on_trial(paths: Paths, run: Run, modules: list[Module] | None, st: dict) -> list[str]:
    """The add-ons a boot left unstarted, when that boot could not put /etc right and the dropped change is still
    pending: what is activated is the confirmed config (what a rollback would go back to), never the text in /etc, which
    may still be the change. Afterwards only the file in /etc is wrong (`repair`), which the rollback's retries put right."""
    failures: list[str] = []
    try:
        target = _rollback_target(paths, modules, _read_bytes(paths.pending), True)
        failures = activate(target.cfg, paths, run, target.modules, keep=target.keep)
    except Exception as e:                    # noqa: BLE001 — the record says what was left
        failures = [f"{type(e).__name__}: {e}"]
    un = {**st["unsettled"], "rest": False}
    if failures:
        un["why"] = "the add-ons of the confirmed config could not all be started: " + "; ".join(failures)[:300]
        un.pop("repair", None)
    else:
        un["repair"] = True
    _write_state(paths, **{**read_state(paths), "unsettled": un})
    return failures + ([f] if (f := sync_initramfs(paths, run)) else [])


def finish_fallback(paths: Paths, run: Run = system_run, modules: list[Module] | None = None) -> list[str]:
    """The part of a boot that boot_state left for later: the whole of the config the boot fell back to, or of the
    confirmed config it put back after a change on trial was dropped, add-ons included, and the initramfs rebuild. Does
    nothing unless this boot still has that to do and no change is on trial."""
    with fsio.locked(paths.lock):
        st = read_state(paths)
        left = bool((st.get("unsettled") or {}).get("rest"))
        if not (st.get("boot_fallback") or left):
            return []
        if st["state"] == "pending":
            return _finish_rest_on_trial(paths, run, modules, st) if left else []
        failures: list[str] = []
        try:
            cfg = _running_config(paths)
        except (ApplyError, ValueError):
            cfg = None
        if cfg is not None:
            # a config that is a boot's own (not the lifeline's, which `_running_config` cannot read back) has no
            # no-uplink drop-in to keep; the set is the same one boot_state passes
            keep = frozenset() if (st.get("boot_fallback") or {}).get("used") or left else frozenset({NO_UPLINK_WAIT})
            failures = activate(cfg, paths, run, modules, keep=keep)
        if left:                                  # the add-ons of the confirmed config run now
            left_over = ({**st["unsettled"], "rest": False, "why": "the add-ons of the confirmed config could not all be "
                          "started: " + "; ".join(failures)[:300]} if failures else None)
            _write_state(paths, **{**read_state(paths), "unsettled": left_over})
        # the rebuild boot_state left for here: the .link files this boot installed are not the ones the initramfs
        # was last built with
        return failures + ([f] if (f := sync_initramfs(paths, run)) else [])


LINK_GLOB = "10-swirlgate-*.link"


def links_digest(paths: Paths) -> str:
    """The installed port-naming .link files, as one digest (names and contents, in name order)."""
    from swirlgate.modules import network
    h = hashlib.sha256()
    for f in sorted(paths.real(network.LINK_DIR).glob(LINK_GLOB)):
        h.update(f.name.encode() + b"\0" + f.read_bytes() + b"\0")
    return h.hexdigest()


def sync_initramfs(paths: Paths, run: Run = system_run) -> str | None:
    """Rebuild the initramfs when the installed .link files are not the ones it was last built with.
    The stamp lives in /etc, beside /boot on the root filesystem, so a snapshot rollback of the root
    takes both back together. None when nothing was needed or it worked, else the failure."""
    stamp = paths.initramfs_stamp
    digest = links_digest(paths)
    try:
        if stamp.read_text().strip() == digest:
            return None
    except OSError:
        pass
    r = run(["update-initramfs", "-u", "-k", "all"])   # every installed kernel: GRUB may boot an older one
    if r.returncode != 0:
        return f"update-initramfs -u failed: {(r.stderr or r.stdout).strip()[-300:]}"
    fsio.atomic_write(stamp, digest + "\n")
    return None
