"""Render, install, reload, and roll back unless confirmed.

States (state.json): `idle` or `pending`. Files:
  /etc/swirlgate/swirlgate.toml          the running config; only `confirm` writes it
  /var/lib/swirlgate/pending.toml    the config being tried; exists only while pending
  /var/lib/swirlgate/history/        every confirmed config, by time
  /run/systemd/network/*swirlgate-*  rendered by the network module
  /etc/systemd/network/10-swirlgate-*.link  port names (must reach the initramfs, see modules/network.py)
  /run/swirlgate/*                   rendered by the firewall and dhcp modules
  /etc/swirlgate/wireguard/*.key     private WireGuard keys, generated on the box (modules/wireguard_keys)
  /etc/swirlgate/wireguard/*.psk     the peers' preshared keys, same rule

`apply` arms `swirlgate-rollback.timer` with systemd-run, outside the web process: if the console dies
with the network, the timer still fires. A reboot before `confirm` boots /etc/swirlgate/swirlgate.toml,
the old config, because pending never reached /etc.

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
import re
import shutil
import subprocess
import tempfile
import time
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from swirlgate import blocklist, brain_model, config, console_cert, fsio, notify_secret
from swirlgate.config import Config, ConfigError
from swirlgate.modules import Module, all_modules, ipsec, suricata, wireguard_keys

Run = Callable[[list[str]], subprocess.CompletedProcess]
ROLLBACK_UNIT = "swirlgate-rollback"
DEFAULT_WINDOW = 90


def system_run(argv: list[str]) -> subprocess.CompletedProcess:
    # update-initramfs takes most of a minute on a small box; the ceiling must also outlast the
    # blocklist unit's TimeoutStartSec (360 s), or a slow run looks like a crash.
    return subprocess.run(argv, capture_output=True, text=True, timeout=380)


class ApplyError(Exception):
    """Refused before anything was installed: the running system is untouched."""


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
    def lock(self) -> Path:
        """Held by apply, confirm, rollback, reactivate and boot_state (fsio.locked)."""
        return self.state_dir / "apply.lock"

    @property
    def history(self) -> Path:
        return self.state_dir / "history"

    @property
    def progress(self) -> Path:
        """What a running apply is doing now, for the console (world-readable, like state.json)."""
        return self.state_dir / "apply-progress.json"

    @property
    def suricata_checked(self) -> Path:
        """The inputs of the last `suricata -T` that passed (see check)."""
        return self.state_dir / "suricata-checked"

    def real(self, rendered: Path) -> Path:
        """Where a module's absolute path lands under this root."""
        return self._p(str(rendered))

    def managed(self) -> list[Path]:
        """Every file swirlgate installed earlier (so stale ones can be removed)."""
        out = []
        net = self._p("/run/systemd/network")
        if net.is_dir():
            out += [p for p in net.iterdir() if "-swirlgate-" in p.name]
        links = self._p("/etc/systemd/network")
        if links.is_dir():
            out += [p for p in links.iterdir() if p.name.startswith("10-swirlgate-") and p.suffix == ".link"]
        # CrowdSec reads its overrides only next to its own files
        for local in ("/etc/crowdsec/config.yaml.local",
                      "/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local"):
            if self._p(local).is_file():
                out.append(self._p(local))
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
                     "/run/systemd/system/systemd-journal-upload.service.d/swirlgate.conf"):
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
            # - pmacctd's own pidfiles in the directory swirlgate renders its configs into
            #   (/run/swirlgate/netflow/<network>.pid and the plugin's <network>.pid-nfprobe-*):
            #   sweeping them on an apply that never touched [netflow] would leave the status verb
            #   with no PID to poke until the next restart.
            # - the uplink's DNS servers (uplink_dns.OUT, kept by swirlgate-uplink-dns) and pppd's
            #   ip-up hook files: swept on every apply, a DHCP or PPPoE uplink without DoH would lose
            #   its DNS until the next lease.
            # - storage.json, written by logs-tune (the facts it read).
            # - the egress chains' ifindex record and their lock (swirlgate/egress.py): swept, every
            #   apply (a no-op too) would leave the doctor unable to prove a chain that is still bound.
            # - the brain's Suricata severity-1 index and its lock (the `suricata-window` helper's):
            #   swept, every apply would cost a cold start of up to 512 MiB and lose the rows only it held.
            # - the CrowdSec Central API answer the page keeps: swept, every apply would cost one more
            #   CAPI login.
            from swirlgate import egress, storage, uplink_dns
            from swirlgate.addons import crowdsec_status, suricata_alerts
            keep_dir = self._p(str(uplink_dns.PPP_DIR))
            index = suricata_alerts.INDEX
            keep = [self._p(str(k)) for k in (uplink_dns.OUT, storage.STATE, egress.BOUND, egress.LOCK, index,
                                              index.with_name(index.name + ".lock"), crowdsec_status.CAPI_CACHE)]

            def kept(p: Path) -> bool:
                # the file, or a temp file fsio.atomic_write is writing for it (".<name>.<random>.tmp"; an older
                # writer used "<name>.tmp")
                return any(p.parent == k.parent and (p.name == k.name or p.name == k.name + ".tmp"
                                                     or (p.name.startswith(f".{k.name}.") and p.suffix == ".tmp"))
                           for k in keep)
            out += [p for p in _files_under(run)
                    if p.is_file() and not (p.parent == self._p("/run/swirlgate/netflow")
                                            and (p.suffix == ".pid" or "-nfprobe-" in p.name))
                    and p.parent != keep_dir and not kept(p)]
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


def _suricata_home(files: dict[Path, str]) -> str | None:
    """HOME_NET as the rendered env file sets it (the unit passes it to Suricata the same way)."""
    return next((line.split("=", 1)[1] for line in files.get(suricata.ENV, "").splitlines()
                 if line.startswith("HOME_NET=")), None)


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
        stamp.write_text(_suricata_key(files[suricata.PATH], _suricata_home(files)))
    except OSError:
        pass


def _suricata_key(text: str, home: str | None) -> str:
    h = hashlib.sha256(text.encode() + b"\0" + (home or "").encode())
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
                f = Path(tmp) / "suricata.yaml"
                f.write_text(text)
                home = _suricata_home(files)
                # The config names swirlgate's local rules file; the unit creates it before every start
                # (ExecStartPre=touch), but this test runs before the first start, and Suricata fails a
                # test whose rule file is missing, so the first apply with [suricata] on a fresh box would
                # be refused. Create it the same way the unit would.
                local = Path(suricata.LOCAL_RULES)
                if not local.exists():
                    try:
                        local.parent.mkdir(parents=True, exist_ok=True)
                        local.touch()
                    except OSError:
                        pass                     # not root (a test): Suricata says what is missing
                key = _suricata_key(text, home)
                try:
                    if stamp is not None and stamp.read_text() == key:
                        continue                 # the same test passed before: nothing it reads changed
                except OSError:
                    pass
                progress("check-suricata")
                argv = ["suricata", "-T", "-c", "/etc/suricata/suricata.yaml", "--include", str(f)]
                if home:
                    argv += ["--set", f"vars.address-groups.HOME_NET={home}"]
                try:
                    r = run(argv)
                except FileNotFoundError:
                    raise ApplyError("suricata is not installed: install the add-on first") from None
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
            elif path == Path("/run/swirlgate/console-tls.json"):
                # certbot and the provider's plugin are Debian packages the box may not have; say so
                # before anything is installed, not as a unit that fails in the background.
                doc = json.loads(text)
                missing = console_cert.missing_packages(run, doc["provider"]) if doc.get("tls") == "acme" else []
                if missing:
                    raise ApplyError("the certificate for the console needs " + ", ".join(missing)
                                     + ": apt install " + " ".join(missing))
            elif path.name == "pppoe.options":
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


def install(files: dict[Path, str], paths: Paths) -> tuple[set[Path], set[Path]]:
    """Write what differs, delete what is no longer rendered. Returns (changed, removed), as
    module paths (absolute, without the root)."""
    changed: set[Path] = set()
    for path, text in files.items():
        target = paths.real(path)
        if target.exists() and target.read_text() == text:
            continue
        fsio.atomic_write(target, text)
        changed.add(path)
    wanted = {paths.real(p) for p in files}
    removed: set[Path] = set()
    for target in paths.managed():
        if target not in wanted:
            target.unlink()
            removed.add(Path("/") / target.relative_to(paths.root))
    return changed, removed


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
    if Path("/run/swirlgate/dnsmasq.conf") in removed:
        cmds.append(["systemctl", "stop", "swirlgate-dnsmasq.service"])
    if Path("/run/swirlgate/dnscrypt-proxy.toml") in removed and Path("/run/swirlgate/dnscrypt-proxy.toml") not in changed:
        cmds.append(["systemctl", "stop", "swirlgate-doh.service"])
    if Path("/run/swirlgate/suricata.yaml") in removed and Path("/run/swirlgate/suricata.yaml") not in changed:
        cmds.append(["systemctl", "stop", "swirlgate-suricata.service"])
    if Path("/run/swirlgate/zeek/node.cfg") in removed:
        cmds.append(["systemctl", "stop", "swirlgate-zeek.service"])
    if Path("/run/swirlgate/nftables.nft") in removed:
        # The kernel keeps a loaded table after its file is gone.
        cmds.append(["nft", "delete", "table", "inet", "swirlgate"])
        # and the bridge table, which only a config with a multi-port bridge has (destroy: no error without it)
        cmds.append(["nft", "destroy", "table", "bridge", "swirlgate"])
        # and the netdev table with its egress chains (only single-port inside networks have one)
        cmds.append(["nft", "destroy", "table", "netdev", "swirlgate"])
    return cmds


def _unit_of(argv: list[str]) -> str:
    """The unit a reload command acts on, for the console's progress line (else the command)."""
    return next((a for a in reversed(argv) if a.endswith((".service", ".timer", ".target", ".socket"))), "")


def _run_all(cmds: list[list[str]], run: Run, progress: Callable[..., None] = lambda *a: None) -> list[str]:
    """Run every command even if one fails (a half-reloaded box is worse); return the failures."""
    failures = []
    for argv in cmds:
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
             checked: bool = False, progress: Callable[..., None] = lambda *a: None) -> list[str]:
    """`checked`: the caller (apply) already ran check on the same files — it is not run twice."""
    files, owner = render(cfg, modules, paths.root)
    if not checked:
        check(files, run, stamp=paths.suricata_checked)
    progress("install")
    _make_wireguard_keys(cfg, paths, run)
    _make_openvpn_pki(cfg, paths, run)
    # networkd never applies a .netdev to a netdev that already exists (a new WireGuard peer, a new
    # key, a bridge option): when the file is new or changed and the device is there, delete the
    # device first and `networkctl reload` creates it again from the file.
    def stale(p: Path, text: str) -> bool:
        name = p.stem.split("-swirlgate-", 1)[1]
        differs = not paths.real(p).exists() or paths.real(p).read_text() != text
        return differs and paths.real(Path("/sys/class/net") / name).exists()
    recreate = [p for p, text in files.items()
                if p.suffix == ".netdev" and "-swirlgate-" in p.name and stale(p, text)]
    changed, removed = install(files, paths)
    _open_ovpn_dirs(files, paths)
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
    before = (_suricata_key(files[suricata.PATH], _suricata_home(files))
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


Audit = Callable[[str, str], object]


def prune_secrets(cfg: Config, paths: Paths, audit: Audit | None = None) -> list[str]:
    """The secrets of sections the *confirmed* config no longer has (a [[notify]] channel's, the model's
    API key), with one audit row each. Called by confirm and reactivate only, never for a change on trial: until the
    change is confirmed a rollback must find every secret where it was. Returns what went, in words."""
    try:
        gone = [("notify.secret", f"{name} (removed: the channel left the configuration)")
                for name in notify_secret.prune(paths.root, cfg)]
        if brain_model.prune(paths.root, cfg):
            gone.append(("brain.model.key", "removed: [brain.model] left the configuration"))
    except OSError as e:        # the change is confirmed already: a file that would not go must not undo that
        return [f"a secret could not be removed: {e.strerror or e}"]
    for action, detail in gone:
        if audit is not None:
            audit(action, detail)
    return [f"{action} {detail}" for action, detail in gone]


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


def _write_state(paths: Paths, **state) -> None:
    fsio.atomic_write(paths.state_file, json.dumps(state))


def _running_config(paths: Paths) -> Config:
    if not paths.running.exists():
        return Config()
    cfg, errors = config.load(paths.running)
    if errors:
        raise ApplyError("the running config is invalid:\n" + "\n".join(f"  {e}" for e in errors))
    return cfg



def apply(text: str, paths: Paths, run: Run = system_run, window: int = DEFAULT_WINDOW,
          modules: list[Module] | None = None) -> dict:
    """Try `text` as the new config. Raises ApplyError if refused before install."""
    try:
        with fsio.locked(paths.lock, wait=False):
            return _apply_locked(text, paths, run, window, modules)
    except fsio.Busy:
        raise ApplyError("another change is being applied or confirmed right now; "
                         "wait for it to finish") from None


def _apply_locked(text: str, paths: Paths, run: Run, window: int,
                  modules: list[Module] | None) -> dict:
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
    from swirlgate import brain_host                    # a new quarantine of the brain's own host
    errors += brain_host.config_errors(cfg, paths.root, running)
    if errors:
        raise ApplyError("config is invalid:\n" + "\n".join(f"  {e}" for e in errors))
    _drop_stale_progress(paths)
    progress = _progress_writer(paths)
    had = {str(q.mac).lower() for q in running.quarantine} if running is not None else set()
    fresh = sorted({str(q.mac).lower() for q in cfg.quarantine} - had)
    try:
        return _apply(cfg, text, paths, run, window, modules, progress, fresh)
    finally:
        paths.progress.unlink(missing_ok=True)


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


def _apply(cfg: Config, text: str, paths: Paths, run: Run, window: int,
           modules: list[Module] | None, progress: Callable[..., None], quarantined: list[str] = ()) -> dict:
    progress("check")
    files, _ = render(cfg, modules, paths.root)
    check(files, run, progress, stamp=paths.suricata_checked)   # refuse before arming anything
    # 0600: the config names the PPPoE user, peers, keys' owners
    fsio.atomic_write(paths.pending, text, mode=0o600)
    deadline = int(time.time()) + window
    # Arm first: if installing cuts us off halfway, the rollback still comes.
    run(["systemctl", "stop", f"{ROLLBACK_UNIT}.timer"])
    # A rollback that failed once leaves its transient units loaded in "failed", and systemd-run
    # refuses the same name again ("was already loaded or has a fragment file"): every later apply
    # would be refused. Forget them first; on a clean box this is a no-op.
    run(["systemctl", "reset-failed", f"{ROLLBACK_UNIT}.service", f"{ROLLBACK_UNIT}.timer"])
    r = run(["systemd-run", f"--unit={ROLLBACK_UNIT}", f"--on-active={window}s",
             "--timer-property=AccuracySec=1s", "/usr/sbin/swirlgate-priv", "rollback-due"])
    if r.returncode != 0:
        paths.pending.unlink(missing_ok=True)
        raise ApplyError(f"could not arm the rollback timer, nothing applied:\n{r.stderr.strip()}")
    started = int(time.time())
    _write_state(paths, state="pending", deadline=deadline, started=started)
    failures = activate(cfg, paths, run, modules, checked=True, progress=progress)
    # A newly quarantined MAC loses its neighbour entries at once, as an isolated one does
    # (actions.forget_neighbours): otherwise an impersonator could keep the brain's address until the entry aged out.
    if quarantined:
        from swirlgate import actions
        for mac in quarantined:
            actions.forget_neighbours(mac, run)
    # The countdown is for the person to check the change, not for the restarts: Suricata loading
    # its rules and Zeek starting can take 27 s of 90. Restarting the timer starts its OnActiveSec
    # again (the transient unit stays); if that fails, the first countdown still runs and the page
    # shows its deadline.
    if int(time.time()) > started:
        r = run(["systemctl", "restart", f"{ROLLBACK_UNIT}.timer"])
        if r.returncode == 0:
            deadline = int(time.time()) + window
            _write_state(paths, state="pending", deadline=deadline, started=started)
    return {"state": "pending", "deadline": deadline, "failures": failures}


def confirm(paths: Paths, run: Run = system_run, audit: Audit | None = None) -> dict:
    """Make the change on trial the running config. Refused, not queued, while an apply is still
    restarting services: the person sees why and presses again. `audit(action, detail)` writes the rows of
    the secrets that go with it (prune_secrets)."""
    try:
        with fsio.locked(paths.lock, wait=False):
            return _confirm_locked(paths, run, audit)
    except fsio.Busy:
        raise ApplyError("an apply or a rollback is running right now; confirm again in a moment") from None


def _confirm_locked(paths: Paths, run: Run, audit: Audit | None = None) -> dict:
    if read_state(paths)["state"] != "pending" or not paths.pending.exists():
        raise ApplyError("nothing is waiting for confirmation")
    run(["systemctl", "stop", f"{ROLLBACK_UNIT}.timer"])
    text = paths.pending.read_text()
    # Order matters at a power cut: /etc first (what the next boot renders), then the history copy,
    # and only then is the pending file dropped and the state set idle.
    fsio.atomic_write(paths.running, text)
    fsio.atomic_write(paths.history / time.strftime("%Y%m%d-%H%M%S.toml"), text)
    paths.pending.unlink()
    _write_state(paths, state="idle", confirmed=int(time.time()))
    failures = [f] if (f := sync_initramfs(paths, run)) else []
    cfg, errors = config.loads(text)
    removed = prune_secrets(cfg, paths, audit) if not errors else []
    if not errors:
        gone, problems = revoke_openvpn(cfg, paths, run, audit, "the client left [openvpn] clients")
        removed += gone
        failures += problems
    prune_history(paths)           # last: the confirm is done, housekeeping must not be able to undo it
    return {"state": "idle", "failures": failures, "removed": removed}


HISTORY_NAME = re.compile(r"^(\d{8})-\d{6}\.toml$")


def prune_history(paths: Paths, keep: int = 50) -> list[Path]:
    """Thin out /var/lib/swirlgate/history/ (called under the apply lock after a confirm): the newest
    `keep` files stay, and of the older ones the oldest of each calendar month, so a long-lived box
    keeps a sparse trail back to its first config without the directory growing for ever. Only names
    of the exact `YYYYmmdd-HHMMSS.toml` shape are touched. A file that cannot be deleted is skipped:
    a full or odd disk must not fail a confirm. Returns what was deleted."""
    names = sorted(p.name for p in paths.history.iterdir() if HISTORY_NAME.match(p.name)) \
        if paths.history.is_dir() else []
    older = names[:-keep] if keep > 0 else names
    seen_months: set[str] = set()
    deleted: list[Path] = []
    for name in older:                      # sorted by name = by time: the first of a month is its oldest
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
            fsio.fsync_dir(paths.history)
        except OSError:
            pass
    return deleted


def rollback(paths: Paths, run: Run = system_run, modules: list[Module] | None = None,
             only_if_due: bool = False, audit: Audit | None = None) -> dict:
    """Put the running config back. Safe to call when nothing is pending (re-activates /etc).
    Waits for a running apply instead of refusing: the timer's rollback must happen.

    `only_if_due` is the timer's call (`swirlgate-priv rollback-due`). The timer can fire while the
    apply is still restarting services; its rollback then waits on the lock, and the apply ends by
    restarting the countdown. Once the lock is free that rollback would undo a change whose new
    window has just begun, so it stands down unless the change is still pending and its deadline
    has passed. A confirmed change (state idle) is not rolled back either. The person's own
    rollback, from the console or the CLI, always runs.

    After the running config is back, an OpenVPN certificate it does not list (issued for the change
    that is rolled back) is revoked, with an audit row: no profile could have been downloaded for it, since
    the download reads the running config."""
    with fsio.locked(paths.lock):
        if only_if_due:
            st = read_state(paths)
            if st["state"] != "pending" or int(st.get("deadline", 0)) > int(time.time()):
                return {"state": st["state"], "skipped": True, "failures": []}
        run(["systemctl", "stop", f"{ROLLBACK_UNIT}.timer"])
        running = _running_config(paths)
        failures = activate(running, paths, run, modules)
        paths.pending.unlink(missing_ok=True)
        _write_state(paths, state="idle", rolled_back=int(time.time()))
        removed, problems = revoke_openvpn(running, paths, run, audit, "the change that listed it was rolled back")
        failures += problems
        if only_if_due:            # nobody confirmed in time: tell the owner
            from swirlgate import notify
            notify.emit("system", "warn", "Configuration rolled back",
                        "The config was rolled back because the change was not confirmed in time.")
        return {"state": "idle", "failures": failures, "removed": removed}


def reactivate(paths: Paths, run: Run = system_run, modules: list[Module] | None = None,
               audit: Audit | None = None) -> dict:
    """After a package upgrade: the confirmed config, rendered by the new code and reloaded where a
    file changed. A new swirlgate can render the same config differently, and without this that would wait
    for a reboot. Nothing while a change waits for confirmation: re-rendering /etc then would undo the
    change on trial; the confirm or the rollback timer settles it, and the next boot renders the new way."""
    with fsio.locked(paths.lock):
        if read_state(paths)["state"] == "pending":
            return {"state": "pending", "skipped": True, "failures": []}
        running = _running_config(paths)
        failures = activate(running, paths, run, modules)
        removed = prune_secrets(running, paths, audit)      # the confirmed config: what it no longer has goes
        gone, problems = revoke_openvpn(running, paths, run, audit, "not in the running [openvpn] clients")
        removed += gone
        failures += problems
        return {"state": "idle", "skipped": False, "failures": failures, "removed": removed}

def boot(paths: Paths, modules: list[Module] | None = None, run: Run | None = None) -> list[str]:
    """Early boot: render the running config into /run. No reloads — services start after us — and
    nothing under /var/lib/swirlgate, which may not be mounted yet (see the module docstring).
    One exception: /etc/hostname. systemd read it before we ran, so a host name an unconfirmed
    change wrote would stay live for this whole boot; the helper puts the confirmed one back."""
    files, _ = render(_running_config(paths), modules)
    changed, _ = install(files, paths)
    _open_ovpn_dirs(files, paths)
    from swirlgate.modules import hostname
    if run is None:                       # the real box runs the helper; a test root only if asked to
        run = system_run if paths.root == Path("/") else None
    if run is None:
        return []
    cmds = [[hostname.HELPER]] if hostname.HOSTNAME in changed else []
    return _run_all(cmds + _restore_macs(paths), run)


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


def boot_state(paths: Paths, run: Run = system_run) -> list[str]:
    """After /var/lib/swirlgate is mounted: a change nobody confirmed before the reboot is gone (the
    boot rendered /etc), so its pending file and state go too; then the initramfs catches up."""
    with fsio.locked(paths.lock):
        paths.pending.unlink(missing_ok=True)
        _write_state(paths, state="idle", booted=int(time.time()))
    failures = _run_all(_restore_macs(paths), run)
    if paths.root == Path("/"):                  # journald, mount options, add-on log caps
        from swirlgate import storage
        failures += storage.tune(run)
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
