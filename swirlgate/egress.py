"""The egress chains that cut an isolated or quarantined device off on a single-port network.

modules/firewall.py renders `table netdev swirlgate` (its MAC sets, no chain) into the ruleset and, into
/run/swirlgate/nftables-egress.nft, one block per device: the commands that add that device's `egress` chain, flush
it and add its rules. A netdev chain names its device, and Debian 13's kernel (6.12) refuses one whose device does
not exist, failing the whole transaction: so a chain is never part of the ruleset's own `nft -f`, and each block is
loaded here in a transaction of its own, only for a device that exists.

Who calls `attach`: swirlgate-firewall.service right after the ruleset (the devices named in the initramfs are there
by then), the firewall module's reload list after every apply (replacing the table removed the chains), and the udev
rule 90-swirlgate-egress.rules when a network device is added or renamed: udev runs it before the device's event is
done, and networkd brings a link up only after that, so a link of the list never forwards without its chain.

When a device goes away, 6.12 keeps its chain *detached* (`hook egress priority filter`, no device) and does not
bind it again when a device of that name comes back; and a udev RUN program has no PATH, so nft is called by its
path. `attach` looks before it loads, per device of the file that exists:

    missing                      no chain of that name            the block
    bound                        bound to this very device        nothing (its rules came with it)
    detached / elsewhere / stale no device, another device, or    flush + delete the chain, then the block:
                                 an earlier device of this name   one transaction
                                 (its ifindex differs from the
                                 one it was attached at, or
                                 there is no record of it)

The ifindex each chain was attached at is kept in /run/swirlgate/egress-bound.json (a device that is deleted and
made again, or a name that moves to another device, gets a new ifindex). A renamed device keeps its hook, and on
6.12 the listing follows it: it names the device's *new* name (after `ip link set lan3 name lan3x`, `egress_lan3`
lists `"dev": "lan3x"`), so that chain is `elsewhere` once a new lan3 appears and is made again there; the
renamed-away device then has no chain (it is no network of the config: no address, no route, so only raw L2
frames from the box could reach a client behind it). The record makes `attach` right under either listing. A
record is never dropped while its chain may exist: a device that went away is recorded as GONE, which no ifindex
matches. No record at all cannot be proven and is made again. One attach at a time (a lock, given up after a
minute: udev runs the events of several devices at once). A refusal while the kernel has no netdev table yet (udev
before the firewall unit at boot) is nothing: the unit attaches after the ruleset. The unit loads the ruleset without
the lock, so the table can also come between the refusal and the look for it: a refused block is therefore tried a
second time, after a new look, and only the second refusal counts. nft by its path (firewall.NFT).

    python3 -m swirlgate.egress attach [DEVICE]      every device of the file that exists, or the one named
    python3 -m swirlgate.egress reload               the ruleset, every chain and the sets' refills: one transaction
    python3 -m swirlgate.egress list                 the devices of the file, and each chain's state

The apply's reload list runs `reload`, not `nft -f` + `attach` + the refills one after the other: the
ruleset's replacement removes the chains and empties the sets, and in steps there would be a moment (a few tens of
ms) with neither. And the ifindex record is not one of apply's rendered files: apply's sweep of /run/swirlgate
would delete it on every apply (even a no-op), and the doctor would then FAIL `actions-sync` on a chain that is
still bound.

The box's own sender sees an egress drop: the kernel answers its send with ENOBUFS (`ping: sendmsg: No buffer space
available`, `[Errno 105]` on a raw socket); the guide says so.

`attach` exits 0 when every block it loaded was taken (a device that does not exist, or that went away while it was
attached, is not an error: it is attached when it appears), 1 when nft refused one, 2 on a usage error. Nothing it
is handed reaches nft text: a device name from the command line only selects a block of the rendered file."""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

from swirlgate import fsio
from swirlgate.modules.firewall import EGRESS, EGRESS_HEAD, NETDEV_TABLE, NFT, PATH, chain_name

SYS_NET = Path("/sys/class/net")
BOUND = Path("/run/swirlgate/egress-bound.json")      # device -> the ifindex its chain was attached at
LOCK = Path("/run/swirlgate/egress.lock")
Run = Callable[..., subprocess.CompletedProcess]
GONE = -1          # the record of a device that went away: no ifindex matches it
LOCK_WAIT_S = 60   # a hung attach must not hold every network event until udev kills it


def nft_run(argv: list[str], input: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(argv, input=input, capture_output=True, text=True)


def blocks(path: Path = EGRESS) -> dict[str, str]:
    """device -> its block (the nft commands, one transaction), as the rendered file has them."""
    try:
        text = path.read_text()
    except OSError:
        return {}
    out: dict[str, list[str]] = {}
    current = None
    for line in text.splitlines():
        if line.startswith(EGRESS_HEAD):
            current = line[len(EGRESS_HEAD):].strip()
            out[current] = []
        elif current is not None and line.strip() and not line.startswith("#"):
            out[current].append(line)
    return {dev: "\n".join(lines) + "\n" for dev, lines in out.items() if lines}


def table_loaded(rendered: Path = PATH) -> bool:
    """Whether the ruleset has `table netdev swirlgate` (read from the rendered file, as actions.bridge_table)."""
    try:
        return f"\ntable {NETDEV_TABLE} {{\n" in rendered.read_text()
    except OSError:
        return False


def chains(run: Run = nft_run) -> dict[str, list[str]] | None:
    """The kernel's egress chains of table netdev swirlgate: device of the chain's name -> the devices it is bound
    to now ([] when detached), from `nft -j list chains netdev` (its `dev` field: a name, a list, or absent).
    None when nft could not list them."""
    r = run([NFT, "-j", "list", "chains", "netdev"])
    if r.returncode != 0:
        return None
    try:
        items = json.loads(r.stdout)["nftables"]
    except (ValueError, KeyError, TypeError):
        return None
    out: dict[str, list[str]] = {}
    for i in items if isinstance(items, list) else []:
        c = i.get("chain") if isinstance(i, dict) else None
        if isinstance(c, dict) and c.get("table") == NETDEV_TABLE.split()[1] and isinstance(c.get("name"), str) \
                and c["name"].startswith("egress_"):
            dev = c.get("dev")
            devs = [dev] if isinstance(dev, str) else [d for d in dev if isinstance(d, str)] \
                if isinstance(dev, list) else []
            out[c["name"][len("egress_"):]] = devs
    return out


def loaded(run: Run = nft_run) -> set[str] | None:
    """The devices whose egress chain is in the kernel now, bound or not, or None."""
    found = chains(run)
    return None if found is None else set(found)


def kernel_table(run: Run = nft_run) -> bool:
    """Whether the kernel has `table netdev swirlgate` now (the rendered file can be ahead of it at boot)."""
    return run([NFT, "list", "table", NETDEV_TABLE]).returncode == 0


def ifindex(dev: str, sys_net: Path = SYS_NET) -> int | None:
    try:
        return int((sys_net / dev / "ifindex").read_text().strip())
    except (OSError, ValueError):
        return None


def bound_record(path: Path = BOUND) -> dict[str, int]:
    try:
        raw = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in raw.items() if isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool)} \
        if isinstance(raw, dict) else {}


def state(dev: str, listed: dict[str, list[str]], record: dict[str, int], index: int | None) -> str:
    """missing, bound, detached, elsewhere or stale, for the chain of `dev` (a device that exists, with its ifindex now)."""
    if dev not in listed:
        return "missing"
    devs = listed[dev]
    if not devs:
        return "detached"
    if devs != [dev]:
        return "elsewhere"
    if dev not in record or (index is not None and record[dev] != index):
        # The ifindex is the proof, not the name. (6.12 lists a renamed device's hook under its new name; a
        # kernel that kept the old name would list a renamed-away hook as bound.) No record is "stale" too.
        return "stale"
    return "bound"


@contextlib.contextmanager
def _locked(path: Path):
    """One attach at a time; without the directory (no ruleset written yet) there is nothing to serialise."""
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError:
        yield
        return
    try:
        deadline = time.monotonic() + LOCK_WAIT_S
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    log("another attach holds the lock for over a minute: going on without it")
                    break
                time.sleep(0.2)
        yield
    finally:
        os.close(fd)


def attach(device: str | None = None, *, path: Path = EGRESS, rendered: Path = PATH, sys_net: Path = SYS_NET,
           bound: Path = BOUND, lock: Path = LOCK,
           run: Run = nft_run) -> tuple[list[str], list[str], list[tuple[str, str]]]:
    """Bring the chain of every device that exists (or of `device` only) to `bound`. Returns (bound now, absent,
    refused), the last with nft's words."""
    if not table_loaded(rendered):
        return [], [], []
    with _locked(lock):
        return _attach(device, path=path, sys_net=sys_net, bound=bound, run=run)


def _attach(device: str | None, *, path: Path, sys_net: Path, bound: Path, run: Run,
            only: set[str] | None = None) -> tuple[list[str], list[str], list[tuple[str, str]]]:
    """attach's work, with the lock already held (reload holds it across its transaction and this). `only`: the
    devices to look at (reload's dropped chains), None for every one."""
    done, absent, refused = [], [], []
    listed = chains(run)
    record = bound_record(bound)
    kept = dict(record)
    todo = [(dev, script, True) for dev, script in sorted(blocks(path).items())
            if (device is None or dev == device) and (only is None or dev in only)]
    while todo:
        dev, block, first = todo.pop(0)
        script = block
        index = ifindex(dev, sys_net)
        if index is None and not (sys_net / dev).exists():
            absent.append(dev)
            if dev in kept:
                kept[dev] = GONE        # its chain may still hook the device under another name: never forget
            continue
        now = "missing" if listed is None else state(dev, listed, record, index)
        if now == "bound":
            done.append(dev)
            if index is not None:
                kept[dev] = index
            continue
        if now in ("detached", "elsewhere", "stale"):
            ch = f"{NETDEV_TABLE} {chain_name(dev)}"
            script = f"flush chain {ch}\ndelete chain {ch}\n" + script
            log(f"{chain_name(dev)} was {now}: loaded again")
        r = run([NFT, "-f", "-"], input=script)
        after = ifindex(dev, sys_net)
        if r.returncode == 0:
            done.append(dev)
            # replaced while it was attached: no proof which device the chain is on; the next look makes it again
            kept[dev] = index if index is not None and after == index else GONE
        elif after is None and not (sys_net / dev).exists():
            absent.append(dev)          # gone while it was attached: its next appearance attaches it
            if dev in kept:
                kept[dev] = GONE
        elif not kernel_table(run):
            continue                    # no ruleset in the kernel yet (udev before the firewall unit): its attach
        elif first:
            # At boot the firewall unit loads the table while udev runs this: refused without it, and by now it is
            # there. Or the table was replaced since the look, and the chain to delete is gone. Look and load again.
            listed = chains(run)
            todo.insert(0, (dev, block, False))
        else:
            refused.append((dev, ((r.stderr or r.stdout or "").strip()[-300:] or "no reason given")))
            if dev in kept:
                kept[dev] = GONE
    if kept != record:
        try:
            fsio.atomic_write(bound, json.dumps(kept, sort_keys=True) + "\n", mode=0o644)
        except OSError:
            pass                        # the next attach re-creates what it cannot prove: never less safe
    return done, absent, refused


RELOAD_TRIES = 4        # the one transaction, looked at again and retried, before any step-wise load
Part = tuple[str, Callable[[], str]] | tuple[str, Callable[[], str], Callable[[Exception], tuple[str, str]]]


def _set_scripts() -> list[Part]:
    """What refills the ruleset's sets after a replacement, in the order the reload list ran them: the block feeds
    (and GeoIP), then the timed actions' ledger, then the addresses of the brain's model. A third member, when there is one, is what to load instead when
    the refill cannot be built (the ledger cannot be read): (its script, the problem to report)."""
    from swirlgate import actions, blockfeed, brain_egress
    return [("blockfeed", blockfeed.current_script), ("actions", actions.current_script, actions.carry_over),
            ("brain model", brain_egress.current_script)]


def _named(why: str, dev: str) -> bool:
    """Whether nft's refusal names the egress chain of `dev` (not merely one whose name begins with it)."""
    return re.search(re.escape(chain_name(dev)) + r"(?![\w.@-])", why) is not None


def _words(r: subprocess.CompletedProcess) -> str:
    return (r.stderr or r.stdout or "").strip()


def reload(*, rendered: Path = PATH, path: Path = EGRESS, sys_net: Path = SYS_NET, bound: Path = BOUND,
           lock: Path = LOCK, run: Run = nft_run, sets: list[Part] | None = None,
           tries: int = RELOAD_TRIES) -> list[str]:
    """Replace the ruleset with the egress chains of the devices that exist and the refilled sets
    (block feeds, timed actions) in ONE transaction, so no packet ever meets the new tables without the chains
    or with an isolated MAC out of its set; then record the chains as bound. The apply's reload list runs this.
    Returns problems ([] = loaded whole, in one transaction).

    The kernel refuses the whole transaction when a device went away between the look and the load. A refused transaction changes nothing (the old ruleset,
    its chains and its sets stay whole), so it is tried again, up to `tries` times, each time after a new look:
    a device that went away (or was made again: another ifindex) is simply left out or taken at its new index; a
    chain that nft names in its refusal while its device is still there is dropped from the transaction and
    attached on its own after it (reported: that device's egress drop is missing until then). Only a refusal that
    names no chain of ours, or the tries running out, goes to the steps, and no step ever loads the ruleset
    without the sets' contents while a refill fits it:

      1. the ruleset with every refill, no chain; then `attach`     (the chains alone are late, by milliseconds)
      2. the ruleset with one refill each in turn; then `attach`, the other refills on their own
      3. the ruleset alone; `attach`; each refill on its own       (the sets are empty meanwhile)

    The first line of the answer then says "loaded in steps" (apply: rc 1, the change stays pending). A ruleset
    that nft refuses in every form leaves the old one whole.

    A refill that cannot be built (the ledger cannot be read) never empties the live sets: its third
    member's script (the kernel's current elements, with the time they have left) goes in its place, and the
    problem says so; without one, the refill is left out."""
    try:
        ruleset = rendered.read_text()
    except OSError as e:
        return [f"the rendered ruleset cannot be read: {e}"]
    ruleset = ruleset if ruleset.endswith("\n") else ruleset + "\n"
    parts: list[tuple[str, str]] = []
    problems: list[str] = []
    for part in (_set_scripts() if sets is None else sets):
        name, make = part[0], part[1]
        try:
            parts.append((name, make()))
        except Exception as e:          # noqa: BLE001 — a refill that cannot be built must not cost the ruleset
            if len(part) > 2:
                try:
                    text, why = part[2](e)
                except Exception as e2:  # noqa: BLE001
                    problems.append(f"{name}: its sets were not refilled: {str(e)[-200:]}; and their current "
                                    f"contents could not be kept: {str(e2)[-200:]}")
                else:
                    parts.append((name, text))
                    problems.append(f"{name}: {why}")
            else:
                problems.append(f"{name}: its sets were not refilled: {str(e)[-200:]}")
    refills = "".join(text for _, text in parts)
    with _locked(lock):
        record = bound_record(bound)
        found = blocks(path) if table_loaded(rendered) else {}
        dropped: dict[str, str] = {}
        why = "no reason given"
        for attempt in range(max(1, tries)):
            present = {}
            for dev in sorted(found):
                index = ifindex(dev, sys_net)
                if index is not None and dev not in dropped:
                    present[dev] = index
            r = run([NFT, "-f", "-"], input=ruleset + "".join(found[dev] for dev in present) + refills)
            if r.returncode == 0:
                kept = {dev: GONE for dev in record}    # the old table and its chains are gone with the replacement
                for dev, index in present.items():
                    kept[dev] = index if ifindex(dev, sys_net) == index else GONE
                for dev in dropped:
                    kept[dev] = GONE
                if kept != record:
                    try:
                        fsio.atomic_write(bound, json.dumps(kept, sort_keys=True) + "\n", mode=0o644)
                    except OSError:
                        pass                # the next attach re-creates what it cannot prove: never less safe
                if attempt:
                    log(f"the reload's transaction was taken at try {attempt + 1}"
                        + (f" without {', '.join(chain_name(d) for d in sorted(dropped))}" if dropped else ""))
                if dropped:
                    _, absent, refused = _attach(None, path=path, sys_net=sys_net, bound=bound, run=run,
                                                 only=set(dropped))
                    late = {d for d, _ in refused}
                    for dev in sorted(dropped):
                        problems.append(f"{chain_name(dev)} was refused in the reload's transaction ({dropped[dev]})"
                                        + (": it was not loaded on its own either" if dev in late else
                                           ": its device went away since" if dev in absent else
                                           ": the ruleset and sets loaded without it, the chain on its own after"))
                return problems
            why = _words(r)
            moved = [dev for dev, index in present.items() if ifindex(dev, sys_net) != index]
            named = [dev for dev in present if dev not in moved and _named(why, dev)]
            if not moved and not named:
                break                       # nothing of ours changed and no chain named: the steps
            for dev in named:
                dropped[dev] = why[-200:] or "no reason given"
        problems.insert(0, f"the ruleset with its egress chains and sets in one transaction was refused "
                           f"({why[-300:] or 'no reason given'}): loaded in steps")
        loaded, alone = _steps(ruleset, parts, run)
        if loaded is None:
            return problems + ["nft refused the ruleset: " + (alone or "no reason given")]
        _, _, refused = _attach(None, path=path, sys_net=sys_net, bound=bound, run=run)
    problems += [f"{chain_name(dev)} was not loaded: {w}" for dev, w in refused]
    for name, text in parts:
        if name not in loaded and text.strip():
            r = run([NFT, "-f", "-"], input=text)
            if r.returncode != 0:
                problems.append(f"{name}: nft refused the refill: " + (_words(r)[-300:] or "no reason given"))
    return problems


def _steps(ruleset: str, parts: list[tuple[str, str]], run: Run) -> tuple[set[str] | None, str]:
    """The step-wise load. The ruleset with as many refills as nft takes with it in one transaction (all, then
    each alone, then none), never with a chain. Returns (the refills loaded with it, ""), or (None, nft's words)
    when it refused the ruleset in every form: then the old ruleset is whole."""
    names = [name for name, text in parts if text.strip()]
    tries = [names] + ([[n] for n in names] if len(names) > 1 else []) + ([[]] if names else [])     # never empty
    words = ""
    for with_ in tries:
        r = run([NFT, "-f", "-"], input=ruleset + "".join(text for name, text in parts if name in with_))
        if r.returncode == 0:
            return set(with_), ""
        words = _words(r)[-300:]
    return None, words


def verdicts(*, path: Path = EGRESS, sys_net: Path = SYS_NET, bound: Path = BOUND,
             run: Run = nft_run) -> dict[str, str] | None:
    """For the doctor: the state of the chain of every device of the file that exists, or None when nft could not
    list the chains."""
    listed = chains(run)
    if listed is None:
        return None
    record = bound_record(bound)
    out = {}
    for dev in sorted(blocks(path)):
        index = ifindex(dev, sys_net)
        if index is None and not (sys_net / dev).exists():
            continue
        out[dev] = state(dev, listed, record, index)
    return out


def log(line: str) -> None:
    print(f"swirlgate egress: {line}", file=sys.stderr)


def main(argv: list[str] | None = None, run: Run = nft_run) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["attach"] and len(argv) <= 2:
        done, absent, refused = attach(argv[1] if len(argv) == 2 else None, run=run)
        for dev, why in refused:
            log(f"{chain_name(dev)} was not loaded: {why}")
        return 1 if refused else 0
    if argv == ["reload"]:
        problems = reload(run=run)
        for line in problems:
            log(line)
        if not problems:
            # A boot whose actions unit is skipped (a fallback boot) gets its sets from this reload: the first look
            # of the boot is made here, as `actions load` makes it, so the ledger's time left follows the kernel's.
            from swirlgate import actions
            actions.look_after_refill()
        return 1 if problems else 0
    if argv == ["list"]:
        found = verdicts(run=run) or {}
        for dev in sorted(blocks()):
            print(f"{dev}\t{found.get(dev, 'no device')}")
        return 0
    print("usage: python3 -m swirlgate.egress attach [DEVICE] | reload | list", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
