"""The owner is told once when the firewall's alert picture is cut.

The `alerts` answer has caps (rows the helper reads, rules in `by_sid`, addresses per rule, sources). The firewall
keeps inside sources and protected destinations before outside noise in every cap, so a cut hides an inside host's
severe alert only when there are more of those than a cap holds; then the answer says so (`cut`, `cut_hosts`). The
brain's signals still act on what is there, and its incidents say "the picture is incomplete"; but
a host that was cut has no incident to say it in. So when a poll's answer is cut where it matters (a severity-1 row
or rule, an inside or protected address of a severe rule, an inside source; or a read that missed the window's start
while the index of severe alerts has a gap), one ordinary `warn` goes to the owner: what was cut, and the inside and
protected hosts the answer saw with severe alerts or left out, at most HOSTS of them.

Once: an episode begins with the first cut poll and ends after QUIET_S without a cut; within an episode a further
message only when hosts not named yet appear, and at most once in AGAIN_S. The message goes under the brain's shared
notify budget (no budget of its own). A cut of cheap alerts only (severity 2-3 rows or rules past a cap, outside
sources) is no message: what is cut first is the least severe and the outside noise."""
from __future__ import annotations

from . import log, notices
from .signals import _inside, _int, _ip, _rows, _suricata, _info_sids, informational

QUIET_S = 1800
AGAIN_S = 3600
HOSTS = 10
TITLE = "The alert picture is cut"


def why_cut(suri: dict) -> list[str]:
    """What of this answer was cut where it matters, in words ([] = nothing that could hide a severe alert)."""
    cut = suri.get("cut") if isinstance(suri.get("cut"), dict) else None
    read = suri.get("read") if isinstance(suri.get("read"), dict) else {}
    out = []
    if cut is None:                             # not said: only its flag
        return ["the firewall's answer says it is cut"] if suri.get("truncated") is True else []
    n = _int(cut.get("severe_rows")) or 0
    if n:
        out.append(f"{n} severe alert row(s) past the read's cap")
    n = _int(cut.get("severe_sids")) or 0
    if n:
        out.append(f"{n} severe rule(s) past the answer's cap")
    n = _int(cut.get("addresses")) or 0
    if n:
        out.append(f"{n} inside or protected address(es) past a severe rule's list")
    n = _int(cut.get("inside_sources")) or 0
    if n:
        out.append(f"{n} inside source(s) past the answer's cap")
    if read.get("complete") is False and read.get("severe_complete") is False:
        out.append("the read did not reach the window's start and the index of severe alerts has a gap")
    if not out and suri.get("cut_hosts"):
        out.append("hosts left out of the answer")
    return out


def hosts_seen(suri: dict) -> tuple[list[str], int]:
    """The inside and protected hosts to name: the ones the answer left out first, then the inside sources it lists
    with severe alerts. Returns (at most HOSTS, how many more)."""
    seen: list[str] = []
    for a in suri.get("cut_hosts") or []:
        a = _ip(a)
        if a and a not in seen:
            seen.append(a)
    weak = _info_sids(suri)
    for e in _rows(suri, "sources"):
        a = _ip(e.get("src"))
        # (a source whose only severe rules are of a weak class is not a host with severe alerts)
        severe = [v for v in e["severe"] if not isinstance(v, dict) or _int(v.get("sid")) not in weak] \
            if isinstance(e.get("severe"), list) else []
        if a and e.get("inside") is True and severe and a not in seen:
            seen.append(a)
    for r in _rows(suri, "by_sid"):
        if r.get("severity") != 1 or informational(r):       # a weak class is no severe alert on its priority alone
            continue
        for key in ("top_src", "top_dst"):
            for e in r.get(key) or []:
                a = _ip(e.get("address")) if isinstance(e, dict) else None
                if a and _inside(a) and a not in seen:
                    seen.append(a)
    more = (_int(suri.get("cut_hosts_more")) or 0) + max(0, len(seen) - HOSTS)
    return seen[:HOSTS], more


class CutNotice:
    def __init__(self) -> None:
        self.cut_since: float | None = None
        self.whole_since: float | None = None
        self.told_at: float | None = None
        self.told: set[str] = set()

    def on_poll(self, channel, poll, now: float) -> bool:
        """Look at one poll's answer; True when a message went out."""
        suri = _suricata(poll)
        if suri is None:
            return False
        reasons = why_cut(suri)
        if not reasons:
            if self.cut_since is not None:
                self.whole_since = self.whole_since if self.whole_since is not None else now
                if now - self.whole_since >= QUIET_S:
                    self.cut_since = self.whole_since = None
                    self.told = set()
            return False
        self.whole_since = None
        hosts, more = hosts_seen(suri)
        if self.cut_since is not None:
            new = [h for h in hosts if h not in self.told]
            if not new or (self.told_at is not None and now - self.told_at < AGAIN_S):
                return False
            hosts = new + [h for h in hosts if h not in new]
        else:
            self.cut_since = now
        minutes = _int(poll.results["alerts"].get("minutes"))
        span = f"the last {minutes} minute(s)" if minutes else "its window"
        text = (f"The firewall's alert answer for {span} left something out ({'; '.join(reasons)}), so a severe alert "
                "may be among what the brain did not see. ")
        if hosts:
            text += ("Inside or protected hosts seen with severe alerts, or left out: " + ", ".join(hosts)
                     + (f" (and {more} more)" if more else "") + ". ")
        else:
            text += "No inside or protected host was named in it. "
        text += ("The brain acts on what it saw; a host listed here without an incident was not looked at. The "
                 "console's Suricata page lists every alert.")
        sent = notices.send(channel, {"severity": "warn", "title": TITLE, "text": text[:1000]}, "cut_notice_refused")
        self.told_at = now
        self.told |= set(hosts)
        log.event("alert_picture_cut", told=sent, hosts=len(hosts), more=more)
        return sent


__all__ = ["CutNotice", "why_cut", "hosts_seen"]
