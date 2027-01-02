"""The brain's `notify` calls, in one place.

The firewall gives the brain three budgets a steered brain cannot stretch (swirlgate/mcp.py `_notify`): a message
`about` an action this brain just started (`{"action": id}`, checked against the firewall's ledger, once per
action) or about a host a person should isolate (`{"isolate": target}`, once per target an hour) has its own 10 an
hour; the rest share 20, of which `class = "routine"` (digests, checkups) may take 8. The per-action urgent
message itself comes from the firewall, not from here.

An `about.action` the firewall does not accept as news (too old, ended) goes again as an ordinary message, under the
shared budget; one already announced (the action's message, a host this hour) is not sent again. Nothing here
raises for a refusal: it is logged as `refused`."""
from __future__ import annotations

from . import log
from .channel import ToolRefused


def send(channel, args: dict, refused: str, *, about: dict | None = None, routine: bool = False,
         busy: bool = False, plain_on_dup: bool = False, device: str | None = None) -> bool:
    """One `notify`; True when the firewall took it. `refused` is the log event for a refusal. `busy`: the "kept
    busy" notice's own class (once an hour). `plain_on_dup`: a message that is more than the dedupe's subject (a
    verdict that also says what was NOT done) goes as an ordinary one when that budget is full or the firewall does
    not take the `about` (a NOT-done message must not be lost to a budget that decoys can fill); never
    when the firewall's dedupe says that host had its message this hour (the owner was told; the report keeps the
    verdict). `device`: the MAC or address the message asks a person to act on; the firewall adds what its own
    tables know of it for the owner (the brain may not read them in every mode). It stays on a plain resend."""
    LAST_REFUSAL[0] = None
    cls = "routine" if routine else "busy" if busy else None
    extra = {**({"about": about} if about else {}), **({"class": cls} if cls else {})}
    base = {**args, **({"device": device} if device else {})}
    try:
        channel.call("notify", {**base, **extra})
        return True
    except ToolRefused as e:
        text = str(e)
        # An action the firewall no longer counts as news (too old): send it plainly. Not a refusal that IS the dedupe
        # ("has had its message", "in the last hour"): that would send it twice.
        # The dedupe ("has had its message", "has had such a message in the last hour") is the firewall's one message per
        # device: never sent again plainly. A full budget or an `about` it does not take still goes as an ordinary message.
        dedupe = "has had" in text
        retry = (about and text.startswith("about.action") and "is not one" in text) \
            or (plain_on_dup and about and not dedupe
                and (text.startswith("about.") or "notifications an hour about" in text))
        if retry:
            try:
                channel.call("notify", base)
                return True
            except ToolRefused as again:
                text = str(again)
        log.event(refused, error=text[:100])
        LAST_REFUSAL[0] = text
        return False


def lost(refusal: str | None) -> bool:
    """Did a message the firewall refused with these words leave the owner without the news? Not when the refusal is its
    dedupe ("has had its message", "has had its action"): that device's message went out, or an action holds it."""
    return bool(refusal) and "has had" not in refusal


LAST_REFUSAL = [None]          # the text of the last refused send (verdicts.with_verdict reads it at once)
