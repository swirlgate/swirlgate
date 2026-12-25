"""The model the owner chose, as the agent holds it: fetched from the firewall, kept in memory.

`brain_config` is called at start, every 10 minutes and at the next poll after an apply (the
heartbeat's `config` stamp changed). The model's API key is not in it: it is the unit's credential
`model.key`, and lives in the `Model` object and nowhere else (no file, no log line, no state.json). A `poll` every
minute (a daemon job) refreshes the config when it is old, or when a model by name answered at none of the addresses
the firewall resolved it to (the next poll then asks for the newest), and probes the endpoint: `model_ok` in the heartbeat is the last probe (true/false), or null while there is no
model or the adapter has no probe (Anthropic: a request costs money). The probe is true only with a model behind
the endpoint (model.Model.probe)."""
from __future__ import annotations

import time
from collections.abc import Callable

from . import aptproxy, calibration, log, paths, signals
from .channel import ChannelDown, ToolRefused
from .model import Model, ModelError, host_of

REFRESH = 600


class ModelState:
    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self.model: Model | None = None
        self.fallback: str | None = None
        self.owner = calibration.NOBODY         # brain_config's `actions`: protected hosts, declared testers
        self.owner_since: float | None = None     # when `owner` was fetched as it is now (wall clock)
        self.ceiling: int | None = None         # brain_config's `limits.max_action_minutes` (None: not sent)
        self.model_ok: bool | None = None
        self.model_unlisted: str | None = None    # the endpoint answers but its list does not name this model
        self.digest_hour = 7
        self.thresholds = signals.DEFAULT_THRESHOLDS    # brain_config's `thresholds`; none sent: the defaults
        # (api, url, model, temperature) of a model whose server refused the temperature: a replacement object for the
        # same four starts without it; any change of them asks again
        self._temperature_refused: tuple | None = None
        self.poll_cfg: dict = {}               # brain_config's `poll` as sent (monitor.interval validates the poll_* keys)
        self._fetched: float | None = None

    def __repr__(self) -> str:
        return f"ModelState({self.model!r})"

    def fetch(self, channel) -> None:
        """brain_config now; on a failure the old model stays (a firewall restarting must not unconfigure the brain)."""
        try:
            cfg = channel.call("brain_config")
        except (ToolRefused, ChannelDown) as e:
            log.event("model_config_failed", error=type(e).__name__)
            return
        self._fetched = self.clock()
        self.sync_apt(cfg.get("updates"))
        self.fallback = cfg.get("fallback") if isinstance(cfg.get("fallback"), str) else None
        owner = calibration.Owner.from_config(cfg.get("actions"))
        if owner != self.owner:
            # When the agent learnt the new lists (wall clock), for dating a host's removal by it
            self.owner, self.owner_since = owner, time.time()
        limits = cfg.get("limits") if isinstance(cfg.get("limits"), dict) else {}
        top = limits.get("max_action_minutes")
        self.ceiling = top if isinstance(top, int) and not isinstance(top, bool) and top >= 1 else None
        self.thresholds = signals.Thresholds.from_config(cfg.get("thresholds"))
        poll = cfg.get("poll") if isinstance(cfg.get("poll"), dict) else {}
        self.poll_cfg = poll
        hour = poll.get("digest_hour")
        self.digest_hour = hour if isinstance(hour, int) and not isinstance(hour, bool) and 0 <= hour <= 23 else 7
        raw = cfg.get("model")
        if not isinstance(raw, dict):
            if self.model is not None:
                log.event("model_removed")
            self.model = None
            return
        try:
            model = Model.from_config(raw, paths.credential("model.key"))
        except ModelError as e:
            log.event("model_config_unusable", error=str(e))
            self.model = None
            return
        key = (model.api, model.url, model.model, model.temperature)
        if self._temperature_refused != key:
            self._temperature_refused = None
        elif model.temperature is not None:
            model.temperature = None
        model.on_temperature_refused = lambda: setattr(self, "_temperature_refused", key)
        model.on_unreachable = self.stale
        self.model = model

    def sync_apt(self, updates) -> None:
        """Tell the root helper whether apt goes through the firewall's update proxy (only when it changed).
        A firewall that sends no `updates` (older than the agent) means off."""
        word = aptproxy.word_of(updates)
        try:
            if aptproxy.write_request(word):
                log.event("apt_request_changed", request=word)
        except OSError as e:
            log.event("apt_request_not_written", error=type(e).__name__)

    def stale(self) -> None:
        """The firewall's configuration changed (the heartbeat's stamp), or the model's addresses are out of date: the
        next poll fetches."""
        self._fetched = None

    def new_period(self) -> None:
        """The brain was switched online: what the last probe said is from before it, so there is no answer until the
        next one (the firewall counts the model's time to come up from the switch)."""
        self.model_ok = None

    def poll(self, channel) -> None:
        if self._fetched is None or self.clock() - self._fetched >= REFRESH:
            self.fetch(channel)
        self._probe()

    def _probe(self) -> None:
        self.model_ok = self.model.probe() if self.model else None
        self.model_unlisted = (self.model.model if self.model is not None and self.model_ok
                               and getattr(self.model, "unlisted", False) else None)

    def ensure(self, channel) -> None:
        """For a one-shot command (`swirlagent checkup`): the config and a probe, once.
        The daemon's `poll` has fetched by then, so this does nothing there."""
        if self._fetched is None and self.model is None:
            self.fetch(channel)
            self._probe()

    def heartbeat_args(self) -> dict:
        """The heartbeat's arguments; `model_unlisted` and `model_host` are the daemon's (state.json, for the doctor)
        and are not sent."""
        return {"model_ok": self.model_ok, "model_unlisted": self.model_unlisted,
                "model_host": host_of(self.model.url) if self.model else None}
