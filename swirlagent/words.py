"""The model's words on top of the checkup: a summary and the first step, or nothing.

`provider(state)` gives the `words` argument of `checkup.cycle`: called with (channel, checkup) it returns
  None   no model, or nothing at warn or above to explain: the plain checkup stands;
  dict   {"summary", "first_step"} from the model (loop.run, task `checkup`);
  False  a model is configured but did not answer (it failed, or its last probe failed): the plain checkup
         with one line saying so. Never raises."""
from __future__ import annotations

from . import log, loop
from .checkup import RANK


def provider(state):
    def words(channel, checkup):
        current = checkup.current          # an earlier run's result read again is no first step
        if state is None or not current or max(RANK[f.severity] for f in current) < RANK["warn"]:
            return None
        state.ensure(channel)
        if state.model is None:
            return None
        if state.model_ok is False:
            return False
        out = loop.run("checkup", checkup.as_packet(), channel=channel, model=state.model)
        if not out.ok:
            log.event("checkup_words_failed", why=out.why)
            return False
        return out.answer
    return words
