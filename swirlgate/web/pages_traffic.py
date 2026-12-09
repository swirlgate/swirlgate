"""The Traffic page: bytes per network and per device, since the last apply.

The figures come from nftables' own counters (swirlgate/modules/firewall.py counts, swirlgate/counters.py
parses), read through the root helper's read-only `counters` verb: the console's sandbox cannot
ask netlink itself. Everything here is read-only — there is nothing to stage.

Two honest limits, both said on the page:
  - `delete table` resets the named counters at every apply, so they mean "since the last apply";
    they are not persisted, and the page does not pretend otherwise.
  - per device only the *upload* side is countable in forward: a download's source MAC is the
    router's own, so a per-device download figure would be invented. It is not shown.

Routes: GET /traffic (the Status group; a viewer may see it).
"""
from __future__ import annotations

from fastapi import Depends, FastAPI, Request
from fastapi.responses import HTMLResponse

from swirlgate import config, status, users


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, page = h["current"], h["page"]

    def counters() -> dict:
        code, out = stage.priv("counters")
        if code or not isinstance(out, dict):
            return {"error": "The counters could not be read: "
                             + ((out or {}).get("error") or "the root helper did not answer"),
                    "networks": {}, "devices": []}
        return {"error": None, "networks": out.get("networks") or {},
                "devices": out.get("devices") or []}

    @app.get("/traffic", response_class=HTMLResponse)
    def traffic_view(request: Request, session: users.Session = Depends(current)):
        # the running config, like the counters: both describe the applied system, not the staged one
        cfg, _ = config.loads(stage.running_text())
        c = counters()
        names: dict[str, str] = {}
        for host in cfg.hosts:                        # a static host's name wins over a lease's
            names[host.mac.lower()] = host.name
        for lease in status.leases(app.state.sys_root, cfg):
            names.setdefault(lease.mac, lease.hostname or "")
        devices = [{"mac": d["mac"], "name": names.get(d["mac"], ""),
                    "bytes": d["bytes"], "packets": d["packets"]} for d in c["devices"]]
        devices.sort(key=lambda d: d["bytes"], reverse=True)
        networks = [{"name": n.name, "device": n.device,
                     "in": (c["networks"].get(n.name) or {}).get("in", 0),
                     "out": (c["networks"].get(n.name) or {}).get("out", 0)}
                    for n in cfg.networks]
        return page(request, "traffic.html", session, networks=networks, devices=devices,
                    counters_error=c["error"])
