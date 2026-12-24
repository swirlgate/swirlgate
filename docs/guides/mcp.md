# Models and agents (MCP)

**Install the AI add-on first.** MCP is part of the **AI** add-on, which is off on a new box. Install it
on **Add-ons** (see [Add-ons](addons.md#ai)); until then `/mcp` answers 404 and the console has no MCP page.

swirlgate answers the Model Context Protocol at `https://<console address>:8443/mcp` — the console's
own port and certificate, no new listener (and so a [trusted certificate](certificate.md) for the console is one for this too). Every tool a token can use only **reads**: a model can look at the box,
never change it. Only a paired [brain](brain.md) has tools that act, inside limits. An AI agent, or the person
setting one up, can start at [For AI agents](agents.md).

![Add-ons → MCP](../images/console/mcp-tokens.png#gh-light-mode-only)
![Add-ons → MCP](../images/console/mcp-tokens-dark.png#gh-dark-mode-only)

## A token per client

![Add-ons → MCP](../images/console/mcp-tokens.png#gh-light-mode-only)
![Add-ons → MCP](../images/console/mcp-tokens-dark.png#gh-dark-mode-only)

Add-ons → MCP → *Make token*: a name and a scope. The token is shown once; swirlgate keeps only its
hash. Revoke it on the same page. Making and revoking a token take effect at once and need no Apply: tokens
are kept in the console's database, not in `swirlgate.toml`, so they are not part of the staged configuration
and a configuration rollback does not bring a revoked token back. A token's *Last used* time is accurate to 5 minutes. Calls are in System → Audit as `mcp:<name>`: a read tool once per hour per token and tool (the first
call of the hour), any write tool on every call.

A paired [brain](brain.md) polls much more often, so its
read calls are counted instead: one row per tool per hour, `mcp.call.<tool>` with the detail `×N`,
written when the hour turns or the console stops. Its `report` and `notify` calls, and every refusal, are
rows of their own. The audit log keeps 180 days and at most 100,000 entries;
older ones are removed automatically.

## Groups

A tool belongs to one **permission group**, and what a client may use is a set of groups. A token's scope
is a fixed set; the paired [brain](brain.md)'s set comes from its mode.

| Group | Tools |
|---|---|
| `health` | `status` (health, links, rates; a PPPoE network is up while its session is), `doctor`, `ipv6`, `updates`, `backup`, `snapshots`, `storage`, `services`, `uplink` |
| `config` | `config` (the running swirlgate.toml, it holds no secrets), `history` (versions and diffs) |
| `alerts` | `alerts` (Suricata, CrowdSec, Zeek), `scans` (Zeek: inside to inside), `events` (the audit trail), `actions` (timed actions) |
| `devices` | `leases` (DHCP), `neighbours` (the ARP and NDP table) |
| `dns` | `dns_queries` (with `[dns] log_queries = true`) |
| `traffic` | `counters` |
| `notify` | `notify`: the paired brain only |
| `propose` | `silence_request`, `propose_silence`: the paired brain only |
| `maintain` | `maintain`: the paired brain only |
| `block` | `block_ip`, and `action_release` for a block it started: the paired brain only |
| `isolate` | `isolate_device`, and `action_release` for an isolation it started: the paired brain only |
| `brain` | `heartbeat`, `mode_get`, `mode_set`, `report`, `brain_config`, `brain_host`: the paired brain only |

What each tool answers, in one line, and in what shape. Every answer is small: lists are capped and say
`truncated` when the cap cut them, there are no raw log lines, and numbers come before prose.

| Tool | Answers |
|---|---|
| `updates` | pending packages, how many are security updates (both `null`, with `pending_skipped: true`, while an upgrade runs), kept back, reboot needed, the age of the package lists, whether apt is busy, the last unattended run's outcome |
| `backup` | `[backup]` configured or not, archives kept, the newest and its age, whether the nightly unit failed (`readable: false` when the console cannot read the directory; for a USB disk or an NFS share, what the last run left there) |
| `snapshots` | btrfs root or not, snapshot count, newest and oldest, space used, a staged rollback |
| `storage` | per filesystem size and used %, and where logs live (`disk` or `ram`) |
| `services` | swirlgate's own units and the enabled add-ons: active, failed, restarting, and for how long |
| `uplink` | per uplink network: link, address, PPPoE session, default route |
| `alerts` | `minutes` (1-1440, default 60) and `host`: Suricata counts per rule **by SID** (up to 50) with severity and the top source and destination addresses; CrowdSec decisions by origin and the newest 20; a Zeek summary. `sources` lists, per source address, how many distinct destinations it alerted toward (`dsts`, and `inside_dsts` for those on your own networks; Suricata's own protocol-anomaly rules, SIDs 2200000–2299999, fire in the packet's direction and name no destination there; a severity-3 alert or an anomaly on a server's answer counts for the client that opened the connection, not for the server) and its SIDs (at most 50 sources, inside ones first, those with a severity-1 alert first among them; every inside source with a severity-1 alert is listed up to 200, those past the first 50 with at most 10 SIDs); an inside source also lists which inside destinations (`inside_dst_list`, at most 16), so the brain can count a spread over several polls, and, per severity-1 rule it sent, its own count and the inside destinations that rule hit (`severe`), so two hosts sending the same rule each keep their own victims; a source with a severity-1 rule comes first among the inside ones; each source gives the time of its newest alert in the window (`last_at`) and, when it sent a severity-1 alert, of its newest such alert (`severe_last_at`); only addresses and numbers. The firewall reads the window back from the end of Suricata's log and filters by `host` while it reads (bounded: see the Brain guide's signals section); every cap keeps rows, rules, addresses and sources that involve an inside source or a protected destination before outside noise (within a severity), a severity-1 rule lists every inside and protected address up to 16 with `sources` and `destinations` counting them all; `truncated` is true whenever anything in the window was left out (also an inside or protected address past a severe rule's list, or an inside source past the sources' cap), `cut` says what each cap left out (`rows`, `severe_rows`, `sids`, `severe_sids`, `addresses`, `sources`, `inside_sources`, `severe_sources`: inside sources with severity-1 alerts past the 200, `severe_rows_uncounted`: severity-1 rows the read's cap cut that no per-source count holds; an inside source's cut severity-1 rows are counted for it before that cap) and `cut_hosts` names the inside sources and protected destinations among it (at most 16, `cut_hosts_more` the rest), and `read` says whether the read reached the window's start (`complete`), how many minutes it covered, and whether every severity-1 alert of the window is counted all the same (`severe_complete`); `protected_dsts` names the window's destinations that are protected hosts (an address or prefix of `[actions] protected`, or the address a protected MAC has now: its lease, its `[[host]]` reservation or the neighbour table; at most 64, `protected_dsts_more` the rest; addresses only, never the MAC); an inside source that is a declared tester now (an address or prefix of `[actions] testers`, or the address a tester MAC has now) says `tester: true`, and one that is a protected host now (likewise, `[actions] protected`) says `protected: true`; rules are listed most severe first. `bans_truncated`: the box holds more CrowdSec decisions than the answer could look through |
| `scans` | per inside address (Zeek's `conn.log`, the last 10 minutes, connections to inside hosts only): distinct `responders`, `ports` and `max_responder_ports` (the most on one responder), `conns`, `failed` (no answer, refused, or reset with no reply), `top_responders` (10), `protected_responders` (the responders that are protected hosts, as in `alerts`' `protected_dsts`: of every responder of the origin in the window, not only the top ten; the file lists at most 65,536 responders in all, the busiest origins first, about 2.8 MB with IPv6 addresses; an origin past that says `responder_list_cut`, keeps the protected hosts the firewall knows first, and its answer says `protected_responders_incomplete` when there are protected hosts: the brain's messages about that scan then say protected hosts may be among those not listed), `failed_minutes` (per minute of the window: its start, the unanswered connections that are scan evidence (not a lookup or a DHCP message at a port the box serves), the first second of the scan's own evidence in it, and the inside hosts it reached in that minute that it had not reached in the hour before), `capped`, `tester: true` for a declared tester and `protected: true` for a protected host as the origin (as in `alerts`' `sources`); at most 50 origins, the busiest first; only addresses and numbers. Without Zeek: `available: false` and *Zeek is not running on any network* |
| `events` | audit rows after `since_id` (default the newest 50, at most 200), without the MCP calls themselves; `last_id` is the next call's `since_id`. For the paired brain the firewall first adds the failed SSH logins from inside addresses since its last read, as `login.fail` rows (actor `sshd`, detail the address or `<address> ×<n>`). A console `login.fail` row, or a `login.limited` row (a sign-in try the console's own rate limit refused, detail the address), for a name that is no account on the box carries `unknown_user: true` |
| `actions` | live timed actions with the seconds left, and the last 50 that ended |
| `neighbours` | `address` (optional): the firewall's IPv4 (ARP) and IPv6 (NDP) entries on the inside networks, each with its address, MAC, network and state (`reachable`, `stale`, `delay`, `probe`, `permanent`, `noarp`); uplink entries are left out; at most 200. A device with a static address has no lease, and its MAC is here. An inside address given in `address` that the table does not hold is probed once (one ARP or NDP request; at most one per address a minute and ten a minute in all), and the answer says `probed`. With `address` also: `isolated` (`action`, `mac`, `since`, `until`) when a running isolation's start removed that address's entry (the isolated device had it then) |
| `counters` | bytes per network and the 20 busiest devices, as totals since the counters were created, with the sample time: read twice and subtract |
| `report` | a report on the Brain page: `kind`, `severity`, `title` (120), `body` (8000 characters of plain text), `incident`; 30 an hour, and 10 more for incidents whose action ran or was refused (none for an incident that already had 3 reports in the hour) |
| `brain_config` | the owner's model settings (api, url, model, context_tokens), the API key or null, `fallback`; the one place the key leaves the box, to the paired brain over the console's TLS |
| `brain_host` | which MAC the neighbour table holds for `[brain] address` on the brain's network now (`answers_from`) and whether it is the brain's own (`own`: true, false, or null when the firewall cannot tell); that one address only |
| `notify` | a message through your notification channels: `severity`, `title` (120), `text` (1000), `class` (`incident`, `routine`), `about` (`{"action": id}` or `{"isolate": target}`), `device` (a MAC or address a person should act on: the firewall adds that device's MAC, address and lease name from its own tables to the delivered message, never to the answer); the delivered title starts with `[brain]`; 20 an hour (routine at most 8 of them), and 10 more an hour `about` an action the brain started in the last 15 minutes (once each) or a host a person should isolate (once an hour each) |
| `silence_request` | the open request of a person on the console for Suricata rules to silence, or `request: null`: per rule its SID, name, class, kind, severity, count and share, how many inside devices, whether a severe alert came from one of them, and `may_propose` |
| `propose_silence` | `request`, and `proposals` (each a `sid` and a `reason` of 1-200 characters) or `cannot` (`incident`, `busy`, `no_model`, `model_failed`): the answer. It changes no configuration; a rule that was not in the request or is severe is dropped ([Ask the brain](suricata.md#ask-the-brain-for-rules-to-silence)) |
| `block_ip` | `address`, `minutes` (default 30, at most `[brain] max_action_minutes`), `reason` (1-200): a [timed action](firewall.md#timed-actions) with the actor `brain:<name>`; not read-only, not destructive (it ends by itself) |
| `isolate_device` | `mac`, `minutes`, `reason`: the same, for a device; not read-only, not destructive |
| `action_release` | `id`, `reason`: ends early an action the brain itself started, never a person's; not read-only, not destructive |
| `maintain` | `task`: `refresh_dns_blocklists`, `refresh_block_feeds` or `refresh_update_lists`, each once per 10 minutes; not read-only, not destructive |

`report`, `notify`, the two for rules to silence and the four that act are the paired brain's alone: no token scope has them. The
`block_ip` and `isolate_device` count against `[brain] actions_per_hour`; see [What the brain can do, and what it never
can](brain-permissions.md#what-the-brain-can-do-and-what-it-never-can).

| Scope | Groups |
|---|---|
| `status` | `health` |
| `config` | `health`, `config` |
| `traffic` | `health`, `config`, `alerts`, `devices`, `dns`, `traffic` |

A token never holds the `brain` group or a group that says, drafts or does something (`notify`, `propose`, `maintain`,
`block`, `isolate`: see [Modes and permissions](brain-permissions.md#modes-and-permissions)), whatever its scope. A call to a
tool outside the token's groups is refused with a message that names the scope and the group.

Such a
refusal (a JSON-RPC error) also says why in a form a program can read, in the error's `data`: `{"reason":
"not_granted"}`, `"unknown_tool"` (no tool of that name) or `"arguments"` (an argument the tool does not take); a brain
switched offline gets `"offline"`. The message itself is unchanged. A tool that ran and failed (the root helper did
not answer, an hourly cap) answers a result with `isError` instead, which carries no reason: it may work next time.

`devices`, `dns` and `traffic` show what the people and devices on your network do: give a scope that has them only to models you run yourself.

A paired [brain](brain.md) is not a token made here: it has a credential of its own kind, bound to
one address, made by pairing.

## Local first

Any model and any agent harness can connect. We recommend inference on the same LAN — a model you
run yourself, on a machine inside your network: when you are defending that network, the defence
should not depend on the internet being up, and what the box sees (with the `traffic` scope: who
is online, what they look up) does not leave your network.

## Client setup

Any MCP client with the streamable HTTP transport and a custom header. A local agent, e.g.
[opencode](https://opencode.ai) with a model served on your LAN:

```
opencode mcp add swirlgate --url https://<box>:8443/mcp --header 'Authorization=Bearer {env:SWIRLGATE_MCP_TOKEN}'
```

A hosted one, e.g. Claude Code — keep it to the `status` and `config` scopes:

```
claude mcp add --transport http swirlgate https://<box>:8443/mcp --header "Authorization: Bearer <token>"
```

The console's certificate is self-signed: trust its fingerprint (shown on the box's login screen) in
the client, or put the box behind a name with a certificate you trust.

The certificate carries the box's host name only (`swirlgate` on a box from the installer) and no IP address, so a client
that connects by address fails the name check even when it trusts the certificate. Connect by the name
(`https://swirlgate:8443/mcp`), make the client's machine resolve it (its hosts file, or a
[local record](dns.md#local-records) on the box), and trust the public file `/var/lib/swirlgate/console/tls.crt`
copied from the box. The steps are in [the quick start](mcp-quick.md).

To see the endpoint answer without a client, send the three calls by hand, from another computer on the LAN:

```
curl -sk https://<box>:8443/mcp \
  -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}'

curl -sk https://<box>:8443/mcp \
  -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'

curl -sk https://<box>:8443/mcp \
  -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"status","arguments":{}}}'
```

Each answer is one JSON object. `-k` skips the certificate check, which is fine for a first try on your own
LAN; a real client should trust the console's certificate instead. The box itself has no `curl`: run these from
another computer on the LAN.

The endpoint takes `POST` with one JSON-RPC message per request (a batch is refused, and so is a body over 64 KiB);
`GET` answers 405, because it sends nothing on its own. A request without a valid token gets 401, a request whose
`Origin` is not the box's own host gets 403. It speaks the protocol versions 2025-06-18, 2025-03-26 and 2024-11-05.

## Untrusted text

DHCP host names and DNS query names are chosen by devices on your network, so anyone there can put
text in front of the model. Results that carry such fields list them under `untrusted`; tool
descriptions say the same. No result is ever executed.

The fields listed that way: `leases[].hostname`; in `alerts` the rule's `signature` and `category` (a
payload can make a rule fire; a rule is named by its **SID** and nothing else); in `events` every
`detail` (people and models write them); in `actions` every `reason`.
