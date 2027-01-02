# Threat model: prompt injection and the brain

<div class="admonition abstract" markdown>
<p class="admonition-title"><strong>In short</strong></p>

An attacker on your network chooses text that ends up in front of the model: a host name, a DNS name, the
payload behind an alert. Swirlgate is built on the assumption that **this text can make the model say
anything**. So nothing the model says is trusted. The firewall decides which tools exist, checks every
argument, and ends every action by itself. What an injected model can still do is listed on this page, with
the settings that narrow it.

</div>

This page is about the two ways a model meets the firewall: the optional [brain](../guides/brain-overview.md),
which may act, and the read-only [MCP server](../guides/mcp.md) for any other client. With neither switched on
there is no model anywhere near the box, and nothing here applies.

## The path an attacker has

```
a packet the attacker sends
  → a line in Suricata's, Zeek's, CrowdSec's or dnsmasq's records
    → the answer of a tool the brain calls
      → the model's context
        → the model's verdict
          → a request to block an address or isolate a device
```

Every step of this path exists, on purpose: a model that could not read what happened on the network could
not judge it. The question is what stands at each arrow.

## What is assumed

- **The model can be steered.** Marking text as data helps, and is done (below), but no marking makes a
  language model immune to instructions inside that data. The design does not depend on it.
- **The agent can be taken over.** It holds the one credential the firewall gave it. Everything below holds against a brain that is no longer yours.
- **The attacker is already inside.** The brain exists to deal with a device on your own network that
  misbehaves, so that device is the one to plan for.

## What stands between the model's words and the firewall

| Layer | What it does | Enforced by |
|---|---|---|
| No tool for it | Nothing lets a brain change, stage or apply the configuration, install updates, reboot, touch users, tokens or notification channels, change its own permissions, or release an action a person started. A test compares the full list of a brain's tools with a fixed list, so a new one cannot arrive unnoticed. | the firewall |
| Modes | The brain sees only the tools of its current mode, and can raise its own mode only up to the ceiling you set (`may_enter`). A call to any other tool is refused and audited. | the firewall |
| Checked arguments | A block takes one address, a number of minutes and a reason; an isolation one MAC, minutes and a reason. There is no free-form command. | the firewall |
| The protected list | Addresses and MACs in `[actions] protected`, the box's own addresses, its gateways, DNS and NTP upstreams and VPN peers are refused. | the firewall |
| A rate | At most `actions_per_hour` blocks and isolations in a rolling hour (default 20). Past it you are told which device was *not* acted on. | the firewall |
| A lifetime | No action of the brain lasts longer than `max_action_minutes` (default 240; the brain asks for 30). A longer request is refused. | the firewall |
| It ends by itself | The kernel removes a timed action when its time is up, whatever has happened to the agent or the console. | the kernel |
| A cut-off for guessing | After 30 refused requests in 10 minutes you get one urgent message, and repeats of a refused request are turned down without being tried. | the firewall |
| Announced by the firewall | The message that an action was taken is the firewall's own, not the model's, and no limit on the brain's messages can hold it back. | the firewall |
| The model has no act tool | The model is never offered the tools that act or change the mode. It answers in a fixed shape, and the agent turns that answer into a request, which then meets every row above. | the agent |
| Fenced text | Each field a device chose reaches the model as `{"untrusted_text": "…"}`, without control characters, cut at 300 characters, with one instruction that it is data. | the agent |
| Plain output | The model's words are shown as plain text in the console: no markup, no Markdown, no clickable link. | the firewall |

The last three rows lower the chance of a successful injection. The rows above them are what limits one that
succeeds. [What the model does and does not do](../guides/brain-model.md#what-the-model-does-and-does-not-do),
[What it never can](../guides/brain-permissions.md#what-it-never-can) and [The limits](../guides/brain-permissions.md#the-limits) have
the details.

## What a successful injection can still do

These are real, and they are the price of letting a model act at all.

- **Cut off a device that did nothing.** With `block` or `isolate` granted, a steered model can ask for an
  isolation or a block of any device or address that is not protected, for at most `max_action_minutes`, at
  most `actions_per_hour` times an hour. An attacker can also get there without the model, by sending traffic
  under another device's address so that the evidence points at it. This is a denial of service against your
  own devices. It is announced at once, it ends by itself, and you end it early on **Firewall → Actions**.
- **Call a real attack a false alarm.** In the cases [the fixed rules cover](../guides/brain-defense.md#when-the-model-does-not-answer) a rule isolates the attacker for five minutes before
  the model has read anything ([the five-minute hold](../guides/brain-defense.md#the-five-minute-hold)). A steered model can
  still call it a false alarm. When a host on your protected list was the target, the isolation is then only not lengthened:
  the device is back after the five minutes, and you have those minutes to step in. Otherwise the device is released at once,
  as if the rule had waited for the verdict. You were told of the isolation at once, with an urgent message. And it can decline to act on an attack only it was asked to judge.
- **Tell you something untrue.** A report or a digest is the model's writing and can repeat or invent
  things. The lines the brain writes itself, and the firewall's own messages, are the ones to trust.
- **Keep the model busy.** The brain runs one model call at a time. Evidence built to take long delays the
  judgement of the next incident; you get a message when the brain is being kept busy. How often an attack can make
  it ask the model, and so what it can cost with a hosted one, is
  [limited per hour](../guides/brain-model.md#what-the-model-does-and-does-not-do).
- **Read what you granted.** A brain that was taken over reads whatever its mode's groups allow, until you
  switch it off. If you gave it `devices`, `dns` or `traffic`, that is what the people at home do on the network. With
  `incident_reads` it also reads that about a device the firewall itself shows as triggered, and the first such read is in the
  audit trail.

## Narrowing it

| Setting | Effect |
|---|---|
| `[brain] may_enter = "monitoring"` | The brain can never enter defense by itself. It tells you, and a person decides. This is the setting to start with. |
| `[actions] protected` | List what must never be cut off, by address **and** by MAC: your admin machine, a NAS, a gateway the box learns by DHCP. |
| `[actions] testers` | Your own scanners are reported and never acted on. |
| `[[actions.expected]]` | Policy and informational alerts of flows you listed open no incident; data sent out through such a flow is only noticed by alerts of another class. |
| `[brain] fallback = "notify"` | Nothing is isolated before a verdict; without one you are only told. A steered model can then prevent an isolation altogether. |
| `actions_per_hour`, `max_action_minutes` | Lower the rate and the longest lifetime. |
| A model on your own network | What the brain reads goes to the model. With a hosted model it goes to that provider. |
| Leave `block` and `isolate` unticked | The brain then looks and talks, and an injection can only make it say something wrong. |

## A read-only MCP client

Every tool a token can use only reads, so a client of the [MCP server](../guides/mcp.md) cannot change the
box whatever it is told. The risk is on the client's side. The answers carry device-chosen text, marked as
untrusted, and your agent may have other tools: a shell, a mail account, a browser. Text from your network
could steer **those**. Give a firewall token to an agent that has other powers only if that agent treats tool
results as data, and give it the smallest scope that does the job.

## What has not been examined

- There has been **no independent security audit**. The tests on the [hardening page](hardening.md#testing)
  were the maintainer's own.
- That test attacked the console and the box from the LAN side. **The brain and its agent were not
  attacked in it.** The limits above are covered by the project's own tests, and by scripted attacks
  from another device on a firewall with its brain switched on, on real hardware, which is evidence that they work as written and not
  evidence that nobody can get around them.
- How well a given model resists injection is not measured here and differs from model to model.

A way around any row of the table above is a vulnerability. Please report it privately, as the repository's
`SECURITY.md` describes.
