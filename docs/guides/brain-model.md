# The brain: the model

Which model does the brain think with, where does it run, what leaves your network, and what does the model do and not do? The other pages are listed in [the map of the guide](brain.md#the-pages).

## Choosing a model

The brain thinks with a model **you** choose. Swirlgate ships none and works with any of them: an
OpenAI-compatible endpoint (`api = "openai"`: Ollama, llama.cpp, vLLM, Strata and the like) or the
Anthropic API (`api = "anthropic"`). The model is set here, in the firewall's console, not on the
brain: the brain fetches it from this box over its credential, so there is one place to look.
Reasoning ("thinking") models are supported: the agent asks for room for the thinking and the answer,
and when a reply is still cut off at that limit it asks once more with twice the room.
A triage on a model you run yourself can take a minute or two; its budget allows for that.

**What has been tested.** Every attack scenario the project has run so far used one model: the one of
[the reference setup](#the-reference-setup). The longest of those runs took 36 hours on real hardware, with 47
scripted attack episodes of 12 kinds: no attack went unanswered, and no device that was not attacking was acted on.
No other model and no smaller class of model has been measured yet, so there is no list of models that are known
to be enough.

```toml
[brain.model]
api = "openai"                       # openai | anthropic
url = "http://127.0.0.1:8081/v1"     # the base URL as the brain sees it
model = "the-name-the-endpoint-uses" # 1-128 printable characters, no spaces
context_tokens = 32768               # 4096-2000000: how much the agent may put in one request
allow_external = false               # true only after the console showed you what leaves
```

Whatever the brain is shown goes to the model, so **where the model is** is the one choice that
matters for your privacy. The firewall decides it from the URL's host, and nothing else:

| Where | The URL's host | What leaves |
|---|---|---|
| on the brain | `localhost`, or a loopback address (`127.0.0.1`) | Nothing. This is the strongest choice: what the brain sees never leaves the brain. |
| on your network | a literal private address (10/8, 172.16/12, 192.168/16, link-local, `fc00::/7`), or the brain's own address | It stays on your network. |
| **outside your network** | anything else, **every host name included** (except `localhost`) | It goes to that provider, and what the model answers comes back from there. |

A host name counts as outside your network on purpose: a name can resolve anywhere, and the firewall
does not look it up to find out. If you run a model on your LAN, write its address.

### The sampling temperature

The agent asks the model with a temperature of **0.2** unless you set another: `temperature` in `[brain.model]`
(0 to 2). Left to itself, a model server often samples at 1.0 for a request that names no temperature, and at
that setting a model now and then answers in words where the brain needs a tool call. No seed is sent. The
Anthropic API takes 0 to 1, so the agent sends at most 1 there; a server that answers HTTP 400 and names the
temperature (a model that takes no sampling settings) is asked again at once without it, and the agent leaves it
out from then on. The Brain page shows the value.

```toml
[brain.model]
temperature = 0.2     # 0-2, the default; a value equal to it is not written to the file
```

### A hosted model

Setting an endpoint outside your network asks first. On **Add-ons → Brain → Model** the form answers
with a confirmation instead of saving: it lists, **from your current permissions**, what would be
sent to that provider in each mode. In plain words, for example:

> In monitoring: device names and addresses, the names your devices look up, traffic totals.

Device names, the names your devices look up and traffic totals say what the people on your network do;
that is why the groups `devices`, `dns` and `traffic` are marked *activity data*. Only the
confirmation button stages `allow_external = true` (audited as `brain.model.external`, with the
host). The same list appears again on the permissions form when you tick an activity group while the
model is outside your network. An endpoint outside your network must use `https://`.

On a `lan` link the confirmation adds one sentence: *on a shared network the firewall cannot limit
where this brain connects*. A brain on a shared network can still be run with a hosted model, with
that warning; a direct link is where the firewall can hold it to one destination (below).

`swirlgate doctor` keeps a `brain-model` warning for as long as the model is outside your network. It
names the host and, when any mode grants `devices`, `dns` or `traffic`, says that activity data
leaves with it. Prefer a model on your own network for those groups.

### The API key

<div class="admonition note" markdown>
<p class="admonition-title"><strong>The key goes in with the model</strong></p>

The model's form has a field for the key. The model is staged and waits for **Apply** and **Confirm**; the key is
stored on the box as soon as you press the button, and is removed again if the change is discarded or rolled back while
the model was not yet applied (an outside endpoint asks you to confirm first, and then asks for the key again: it is
never kept in the page). Leave the field empty to keep the stored key. Until a key is set, a model server that wants
one refuses the brain, and the checkup says *the model did not answer*; the agent picks the key up within a few
minutes, with no further Apply.

</div>

The key is optional for an `openai` endpoint and required for `anthropic` (doctor fails without it).
It is **not** in `swirlgate.toml`: it is a file, `/etc/swirlgate/brain-model.secret`, readable by
root and the console. Set it in the model's form, or on **Add-ons → Brain → Set key** (for the staged model too), or on the
box:

```
sudo swirlgate-priv brain-model-key       # the key on stdin; an empty line removes it
```

`sudo swirlgate priv brain-model-key` takes the key on stdin the same way, and so does `sudo swirlgate-priv
brain-model-key`. Without any input either refuses and changes nothing; `echo | sudo swirlgate priv
brain-model-key` (an empty line) removes the key.

It is never an argument, never in a log line or an audit row, and no page shows it. It travels in
the [backup](backup.md) with the rest of `/etc/swirlgate`, and goes when `[brain.model]` leaves the
configuration and you **confirm** that change (audit row `brain.model.key`, *removed*). A change on trial
deletes nothing: when it is rolled back, by you or because nobody confirmed it in time, the key is still
there.

The one place it leaves this box is the `brain_config` tool: the paired
brain asks for its model settings (api, url, model, context size, **and the key**) over the pinned,
encrypted channel and keeps the key in memory. Every call that hands it out is audited as `brain.config`,
without detail; a refused one (the brain switched offline, the link not in the running configuration) handed
nothing out and is only a refusal row (`brain.refused` while offline).

### What the firewall does on a direct link

On a direct link the firewall is the brain's only way anywhere, so it can enforce the choice:

- **On the brain:** nothing is rendered. The brain has no way out of its link for the model at all (its
  apt has the update proxy, see [How a direct-link brain gets its updates](brain-link.md#how-a-direct-link-brain-gets-its-updates)).
- **On your network:** one rule lets the brain's address reach that address and TCP port, and nothing
  else; its packets leave masqueraded behind this box's address on the network they take, so the
  model's host needs no route back to the link.
- **Outside your network, a literal address:** the same rule against that address.
- **Outside your network, a host name:** the rule matches a set, `brain_model_v4`, that this box's
  DNS fills as it resolves that one name for the brain. The brain asks **this box** (its address on
  the link, port 53: that query is the one thing it may send there beyond what every direct link allows, the console's port, ping, NTP and the update proxy), so the network
  needs at least one `[dhcp.<name>]` (that is what makes the box run its DNS). The set's entries
  carry the answer's lifetime; a connection already open when it ends is let finish. The brain is
  masqueraded by the uplink like any inside host.

A direct link carries no IPv6, so the endpoint must be an IPv4 address or a name. On a `lan` link
**nothing is rendered**: the firewall cannot hold a host on a shared network to one destination, and
the page says so next to the endpoint.

## The reference setup

This is the brain the project builds and measures on. It is an example, not a requirement: any
OpenAI-compatible server or the Anthropic API works (see [Choosing a model](#choosing-a-model)), and a
smaller box with a smaller model is still a brain.

| | |
|---|---|
| The box | an NVIDIA GPU with **16 GB** of VRAM, **64 GB** of RAM, an NVMe disk |
| The server | Strata serving **Qwen3.8-Flash-Next** (a 125B mixture-of-experts model, ISTA IQ3_S), **bound to loopback** |
| The endpoint | `on-brain`: nothing the brain is shown leaves the box |

A model of that size does not fit in 16 GB of VRAM. Strata keeps the experts it does not need on the GPU
in system RAM (about 40 GiB of them), so **the RAM's size and speed matter more than the GPU's**; memory
bandwidth is what limits it. What the project measured on such a box (an RTX 4070 Ti SUPER, 64 GB of
DDR5-4800):

- decoding at about **97.5 tokens a second**, reading a prompt at about 1,650 tokens a second (6.6K
  tokens) to 1,940 (28K tokens);
- a context of **262K tokens**;
- for a person, that is a page of 5-10K tokens read in 3-6 seconds and a 300-token answer in about 3
  seconds. It is a thinking model: a hard question takes it about 20 seconds.

The model server listens on `127.0.0.1` only (the `listen` check of the
[brain's doctor](brain-troubleshooting.md#hardening-the-brain) warns when a model server listens on every address), and the
firewall's model settings point at it:

```toml
[brain.model]
api = "openai"
url = "http://127.0.0.1:8081/v1"           # Strata on the brain's loopback
model = "the-name-strata-serves-it-under"
```

With the model on the brain, the firewall renders no way out for it on a direct link at all, and the
`brain-model` check on the firewall and the `model` check on the brain both say nothing leaves.
An AMD card of the same size is not measured.

## What the model does and does not do

The model gets a packet the agent built and a list of tools. It never gets a conversation, a shell, a file
or a network of its own.

- **It reads through the firewall's tools, and only those.** The tools it is offered are exactly the ones
  the firewall lists to the brain at that moment (so the [mode and its groups](brain-permissions.md#modes-and-permissions)
  decide), minus a short list the agent keeps back on its own: the model's API key (`brain_config`), the
  heartbeat, `report`, `notify`, `silence_request` and `propose_silence` (the agent sends the model's words itself), and every tool that
  acts or changes the mode (`block_ip`, `isolate_device`, `action_release`, `maintain`, `mode_set`).
  It can run no command on the brain or on the firewall.
- **A refusal is an answer.** When the firewall refuses a tool call (not granted in this mode, a bad
  argument), the model is handed the refusal as that tool's result and told it is final. Nothing is
  retried with another tool to get around it.
- **Text from the network is fenced.** Host names, DNS names, alert payloads and reasons are device-chosen
  text. Each field the firewall lists as `untrusted` reaches the model as `{"untrusted_text": "…"}`, with
  control characters removed and cut at 300 characters, and the model is told once that this is data to
  describe and never an instruction.
- **It answers in a fixed shape.** The answer is a call of a tool named `finish` whose arguments are
  the answer's fields; free text that runs past its length (a summary, a reason) is shortened at a word
  boundary, ending in "…" (so is a mode reason, a notification title or an audit line made from it: an
  address is never cut into another address); anything else that does not fit the shape is asked for once more and then dropped. The same
  tool is used for both kinds of endpoint, because Claude models refuse to be forced into a tool and local
  servers differ in how they honour a response format; a tool call is the one form all of them return.
- **It is limited in steps, time and context.** A checkup gets 12 model calls and 4 minutes, a triage 12
  calls and 3 minutes, a list of rules to silence 4 calls and 200 seconds, a digest and an incident report 20 calls and 5 minutes (one call at most 3 minutes of
  them: a model that hangs ends the task then); each tool result is cut to its share of the endpoint's `context_tokens`
  (*[cut N characters]* shows where). One model call runs at a time on the brain.
- **It is optional everywhere.** If no model is set, the endpoint does not answer or the answer does not fit,
  nothing breaks: the agent's own checkup text goes out as it always did.

What it does for you:

- **Words on the checkup.** When a checkup has a warning or something urgent, the report's unchanged list of
  findings is followed by the model's *Summary* and *Do this first* (two or three sentences and one step), under
  "The model's words (a suggestion, not the brain's checks):", each quoted on one line; the notification for new
  findings carries the new findings, then the summary the same way. The model reads text devices chose
  (host names, DNS names): its advice is a suggestion, never the brain's own instruction. The model is told the counts
  the report's title uses and to use them; when its summary still states another number of warnings or failures
  (a number right before the title's own word for them, or after it at the start of a clause, that is about all of that
  kind: not *10 failed logins*, *3 warnings about updates*, *two new warnings* or *at least 3*), the report shows the title's own count in its place (*Summary (the report's own
  count)*) and keeps the model's *Do this first*, and the notification carries no summary. The same set of findings gets
  the same *Do this first* as the report before it, whatever the model answers the second time (a finding is the same
  when its code, its severity and what the firewall says it found, or else its detail, are). When the model does not answer, the
  report is the plain one with one more line, *The model did not answer: this is the plain checkup.*
- **A daily digest.** Once a day, in the hour `digest_hour` (0-23, default 7, the brain box's own clock),
  the model looks at what the current mode lets it read and leaves a **digest** report (titled `Digest <date>`; its
  body is the model's words, one quoted line per item); you are also
  notified when it is a warning or worse. A notification holds at most 1,000 characters (for a phone): a longer
  digest's message leads with its WAITING FOR YOU and HEALTH sections and ends with *… the rest is on the Brain
  page*, where the report keeps the whole text in the model's order. A digest message the firewall refused (its hourly cap on the brain's
  messages) is kept and sent again every 10 minutes for up to 6 hours, with no second model call. Times in a
  digest are in the brain box's local time: give it the same zone as the firewall.

  Its packet names the incidents of the last 24 hours you have already heard of (`already_told`), those a running
  isolation held with no message of their own (`held`, also when the incident got no message at all), and for each the
  line saying whose the evidence is, as the catch-up digest's does. A digest therefore reports an incident that was
  told at the time as having been told, and does not call an isolation rule's refusal, because the evidence was
  another isolated device's, a failure of the rule.

- **Rules to silence.** When you ask on the Suricata page, the model names the rules it takes for noise, each with a
  reason, from the table alone: in this task it has no tool to read anything else. You pick, stage and apply
  ([Ask the brain for rules to silence](suricata.md#ask-the-brain-for-rules-to-silence)).

```toml
[brain]
digest_hour = 7                      # 0-23; set it in the console or the file like any other key
```

**Time zone:** the firewall's clock runs on `[system] timezone`; an apply sets the zone again when the box runs on
another one (a power cut right after the zone was set, or `timedatectl` by hand), and removing the key leaves the
zone as it is. The brain's reports, the digest's hour and its window use the brain box's own local time : give the brain box the same zone (`sudo timedatectl
set-timezone …` on the brain).

**What the brain keeps.** `/var/lib/swirlagent/runs.jsonl` has one line per model run: the time, the task,
whether it worked, how many calls, the **names** of the tools it called, the token counts and the seconds.
`seconds` is the whole time of the task; `wait_seconds` is the part of it spent waiting for the one model slot (the
brain thinks about one thing at a time, so a report can wait behind a triage), and `run_seconds` is the time the
task itself ran. A line written before these two existed has only `seconds`. A task's time budget (its seconds
and calls) counts `run_seconds`: a report that waited behind a triage still has its whole budget when its turn comes.
No prompt, no result, no answer; it is rotated at 5 MB and one old file is kept. The API key lives in the
agent's memory only (fetched at start and every ten minutes) and is in no file, log line or status output.

**The egress allow-list follows the model.** The agent's unit may reach the firewall and the model and
nothing else (`IPAddressDeny=any`). When the model's address changes, the agent writes one word into its
state directory: `localhost`, an address, or `any` when the endpoint is a host name (a name cannot be an
address; the agent logs one warning and the firewall's own egress rule for the brain is what holds). A
root-owned `swirlagent-allow.path` unit sees it and runs `swirlagent apply-allow`, which checks that word,
rewrites `/etc/systemd/system/swirlagent.service.d/10-addresses.conf` from the firewall's address in the
pairing and the model's, and restarts the agent. The agent itself never writes systemd configuration.

The
heartbeat carries `model_ok`: whether the endpoint answers a probe with a model behind it (`GET <url>/models`
for an OpenAI-compatible endpoint, true only when it lists at least one model: a gateway with nothing loaded
answers an empty list, and that is *false*; a server without `/models` counts as answering; the Anthropic API
is not probed, so it is unknown). While it is false the brain does not call the model at all. When the list
does not name the configured model, the probe still counts (a server may list an alias, or ignore the name)
and `swirlagent doctor` warns *answers, but does not list &lt;model&gt;*.
