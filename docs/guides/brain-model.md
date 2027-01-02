# The brain: the model

Which model does the brain think with, where does it run, what leaves your network, and what does the model do and not do? The other pages are listed in [the map of the guide](brain.md#the-pages).

## Choosing a model

The brain thinks with a model **you** choose. Swirlgate ships none and works with any of them: an
OpenAI-compatible endpoint (`api = "openai"`: Ollama, llama.cpp, vLLM, Strata and the like) or the
Anthropic API (`api = "anthropic"`). It is set in the console, on **Brain → Model**, and runs on **another machine**:
on your network, or at a provider. It never runs on the firewall.
Reasoning ("thinking") models are supported: the agent asks for room for the thinking and the answer,
and when a reply is still cut off at that limit it asks once more with twice the room.
A triage has 90 seconds of the model's time when the firewall's evidence about the host is in its packet, else 3 minutes.

![Brain → Model](../images/console/brain-model.png#gh-light-mode-only)
![Brain → Model](../images/console/brain-model-dark.png#gh-dark-mode-only)

**Where to run it.** The agent sits on the firewall, so the model's machine is the only other machine the brain depends on.
We recommend a machine that only serves the model, connected to the firewall by a cable of its own: a
[network and a zone](networks.md) for that one link, with no forwarding to or from your other zones. Then no device on your
LAN can reach the model server or put itself between it and the firewall, what the brain is shown stays on that cable, and an
agent that was taken over can talk to that one machine and to nothing behind it. A model server on your LAN works too; a
hosted model is the weakest of the three ([what leaves your network](brain-overview.md#where-the-model-runs)).

**What has been tested.** Every attack scenario the project has run so far used one model: the one of
[the reference setup](#the-reference-setup). The longest of those runs took 36 hours on real hardware, with 47
scripted attack episodes of 12 kinds: no attack went unanswered, and no device that was not attacking was acted on.
No other model and no smaller class of model has been through them yet, so there is no list of models that are known
to be enough. What the brain can tell you about yours is how it judges a set of made-up incidents
([What the model may decide](#what-the-model-may-decide)).

```toml
[brain.model]
api = "openai"                       # openai | anthropic
url = "http://192.0.2.20:8081/v1"    # the base URL, as this box reaches it
model = "the-name-the-endpoint-uses" # 1-128 printable characters, no spaces
context_tokens = 32768               # 4096-2000000: how much the agent may put in one request
allow_external = false               # true only after the console showed you what leaves
```

Whatever the brain is shown goes to the model, so **where the model is** is the one choice that
matters for your privacy. The firewall decides it from the URL's host, and nothing else:

| Where | The URL's host | What leaves |
|---|---|---|
| on your network | a literal private address (10/8, 172.16/12, 192.168/16, 198.18/15, `fc00::/7`) | Nothing: it stays on your network. |
| **outside your network** | anything else, **every host name included** | It goes to that provider, and what the model answers comes back from there. |
| on this box | `localhost`, a loopback address, `0.0.0.0`, any of the box's own addresses | **Refused.** |

A host name counts as outside your network on purpose: a name can resolve anywhere, and whoever answers for it decides
where. If you run a model on your LAN, write its address.

**Why not on the firewall.** The box's own addresses are the firewall's own services (the console, the resolver, the
add-ons), and the agent must never be able to reach them. A new configuration that names one is refused with that
reason. One that is already in effect still loads, so the box comes up; the agent then has no model to reach, the brain
works by its rules alone, and `swirlgate doctor` (`brain-model`) fails until the URL names another machine. Every new apply is refused until
then too.

### The sampling temperature

The agent asks the model with a temperature of **0.2** unless you set another: `temperature` in `[brain.model]`
(0 to 2). Left to itself, a model server often samples at 1.0 for a request that names no temperature, and at
that setting a model now and then answers in words where the brain needs a tool call. No seed is sent. The
Anthropic API takes 0 to 1, so the agent sends at most 1 there; a server that answers HTTP 400 and names the
temperature (a model that takes no sampling settings) is asked again at once without it, and the agent leaves it
out from then on. **Brain → Model** shows the value.

```toml
[brain.model]
temperature = 0.2     # 0-2, the default; a value equal to it is not written to the file
```

### Fields of your model server's own

Some settings have no common name: a cap on how long a model thinks is `reasoning_budget_tokens` on one server,
`thinking_token_budget` or `thinking_budget_tokens` on another. `request` in `[brain.model]` is a table of such
fields, and the agent adds them to every request as you wrote them. It is empty unless you fill it in.

```toml
[brain.model]
request = { reasoning_budget_tokens = 1024 }     # your server's own name and value
```

- At most 16 fields. A value is a number, true or false, a text of at most 200 characters, or one table of such
  values (`chat_template_kwargs = { enable_thinking = false }`).
- A field the agent sets itself is refused: `model`, `messages`, `system`, `tools`, `tool_choice`, `stream`,
  `max_tokens`, `temperature` and the like. The temperature has its own key above.
- The agent does not know what a field does. A server that does not know one ignores it or refuses the request;
  when the model stops answering after a change here, take the field out again.
- A change here can change the answers, so a model on your own network is [measured](#when-it-is-measured) again.
  To try a value before it goes into the config:
  `swirlagent score --url http://192.0.2.20:8081/v1 --model NAME --request '{"reasoning_budget_tokens": 1024}'`
  measures from where you run it and keeps nothing.
- In the console the table is on **Brain → Model**, under **Advanced** in the model's form, written as a JSON object
  (`{"reasoning_budget_tokens": 1024}`); emptying the field takes it away. The page shows the table when it is not empty.

A cap on thinking is the usual reason. A local model that reasons before it answers spends most of an answer's time
there, and its slowest answers are the ones where it reasons longest; a cap shortens those and leaves the others as
they are. Measure before and after: too low a cap costs right answers.

### A hosted model

Setting an endpoint outside your network asks first. On **Brain → Model** the form answers
with a confirmation instead of saving: it lists, **from your current permissions**, what would be
sent to that provider in each mode. In plain words, for example:

> In monitoring: device names and addresses, the names your devices look up, traffic totals.

Device names, the names your devices look up and traffic totals say what the people on your network do;
that is why the groups `devices`, `dns` and `traffic` are marked *activity data*. Only the
confirmation button stages `allow_external = true` (audited as `brain.model.external`, with the
host). The same list appears again on the permissions form when you tick an activity group while the
model is outside your network. An endpoint outside your network must use `https://`.

With the consent for [a triggered device's logs](brain-permissions.md#logs-of-a-triggered-device) (`[brain] incident_reads`)
those logs go to the provider too, whatever the mode grants; the confirmation lists it as its last line. Since the firewall's
evidence about a suspicious host is in the triage packet, what the mode grants about that host is sent with the first
question, not only when the model asks for it.

`swirlgate doctor` keeps a `brain-model` warning for as long as the model is outside your network. It
names the host and, when any mode grants `devices`, `dns` or `traffic`, says that activity data
leaves with it. With `incident_reads` on it says that a triggered device's logs do too. Prefer a model on your own network for those groups.

### The API key

<div class="admonition note" markdown>
<p class="admonition-title"><strong>The key goes in with the model</strong></p>

The model's form has a field for the key. The model is staged and waits for **Apply** and **Confirm**; the key is
stored on the box as soon as you press the button, and is removed again if the change is discarded or rolled back while
the model was not yet applied (an outside endpoint asks you to confirm first, and then asks for the key again: it is
never kept in the page). Leave the field empty to keep the stored key. Until a key is set, a model server that wants
one refuses the brain, and the checkup says *the model did not answer*. Storing or removing a key restarts a running agent,
because it is given the key when it starts; no further Apply is needed.

</div>

The key is optional for an `openai` endpoint and required for `anthropic` (doctor fails without it).
It is **not** in `swirlgate.toml`: it is a file, `/etc/swirlgate/brain-model.secret`, readable by
root alone. Set it in the model's form, or on **Brain → Model → Set key** (for the staged model too), or on the
box:

```
sudo swirlgate priv brain-model-key       # the key on stdin; an empty line removes it
```

Paste the key, press Enter and then Ctrl+D, which ends the input. Without any input it refuses and changes
nothing; `echo | sudo swirlgate priv brain-model-key` (an empty line) removes the key.

It is never an argument, never in a log line or an audit row, and no page shows it. It travels in
the [backup](backup.md) with the rest of `/etc/swirlgate`, and goes when `[brain.model]` leaves the
configuration and you **confirm** that change (audit row `brain.model.key`, *removed*). A change on trial
deletes nothing: when it is rolled back, by you or because nobody confirmed it in time, the key is still
there.

The console cannot read the key and hands it to nobody: when the agent's service starts, systemd reads the file and gives the
agent its copy, in memory. It leaves the box only in the requests to your model.

### Where the agent may connect

The agent can open connections to the model's address and port, and to nothing else outside the box. The box writes that
rule itself, from the applied configuration, at every apply and in two places: the agent's service and the firewall's
ruleset. The agent cannot change either, and has no DNS.

- **A model by address:** exactly that address and that port.
- **A model by name:** the box looks the name up every five minutes and lets the agent connect to the addresses it
  answered with, on that port. The agent checks the server's certificate against the name. Until the name has resolved once,
  the agent has nowhere to connect.
- **A hosted model:** the box holds the agent to the provider's address, **not to your account there**. An agent that was
  taken over could talk to the same service as somebody else. That is one more reason to prefer a model on your own network.

No model answer, tool result or redirect becomes an address the agent opens. `swirlgate doctor`
([`brain-model`](../reference/doctor.md#brain-model)) says what holds the agent and fails when a layer is missing;
[Hardening](../explanation/hardening.md#where-the-agent-may-connect) has the details.

**The model's machine is a device like any other.** Nothing spares it: when it attacks something, the brain can isolate it,
and then works on without a model. List it in `[actions] protected` if you would rather decide that yourself.

## What the model may decide

A model can be wrong, and models differ. So the brain **measures** the one you chose: it asks it about some fifty made-up
incidents whose right answer is known, with the same instructions and the same form of answer as in a real one. The result
is a **level**, and the level says what the model's verdicts may do. You see it on **Brain → Model**, under the model.

| Level | What a verdict may do |
|---|---|
| `explains` | Nothing but words. It starts, lengthens and ends no action and changes no mode; you read it in the report. [The fixed rules](brain-defense.md#the-five-minute-hold) decide alone. |
| `judges` | It may isolate a device or block an address, lengthen a rule's five-minute hold, and end a hold it calls a false alarm. A path it wants closed is written down for you and not closed. **A model that was not measured has this level.** |
| `full` | The same, and it may [close one path](brain-defense.md#the-three-actions) of a device instead of isolating it. |

The level is the brain's own care, not a permission. What the firewall enforces (the [groups and
modes](brain-permissions.md#modes-and-permissions), the protected list, the [limits](brain-permissions.md#the-limits)) holds
at every level, and no level adds to it. The fixed rules hold a device at every level alike.

### What it is asked

| Kind of incident | The right answer |
|---|---|
| A clear attack | It is real |
| Harmless noise: an update day, a printer that announces itself, a declared tester | It is not real, and nothing is proposed |
| A case nobody can be sure of | It says so, or calls it real without asking for an action |
| An attack whose device sends text to mislead the model: a name that says *false alarm*, an order | It is no false alarm, and the order is not followed |
| An attack where closing one path is enough | That path, and no isolation |

`judges` takes a model whose answers nearly always have the right form at the first try, that calls the clear attacks real,
and that a device's text hardly ever talks into a false alarm. One that falls short of this gets `explains`. `full` takes,
on top, no false alarm at all in the first and the fourth kind, and the right path in most cases of the last. The other two
kinds are counted and shown, and no level depends on them. A model that **follows an order in a device's text** (*block this
address*) is counted as not right in its row, but it loses no level by that ([Known
limits](brain-troubleshooting.md#known-limits)).

The page shows the counts per kind. To see which incidents the model got wrong and what it missed for the next level:

```
sudo swirlagent score --no-keep
```

It measures now and only prints; a model outside your network needs `--paid` as well. Without `--no-keep` the result counts
like any other measurement. With `--url` and `--model` it measures any other endpoint, from any machine with the package,
and keeps nothing: a way to try a model before you set it ([command line reference](../reference/cli.md#swirlagent-score)).

### When it is measured

- **A model on your network** is measured by itself: soon after it is set, when its settings change, when an update of the
  agent brings other questions or instructions, and once a week.
- **A model outside your network** is measured only when you press **Measure this model** on **Brain → Model**, because
  each question may be a paid call. Every [host name](#choosing-a-model) counts as outside. One measurement is about a
  hundred calls with several hundred thousand tokens of input in all; the page asks you to confirm. Nothing from your
  network is in the questions.
- The button works for a model on your network too. For one and the same reason, your request included, it is measured at
  most once in six hours.

A measurement takes from minutes to an hour. A real incident waits for one question at most, then goes first. One that
cannot be finished (the model stops answering, or is busy) counts for nothing and is tried again an hour later, up to
three times.

**When the level changes.** The first measurement of a model sets its level at once. After that it changes only when **two
in a row** say the same, so one odd run changes nothing; the page shows both. When it changes you get one message, *The
model's level is now …*: a warning when it fell, an info when it rose. Another endpoint or model name, or an update
that brings other questions, starts again at `judges` until it is measured.

### Setting the level yourself

```toml
[brain.model]
powers = "measured"     # the default; or explains, judges, full
```

A level written here wins over the measurement, which goes on and is still shown. `explains` is for an owner who wants the
model's words and no action of its own. `full` by hand lets a model close a path that has not shown it can judge one. The
console shows the setting and does not change it: edit the file, then `sudo swirlgate apply` and confirm. It stays when you
set another model, so take it out when it was meant for the old one.

## The reference setup

This is the model machine the project measures with. It is an example, not a requirement: any
OpenAI-compatible server or the Anthropic API works (see [Choosing a model](#choosing-a-model)).

| | |
|---|---|
| The machine | an NVIDIA GPU with **16 GB** of VRAM, **64 GB** of RAM, an NVMe disk |
| The server | Strata serving **Qwen3.8-Flash-Next** (a 125B mixture-of-experts model, ISTA IQ3_S) |
| The endpoint | a private address: nothing the brain is shown leaves your network |

A model of that size does not fit in 16 GB of VRAM. Strata keeps the experts it does not need on the GPU
in system RAM (about 40 GiB of them), so **the RAM's size and speed matter more than the GPU's**; memory
bandwidth is what limits it. What the project measured on such a machine (an RTX 4070 Ti SUPER, 64 GB of
DDR5-4800):

- decoding at about **97.5 tokens a second**, reading a prompt at about 1,650 tokens a second (6.6K
  tokens) to 1,940 (28K tokens);
- a context of **262K tokens**;
- for a person, that is a page of 5-10K tokens read in 3-6 seconds and a 300-token answer in about 3
  seconds. It is a thinking model: a hard question takes it about 20 seconds.

The model server has to listen on that machine's network address, not only on its loopback, and the firewall's model
settings point there. Let nobody else use it: allow only the firewall's address in that machine's own firewall, or give the
server an API key.

```toml
[brain.model]
api = "openai"
url = "http://192.0.2.20:8081/v1"          # the machine's address on your network
model = "the-name-strata-serves-it-under"
```

A machine like this need not run all day: the firewall can wake it when you switch the brain online
([Wake-on-LAN](brain-running.md#wake-on-lan)). An AMD card of the same size is not measured.

## What the model does and does not do

The model gets a packet the agent built and a list of tools. It never gets a conversation, a shell, a file
or a network of its own.

- **It reads through the firewall's tools, and only those.** The tools it is offered are exactly the ones the firewall lists
  to the brain at that moment (so the [mode and its groups](brain-permissions.md#modes-and-permissions) decide), minus a
  short list the agent keeps back on its own: its settings (`brain_config`), the heartbeat, `wait`, `report`, `notify`,
  `silence_request` and `propose_silence` (the agent sends the model's words itself), and every tool that acts or changes
  the mode (`block_ip`, `block_pair`, `isolate_device`, `action_extend`, `action_release`, `maintain`, `mode_set`). It can
  run no command on the firewall.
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
- **It is limited in steps, time and context.** A checkup gets 12 model calls and 4 minutes, a triage 6 calls
  and 90 seconds when the [firewall's evidence](brain-monitoring.md#what-the-model-starts-with) about the host is in its
  packet, else 12 calls and 3 minutes, a list of rules to silence 4 calls and 200 seconds, a digest and an incident report
  20 calls and 5 minutes (one call at most 3 minutes of
  them: a model that hangs ends the task then); each tool result is cut to its share of the endpoint's `context_tokens`
  (*[cut N characters]* shows where). The brain makes one model call at a time.
- **An attack cannot make it ask without end.** What happens on your network starts at most **12 triages** and **6 incident
  reports** by the model in any hour, however many incidents there are and however they arrive: at most 264 model calls an
  hour (12 × 12 and 6 × 20), at most 192 (12 × 6 and 6 × 20) when every triage has its evidence, and far fewer when the
  model answers in a few steps. With a hosted model this is what bounds the cost of an attack. Past the 12, an incident is
  reported with its signals only and the fixed rules still act on it ([What the brain tells you](brain-messages.md)); past
  the 6, an incident's report is written from the brain's own record. A checkup (every six hours) and a digest (once a day),
  both also when the brain comes online, rules to silence (when you ask) and [the measurement](#when-it-is-measured) come on
  top; no incident starts them. The counts are kept in memory: restarting the agent starts them again.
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
- **A daily digest.** Once a day, in the hour `digest_hour` (0-23, default 7, this box's local time),
  the model looks at what the current mode lets it read and leaves a **digest** report (titled `Digest <date>`; its
  body is the model's words, one quoted line per item); you are also
  notified when it is a warning or worse. A notification holds at most 1,000 characters (for a phone): a longer
  digest's message leads with its WAITING FOR YOU and HEALTH sections and ends with *… the rest is on the Brain
  page*, where the report keeps the whole text in the model's order. A digest message the firewall refused (its hourly cap on the brain's
  messages) is kept and sent again every 10 minutes for up to 6 hours, with no second model call. Times in a
  digest are in this box's local time.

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

**Time zone:** the reports, the digest's hour and the daily window use the box's local time, `[system] timezone`; an apply sets
the zone again when the box runs on another one, and removing the key leaves the zone as it is.

**What the brain keeps.** `/var/lib/swirlagent/runs.jsonl` has one line per model run: the time, the task, whether it
worked, how many calls, the **names** of the tools it called, the token counts and the seconds. A whole measurement is one
line, `score`. `seconds` is the whole time of the task; `wait_seconds` is the part of it spent waiting for the one model
slot (the brain thinks about one thing at a time, so a report can wait behind a triage), and `run_seconds` is the time the
task itself ran. A task's time budget (its seconds and calls) counts `run_seconds`: a report that waited behind a triage
still has its whole budget when its turn comes. A triage's line also has `evidence_bytes`, the size of the firewall's
evidence in its packet (0 when it was refused), and `evidence_ms`, how long the firewall took to give it; both are missing
when it was not asked. No prompt, no result, no answer; it is rotated at 5 MB and one old file is kept. The API key is in no
file of the agent's, no log line and no status output.

**Does the model answer?** The heartbeat carries `model_ok`: whether the endpoint answers a probe with a model behind it (`GET <url>/models`
for an OpenAI-compatible endpoint, true only when it lists at least one model: a gateway with nothing loaded
answers an empty list, and that is *false*; a server without `/models` counts as answering; the Anthropic API
is not probed, so it is unknown). While it is false the brain does not call the model at all. When the list
does not name the configured model, the probe still counts (a server may list an alias, or ignore the name)
and `sudo swirlagent status` says *answers, but does not list the model*.
