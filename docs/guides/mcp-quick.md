# Models and agents (MCP): quick start

<div class="admonition abstract" markdown>
<p class="admonition-title"><strong>In short</strong></p>

swirlgate answers the Model Context Protocol at `https://<console address>:8443/mcp`, for any model
or agent with a token you make. Every tool a token can use only **reads**: a model can look at the box,
never change it. **The `traffic` scope shows your household's activity:** give it only to
models you run yourself.

</div>

This page is the short version. The [full guide](mcp.md) has every detail: what each tool answers, which
fields carry untrusted text, and how calls are written to the audit log.

![Add-ons → MCP](../images/console/mcp-tokens.png#gh-light-mode-only)
![Add-ons → MCP](../images/console/mcp-tokens-dark.png#gh-dark-mode-only)

## What you need

- The **AI** add-on, installed on **Add-ons** ([Add-ons](addons.md#ai)). It is off on a new box: until then
  `/mcp` answers 404 and the console has no MCP page.
- An MCP client with the streamable HTTP transport and a custom header.

## Connect a client

1. **Install the AI add-on** on **Add-ons**.
2. **Make a token:** **Add-ons → MCP → *Make token***, with a name and a scope. The token is shown once;
   copy it then.
3. **Add the box to your client.** A local agent, e.g. [opencode](https://opencode.ai) with a model served
   on your LAN:

    ```
    opencode mcp add swirlgate --url https://<box>:8443/mcp --header 'Authorization=Bearer {env:SWIRLGATE_MCP_TOKEN}'
    ```

4. **Trust the certificate.** The console's certificate is self-signed: trust its fingerprint (shown on the
   box's login screen) in the client, or give the console a [trusted certificate](certificate.md).

Revoke a token on the same page.

## Scopes

| Scope | Groups | What the model sees |
|---|---|---|
| `status` | `health` | health, doctor, IPv6, updates, backup, snapshots, storage, services, uplink |
| `config` | `health`, `config` | also the running configuration (no secrets) and its history |
| `traffic` | `health`, `config`, `alerts`, `devices`, `dns`, `traffic` | also alerts, the audit trail, timed actions, DHCP leases, the neighbour table, DNS lookups and traffic counters |

A hosted model, e.g. Claude Code: keep it to `status` and `config`.

DNS lookups appear only with `[dns] log_queries = true`.

## What a token never gets

| Group | Who has it |
|---|---|
| `notify`, `maintain`, `block`, `isolate` | only a paired [brain](brain-overview.md), inside limits |
| `brain` | only a paired brain |

A paired brain is not a token: it has a credential of its own kind, bound to one address, made by pairing.

## Where to see it

| Where | What |
|---|---|
| **Add-ons → MCP** | your tokens, each with its *Last used* time (accurate to 5 minutes) |
| **System → Audit** | the calls, as `mcp:<name>` |

## Two things to keep in mind

- **We recommend a model on your own network.** Defending your network should not depend on the internet,
  and what the box sees does not leave the house.
- **DHCP host names and DNS query names are untrusted text.** Devices on your network choose them, so anyone there
  can put text in front of the model. No result is ever executed.

## When something is not as described

| You see | Read |
|---|---|
| `/mcp` answers 404, no MCP page | [Add-ons: AI](addons.md#ai) |
| A call is refused with a message naming a scope and a group | [Groups](mcp.md#groups) |
| The client refuses the certificate | [Client setup](mcp.md#client-setup) |
| The model repeats strange text from a device | [Untrusted text](mcp.md#untrusted-text) |
| You want a model that acts, not only reads | [The brain](brain-overview.md) |
