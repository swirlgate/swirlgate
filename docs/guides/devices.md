# Devices

**Status → Devices** answers two questions: which devices are on your networks, and what does the box know about this one?
The second answer is otherwise spread over the DHCP, Traffic, Suricata, Quarantine and Actions pages.

The pages only read the box, and opening a device's page sends nothing to the device. The one thing you edit here is
[the name you give a device](#naming-a-device).

![Status → Devices](../images/console/devices.png#gh-light-mode-only)
![Status → Devices](../images/console/devices-dark.png#gh-dark-mode-only)

## The list

There is one row per device the box knows: one with a DHCP lease, one with a static lease (`[[host]]`), or one the kernel
has in its neighbour table, which is how a device with an address of its own is found. Devices are told apart by MAC
address. A phone that makes up a new MAC address for each network is a new device each time.

| Column | What it says |
|---|---|
| **Name** | The name you gave it here. Without one, the name of its static lease, and without that the name it announced itself. The pencil changes it |
| **Address** | Its address; `+1` means that it has one more |
| **Last seen** | *now*: the kernel has just checked it. A time: when it last asked for its lease. *earlier*: an old neighbour entry, which has no time. A dash: only your configuration knows it |
| **Marks** | *alerts* in the last 15 minutes, *quarantined*, a *timed action* that is running, *protected*, *tester* |

The time is worked out from the end of the lease and the network's lease length. A device that asked for a shorter
lease than the network gives was seen later than the time says.

The links above the table show one network at a time.

## Naming a device

Half of a home's devices announce no name, and a television announces a model and a serial number. Give a device a name
of your own, such as `Orkun's phone`, and you find it by reading names and not addresses.

- **In the list:** click the pencil in front of the name, type, **Save**. An administrator has a pencil in every row.
- **On the device's page:** the **Name** field at the top of the first table.

The name may have spaces and any letters, up to 64 characters. An empty one takes the name away. It belongs to the MAC
address, so it stays when the device's address changes, and a device that makes up a new MAC address needs it again.

The name is a label in the console and nothing else: it is no host name, no DNS answer has it, and no rule uses it.
That is why it is saved at once, with no change to apply, and is recorded in the audit log. It is kept in the
console's database, which a [backup](backup.md) includes. For a name that DNS answers, give the device a
[static lease](networks.md#dhcp).

## One device

Click a name or an address, or open `/devices/` followed by a MAC address or an address on an inside network. The DHCP,
Traffic, Quarantine and Actions pages, the leases on the Overview and the brain's reports lead there too.

- **Who it is:** the name you gave it, the name it calls itself, its addresses and MAC address, its network and port, its lease, and what it
  sent since the last apply. On a network with several ports the box cannot tell which one the device is on.
- **The last 15 minutes:** its [Suricata](suricata.md) alerts, its connections from [Zeek](zeek.md)'s log, and the DNS
  names it asked for. This is the same reading an MCP client gets with [`host_view`](mcp.md#one-host-in-one-answer), with the
  same limits.
- **Timed actions** on it, running and ended.
- **Set for this device:** what the running configuration holds for it: a static lease,
  [quarantine](firewall.md#quarantine), [time rules](firewall.md#time-rules), an uplink of
  [Multi-WAN](multiwan.md#which-line-a-connection-takes), the protected, tester and expected-traffic lists of
  [timed actions](firewall.md#timed-actions). What holds for its whole network is marked so. Each line links to the page that
  edits it. A staged change shows here once it is applied.
- **Incidents the brain reported**, when one of the reports on **Brain → Reports** names it.

A section whose source is switched off says so in one line:

| Section | Needs |
|---|---|
| Alerts | Suricata, switched on |
| Connections | Zeek, switched on |
| DNS names | the query log: **Network → DNS**, or `log_queries = true` in `[dns]`. It is off by default, because it is each device's browsing history |

If Suricata or Zeek runs but does not watch the device's network, the page says that too: only traffic that crossed a
watched network can be there.

## Who sees what

An administrator sees everything. A viewer sees what the other pages show a viewer: the device, its alerts, the timed
actions, the settings and the reports. The connections, the DNS names and the server names in alerts are left out, and the
page says that they are for an admin.

<div class="admonition warning" markdown>
<p class="admonition-title"><strong>A name proves nothing</strong></p>

A device chooses the name it announces, and the names it looks up. A camera can call itself `laptop`. That is why such
a name is in quotation marks on the device's page, and never that page's heading: the heading is your name for the
device and its address. The MAC address and the network are what the box saw itself, and
a MAC address can be changed too.

</div>
