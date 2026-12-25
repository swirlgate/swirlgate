# Swirlgate in a VM on Proxmox: segmenting a host

<div class="admonition abstract" markdown>
<p class="admonition-title"><strong>In short</strong></p>

One Proxmox node, several segments (inference servers, storage, management), and a Swirlgate VM that is the
only way from one segment to another. Every segment is a bridge with no physical port; the VM has one NIC
on each, routes between them, and filters, inspects and logs what crosses. This page is the layout that was
built and measured, the settings it used, a complete config, and what it does not cover.

</div>

## Who it is for

A box that runs several kinds of machine side by side and wants them kept apart: a GPU host with model
servers, a storage VM, and the administration tools; a lab; a small cluster node. The usual answer is a
firewall on another box. This one is the same firewall, in a VM on the node itself, so the traffic between
the segments never leaves the machine.

What it is not: a replacement for a physical firewall at the edge of the site. The VM can be the router
for the node's segments and, through its uplink, for their way out; what the node's own uplink and the
Proxmox host itself are exposed to is not changed by it.

## The layout

```
Proxmox node
 ├─ vmbr0   the node's own bridge, with the physical NIC: the Proxmox host and the VM's uplink
 ├─ vmbr90  inference segment  ── no physical port, no address on the host
 ├─ vmbr91  storage segment    ── no physical port, no address on the host
 └─ vmbr92  management segment ── no physical port, no address on the host

 Swirlgate VM:  net0 → vmbr0 (uplink)   net1 → vmbr90   net2 → vmbr91   net3 → vmbr92
 inference VMs → vmbr90        storage VMs → vmbr91        admin VMs → vmbr92
```

- **One bridge per segment, no physical port, no IP on the host.** The host has no address on them, so it does not
  route between them: the only path from one segment to the next goes through the VM.
- **A virtual machine of a segment points its default route, or a route for the other segments, at the VM's
  address on that segment** (`10.96.10.1` for the inference segment below).
- **The VM's first NIC** is on the node's normal bridge, as a DHCP client or with a fixed address. It is
  the way out for the inference segment (masqueraded) and for the VM's own updates.

The bridges, on the node (`/etc/network/interfaces`; the Proxmox GUI makes the same under *System →
Network → Create → Linux Bridge*, with no ports and no address):

```
auto vmbr90
iface vmbr90 inet manual
	bridge-ports none
	bridge-stp off
	bridge-fd 0
```

then `ifreload -a`. Do the same for `vmbr91` and `vmbr92`.

### One NIC per segment, or one trunk

Two ways to give the VM its segments were built and measured, on the same 4 vCPU VM:

- **One NIC per segment** (the layout above): a bridge per segment, a NIC per bridge.
- **One trunk NIC:** a single VLAN-aware bridge (`vmbr93`, `bridge-vlan-aware yes`, `bridge-vids 2-4094`), the VM has one NIC on it
  and a `[[vlan]]` per segment (see [Networks and VLANs](networks.md#vlans)); every other VM's NIC carries a tag
  (`qm set <vmid> --net1 virtio,bridge=vmbr93,tag=10`). The segments' addresses were the same in both layouts.

**Use one NIC per segment** for a handful of segments. Measured ([What it costs](#what-it-costs)): the trunk layout was 4 to 6 % slower for plain
routing and about 40 % slower with Suricata inline (0.58 against 0.97 Gbit/s), with no benefit in the numbers. Its advantage is not
performance: one NIC for the VM, however many segments there are, so many segments are the case for the trunk.

The guide's config below is for the NIC-per-segment layout; on the trunk, the
ports `inference`, `storage` and `management` become `[[vlan]]` devices of the trunk port (ids 10, 20, 30 in the measurement).


## The VM

The VM as it was built and measured (VM ID and names are yours to choose):

```sh
qm create 200 --name swirlgate --ostype l26 --machine pc --bios seabios \
  --cores 4 --memory 8192 --cpu host --agent enabled=1 \
  --scsihw virtio-scsi-single --scsi0 local-lvm:20,discard=on,iothread=1,ssd=1 \
  --net0 virtio,bridge=vmbr0 \
  --net1 virtio,bridge=vmbr90 --net2 virtio,bridge=vmbr91 --net3 virtio,bridge=vmbr92
```

| Setting | What was used | Why |
|---|---|---|
| CPU type | `host` | Suricata and Zeek use the host's instruction sets; `kvm64` was not measured. |
| Cores / memory | 4 / 8 GB, and 2 / 4 GB | Both were measured, see [What it costs](#what-it-costs). Suricata's IPS mode is refused below 3.5 GB of `MemTotal`; a 4 GB VM reports about 3.8 GB. |
| NICs | `virtio`, one per segment, **no firewall flag** on them | Proxmox's own firewall (`firewall=1`) puts a second filter in front of every NIC; none was used. |
| Multiqueue | off (`queues` not set) and `queues=4`, see [What it costs](#what-it-costs) | |
| Disk | `virtio-scsi-single`, 20 GB | Enough for the system and both add-ons; no run filled it. |
| Guest agent | `agent: 1`, `qemu-guest-agent` in the VM | Lets you run `swirlgate confirm` and read the VM's state from the host when the network side of an apply cuts you off. |
| BIOS | SeaBIOS (legacy) | The ISO was installed in a SeaBIOS VM (MBR disk, no EFI partition) and in a UEFI VM with Secure Boot on; the rest of this guide's setup ran on SeaBIOS only. UEFI on Proxmox needs `--bios ovmf` and an EFI disk. On SeaBIOS `swirlgate doctor` says `WARN secure-boot: booted in legacy BIOS mode`. |
| Boot on host start | `onboot` is yours | A firewall VM that comes up after the VMs behind it leaves them without a gateway for a while: give it `--startup order=1`. Not tested. |

On a virtio NIC Swirlgate leaves TSO and GSO at the NIC's own setting (on) unless Suricata or Zeek is on, and then sets them off; GRO and checksums are on (`ethtool -k`, after `sudo apt install ethtool`: the box does not ship it). A VM that had them off keeps them off until its next reboot after the upgrade.
Bridge MTU was 1500 everywhere.

### Installing Swirlgate in it

The normal way is the [installer ISO](../install.md#from-the-installer-iso-the-normal-way), attached as the VM's CD
drive. The measurements here were made on the other way, [an existing Debian 13](../install.md#on-an-existing-debian-13),
so these are the steps that were tested, on Proxmox's Debian 13 cloud image (`genericcloud`):

1. Boot the image with a user and an SSH key (cloud-init), the uplink NIC with an address.
2. Install the standard kernel and remove the cloud one: `sudo apt install linux-image-amd64`, then
   `sudo apt purge linux-image-cloud-amd64 'linux-image-*-cloud-amd64'` and reboot. The cloud kernel has no PPP; the ISO
   install uses the standard one.
3. `sudo DEBIAN_FRONTEND=noninteractive apt install ./swirlgate_<version>_all.deb` (the [package](../install.md#on-an-existing-debian-13)).
4. **Take the uplink NIC away from cloud-init.** The image's network is written by cloud-init into netplan. Left in
   place, the first apply cuts the SSH session: Swirlgate names its ports by MAC (`uplink`, `inference`, ...) but a NIC
   is renamed **only at the next boot**, and until then the firewall's rules name an interface that does not exist yet.
   ```sh
   echo 'network: {config: disabled}' | sudo tee /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg
   sudo rm -f /etc/netplan/50-cloud-init.yaml
   ```
   (`-f`: an image that has no such file is fine as it is.)
5. Write the config below, `sudo swirlgate validate`, `sudo swirlgate apply`, and confirm **from the guest agent or the
   console** (`qm guest exec <vmid> -- swirlgate confirm`): the session you applied from is cut. Then **reboot once**
   (`qm reboot`); the ports have their names from then on and the uplink comes back.
6. If the uplink address is static, the VM's own resolver needs a server (a DHCP uplink gets one):
   `printf '[Resolve]\nDNS=<server>\n' | sudo tee /etc/systemd/resolved.conf.d/dns.conf`, then
   `sudo systemctl restart systemd-resolved`. Without it `apt` and the add-on installs fail with *Temporary failure
   resolving*.
7. Suricata and Zeek are add-ons: **Add-ons** in the console, or `sudo swirlgate-priv addon-install suricata`.


## The config

The three segments and what may cross between them. This is the file that was applied on the VM and checked below;
only the MAC addresses are placeholders (`qm config <vmid>` lists yours), and the VM's uplink takes its address by DHCP
from the Proxmox host's network. It was checked with `swirlgate validate` and applied with `swirlgate apply`.

- **inference** may reach **storage** on NFS (111 and 2049), iperf3 (5201) and ping, and nothing else.
- **storage** reaches nothing; it answers what it is asked.
- **management** reaches both of the others, and is the only segment where the console and SSH of the firewall answer.
- **The uplink is the VM's own way to the Proxmox host's network** (updates, the time). No segment is forwarded to it and
  nothing is masqueraded: a segment has no way out through this VM. If the inference servers must pull models from the
  internet, add `masquerade = true` to the `uplink` zone and a `[[forwarding]]` from `inference` to `uplink`; that was **not**
  part of the tested set-up.

```toml
# Three segments of one Proxmox host behind Swirlgate: inference, storage, management.
# Routed, no NAT anywhere. The uplink is the VM's own way to the Proxmox host's network (updates);
# no segment is forwarded to it.

[system]
hostname = "swirlgate"

# The VM's NICs, pinned by MAC (`qm config <vmid>` lists them): one on the Proxmox host's own bridge,
# one per segment.
[[port]]
name = "uplink"
mac = "02:00:00:00:00:01"

[[port]]
name = "inference"
mac = "02:00:00:00:00:02"

[[port]]
name = "storage"
mac = "02:00:00:00:00:03"

[[port]]
name = "management"
mac = "02:00:00:00:00:04"

[[zone]]
name = "uplink"
input = "drop"
forward = "drop"
masquerade = false

[[zone]]
name = "inference"
input = "reject"
forward = "reject"

[[zone]]
name = "storage"
input = "reject"
forward = "reject"

[[zone]]
name = "management"
input = "accept"          # the console and SSH answer here, and only here
forward = "reject"

[[network]]
name = "uplink"
ports = ["uplink"]
zone = "uplink"
proto = "dhcp"

[[network]]
name = "inference"
ports = ["inference"]
zone = "inference"
address = "10.96.10.1/24"

[[network]]
name = "storage"
ports = ["storage"]
zone = "storage"
address = "10.96.20.1/24"

[[network]]
name = "management"
ports = ["management"]
zone = "management"
address = "10.96.30.1/24"

# Management reaches both of the others.
[[forwarding]]
src = "management"
dest = "inference"

[[forwarding]]
src = "management"
dest = "storage"

# Inference reaches storage on NFS, iperf3 and ping only. Storage reaches nothing.
[[rule]]
name = "inference-nfs"
src = "inference"
dest = "storage"
proto = "tcp"
dest_port = "111,2049"
target = "accept"

[[rule]]
name = "inference-iperf"
src = "inference"
dest = "storage"
proto = "tcp"
dest_port = "5201"
target = "accept"

[[rule]]
name = "inference-ping"
src = "inference"
dest = "storage"
proto = "icmp"
target = "accept"
```

The segments' VMs need an address in their segment and a route to the others through the firewall (`10.96.0.0/16 via
10.96.10.1` in the measurement), or a default route there. The config has no DHCP or DNS for the segments; add a
`[dhcp.<network>]` section ([Networks and VLANs](networks.md#dhcp)) if you want them.


## Check it

From a VM in each segment (`inference` is `10.96.10.10`, `storage` `10.96.20.10`, `management` `10.96.30.10`; a listener on each
port), what was tried, and what happened. "Blocked" is a connection that did not open in 4 seconds, or a ping that was not answered.

| From | To | Result |
|---|---|---|
| inference | storage, TCP 5201 and 2049, ping | open |
| inference | storage, TCP 22 and 8080 | blocked |
| storage | inference, TCP 5201 and 22, ping | blocked |
| management | inference and storage, TCP 22, TCP 8080, ping | open |
| inference, storage | management, TCP 22 and 8080, ping | blocked |
| management | the firewall, TCP 22 and 8443 (SSH and the console) | open |
| inference, storage | the firewall's own address in their segment, TCP 22 and 8443 | blocked |
| inference, storage | the firewall's address in the management segment, TCP 8443 | blocked |
| inference, management | an address on the uplink's network, through the firewall | blocked |

The checks were `timeout 4 bash -c 'echo > /dev/tcp/<address>/<port>'` and `ping -c2 -W1`, run from each VM over its own
management NIC (not through the firewall).

One caution from the install: **the apply that adds the segments cuts your session** if you are connected through the
uplink and the uplink's zone does not accept your SSH. It is rolled back after 90 seconds, so run it detached and confirm
from the guest agent (`qm guest exec <vmid> -- swirlgate confirm`) within that time.


## What it does not do

- **Traffic between two VMs on the same segment never reaches the firewall.** They share a bridge, which switches
  the frames itself: no rule here sees them, and Suricata and Zeek see nothing of them. Put VMs that must be filtered from each
  other on different segments.
- **Proxmox can stop them talking at all, not filter them.** The kernel bridge has a per-port `isolated` flag: two isolated ports of one bridge
  cannot exchange frames, while each still reaches a port that is not isolated, the firewall's. Tested with
  `bridge link set dev tap<vmid>i<n> isolated on` on two VMs of one segment: they reached each other before, not after, and
  both still reached storage through the firewall. The setting belongs to the VM's `tap` device, which Proxmox makes again at every VM
  start; keeping it needs a hook script or similar, **which was not tested**, and neither was the same in the Proxmox GUI.
- **The firewall protects the segments from each other, not the host.** The Proxmox host, its management network and anything
  that can reach the VM's uplink are unchanged by it, and a VM that is stopped or crashed leaves the segments with no route between them
  (no filtering is lost: nothing crosses).
- **Not tested:** the measurements and the network setup of this guide in a UEFI VM with Secure Boot (they ran in legacy BIOS mode; the installer ISO itself was installed in both kinds of VM), a passed-through physical NIC,
  starting the firewall VM before the others at host boot, live migration.
- **One host.** The VM's rate is bounded by the host's CPU, and every VM on the node shares it.


## What it costs

Measured on the Proxmox node described on [the hardware page](../explanation/hardware.md#a-firewall-vm-on-proxmox)
(Intel Core i3-10100T, 4 cores / 8 threads, with five idle VMs), through the firewall VM between two segments, 4 TCP streams, median of
three runs each. **There is no line in this rig:** these are rates of virtual switching on one host, not of a cable.

| What | 2 vCPU / 4 GB | 4 vCPU / 8 GB |
|---|---|---|
| Routed, no NAT, three zones and rules (Mbit/s, down / up) | 6407 / 6462 | 6179 / 6327 |
| Plain NAT between the segments | 6459 / 6354 | 6264 / 6376 |
| With Suricata `ids` (forwarding rate; the capture dropped a large share of the copies) | 6012 / 5893 | 4881 / 5277 |
| With Suricata `ips` (inline) | 762 / 767 | 965 / 981 |
| With Zeek, one worker | 5613 / 6060 | 5302 / 5897 |

- Plain routing used a quarter of the busiest vCPU (4 vCPUs) to 40 % (2 vCPUs): it was not the limit.
- **Suricata inline sets the rate**, as it does on a box. A 4 GB VM is enough for it.
- **Multiqueue** (`queues=4`) raised plain routing by about 20 % and cut inline Suricata by about a third: do not turn it on if you
  run Suricata inline.
- **TSO and GSO:** They used to be off on every port; turned on again by hand on the VM's ports, plain routing carried 13.6 Gbit/s
  (4 vCPUs). A virtio port keeps them on by itself now. Neither was tried with Suricata or Zeek, so with either on they stay off.
- Every number has a run file, in [`dev/sizing/runs/`](https://github.com/swirlgate/swirlgate/tree/main/dev/sizing/runs/) and named on the hardware page.


## Where the brain fits

The [brain](brain-overview.md) runs in the firewall VM. The model it uses can be a model server on the same node, or anywhere
on your own network. The brain reads this firewall's own evidence over its MCP endpoint and writes what it sees to the console; what it
may do about it is enforced by the firewall. Nothing about the VM changes for it.
