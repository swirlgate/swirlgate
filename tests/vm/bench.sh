#!/bin/bash
# swirlgate test-machine bench — run as root on the test machine (Debian 13) from the repo copy in /opt/swirlgate.
#
#   up       netns playing the upstream router: 100.64.0.1/30, "internet" 198.51.100.1, a road-warrior
#            VPN source 10.9.0.2, and an upstream DNS that answers private addresses
#   c_iot    client on lan2      c_home   client on lan3
#   c_srv1   client on lan4 (MAC = the example's static host "web" → 192.168.50.6)
#   c_srv2   client on lan5 (same bridge as c_srv1)
#   c_spare  client on lan6, a port no network uses until a suite does (the brain suites, the VLAN trunk)
# eth0 (management) is added to the example config as network "mgmt" (proto none, zone accept),
# because swirlgate drops input on every interface it does not manage.
# The test machine's own LAN may be 192.168.0.0/24 (a common default), so the reference config's srv segment
# is 192.168.50.0/24 (two connected routes for one subnet would send SSH replies out of br-srv). The upstream
# "internet" gets an explicit route, since the VM keeps its real default route on eth0.
#
#   bench.sh setup | apply | check | rollback-test | teardown | all
#   bench.sh reboot-arm   apply a change WITHOUT confirming, then reboot (run reboot-check after)
#   bench.sh vlan         VLANs on a trunk port: leases per tag, untagged gets nothing, id change
#   bench.sh ntp          chrony drop-ins, NTP answered only where served, option 42, removal
#   bench.sh pppoe        PPPoE against pppoe-server in the upstream netns: dial, route, MSS, redial, back; what
#                pppd's sandbox refuses, what follows a session outside it (DNS, resolv.conf, chrony, upnp),
#                sessions that flap, hostile notes, two sessions with [multiwan]
#   bench.sh multiwan-share  two PPPoE uplinks in balance: how the clients' new connections are shared between them
#   bench.sh multiwan-tunnel  two PPPoE uplinks and a WireGuard tunnel the box dials, whose peer names its uplink: the far
#                side sees the tunnel come from that line, it moves when the key changes and when the line goes, and with no
#                line of its own left it is refused and not sent by the other
#   bench.sh multiwan-purge  `apt purge` with two PPPoE and with two static uplinks in use: no rule, route, address or resolver
#                file of [multiwan] stays. Needs the .deb of the installed version in dist/, which it installs again at the end
#   bench.sh pppoe-sandbox  the part of `pppoe` about what a taken-over pppd can reach, alone: files, systemd, sockets. And
#                what a pppd that is not root needs: its user, /dev/ppp, notes and scripts of another user's
#   bench.sh pppoe-line   a session on a tagged VLAN with a cloned MAC and an MTU of its own: IPv6CP, a delegated prefix over it,
#                and three redials by the same pppd
#   bench.sh pppoe-upgrade  a session started by an older package, upgraded under it: its next ip-down and ip-up
#                leave DNS, resolv.conf and chrony right, and a remove gives Debian's hooks back. Also the way back to it. Needs
#                SWIRLGATE_BENCH_OLD_DEB and SWIRLGATE_BENCH_NEW_DEB (paths on this machine); ends with the new one installed
#   bench.sh pppoe-reboot-arm | multiwan-reboot-arm   one PPPoE session, or two with [multiwan], then REBOOT. With
#                SWIRLGATE_BENCH_OLD_DEB and SWIRLGATE_BENCH_NEW_DEB the session is started by the old package and the new one
#                installed under it first. eth0 loses its default route until the check is through. Wait for SSH, then:
#   bench.sh pppoe-reboot-check   the session, routes, DNS, resolv.conf, chrony and the path unit as nobody touched them;
#                and the egress chains, bound before a link was up; with two sessions also both uplinks up in `swirlgate
#                uplinks` and the doctor, then each and both dropped. Puts the machine back (pppoe-reboot-clean does only that).
#                (isp-boot is what the arm's own unit runs at that boot, not a suite to start by hand.)
#   bench.sh sqm          cake on the uplink: qdiscs, iperf3 held to the rates, removal
#   bench.sh records      built-in local DNS records (exact, subdomains, reverse, vs the blocklist) and
#                [dns] nxdomain (the name and below it, on a policy instance too, its neighbour free)
#   bench.sh wg           a peer's preshared key — the .psk swirlgate makes (640 root:systemd-network),
#                wg show preshared-keys, a handshake with the real key and none with a wrong one, a key
#                written by hand before the apply kept as it is, swirlgate wg-psk (and the console never
#                allowed to ask), and the file outliving the peer
#   bench.sh blocklist    named feeds (local https): NXDOMAIN, dead feed on cache, uncached dead feed
#                skipped, allow list through Apply (which must restart dnsmasq itself) without the
#                server, swirlgate-priv blocklist-update
#   bench.sh doh          [[dns.doh]]: dnscrypt-proxy behind dnsmasq — nothing on 53 leaves the box,
#                only 443; failover when one server is blackholed; none vs plain fallback; the canary
#                names; DNS forcing through DoH; swirlgate-priv doh-status; a clock a year ahead breaks it
#   bench.sh unbound      add-on: the box's own resolver behind dnsmasq. Needs the internet on eth0 with port 53 open and not
#                redirected to somebody's resolver (checked first). A signed name resolves for a client and a badly
#                signed one does not, the root and not a forwarder is asked, DNS forcing, a record and a policy still
#                work, what the unit may do, a damaged root key, a name server at an inside address, thousands of names
#                that fail, a clock a year ahead and back, a removal refused while it is in use, DoH or an
#                upstream next to it refused, off gives the old upstream back, and the removal leaves DNS working
#   bench.sh builtins     DNS forcing, quarantine, port forwarding, WireGuard
#   bench.sh zeek         add-on: Zeek (OBS repository) installed through swirlgate-priv; an inside sweep
#                         from the iot client is listed by the brain's scans tool (zeek-scans, 0640)
#   bench.sh zeek-intel   [[zeek.intel]] from an https server in the up netns, one address and one domain: a notice for each once a
#                client touches them, the feed's row and matches on the page, a changed list taken up without a restart of
#                Zeek (the old domain matches no more), nothing left when the feed goes. Installs Zeek if it is missing
#   bench.sh suricata     add-on: install via swirlgate-priv, watch iot/home/srv, local test rule, alerts in eve.json
#   bench.sh ips          [suricata] mode = "ips" — the forward path queued to NFQUEUE, a local drop
#                rule cutting one TCP connection and not the next, and the box still routing (fail-open)
#                with swirlgate-suricata stopped; doctor warns while it is down. The tuning
#                lists: a real ET Open SID into drop and one into disable, checked in the files
#                suricata-update reads and in the ruleset it builds. The rule sources:
#                [suricata] sources = ["et/open", "oisf/trafficid"] reaches
#                `suricata-update list-enabled-sources` through the rendered list and the helper, a
#                source taken out of the list is disabled again, and a paid source with no secret code
#                is left out with doctor naming the command that stores one.
#   bench.sh export       [journal_export] against a systemd-journal-remote collector on this VM: drop-ins,
#                a line arriving within 30 s, cursor resume over a 60 s collector outage, removal stops it.
#                The [netflow] checks run against tests/vm/nfrecv.py as the collector: one pmacctd per
#                network on the config swirlgate rendered, the SIGTERM flush, the swirlgate-to-swirlgate filter, a
#                killed core restarting the set, Debian's pmacct units masked, and a quiet interface
#                delivering inside six minutes (nffind.py queries the collector's log)
#   bench.sh priv         the root helper socket (who may ask, what), no sudo left, the console's sandbox
#                (read-only /etc and /run, no caps, systemd-analyze exposure), apply and rollback through
#                the socket with the console killed in between, web_e2e
#   bench.sh hostname     [system] hostname sets the OS host name and 127.0.1.1, and leaves it when the key goes
#   bench.sh system       [system] timezone moves timedatectl and the `meta hour` of a time rule in the
#                loaded table (the firewall is reloaded after a zone change), keymap writes
#                /etc/default/keyboard and setupcon takes it up, and the VM's own values go back
#   bench.sh module-lock  [system] module_lock, without a reboot: the apply loads swirlgate's modules (WireGuard's, taken out
#                before, is back), closes the kernel's lock, a module nobody listed is refused, a WireGuard interface applied after
#                that still comes up, doctor agrees, and the setting off leaves the kernel locked and says so. NEEDS A REBOOT
#                after it: only that opens the lock (and only one before it, when the kernel is locked already). Not yet run.
#   bench.sh sshkeys      a key from [[ssh_key]] logs in as a real user, doctor agrees, removing it locks it out
#   bench.sh v6           IPv6 + radvd + kea-dhcp6 in the up netns as the ISP (an address + a /56), delegated
#                /64s + ULA + a static inside /64, SLAAC and RDNSS on the clients, ND under input = reject, no
#                NAT66, inbound blocked unless a v6 rule allows it, DNS forcing over v6, anti-spoofing both
#                families (and DHCP still works through it), everything gone with ipv6 off
#   bench.sh feeds        [[block_feed]] ip + mac from an http server on srv: blocked, quarantined (DHCP still
#                works), own networks never loaded, refilled after an apply, last good list kept
#   bench.sh feeds-auth   [[block_feed]] auth from an https server in the up netns that wants Basic auth: not asked without the
#                stored credential (doctor names the command), fetched within a run once it is stored, the secret in no
#                state file, status answer or log line, gone at the confirm that drops the feed. Its CA is trusted for the run
#   bench.sh geoip        [geoip] countries from a local DB-IP-style CSV on srv (never the real feed):
#                the fake upstream's /24 mapped to a made-up country and dropped from home, the file's
#                own segment never loaded, doctor warn then ok, direction = "both" adds the daddr
#                lines in forward and output, refilled after an apply, last good list kept, and
#                everything gone when the section goes
#   bench.sh notify       [[notify]] webhook against the suite's own POST-recording listener
#                (python3, on the box's home address 192.168.40.1 — not 127.0.0.1: a webhook's http://
#                is allowed only to a private address that is not the loopback). notify-secret /
#                notify-test / notify-status, the JSON body's keys and the bearer header, the spool
#                holding a message through a listener outage with last_error in the state, delivery
#                within two minutes once the listener is back (the minute timer retries), and the
#                secret file gone with the channel. Needs the .deb installed (swirlgate-notify.service).
#   bench.sh backup       [backup]: the hour in the loaded timer; `dir` in the narrowed unit; an ext4 "USB disk" (a loop
#                device, by UUID): the archive lands, is pruned to `keep`, no mount is left, a planted link is not followed,
#                an absent disk fails clearly and writes nothing here; `dir` whose disk is not mounted any more fails too;
#                an archive that cannot be deleted is a warning; the NFS client add-on refuses to take over an rpcbind or
#                an fstab mount of the owner's; NFS 4.1 against a server in the up netns (needs
#                nfs-kernel-server on the VM, else one SKIP line), and a server that is gone ends the run. Needs the .deb.
#   bench.sh actions      timed actions — `swirlgate action block` cuts home off from an address, an apply
#                that changes something else keeps the block with less time left, release, the refusals,
#                and a one-minute isolate (DHCP still works) gone from `nft list set` after 70 s with no
#                root helper running: the kernel ends it; an isolated srv1 (lan4) is cut off from srv2 (lan5)
#                on the same bridge, in both act_isolate sets, doctor actions-sync ok, released from both;
#                nothing reaches an isolated device, by capture in its namespace: on lan3 (one port, the netdev
#                egress chain) the answers of a UDP flow it had open to the internet host, routed UDP and TCP from
#                srv, the box's own ping; on br-srv (the bridge output chain) home's routed TCP and the box's ping;
#                DHCP still works, positive controls before, the chain back after an apply;
#                lan3 deleted while home is isolated leaves its chain without a device; with udev held
#                the doctor fails naming lan3; udev's add binds it again, nothing reaches home on the new lan3,
#                the doctor is ok; the same after networkctl reload, a networkd restart and a second re-create;
#                a five-minute isolate of srv1 lengthened to thirty (`action-extend`): the new timeout in all three tables, no
#                reply to the pings that run across it, a shorter time refused, an apply keeps it, doctor actions-sync ok;
#                a pair of home and one internet address: home reaches another address and not that one, srv1 reaches it,
#                a flow open before it stops, it survives an apply, a release and the kernel's own ending open the path,
#                ends the wrong way round, a protected address as either end and a pair an isolation covers are refused;
#                srv1 isolated and its MAC added to [actions] protected: still in all three tables while the change is on
#                trial and after a rollback, out of them at the confirm, released by "[actions] protected" in the ledger
#   The brain suites (brain and its parts, brain-agent, brain-drill, brain-caps, brain-watchdog, brain-addon) need the .deb of swirlgate
#                installed, the console running and both .debs of that version in dist/ (swirlagent's is built when it is
#                missing). The agent runs on this machine: each suite switches the brain on through the root helper, as the
#                console's button does, from a package source under $BENCH, and off again at its end. A scripted model runs
#                on c_spare, 192.168.70.6 on lan6. Where a suite counts what the brain does, it stops the agent's service
#                and asks the console in its place: on the agent's socket, as its user, with its token. The agent also
#                measures the scripted model by itself, soon after its start: about a hundred triage questions more.
#   bench.sh brain        five parts (brain-pair, brain-act, brain-model, brain-host-view, brain-score run one alone), the first three about
#                twenty-five minutes, the other two not timed yet. The
#                pairing: the brain switched on, its token in no database column and no audit row, the message about it; a heartbeat; status allowed, config not; three reads
#                are one counted audit row; the service stopped: `silent` and the urgent message that says so, once; started:
#                "back". `swirlgate brain offline`: only heartbeat is listed, a call is refused, no "silent" after three
#                minutes; `online` with no agent: starting, then silent, told once; the model's machine gets a Wake-on-LAN
#                packet, and with start_minutes = 1 and no model "The model did not come up" is told once.
#                The act tools (brain_act_test): defense mode with `block` granted and [brain] actions_per_hour = 2,
#                [actions] protected = ["192.0.2.10"]. In management tools/list has no block_ip (and a call is refused);
#                after mode_set defense it has block_ip and action_release, not isolate_device or maintain; block_pair and
#                action_extend are listed and taken only while the last heartbeat named an agent that knows them. block_ip on
#                192.0.2.77 for one minute is in act_block_v4 with the ledger actor brain:local and gone after 75 s; a
#                protected address, 241 minutes, a `force` argument and a missing reason are refused and start nothing; a
#                second block_ip works; action_release of a person's action is refused; the third and fourth block_ip are
#                refused, brain.refused rows exist and the urgent "action limit" message comes once per device; back in
#                management block_ip is not listed.
#                The way out (brain_model_test): with a private model the running agent reaches that host and port and
#                nothing else, by both layers and by the ruleset alone; a model on this box is refused; without a model it
#                reaches nothing; an external address is one rule for that address and port (doctor says OK, then WARN); the
#                model's key stays through a trial and a rollback and goes with a confirmed removal.
#                One host's view (brain_host_view_test): Suricata and Zeek on, a client fetches a test URL: host_view shows
#                the outside peer in `connections` and the alert row with its port and HTTP host name in `alerts`, names the
#                groups the mode lacks, and the connection is still found once Zeek has rotated conn.log; an MCP token of
#                scope `status` is refused the tool. Installs the two add-ons when they are not there, and removes them.
#                Then [brain] incident_reads (brain_incident_reads_check): the iot client knocks on forty home addresses. With
#                it off and `alerts` granted its view has no `connections` and no audit row is written; with it on and only
#                `health` granted it has them, two reads make one brain.incident_read row, and the quiet home client is
#                refused with `not_triggered`.
#                The model's level (brain_score_test): Suricata on, a scripted model. One that answers every case of the
#                measured set right gets `full` on the Brain page and in `swirlagent status`, and the path it proposes is
#                closed; the button there asks for another measurement; the outside address a protected host (srv1, by
#                its MAC) calls is blocked for everyone, and that host is neither isolated nor cut from it alone. One that
#                a device's text misleads once gets `judges`: the path it proposes is written down and not closed, the
#                protected host's address is not blocked, and its false alarm still releases the rule's hold. With powers = "explains" the rule's hold runs its five minutes, whatever the verdict says. Installs the
#                Suricata add-on when it is not there, and removes it.
#   bench.sh brain-agent  the agent at work. The first checkup within a minute and its notification; a spare unit
#                (swirlgate-logtrim, failed through a /run drop-in) makes `swirlagent checkup` exit 2 with an urgent finding
#                and exactly one new notification. A model applied is taken up without a hand; the checkup's summary is
#                the model's, and the plain fallback once the model is stopped.
#                Monitoring grants + poll_management = 10: ten alerts from one inside source (192.168.30.77) toward ten
#                inside hosts are appended to /var/log/suricata/eve.json (the root helper reads that file whether or not
#                Suricata runs): ids.spread fires, an incident report with the fake model's BENCH-TRIAGE summary is on the
#                Brain page within two minutes, its notification at the webhook, the mode is monitoring, incidents.json
#                holds no summary text. Then without the model a second source (192.168.30.78): a "no model verdict" report,
#                and the mode raised to monitoring by the deterministic path (score 5 or more).
#                rules to silence: without the propose group the tool is refused and audited; with it, the
#                Suricata page's button -> the fake model's list -> the picked rule staged, the difference only
#                [suricata] disable; a malware rule and one nobody sent never become proposals, also when the
#                brain's token sends them past the agent. Installs the suricata add-on when it is not there, and removes it.
#                defense grants (devices, block, isolate), the home client's MAC in [actions] protected, a
#                drop-in with SWIRLAGENT_TEST=1 and the shortened quiet/renew constants, a scripted model that answers
#                real / urgent / defense with an isolate_device for the MAC in the packet's lease row: alerts from the
#                iot client (the attacker) put the mode in defense, its MAC in act_isolate (ledger actor brain:local,
#                reason starting with the incident id) and an "isolated … for 30 min" notification at the webhook;
#                the same from the home client: the agent spares the protected MAC and reports it; once the alerts stop the
#                mode is monitoring within 25 minutes, the isolation still runs, and the end report is on the Brain page.
#                `swirlgate brain offline` -> `swirlagent status` says offline, no new row in brain_reports for three
#                minutes, the agent still seen (slow heartbeat), not silent, one `offline` log line; `online` -> a new
#                checkup report within two minutes when there is something new, none when there is not. The unit stopped: silent within four minutes, the doctor says why;
#                started: alive. Switched on again while on: nothing changes. Off and on: a new token, the one before refused. Switched off: package, pairing,
#                state and the brain's list gone, its user kept. About twenty minutes.
#   bench.sh brain-drill  the drill: Suricata with a severity-1 test rule, the default grants, `protected` = the model's
#                machine (address and MAC; it stands in for the admin's too), a
#                scripted model (real / urgent / defense / isolate the source MAC; block_ip a protected
#                address as its second rule). In this order:
#                in management mode one severe alert written into eve.json reaches a round of the agent within 5 s
#                (asserted), and swirlgate-alert-stamp.service, which notices it, has no network, no capability and its own
#                user;
#                the attack: the iot client scans twelve srv addresses while it pings out. The rule holds it before the model
#                is asked, and the verdict lengthens that same action. Printed: the times from the first packet to the
#                question to the model, the verdict, defense, the MAC in act_isolate and the webhook's notification (not
#                asserted: defense within 60 s). Checked: the ping stops, the protected machine still reaches the console and
#                is in no set, the audit chain under brain:local, the evidence in the model's packet, the protected block_ip
#                never sent;
#                the agent's service stopped (silent, the isolate still ends on time), back to monitoring and the
#                end-of-defense report (the test constants shortened);
#                the model stopped with fallback = "act" (defense and a hold by rule) and "notify" (a message only);
#                `swirlgate brain offline` / `online` (management, the isolate ends on time, no silent; the isolated srv1
#                cannot reach srv2 on the other port of br-srv; the unit above stopped and started with it; a checkup, then a
#                catch-up digest naming the drill's isolate);
#                a lenient verdict (real / warn / stay) on severe + spread lengthens the fallback rule's hold;
#                with the model stopped, severe alerts at the protected address get the protected-host rule's hold;
#                from monitoring the rule raises defense and holds a scanning host for five minutes before a slow model has
#                answered: a false alarm releases it, a real verdict moves the end of the same action;
#                the attack's time to action, from its line in incidents.jsonl, printed and held to DRILL_ACTION_TARGET;
#                the unit above stops with Suricata switched off and with the brain switched off.
#                About forty-five minutes, by the length of its waits.
#   bench.sh boot-order   the doctor's boot-order and apparmor checks, no reboot: ok on the box as installed; a unit that is
#                before local-fs.target and after basic.target makes boot-order warn at once and ok again when it is gone;
#                with every AppArmor profile unloaded (aa-teardown) the apparmor check fails, and is ok after the unit
#                loaded them again.
#   bench.sh brain-boot-arm | brain-boot-check   the brain switched on, then REBOOT. After it: systemd found no ordering
#                cycle in the boot (it breaks one by dropping a job, another at each boot), no unit failed, the agent's
#                file system is mounted, the boot started the agent and the console hears it, the shutdown unmounted the
#                file system, the doctor's boot-order and apparmor checks say ok. The check switches the brain off again.
#   bench.sh brain-watchdog  the brain switched on, then (the brain-addon suite runs this part too): systemd feeds the
#                hardware watchdog of a VM that has one (60 s, 240 s for a reboot), a drop-in that turns it off makes the
#                doctor warn; the boot record says orderly only for
#                a stop during a shutdown; the agent's process stopped with SIGSTOP is killed and started again by its
#                watchdog, and the console hears it again; the unit masked: one urgent message at the suite's webhook
#                that says so, and "back" once it runs. About ten minutes.
#   bench.sh brain-caps   the suite asks in the agent's place: `validate` and doctor `brain-limits`
#                warn about max_action_minutes = 10; then the webhook channel's 30, the brain's 20 notifications and
#                its 30 reports are filled first, and still: a 30-minute block refused (lifetime), the 10-minute one
#                taken and announced urgent by the firewall, its incident's report stored (reserve), the next block
#                refused at the limit with "NOT blocked <address>: …" at the webhook, the brain's NOT-done (isolate
#                budget) and kept-busy (class busy) messages and the held-back notice delivered past the 30, and
#                the heartbeat's incident_seq covering the refused report's id. About three minutes.
#   bench.sh brain-addon  the brain switched on, upgraded and switched off by the root helper, with the agent on this machine and
#                a package source of its own under $BENCH. Without `ai`, without [brain], from a source without the agent and with a second source that offers
#                it, it is refused and nothing is installed; then: the package at the version the source has (another than
#                the firewall's, and the doctor is content), the unit as its own user, a heartbeat within a minute, the
#                token root's file alone, in no journal line and in no backup; a model key stored or removed gives the
#                agent a new process; the agent upgrades while swirlgate is held, and swirlgate while the agent is held;
#                the checks of brain-watchdog; off leaves no package, no unit, no token that works, and the
#                state image; its data deleted, not that either. Puts the installed version back. About fifteen minutes.
#   bench.sh policy       [[dns.policy]] — a second dnsmasq for iot with its own list, home unchanged, force_dns
#                into the policy, DHCP still from the main instance, stopped when the policy goes
#   bench.sh mdns         [mdns] iot+home — an announcement from iot is reflected to home, not to srv; Debian's
#                avahi masked while on, given back when off
#   bench.sh counters     a 2 MB upload from home shows on home out, wan in and c_home's MAC; iot stays 0
#   bench.sh crowdsec     the add-on from the vendor repo — install leaves nothing running (condition drop-ins)
#                and finishes in under 90 s on a box with no [crowdsec] (no cscli call waits on the
#                local API there),
#                sshd / console / port-scan attackers from the up netns banned in input and through a
#                port forward, inside and allow-listed sources never, outbound off/on, bans survive an
#                apply, unban, the bouncer refills a lost table, removal. community = "off": nothing
#                leaves the bench for CrowdSec's Central API. Then pull.blocklists rendered
#                (share with the default, false, off with no key), status lists + capi.enrolled, and
#                that the page's call answers in under 1.5 s, the enrollment refusals, and with
#                SWIRLGATE_BENCH_CS_KEY set a real Console enrollment (never echoed).
#                the parts that reach CrowdSec's Central API (the blocklists switch, the status
#                lists, a real enrollment) run only with SWIRLGATE_BENCH_CAPI=1; without it each prints
#                one skip line. A test machine registers at most once, ever: its credentials live between
#                runs in /var/lib/swirlgate-bench/capi-credentials.yaml (0600) and go back into
#                /etc/crowdsec/online_api_credentials.yaml for the CAPI part and at the end, so never
#                empty that file by hand — and the same for a Console secret, kept in
#                /var/lib/swirlgate-bench/console.secret. With CAPI on, one request asks first whether
#                the API answers this IP (a 403 means too many registrations from one
#                IP), and a 403 skips every CAPI part instead of failing a dozen checks.
#                Also [canary] wan_tcp_ports: a TCP attempt at a decoy port bans its source, UDP, an
#                allow-listed and a private source do not, with and without portscan; forged sources are
#                banned at most once a second, a device's name in the kernel log bans nobody, no allowlist
#                no scenario, and outbound = true beside it is refused; the internet side
#                is one audit row a day and no notice; the key off takes
#                the rule, the acquisition and the linked items out, doctor without CrowdSec.
#   bench.sh updates      a local file: apt repo with a dummy package — the pending list, the
#                upgrade in the transient unit (busy, a second run refused), last.json's outcome,
#                a pre hook that fails (nothing upgraded), a run killed mid-way (interrupted), the
#                reboot marker and reboot refused while a run is busy. Never reboots the bench.
#                Note: updates-run upgrades the whole set, as it does in production — the bench's
#                nightly unattended-upgrades keeps the rest of the list short.
#   bench.sh snapshots    the btrfs root and the OS rollback by rename — the layout and snapper's
#                config, an apt run's pre/post pair, stage → refused twice → cancel (the root back
#                under @rootfs), the refusals (a post, 0, an unknown number, a name not in the
#                listing), then stage again and REBOOT into it. Skips with one line when / is not
#                btrfs (the test machine is ext4). Wait for SSH to come back, then:
#   bench.sh snapshots-check   the box that came back: the package installed after the snapshot is
#                gone, status says done, every snapshot still listed, /var/lib/swirlgate (history,
#                accounts) survived, doctor has no FAIL, and the old root is listed then deleted.
#   bench.sh openvpn      add-on, CA modes, a real client from the up netns (ping, srv, DNS), status,
#                doctor, a trial without a client rolled back (refused, then the same profile back),
#                revoke at confirm (CRL, the old profile refused), tcp 443, off again
#   bench.sh ups          add-on: NUT with its simulated UPS (no hardware). State, the messages at a recording
#                listener, a low battery and shutdown_after = 1 up to the shutdown command, which a drop-in
#                replaces by a marker file (the suite stops if it cannot), the client shape against a second
#                upsd with no, a wrong and the right password and with a stale order to shut down, both shapes
#                refused, a UPS that keeps switching, what the user nut and the console's user cannot reach, removal.
#                Needs the .deb; about fifteen minutes. With SWIRLGATE_BENCH_OLD_DEB and SWIRLGATE_BENCH_NEW_DEB also a
#                downgrade and the way back up; ends with the new one installed
#   bench.sh metrics      add-on: Debian's node exporter and swirlgate's own on home's address only. From home both answer
#                and parse (promtool too, when it is there); from the upstream netns, from srv (whose zone accepts
#                input) and from a home address outside `allow` both are closed; no MAC, address or lease name
#                of the client in either; both without root; an address that comes with the same apply (a VLAN)
#                is listened on; one source has eight connections and cannot run either out of memory, and an exporter
#                that does run out is ended and comes back; off stops both and closes the ports; removal leaves nothing
#                failed or masked.
#                Installs the add-on from Debian's archive, and puts it back if it was there before
#   bench.sh agent-sandbox  the brain's agent on this box, taken for hostile. Builds and installs its .deb here, turns the
#                brain on with a model on c_srv1, and tries from where the agent's process is (its mounts, its control
#                group, its user): every secret of the box by name, every socket and listening port of the box, the
#                loopback, the resolver, machines that are not the model's over IPv4 and IPv6, a model over IPv6 and one
#                by name (a line in /etc/hosts for its length), each of the two layers with the other one out of the way,
#                a place to write outside its state directory. A second local user and root with the agent's token are
#                turned away by the console, on the agent's socket and on the console's port. A memory hog, eight busy
#                processes, a fork loop and a full state directory inside the unit, while the console answers and a
#                client's connection is forwarded. The unit's system call filter and per-process limits are read from
#                its main process, not tried. Needs the .deb and the console running, and the configuration in which
#                [brain] has no link keys; purges the agent's package at the end (agent-sandbox-clean does that alone)
#   bench.sh uplinkdns    no [dns] upstream → the DHCP lease's / PPPoE IPCP servers, a renewed lease
#                followed without a dnsmasq restart, then back to no-resolv; the uplink plugged into the box's own LAN
#                takes a lease from the box itself, and doctor says so
#   bench.sh mac          clone_mac on the uplink port: applied live, seen by the upstream, and gone again
#   bench.sh dns-flood      one device floods the resolver with questions nobody answers; another device still resolves
#   bench.sh console-names  the self-signed console certificate: after an apply that changes a LAN address it names the new
#                address and not the old one, with the same public key; curl with the certificate as its trust anchor
#                accepts that address without -k and no other; the console answers on it again after its delayed restart;
#                the box's own screen shows the new fingerprint; an apply that changes no address leaves the certificate
#                and the console alone; a rollback puts the names back. TLS 1.2 is served
#                with an authenticated cipher and refused with CBC, TLS 1.3 is served. Needs the .deb and the console running.
#   bench.sh acme         [console] tls = "acme" against Let's Encrypt STAGING and a test zone you own. NEEDS
#                SWIRLGATE_BENCH_ACME_ZONE (a zone at the DNS provider, e.g. bench.example.net) and
#                SWIRLGATE_BENCH_ACME_TOKEN_FILE (a file holding a Cloudflare token that may edit that zone's DNS);
#                SKIPS with one line when either is unset. Apt-installs certbot + the Cloudflare plugin. Checks: the
#                token file 600 root and never in the journal or the running config; cert-renew issues (STAGING
#                issuer, the name in the certificate), the console serves it on :8443 (after its delayed restart);
#                a second run changes nothing and does not restart
#                the console; a wrong token fails and the served certificate stays; doctor console-cert; back to
#                self-signed restores the install-time certificate. A stub: written and syntax-checked, not run against a real zone.
#   bench.sh pin-arm      needs six NICs besides eth0 on the VM (no address, link down); makes them ports p1..p6 by MAC, starts a 30-minute isolate of a
#                made-up MAC and a five-minute one lengthened to an hour, then reboots (pin-check after: both are back in
#                their sets, the second with the hour's rest, doctor actions-sync ok, and
#                swirlgate-actions was active before systemd-networkd started)
set -u
REPO=${REPO:-/opt/swirlgate}
export PYTHONPATH=$REPO
CTL="python3 -m swirlgate.cli"
# the suites run /opt/swirlgate's tree through PYTHONPATH, but a package's maintainer scripts must run
# the package's own code: apt and dpkg from this script (or a shell that sourced it) never see the variable
apt-get() { env -u PYTHONPATH apt-get "$@"; }
apt() { env -u PYTHONPATH apt "$@"; }
dpkg() { env -u PYTHONPATH dpkg "$@"; }
swirlagent() { env -u PYTHONPATH swirlagent "$@"; }      # the installed agent's own command, which runs the installed agent's code
BENCH=/run/swirlgate-bench
PASS=0; FAILS=0; SKIPS=0

ok()  { if eval "$2" >/dev/null 2>&1; then echo "PASS  $1"; PASS=$((PASS+1)); else echo "FAIL  $1"; FAILS=$((FAILS+1)); fi; }
no()  { if eval "$2" >/dev/null 2>&1; then echo "FAIL  $1 (allowed, expected blocked)"; FAILS=$((FAILS+1)); else echo "PASS  $1"; PASS=$((PASS+1)); fi; }
eq()  { local got; got=$(eval "$2" 2>/dev/null); if [ "$got" = "$3" ]; then echo "PASS  $1"; PASS=$((PASS+1)); else echo "FAIL  $1 (got '$got', want '$3')"; FAILS=$((FAILS+1)); fi; }
ok_saw() {   # ok, and on a FAIL what a third command prints: what the check looked at
    local was=$FAILS; ok "$1" "$2"
    [ $FAILS = $was ] || { echo "      saw:"; eval "$3" 2>&1 | head -c 2000 | sed 's/^/      | /'; echo; }
}
skip() { echo "SKIP  $1"; SKIPS=$((SKIPS+1)); }
in_() { ip netns exec "$@"; }
pstat() { awk -v k="$2:" '$1 == k { print $3 == "" ? $2 : $3 }' /proc/$1/status; }   # pid, field (Uid: the effective one)
sandboxed() {   # unit, expected CapBnd, root|user: what the live main process holds, and the unit's exposure
    local pid; pid=$(systemctl show -p MainPID --value "$1")
    ok "$1 has a main process" "[ ${pid:-0} -gt 0 ]"
    eq "$1: bounding set" "pstat $pid CapBnd" "$2"
    eq "$1: no new privileges" "pstat $pid NoNewPrivs" "1"
    eq "$1: system calls are filtered" "pstat $pid Seccomp" "2"
    if [ "$3" = user ]; then no "$1: not root" "[ \"\$(pstat $pid Uid)\" = 0 ]"; fi
    echo "      $1: $(grep -E '^(Uid|CapEff|CapBnd|NoNewPrivs|Seccomp):' /proc/$pid/status 2>/dev/null | tr '\t\n' '  ')"
    echo "      $(systemd-analyze security "$1" 2>/dev/null | grep 'Overall exposure')"
}
killed_pppds() {   # since when, unit (the single session's when left out): systemd's lines about a pppd it killed or left behind
    # pppd's last line is "Exit.". Its process is there a moment longer, and systemd, which may take it for no child of its
    # own, then says it kills what has ended already: such a line is no fault.
    journalctl -u "${2:-swirlgate-pppoe.service}" --since @$1 -o short --no-pager | awk '
        match($0, /pppd\[[0-9]+\]: Exit\.$/) { split(substr($0, RSTART + 5), a, "]"); ended[a[1]] = 1; next }
        /left-over|remains running/ { print; next }
        /with signal SIGKILL/ { match($0, /process [0-9]+/); if (!(substr($0, RSTART + 8, RLENGTH - 8) in ended)) print }'
}

five_redials() {
    local i n
    wait_for 40 session_is 10.64.1.11
    for i in 1 2 3 4 5; do
        systemctl reset-failed swirlgate-pppoe.service; systemctl restart swirlgate-pppoe.service
        for n in $(seq 100); do [ -s /run/swirlgate/uplink-dns/ppp-wan ] && break; sleep 0.1; done
    done
    wait_for 40 session_is 10.64.1.11; sleep 2
}
refusals() {   # unit, since (date +%s), and a line the test provoked: nothing else in its journal says the sandbox turned it away
    no "$1: nothing refused in its journal" "journalctl -u '$1' --since @$2 -o cat | grep -vxF '${3:-no such line}' | grep -iE 'read-only file system|operation not permitted|permission denied|bad system call'"
}

bench_config() {
    local mac; mac=$(cat /sys/class/net/eth0/address)
    # No default route through the fake upstream: the VM's real one (eth0) must stay the only
    # default, or downloads (apt, add-on keys) sometimes leave into the dead-end netns.
    # The fixture's host name goes: since [system] hostname sets the OS name, every bench run would
    # rename the VM to the fixture's (gw-test). The hostname suite sets one on purpose.
    # The `[system]` header stays: the system suite adds timezone and keymap under it with sed.
    sed -e '/^gateway = "100.64.0.1"$/d' -e '/^hostname = /d' "$REPO/tests/fixtures/reference.toml"
    cat <<TOML

[[route]]
target = "198.51.100.0/24"
via = "100.64.0.1"

[[port]]
name = "eth0"
mac = "$mac"

[[zone]]
name = "mgmt"
input = "accept"
forward = "reject"

[[network]]
name = "mgmt"
ports = ["eth0"]
proto = "none"
zone = "mgmt"
TOML
}

client() {   # ns port mac
    ip netns add "$1"
    ip link add "$2" address "$3" type veth peer name c0 netns "$1"
    in_ "$1" ip link set lo up
    in_ "$1" ip link set c0 up
}

setup() {
    mkdir -p $BENCH
    ip netns add up
    ip link add lan1 address 02:00:00:00:00:01 type veth peer name u0 netns up
    in_ up ip link set lo up
    in_ up ip link set u0 up
    in_ up ip addr add 100.64.0.1/30 dev u0
    in_ up ip addr add 198.51.100.1/32 dev lo
    in_ up ip addr add 10.9.0.2/32 dev lo
    in_ up ip route add 192.168.0.0/16 via 100.64.0.2
    in_ up dnsmasq --no-resolv --no-hosts --listen-address=100.64.0.1 --bind-interfaces \
        --address=/nas.example.org/192.168.50.6 --address=/evil.test/10.20.30.9 \
        --address=/pub.test/9.9.9.9 --pid-file=$BENCH/up-dns.pid
    in_ up sh -c "nc -lk 198.51.100.1 80 </dev/null >/dev/null 2>&1 &"
    client c_iot  lan2 02:00:00:00:00:02
    client c_home lan3 02:00:00:00:00:03
    client c_srv1 lan4 02:00:00:00:00:04
    client c_srv2 lan5 02:00:00:00:00:05
    client c_spare lan6 02:00:00:00:00:06
    in_ c_srv1 ip link set c0 address 02:00:00:00:10:06
    in_ c_srv1 sh -c "nc -lk 0.0.0.0 443 </dev/null >/dev/null 2>&1 & nc -lk 0.0.0.0 22 </dev/null >/dev/null 2>&1 &"
    bench_config > $BENCH/bench.toml
    echo "setup done"
}

install_units() {
    # With the .deb installed, its units and /usr/sbin/swirlgate-priv are the real thing: keep them.
    dpkg -s swirlgate >/dev/null 2>&1 && return 0
    install -d /etc/swirlgate /var/lib/swirlgate
    printf '#!/bin/sh\nPYTHONPATH=%s exec python3 -m swirlgate.priv "$@"\n' "$REPO" > /usr/sbin/swirlgate-priv
    chmod 755 /usr/sbin/swirlgate-priv
    cp "$REPO"/packaging/systemd/swirlgate-render.service "$REPO"/packaging/systemd/swirlgate-boot-state.service \
       "$REPO"/packaging/systemd/swirlgate-firewall.service "$REPO"/packaging/systemd/swirlgate-dnsmasq.service \
       /etc/systemd/system/
    getent passwd dnsmasq >/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin dnsmasq
    systemctl daemon-reload
    systemctl enable swirlgate-render.service swirlgate-boot-state.service swirlgate-firewall.service \
        swirlgate-dnsmasq.service >/dev/null 2>&1
}

do_apply() {
    install_units
    $CTL apply --window 120 $BENCH/bench.toml || { echo "apply refused"; return 1; }
    sleep 4
    $CTL confirm && echo "confirmed"
    systemctl restart swirlgate-dnsmasq.service
    sleep 2
}

dhcp() { in_ "$1" busybox udhcpc -i c0 -n -q -t 4 -T 2 -s $REPO/tests/vm/udhcpc.sh; }
addr() { in_ "$1" ip -4 -o addr show dev c0 | awk '{print $4}' | cut -d/ -f1; }
# did a packet matching the tcpdump filter $2 reach the client namespace $1 while the rest ran? (tcpdump -c 1
# exits 0 on the first one; `timeout` makes it 124 when none came)
reaches() {
    local ns=$1 filter=$2 pid; shift 2
    in_ "$ns" timeout 8 tcpdump -lni c0 -c 1 "$filter" >/dev/null 2>&1 & pid=$!
    sleep 1; eval "$*" >/dev/null 2>&1; wait $pid
}
# nothing matching arrived: true only when the capture ran out its time (124), not when tcpdump could not start
nothing_reaches() { reaches "$@"; [ $? -eq 124 ]; }
udp_to() {   # ns address port: ten datagrams, 0.3 s apart, from that namespace
    in_ "$1" python3 -c "import socket,time
s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(10): s.sendto(b'x', ('$2', $3)); time.sleep(0.3)"
}
wait_for() {   # seconds, then a command: for things that arrive on someone else's clock
    local n=$1; shift
    for _ in $(seq 1 "$n"); do eval "$*" >/dev/null 2>&1 && return 0; sleep 1; done
    return 1
}

check() {
    echo "== DHCP"
    ok "iot client gets a lease" "dhcp c_iot"
    ok "home client gets a lease" "dhcp c_home"
    ok "srv1 client gets a lease" "dhcp c_srv1"
    ok "srv2 client gets a lease (second bridge port)" "dhcp c_srv2"
    eq "static lease: web is 192.168.50.6" "addr c_srv1" "192.168.50.6"
    ok "iot lease is inside 192.168.30.100-249" "addr c_iot | grep -E '^192\\.168\\.30\\.(1[0-9][0-9]|2[0-4][0-9])\$'"
    no "spare port (unassigned) is down" "ip link show lan6 | grep -q 'state UP'"
    echo "== bridge"
    ok "srv1 <-> srv2 on the same bridge" "in_ c_srv2 ping -c1 -W2 192.168.50.6"
    echo "== forwarding"
    ok "home -> internet" "in_ c_home nc -z -w2 198.51.100.1 80"
    ok "iot -> internet" "in_ c_iot nc -z -w2 198.51.100.1 80"
    ok "srv -> internet" "in_ c_srv2 nc -z -w2 198.51.100.1 80"
    ok "home -> web:443 (rule home-to-web)" "in_ c_home nc -z -w2 192.168.50.6 443"
    no "home -> web:22 (not in the rule)" "in_ c_home nc -z -w2 192.168.50.6 22"
    no "iot -> web:443 (iot has no way into srv)" "in_ c_iot nc -z -w2 192.168.50.6 443"
    no "iot -> home" "in_ c_iot ping -c1 -W2 $(addr c_home)"
    ok "srv -> home (forwarding srv->home)" "in_ c_srv1 ping -c1 -W2 $(addr c_home)"
    ok "srv -> iot (forwarding srv->iot)" "in_ c_srv1 ping -c1 -W2 $(addr c_iot)"
    no "wan -> srv from the internet" "in_ up nc -z -w2 -s 198.51.100.1 192.168.50.6 443"
    ok "wan -> srv from the VPN range (rule vpn-to-srv)" "in_ up nc -z -w2 -s 10.9.0.2 192.168.50.6 443"
    echo "== reject vs drop"
    ok "iot -> web is rejected fast, not dropped" "timeout 1.5 sh -c 'ip netns exec c_iot nc -z -w5 192.168.50.6 443; [ \$? -ne 124 ]'"
    echo "== input to the box"
    ok "iot -> box DNS" "in_ c_iot dig +short +time=2 +tries=1 @192.168.30.1 pub.test | grep -qx 9.9.9.9"
    no "iot -> box ssh" "in_ c_iot nc -z -w2 192.168.30.1 22"
    ok "srv -> box ssh" "in_ c_srv1 nc -z -w2 192.168.50.1 22"
    no "wan -> box ssh" "in_ up nc -z -w2 100.64.0.2 22"
    echo "== DNS rebind protection"
    eq "rebind domain may answer private" "in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 nas.example.org" "192.168.50.6"
    eq "other domain answering private is blocked" "in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 evil.test" ""
    echo "== management survived"
    ok "eth0 still has its address" "ip -4 addr show eth0 | grep -q 'inet '"
    echo "passed $PASS, failed $FAILS"
    [ $FAILS -eq 0 ]
}

rollback_test() {
    echo "== rollback"
    sed 's#192.168.30.1/24#192.168.33.1/24#; s#\[dhcp.iot\]#[dhcp.iot]#' $BENCH/bench.toml > $BENCH/broken.toml
    $CTL apply --window 15 $BENCH/broken.toml >/dev/null
    sleep 3
    ok "unconfirmed change is live" "ip -4 addr show lan2 | grep -q 192.168.33.1"
    sleep 20
    ok "timer rolled it back" "ip -4 addr show lan2 | grep -q 192.168.30.1/24"
    no "the new address is gone" "ip -4 addr show lan2 | grep -q 192.168.33.1"
    eq "state is idle" "python3 -c 'import json;print(json.load(open(\"/var/lib/swirlgate/state.json\"))[\"state\"])'" "idle"
    ok "running config untouched" "grep -q 192.168.30.1/24 /etc/swirlgate/swirlgate.toml"
    echo "== refused before install"
    printf '[[zone]]\nname = "Bad"\n' > $BENCH/invalid.toml
    no "invalid config is refused" "$CTL apply --window 15 $BENCH/invalid.toml"
    no "and arms no timer" "systemctl is-active swirlgate-rollback.timer"
    echo "passed $PASS, failed $FAILS"
    [ $FAILS -eq 0 ]
}

# what the PPPoE suite put aside; nothing to do when it did not
restore_resolver() {
    [ -e $BENCH/resolv.saved ] || [ -L $BENCH/resolv.saved ] || return 0
    if [ -e $BENCH/resolvconf.saved ] || [ -L $BENCH/resolvconf.saved ]; then mv $BENCH/resolvconf.saved /usr/sbin/resolvconf; fi
    rm -f /etc/resolv.conf; mv $BENCH/resolv.saved /etc/resolv.conf; systemctl start systemd-resolved
}

teardown() {
    restore_resolver
    brain_clean
    for ns in up c_iot c_home c_srv1 c_srv2 c_spare; do ip netns pids $ns 2>/dev/null | xargs -r kill; ip netns del $ns 2>/dev/null; done
    for l in lan1 lan2 lan3 lan4 lan5 lan6; do ip link del $l 2>/dev/null; done
    # two sessions of an interrupted run dial on, and take the next suite's slots at the fake ISP
    systemctl stop swirlgate-multiwan.service 'swirlgate-pppoe@*.service' 2>/dev/null; ip link del lan7 2>/dev/null
    systemctl reset-failed 'swirlgate-pppoe@*.service' 2>/dev/null
    # policy instances (records' nx, policy's strict) hold the network addresses: one left running made
    # the next suite's instance fail with "Address already in use"
    systemctl stop 'swirlgate-dnsmasq-policy@*.service' 2>/dev/null; systemctl reset-failed 'swirlgate-dnsmasq-policy@*.service' 2>/dev/null
    systemctl stop swirlgate-openvpn.service swirlgate-dnsmasq.service swirlgate-rollback.timer swirlgate-suricata.service swirlgate-zeek.service swirlgate-pppoe.service swirlgate-sqm.service 2>/dev/null; systemctl reset-failed swirlgate-suricata.service swirlgate-zeek.service 2>/dev/null
    systemctl stop swirlgate-node-exporter.service swirlgate-metrics.service swirlgate-metrics-snapshot.timer 2>/dev/null
    systemctl stop swirlgate-journal-remote.service swirlgate-netflow.service systemd-journal-upload.service 2>/dev/null; systemctl reset-failed swirlgate-netflow.service systemd-journal-upload.service 2>/dev/null
    # the monitor of an interrupted ups run first: its drop-in is what keeps a low battery from switching this off
    systemctl stop swirlgate-upsmon.service swirlgate-ups-shutdown.path 2>/dev/null; systemctl stop swirlgate-upsd.service swirlgate-ups-driver.service bench-upsd.service bench-ups-driver.service 2>/dev/null
    systemctl stop swirlgate-notify.service swirlgate-notify.path swirlgate-notify.timer 2>/dev/null; systemctl reset-failed swirlgate-notify.service 2>/dev/null
    pkill -f "[n]otify-hook.py" 2>/dev/null      # a notify run interrupted before its trap left it
    [ -f $BENCH/nfrecv.pid ] && kill "$(cat $BENCH/nfrecv.pid)" 2>/dev/null
    pkill -f "[n]frecv.py" 2>/dev/null
    # the alerts a killed brain-agent or drill replayed into eve.json, read by the next pairing as a live incident
    [ -f /var/log/suricata/eve.json ] && : > /var/log/suricata/eve.json
    # a runner that died leaves its cores and plugins. Match on comm rather than -x: a copy of the
    # binary keeps its own name (pmacctd-cap) and would be missed.
    pkill pmacct 2>/dev/null
    rm -rf /var/tmp/jr /run/systemd/journal-upload.conf.d /run/systemd/system/systemd-journal-upload.service.d
    # the feed list first: a minute run between the tables and the rm below finds no sets and stays a failed unit, as no later
    # run (there is no list then) clears it
    rm -f /run/swirlgate/blockfeed.json
    # (a run cut off by this stop ends as failed: that is the stop's doing)
    systemctl is-active -q swirlgate-blockfeed.service || [ "$(systemctl show -P ActiveState swirlgate-blockfeed.service)" = activating ] && { systemctl stop swirlgate-blockfeed.service; systemctl reset-failed swirlgate-blockfeed.service; } 2>/dev/null
    nft delete table inet swirlgate 2>/dev/null; nft delete table bridge swirlgate 2>/dev/null; nft delete table netdev swirlgate 2>/dev/null
    # The console's database outlives a suite, so the next suite would start with these rows:
    #  - the timed-action ledger (`actions`): a block left running is put back by the next apply, and the
    #    suites count ledger rows from zero (`actions` releases id 1);
    #  - the brain's once-an-hour notice and maintain-cooldown stamps in settings;
    #  - the brain's reports (the firewall takes 30 an hour);
    #  - the brain's notifications (20 an hour, counted from the audit trail's brain.notify rows) and the
    #    budgets beside them (brain.notify.routine/.act/.busy/.held/.notdone…): a suite's "held back" notice
    #    would silence the next suite's for an hour.
    [ -f /var/lib/swirlgate/console/swirlgate.db ] && python3 -c 'import sqlite3; c = sqlite3.connect("/var/lib/swirlgate/console/swirlgate.db", timeout=10); c.execute("DELETE FROM actions"); c.execute("DELETE FROM settings WHERE key IN (?, ?, ?) OR key LIKE ?", ("brain_limit_notified_at", "brain_refusals_notified_at", "actions_clock", "brain_maintain_%")); c.commit(); c.execute("DELETE FROM brain_reports"); c.execute("DELETE FROM audit WHERE action = ? OR action LIKE ?", ("brain.notify", "brain.notify.%")); c.commit()' 2>/dev/null
    rm -rf /run/systemd/network/*-swirlgate-* /run/swirlgate/* /etc/swirlgate/swirlgate.toml /var/lib/swirlgate/state.json /var/lib/swirlgate/pending.toml /var/lib/swirlgate/dns-block /var/lib/swirlgate/geoip
    ip link del br-srv 2>/dev/null; ip link del wg0 2>/dev/null
    networkctl reload
    rm -rf $BENCH
    echo "teardown done"
}

reboot_arm() {
    teardown >/dev/null; setup >/dev/null; do_apply >/dev/null
    sed 's#192.168.30.1/24#192.168.33.1/24#' $BENCH/bench.toml > /var/tmp/swirlgate-unconfirmed.toml
    $CTL apply --window 600 /var/tmp/swirlgate-unconfirmed.toml >/dev/null
    grep -q 192.168.33.1 /run/systemd/network/40-swirlgate-iot.network && echo "armed: unconfirmed change live, rebooting"
    systemctl reboot
}

reboot_check() {
    echo "== reboot before confirm"
    ok "boot rendered the confirmed config" "grep -q 'Address=192.168.30.1/24' /run/systemd/network/40-swirlgate-iot.network"
    no "the unconfirmed address is not rendered" "grep -q 192.168.33.1 /run/systemd/network/40-swirlgate-iot.network"
    no "pending config is gone" "test -e /var/lib/swirlgate/pending.toml"
    eq "state is idle" "python3 -c 'import json;print(json.load(open(\"/var/lib/swirlgate/state.json\"))[\"state\"])'" "idle"
    ok "firewall table loaded at boot" "nft list table inet swirlgate"
    egress_after_boot
    ok "swirlgate-render ran" "systemctl is-active swirlgate-render.service"
    ok "management reachable (eth0 address)" "ip -4 addr show eth0 | grep -q 'inet '"
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

pin_config() {
    local i=1 mgmt; mgmt=$(cat /sys/class/net/eth0/address)
    printf '[system]\nhostname = "bench-fw"\n\n[[port]]\nname = "eth0"\nmac = "%s"\n' "$mgmt"
    for d in /sys/class/net/*; do
        n=${d##*/}; [ "$n" = eth0 ] || [ ! -e "$d/device" ] && continue
        printf '\n[[port]]\nname = "p%d"\nmac = "%s"\n' $i "$(cat /sys/class/net/$n/address)"; i=$((i+1))
    done
    printf '\n[[zone]]\nname = "mgmt"\ninput = "accept"\n\n[[network]]\nname = "mgmt"\nports = ["eth0"]\nproto = "none"\nzone = "mgmt"\n'
    printf '\n[[zone]]\nname = "bench"\n\n[[network]]\nname = "bench"\nports = ["p1", "p2"]\naddress = "192.168.60.1/24"\nzone = "bench"\n'
}

pin_arm() {
    teardown >/dev/null; install_units
    pin_config > /var/tmp/swirlgate-pin.toml
    grep -c '^name = "p' /var/tmp/swirlgate-pin.toml
    $CTL apply --window 300 /var/tmp/swirlgate-pin.toml && $CTL confirm \
        && $CTL action isolate 02:00:00:00:35:35 --minutes 30 --reason bench-boot >/dev/null \
        && $CTL action isolate 02:00:00:00:35:36 --minutes 5 --reason bench-boot >/dev/null \
        && $CTL priv actions-status | python3 -c 'import json, sys
print(json.dumps({"id": [a["id"] for a in json.load(sys.stdin)["live"] if a["target"].endswith(":35:36")][0], "minutes": 60}))' \
            | $CTL priv action-extend >/dev/null \
        && echo "confirmed, an isolate running (back before the network after the reboot); rebooting" && systemctl reboot
}

pin_check() {
    echo "== port pinning (.link by MAC)"
    for i in 1 2 3 4 5 6; do ok "p$i exists" "test -e /sys/class/net/p$i"; done
    ok "p1 has the MAC the config pinned" "grep -q \"\$(cat /sys/class/net/p1/address)\" /etc/swirlgate/swirlgate.toml"
    ok "p1+p2 bridged into br-bench" "test \"\$(basename \$(readlink /sys/class/net/p1/master))\" = br-bench"
    ok "br-bench has 192.168.60.1" "ip -4 addr show br-bench | grep -q 192.168.60.1"
    ok "p3..p6 (no network) are down" "! ip link show p3 | grep -q 'state UP'"
    ok "eth0 kept its name and address" "ip -4 addr show eth0 | grep -q 'inet '"
    echo "-- the isolate started before the reboot is in its sets before the network came up"
    ok "it is back in the inet and the bridge set, with time left" \
       "nft list set inet swirlgate act_isolate | grep -q 02:00:00:00:35:35 && nft list set bridge swirlgate act_isolate | grep -q 02:00:00:00:35:35"
    echo "-- the five-minute isolate lengthened to an hour before the reboot is back with the hour's rest"
    boot_left() { nft -j list set "$1" swirlgate act_isolate | python3 -c 'import json, sys
print(max([e["elem"].get("expires", 0) for i in json.load(sys.stdin)["nftables"] for e in i.get("set", {}).get("elem", [])
           if isinstance(e, dict) and e["elem"]["val"] == "02:00:00:00:35:36"], default=0))'; }
    for t in inet bridge; do ok "in table $t: more than its first five minutes, no more than the hour" "[ \"\$(boot_left $t)\" -gt 600 ] && [ \"\$(boot_left $t)\" -le 3600 ]"; done
    ok "doctor: actions-sync is ok" "$CTL doctor | grep -q '^OK  *actions-sync'"
    mono() { systemctl show -p "$2" --value "$1"; }
    ok "swirlgate-actions finished before systemd-networkd started" \
       "[ \"\$(mono swirlgate-actions.service ActiveEnterTimestampMonotonic)\" -gt 0 ] && [ \"\$(mono swirlgate-actions.service ActiveEnterTimestampMonotonic)\" -le \"\$(mono systemd-networkd.service ExecMainStartTimestampMonotonic)\" ]"
    ok "and the egress chain of eth0 (mgmt, one port) was loaded with the ruleset" "nft list chain netdev swirlgate egress_eth0"
    ok "swirlgate-actions is wanted by sysinit.target" "systemctl show -p WantedBy --value swirlgate-actions.service | grep -q sysinit.target"
    $CTL priv actions-status | python3 -c 'import json,sys; [print(a["id"]) for a in json.load(sys.stdin)["live"] if a["reason"] == "bench-boot"]' \
        | xargs -r -n1 $CTL action release >/dev/null 2>&1
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

# Suricata parses what crosses the box, so its process is held to account on the running unit, not on the file:
# its user, its capabilities, the sandbox, and what it can reach inside its own mount namespace.
suri_confined() {   # label
    local p; p=$(systemctl show -p MainPID --value swirlgate-suricata.service)
    eq "$1: the engine is not root" "awk '/^Uid:/ {print \$2, \$3}' /proc/$p/status" "$(id -u suricata) $(id -u suricata)"
    eq "$1: it holds CAP_NET_ADMIN and CAP_NET_RAW only (effective)" "awk '/^CapEff:/ {print \$2}' /proc/$p/status" "0000000000003000"
    eq "$1: and can gain no other (bounding set)" "awk '/^CapBnd:/ {print \$2}' /proc/$p/status" "0000000000003000"
    eq "$1: NoNewPrivs" "awk '/^NoNewPrivs:/ {print \$2}' /proc/$p/status" "1"
    eq "$1: a syscall filter is on" "awk '/^Seccomp:/ {print \$2}' /proc/$p/status" "2"
    # as root inside the unit's namespace, so that it is the read-only mount that refuses, not file modes
    no "$1: /etc is read-only for the unit" "nsenter -t $p -m touch /etc/swirlgate/.probe"
    no "$1: /usr is read-only for the unit" "nsenter -t $p -m touch /usr/.probe"
    ok "$1: its log directory is writable" "nsenter -t $p -m setpriv --reuid=suricata --regid=suricata --clear-groups sh -c 'touch /var/log/suricata/.probe && rm /var/log/suricata/.probe'"
    no "$1: suricata-update's sources are out of its reach" "nsenter -t $p -m setpriv --reuid=suricata --regid=suricata --clear-groups ls /var/lib/suricata/update"
}
suri_started() {   # since
    for _ in $(seq 1 90); do journalctl -u swirlgate-suricata --since "$1" --no-pager | grep -q 'Engine started' && return 0; sleep 2; done
    return 1
}

as_suri() { setpriv --reuid=suricata --regid=suricata --clear-groups "$@"; }

suri_hostile_logs() {
    # What a taken-over engine could leave in its log directory, against root's readers and the log trim.
    echo "-- a hostile log directory"
    local out=$BENCH/outside cap; mkdir -p $out/sub; echo keep > $out/victim; echo keep > $out/sub/old.log
    cap=$(python3 -c 'import json; print(json.load(open("/run/swirlgate/storage.json"))["addon_mib"])')
    # a live file, old and over the cap: held open, so the trim must see it through /proc and only rename it
    setpriv --reuid=suricata --regid=suricata --clear-groups sh -c "truncate -s $((cap + 1))M /var/log/suricata/held.log; touch -d 2000-01-01 /var/log/suricata/held.log; exec sleep 60 < /var/log/suricata/held.log" &
    local holder=$!; sleep 1
    as_suri sh -c "ln -s $out /var/log/suricata/way-out; ln -s $out/victim /var/log/suricata/link.log; mkdir /var/log/suricata/dir; truncate -s 1M /var/log/suricata/dir/old.log; touch -d 2000-01-01 /var/log/suricata/dir/old.log"
    ok "the trim runs over links" "systemctl start swirlgate-logtrim.service"
    ok "it renames a file that is held open and deletes nothing of it" "test -e /var/log/suricata/held.log.1"
    no "it deletes an old one in a subdirectory" "test -e /var/log/suricata/dir/old.log"
    eq "and nothing outside" "cat $out/victim $out/sub/old.log | grep -c keep" "2"
    kill $holder; wait $holder 2>/dev/null
    ok "the trim runs again" "systemctl start swirlgate-logtrim.service"
    no "once closed, the old file goes" "ls /var/log/suricata/held.log*"
    no "no refusal in its journal" "journalctl -u swirlgate-logtrim.service --since '-5min' --no-pager | grep -iE 'traceback|not permitted|permission denied|read-only file'"
    # a pipe in place of the log: every reader answers, none waits
    systemctl stop swirlgate-suricata.service
    mv /var/log/suricata/eve.json /var/log/suricata/eve.keep; as_suri mkfifo /var/log/suricata/eve.json
    ok "the minute summary ends with a pipe as eve.json" "timeout 60 systemctl start swirlgate-addon-summary.service"
    ok "the alert page's verb answers" "timeout 30 swirlgate priv suricata-alerts >/dev/null"
    ok "the alert window answers" "timeout 30 swirlgate priv suricata-window 60 any >/dev/null"
    rm -rf /var/log/suricata/eve.json /var/log/suricata/way-out /var/log/suricata/link.log /var/log/suricata/dir $out
    mv /var/log/suricata/eve.keep /var/log/suricata/eve.json
    local since; since=$(date '+%Y-%m-%d %H:%M:%S')
    systemctl start swirlgate-suricata.service; suri_started "$since"
    ok "with the log back the verb lists the alert" "swirlgate priv suricata-alerts | grep -q 9000001"
}

suri_test_unprivileged() {
    # apply's `suricata -T`: a dataset rule and a link in the updater's directory. As root the test would write the
    # link's target.
    echo "-- apply tests the configuration as Suricata's user"
    echo untouched > /etc/swirlgate-bench-target; chmod 600 /etc/swirlgate-bench-target
    as_suri sh -c "mkdir -p /var/lib/suricata/data && ln -sfn /etc/swirlgate-bench-target /var/lib/suricata/data/bench.lst"
    cp -p /etc/swirlgate/suricata.local.rules $BENCH/local.rules.saved
    printf 'alert dns any any -> any any (msg:"bench dataset"; dns.query; dataset:set,bench,type string,state bench.lst; sid:9000009; rev:1;)\n' >> /etc/swirlgate/suricata.local.rules
    $CTL apply --window 300 $BENCH/suri.toml >/dev/null 2>&1 && $CTL confirm >/dev/null
    eq "the file behind the link is as it was" "cat /etc/swirlgate-bench-target" "untouched"
    cp -p $BENCH/local.rules.saved /etc/swirlgate/suricata.local.rules
    rm -f /var/lib/suricata/data/bench.lst /etc/swirlgate-bench-target
    chmod 600 /etc/swirlgate/suricata.local.rules          # as an administrator with a strict umask leaves it
    ok "an apply passes the test as that user" "$CTL apply --window 300 $BENCH/suri.toml && $CTL confirm"
    no "it left no test directory" "ls -d /tmp/swirlgate-check-*"
}

priv_ro_verbs() {
    # Every read-only verb through its sandboxed helper and once more as plain root: a missing capability or a
    # read-only path shows as another exit code, another shape or another yes/no in the answer.
    echo "-- the read-only helper answers as plain root does"
    cat > $BENCH/ro-verbs.py <<'PY'
import json, subprocess, sys, time
from swirlgate import verbs
ARGS = {"addon-data": ["zeek"], "suricata-window": ["60", "any"], "dns-queries": ["60"],
        "journal": ["this", "info", "all"], "neighbour-probe": ["192.168.40.1"]}
SKIP = {"crowdsec-capi-check"}                  # asks CrowdSec's servers
def shape(x):
    if isinstance(x, dict):
        return {k: shape(v) for k, v in x.items()}
    if isinstance(x, list):
        if x and all(isinstance(e, dict) and "level" in e and "name" in e for e in x):
            return {e["name"]: e["level"] for e in x}             # the doctor's checks
        return bool(x)
    return x if isinstance(x, bool) or x is None else type(x).__name__
def ask(argv):
    r = subprocess.run(argv, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=200)
    try:
        return r.returncode, shape(json.loads(r.stdout)), r.stderr[-300:]
    except ValueError:
        return r.returncode, "no JSON", (r.stdout + r.stderr)[-300:]
bad = 0
for v in sorted(verbs.READ_ONLY_VERBS - SKIP):
    args = [v, *ARGS.get(v, [])]
    for attempt in range(3):                    # something may change between the two answers
        a, b = ask(["swirlgate", "priv", *args]), ask(["/usr/sbin/swirlgate-priv", *args])
        if a[:2] == b[:2]:
            break
        time.sleep(3)
    else:
        bad += 1
        print(f"      {v}: helper {a}\n      {v}: root   {b}")
print(f"      {len(verbs.READ_ONLY_VERBS - SKIP)} verbs asked, {bad} differ")
sys.exit(bool(bad))
PY
    python3 $BENCH/ro-verbs.py > $BENCH/ro-verbs.out 2>&1; local rc=$?; cat $BENCH/ro-verbs.out
    ok "every read-only verb gives the same answer" "[ $rc = 0 ]"
    ok "chrony is reached from the helper" "swirlgate priv ntp-status | python3 -c 'import json,sys; assert json.load(sys.stdin)[\"running\"]'"
    no "no refusal in its journal" "journalctl -u 'swirlgate-priv-ro@*' --since '-5min' --no-pager | grep -iE 'traceback|not permitted|permission denied'"
}

suricata_test() {
    echo "== suricata add-on"
    ok "addon-install through the root helper" "/usr/sbin/swirlgate-priv addon-install suricata | grep -q '\"installed\": true'"
    eq "Debian's own unit stays masked" "systemctl is-enabled suricata.service" "masked"
    teardown >/dev/null; setup >/dev/null
    { cat $BENCH/bench.toml; printf '\n[suricata]\nenabled = true\nnetworks = ["iot", "home", "srv"]\n'; } > $BENCH/suri.toml
    printf 'alert tcp $HOME_NET any -> any 80 (msg:"swirlgate bench test"; flags:S; sid:9000001; rev:1;)\n' > /etc/swirlgate/suricata.local.rules
    # A fresh eve.json and a start mark: old alerts and stats from an earlier run must not count.
    systemctl stop swirlgate-suricata.service 2>/dev/null; rm -f /var/log/suricata/eve.json
    local since; since=$(date '+%Y-%m-%d %H:%M:%S')
    $CTL apply --window 300 $BENCH/suri.toml >/dev/null && $CTL confirm >/dev/null
    systemctl restart swirlgate-dnsmasq.service
    ok "swirlgate-suricata is running" "systemctl is-active swirlgate-suricata.service"
    # Loading ET Open takes a while; traffic sent before "Engine started" is not inspected.
    for i in $(seq 1 90); do journalctl -u swirlgate-suricata --since "$since" --no-pager | grep -q 'Engine started' && break; sleep 2; done
    ok "suricata engine started" "journalctl -u swirlgate-suricata --since '$since' --no-pager | grep -q 'Engine started'"
    for i in $(seq 1 60); do grep -q '"event_type":"stats"' /var/log/suricata/eve.json 2>/dev/null && break; sleep 2; done
    ok "suricata is capturing (stats in eve.json)" "grep -q '\"event_type\":\"stats\"' /var/log/suricata/eve.json"
    # Its AF_PACKET sockets, not the journal: interface names reach the journal only in warnings
    # and in the stats at shutdown.
    eq "it captures on lan2, lan3 and br-srv" "ss -0 -p -n | grep Suricata | awk '{print \$4}' | cut -d: -f2 | sort -u | tr '\n' ' '" "br-srv lan2 lan3 "
    dhcp c_iot >/dev/null; dhcp c_home >/dev/null; dhcp c_srv1 >/dev/null
    : > /tmp/sids
    in_ c_iot nc -z -w2 198.51.100.1 80; in_ c_home nc -z -w2 198.51.100.1 80; in_ c_srv1 nc -z -w2 198.51.100.1 80
    sleep 6
    ok "alert for the iot client" "grep '\"signature_id\":9000001' /var/log/suricata/eve.json | grep -q \"\\\"src_ip\\\":\\\"$(addr c_iot)\\\"\""
    ok "alert for the home client" "grep '\"signature_id\":9000001' /var/log/suricata/eve.json | grep -q \"\\\"src_ip\\\":\\\"$(addr c_home)\\\"\""
    ok "alert for the srv client (captured on the bridge)" "grep '\"signature_id\":9000001' /var/log/suricata/eve.json | grep -q '\"src_ip\":\"192.168.50.6\"'"
    ok "ET Open rules loaded" "test -s /var/lib/suricata/rules/suricata.rules"
    suri_confined ids
    # a reload, by the unprivileged process, of rules its updater wrote
    local pid; pid=$(systemctl show -p MainPID --value swirlgate-suricata.service)
    printf 'alert tcp $HOME_NET any -> any 80 (msg:"swirlgate bench reload"; flags:S; sid:9000002; rev:1;)\n' >> /etc/swirlgate/suricata.local.rules
    local since3; since3=$(date '+%Y-%m-%d %H:%M:%S')
    systemctl reload swirlgate-suricata.service
    for i in $(seq 1 90); do journalctl -u swirlgate-suricata --since "$since3" --no-pager | grep -q 'rule reload complete' && break; sleep 2; done
    in_ c_home nc -z -w2 198.51.100.1 80; sleep 6
    ok "a reload takes the new rule" "grep -q '\"signature_id\":9000002' /var/log/suricata/eve.json"
    eq "without a restart" "systemctl show -p MainPID --value swirlgate-suricata.service" "$pid"
    ok "the rule update runs as the engine's user" "systemctl start swirlgate-suricata-update.service"
    ok "and the rules it wrote are that user's" "stat -c %U /var/lib/suricata/rules/suricata.rules | grep -qx suricata"
    # the readers: the console's alert page, the minute summary, the log trim
    ok "the alert page's verb reads eve.json" "/usr/sbin/swirlgate-priv suricata-alerts </dev/null | grep -q 9000001"
    ok "the minute summary runs" "systemctl start swirlgate-addon-summary.service"
    ok "the log trim runs" "systemctl start swirlgate-logtrim.service"
    suri_hostile_logs
    suri_test_unprivileged
    # the live log past half the cap: the trim renames it and has the engine reopen
    local cap ino; cap=$(python3 -c 'import json; print(json.load(open("/run/swirlgate/storage.json"))["addon_mib"])')
    rm -f /var/log/suricata/eve.json.1; ino=$(stat -c %i /var/log/suricata/eve.json)
    truncate -s $((cap / 2 + 1))M /var/log/suricata/eve.json; systemctl start swirlgate-logtrim.service; sleep 3
    eq "the trim renames the live log" "stat -c %i /var/log/suricata/eve.json.1" "$ino"
    in_ c_home nc -z -w2 198.51.100.1 80
    ok "after the trim's rename and HUP it writes a new eve.json" "wait_for 90 'test -s /var/log/suricata/eve.json'"
    echo "-- log storage in RAM"
    sed '0,/^\[system\]/s//[system]\nlogs = "ram"/' $BENCH/suri.toml > $BENCH/suri-ram.toml
    local since6; since6=$(date '+%Y-%m-%d %H:%M:%S')
    $CTL apply --window 300 $BENCH/suri-ram.toml >/dev/null && $CTL confirm >/dev/null
    eq "the log directory is a tmpfs of the engine's user" "findmnt -rno FSTYPE,OPTIONS /var/log/suricata | grep -c \"^tmpfs .*uid=$(id -u suricata)\"" "1"
    ok "the engine writes to it" "suri_started '$since6' && wait_for 90 'test -s /var/log/suricata/eve.json'"
    systemctl stop swirlgate-suricata.service; umount /var/log/suricata
    since6=$(date '+%Y-%m-%d %H:%M:%S'); systemctl start --no-block swirlgate-suricata.service; sleep 1
    /usr/sbin/swirlgate-priv logs-tune
    ok "mounted while the engine starts: it writes to the mount" \
       "findmnt -rno FSTYPE /var/log/suricata | grep -qx tmpfs && suri_started '$since6' && wait_for 90 'test -s /var/log/suricata/eve.json'"
    $CTL apply --window 300 $BENCH/suri.toml >/dev/null && $CTL confirm >/dev/null
    no "and back on the disk" "findmnt -rno FSTYPE /var/log/suricata"
    # a killed engine comes back by itself, with its socket
    systemctl kill -s KILL swirlgate-suricata.service
    local since4; since4=$(date '+%Y-%m-%d %H:%M:%S')
    ok "it comes back after kill -9" "wait_for 60 'systemctl is-active swirlgate-suricata.service' && suri_started '$since4'"
    ok "and its command socket answers" "wait_for 30 'suricatasc /run/suricata/command.socket -c uptime'"
    # an upgraded box: every file root's, as the unit that ran as root left them
    systemctl stop swirlgate-suricata.service
    chown -R root:root /var/log/suricata /var/lib/suricata
    local since5; since5=$(date '+%Y-%m-%d %H:%M:%S')
    systemctl start swirlgate-suricata.service
    ok "root-owned files of an earlier version do not stop the start" "suri_started '$since5'"
    ok "and the rule update works on them" "systemctl start swirlgate-suricata-update.service"
    # the updater's own process, caught while it runs: user, capabilities, the sandbox
    local u=swirlgate-suricata-update.service p
    : > $BENCH/upd.status
    systemctl start --no-block $u
    for i in $(seq 1 600); do
        p=$(systemctl show -p MainPID --value $u)
        if [ "$p" != 0 ] && tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null | grep -q '/usr/bin/suricata-update --no-reload'; then
            cat /proc/$p/status > $BENCH/upd.status 2>/dev/null; break
        fi
        sleep 0.05
    done
    ok "the running updater was sampled" "test -s $BENCH/upd.status"
    eq "updater: not root" "awk '/^Uid:/ {print \$2, \$3}' $BENCH/upd.status" "$(id -u suricata) $(id -u suricata)"
    eq "updater: no capability (effective)" "awk '/^CapEff:/ {print \$2}' $BENCH/upd.status" "0000000000000000"
    eq "updater: and none to gain (bounding set)" "awk '/^CapBnd:/ {print \$2}' $BENCH/upd.status" "0000000000000000"
    eq "updater: NoNewPrivs" "awk '/^NoNewPrivs:/ {print \$2}' $BENCH/upd.status" "1"
    eq "updater: a syscall filter is on" "awk '/^Seccomp:/ {print \$2}' $BENCH/upd.status" "2"
    ok "updater: it finishes" "wait_for 300 '[ \"\$(systemctl show -p ActiveState --value $u)\" = inactive ]'"
    # RAM log mode mounts an empty root-owned tmpfs over the log directory (storage.py), at boot or at an apply
    ok "the preparation is ordered after the boot's mounts" "systemctl show -p After --value swirlgate-suricata-prep.service | grep -qw swirlgate-boot-state.service"
    systemctl stop swirlgate-suricata.service
    mount -t tmpfs -o size=64M,mode=0755,nosuid,nodev tmpfs /var/log/suricata
    local since6; since6=$(date '+%Y-%m-%d %H:%M:%S')
    systemctl start swirlgate-suricata.service
    ok "on a fresh tmpfs over the log directory it starts" "suri_started '$since6'"
    ok "and writes its log there" "wait_for 90 'test -s /var/log/suricata/eve.json'"
    eq "the tmpfs is its user's" "stat -c %U /var/log/suricata" "suricata"
    systemctl stop swirlgate-suricata.service; umount /var/log/suricata
    # a preparation that fails does not keep an engine that can run from starting
    mkdir -p /run/systemd/system/swirlgate-suricata-prep.service.d
    printf '[Service]\nExecStartPre=/bin/false\n' > /run/systemd/system/swirlgate-suricata-prep.service.d/bench.conf
    systemctl daemon-reload
    local since7; since7=$(date '+%Y-%m-%d %H:%M:%S')
    systemctl start swirlgate-suricata.service
    ok "with a failing preparation the engine still starts" "suri_started '$since7'"
    eq "and the preparation did fail" "systemctl is-failed swirlgate-suricata-prep.service" "failed"
    rm -rf /run/systemd/system/swirlgate-suricata-prep.service.d; systemctl daemon-reload
    systemctl reset-failed swirlgate-suricata-prep.service
    rm -f /etc/swirlgate/suricata.local.rules
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

ips_test() {
    # mode = "ips": the firewall hands the forwarded packets of the listed networks to Suricata
    # through NFQUEUE and Suricata answers with a verdict. The local rule is a `drop`, because ET
    # Open's rules are all `alert` and block nothing (that conversion is the work).
    echo "== suricata inline (ips mode, NFQUEUE)"
    ok "addon-install through the root helper" "/usr/sbin/swirlgate-priv addon-install suricata | grep -q '\"installed\": true'"
    teardown >/dev/null; setup >/dev/null
    # One internal network is enough for the path: home's forwarded traffic, both directions.
    { cat $BENCH/bench.toml; printf '\n[suricata]\nenabled = true\nnetworks = ["home"]\nmode = "ips"\n'; } > $BENCH/ips.toml
    printf 'drop tcp any any -> any any (msg:"swirlgate ips test"; content:"swirlgate-ips-test"; sid:9900001; rev:1;)\n' > /etc/swirlgate/suricata.local.rules
    systemctl stop swirlgate-suricata.service 2>/dev/null; rm -f /var/log/suricata/eve.json
    local since; since=$(date '+%Y-%m-%d %H:%M:%S')
    $CTL apply --window 300 $BENCH/ips.toml >/dev/null && $CTL confirm >/dev/null
    systemctl restart swirlgate-dnsmasq.service
    ok "swirlgate-suricata is running" "systemctl is-active swirlgate-suricata.service"
    # The chain swirlgate rendered, in the table the kernel holds: one queue rule per direction over
    # the one listed network's device, and `bypass` in both — the fail-open.
    eq "the forward path queues home's device both ways, with bypass" \
       "nft list chain inet swirlgate ips | grep -c 'lan3.*queue flags bypass'" "2"
    # Loading ET Open takes a while; traffic sent before "Engine started" is not inspected.
    for i in $(seq 1 90); do journalctl -u swirlgate-suricata --since "$since" --no-pager | grep -q 'Engine started' && break; sleep 2; done
    ok "suricata engine started" "journalctl -u swirlgate-suricata --since '$since' --no-pager | grep -q 'Engine started'"
    # $CAPTURE reached suricata as separate arguments (-q 0 -q 1 …), and no af-packet is left:
    # ips mode captures nothing itself, the queue is its only source of packets.
    local pid; pid=$(systemctl show -p MainPID --value swirlgate-suricata.service)
    eq "the unit runs on the NFQUEUEs, not on AF_PACKET" \
       "tr '\\0' ' ' < /proc/$pid/cmdline | grep -c -- '-q 0'" "1"
    ok "and it is not sniffing a copy of lan3" "! tr '\\0' ' ' < /proc/$pid/cmdline | grep -q 'af-packet'"
    # /proc/net/netfilter/nfnetlink_queue: one line per bound queue, no header.
    ok "a queue is held open" "[ -n \"\$(cat /proc/net/netfilter/nfnetlink_queue)\" ]"
    suri_confined ips
    dhcp c_home >/dev/null
    # A listener in the upstream netns catches what actually gets through the box.
    in_ up sh -c "nc -lk 198.51.100.1 8090 > $BENCH/ips-catch.txt 2>/dev/null &"; sleep 1
    in_ c_home sh -c "printf 'swirlgate-ips-clear\n' | nc -w3 198.51.100.1 8090" >/dev/null 2>&1; sleep 3
    ok "a connection without the string reaches its target" "grep -q swirlgate-ips-clear $BENCH/ips-catch.txt"
    in_ c_home sh -c "printf 'swirlgate-ips-test\n' | nc -w3 198.51.100.1 8090" >/dev/null 2>&1; sleep 3
    ok "the packet carrying the drop rule never arrives" "! grep -q swirlgate-ips-test $BENCH/ips-catch.txt"
    ok "suricata saw it (the alert in eve.json)" "grep -q '\"signature_id\":9900001' /var/log/suricata/eve.json"
    # Fail-open: stop the inspector and the same traffic must simply flow.
    systemctl stop swirlgate-suricata.service; sleep 3
    ok "no queue is held any more" "[ -z \"\$(cat /proc/net/netfilter/nfnetlink_queue)\" ]"
    ok "traffic still flows with Suricata stopped" "in_ c_home nc -z -w3 198.51.100.1 80"
    in_ c_home sh -c "printf 'swirlgate-ips-test\n' | nc -w3 198.51.100.1 8090" >/dev/null 2>&1; sleep 3
    ok "and the string that was cut passes through now" "grep -q swirlgate-ips-test $BENCH/ips-catch.txt"
    ok "doctor warns instead of staying quiet" "$CTL doctor --json | python3 -c 'import json,sys; c={x[\"name\"]: x for x in json.load(sys.stdin)}; sys.exit(c[\"suricata-ips\"][\"level\"] != \"warn\")'"
    # Restore: the unit back up, and the same packet cut again (the count must not grow).
    local n; n=$(grep -c swirlgate-ips-test $BENCH/ips-catch.txt)
    systemctl start swirlgate-suricata.service
    local since2; since2=$(date '+%Y-%m-%d %H:%M:%S')
    for i in $(seq 1 90); do journalctl -u swirlgate-suricata --since "$since2" --no-pager | grep -q 'Engine started' && break; sleep 2; done
    in_ c_home sh -c "printf 'swirlgate-ips-test\n' | nc -w3 198.51.100.1 8090" >/dev/null 2>&1; sleep 3
    eq "the queue cuts it again once the unit is back" "grep -c swirlgate-ips-test $BENCH/ips-catch.txt" "$n"
    ok "doctor is quiet again" "$CTL doctor --json | python3 -c 'import json,sys; c={x[\"name\"]: x for x in json.load(sys.stdin)}; sys.exit(c[\"suricata-ips\"][\"level\"] != \"ok\")'"
    # --- tuning from the config. Two real ET Open rules taken from the loaded ruleset, one named
    # in `drop` and one in `disable`: the apply writes suricata-update's files, starts the update unit
    # (which waits), and the engine picks the new ruleset up without a restart. No crafted request
    # here: which ET rule a test box could trigger on demand is not reliable, so what is checked is
    # the pipeline — the config's SID reaching the built ruleset as a `drop` line.
    local sid_drop sid_off pid_before
    sid_drop=$(sed -n 's/^alert .*sid:\([0-9]\{7\}\);.*/\1/p' /var/lib/suricata/rules/suricata.rules | sed -n '1p')
    sid_off=$(sed -n 's/^alert .*sid:\([0-9]\{7\}\);.*/\1/p' /var/lib/suricata/rules/suricata.rules | sed -n '2p')
    pid_before=$(systemctl show -p MainPID --value swirlgate-suricata.service)
    { cat $BENCH/ips.toml; printf 'drop = [%s]\ndisable = [%s]\n' "$sid_drop" "$sid_off"; } > $BENCH/tune.toml
    $CTL apply --window 300 $BENCH/tune.toml >/dev/null && $CTL confirm >/dev/null
    eq "drop.conf holds the SID the config named" "grep -cxF '$sid_drop' /etc/suricata/drop.conf" "1"
    ok "disable.conf is swirlgate's generated file" "head -1 /etc/suricata/disable.conf | grep -q 'Generated by swirlgate'"
    ok "suricata-update rewrote that ET rule to a drop line" "grep -q \"^drop .*sid:$sid_drop;\" /var/lib/suricata/rules/suricata.rules"
    # suricata-update keeps a disabled rule in the file, commented out: count only live lines
    eq "and left the disabled rule out of the ruleset" "grep -c \"^[a-z].*sid:$sid_off;\" /var/lib/suricata/rules/suricata.rules" "0"
    eq "the engine reloaded its rules, it was not restarted" \
       "systemctl show -p MainPID --value swirlgate-suricata.service" "$pid_before"
    # An empty list leaves a header-only file: the old SID must not linger on disk.
    { cat $BENCH/ips.toml; printf 'drop = []\n'; } > $BENCH/tune2.toml
    $CTL apply --window 300 $BENCH/tune2.toml >/dev/null && $CTL confirm >/dev/null
    eq "drop.conf is empty now (header only)" "grep -vc '^#' /etc/suricata/drop.conf" "0"
    ok "and that ET rule is an alert again" "grep -q \"^alert .*sid:$sid_drop;\" /var/lib/suricata/rules/suricata.rules"
    # --- rule sources from the config. Two free sources named in [suricata] sources: the apply
    # renders the wanted list and /usr/lib/swirlgate/suricata-sources makes suricata-update's enabled
    # set equal to it, then starts the update unit. Take one away and it is enabled no longer.
    { cat $BENCH/tune2.toml; printf 'sources = ["et/open", "oisf/trafficid"]\n'; } > $BENCH/src.toml
    $CTL apply --window 300 $BENCH/src.toml >/dev/null && $CTL confirm >/dev/null
    eq "the rendered list holds both names" "grep -c . /run/swirlgate/suricata-sources.list" "2"
    ok "suricata-update has et/open enabled" "suricata-update list-enabled-sources | grep -q et/open"
    ok "and oisf/trafficid as well" "suricata-update list-enabled-sources | grep -q oisf/trafficid"
    ok "the ruleset was rebuilt with both sources" "test -s /var/lib/suricata/rules/suricata.rules"
    { cat $BENCH/tune2.toml; printf 'sources = ["et/open"]\n'; } > $BENCH/src2.toml
    $CTL apply --window 300 $BENCH/src2.toml >/dev/null && $CTL confirm >/dev/null
    eq "the list names one source now" "grep -c . /run/swirlgate/suricata-sources.list" "1"
    ok "et/open is still enabled" "suricata-update list-enabled-sources | grep -q et/open"
    ok "oisf/trafficid is disabled again" "! suricata-update list-enabled-sources | grep -q oisf/trafficid"
    # A paid source with no code stored: et/pro alone (et/open beside it is refused — et/pro replaces
    # it). The apply still goes through, the source is left out of what gets enabled, and doctor is
    # the place that says why.
    { cat $BENCH/tune2.toml; printf 'sources = ["et/pro"]\n'; } > $BENCH/src3.toml
    $CTL apply --window 300 $BENCH/src3.toml >/dev/null && $CTL confirm >/dev/null
    eq "the wanted list is empty without its code" "grep -c . /run/swirlgate/suricata-sources.list" "0"
    ok "et/pro was not enabled" "! suricata-update list-enabled-sources | grep -q et/pro"
    ok "doctor warns and names the command" "$CTL doctor --json | python3 -c 'import json,sys; c={x[\"name\"]: x for x in json.load(sys.stdin)}; sys.exit(c[\"suricata-sources\"][\"level\"] != \"warn\" or \"suricata-source-secret et/pro\" not in c[\"suricata-sources\"][\"fix\"])'"
    ok "the secret verb writes a root-0600 file, from stdin" "printf 'BenchCode123' | /usr/sbin/swirlgate-priv suricata-source-secret et/pro >/dev/null && stat -c '%a %U' /etc/swirlgate/sources/suricata/et_pro.secret | grep -qx '600 root'"
    ok "the code never lands in the config" "! grep -q BenchCode123 /etc/swirlgate/swirlgate.toml"
    ok "and doctor is quiet about it now" "$CTL doctor --json | python3 -c 'import json,sys; c={x[\"name\"]: x for x in json.load(sys.stdin)}; sys.exit(c[\"suricata-sources\"][\"level\"] != \"ok\")'"
    # et/pro and et/open together are refused before anything is written: the pair would load every
    # ET signature twice.
    { cat $BENCH/tune2.toml; printf 'sources = ["et/open", "et/pro"]\n'; } > $BENCH/src4.toml
    ok "apply refuses et/open next to et/pro" "$CTL validate $BENCH/src4.toml 2>&1 | grep -q 'et/pro replaces et/open'"
    # teardown after this suite: it kills the listener (it runs in the up netns) and stops the unit.
    rm -f /etc/swirlgate/suricata.local.rules $BENCH/ips-catch.txt /etc/suricata/drop.conf /etc/suricata/disable.conf
    rm -rf /etc/swirlgate/sources/suricata
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

blocklist_test() {
    echo "== DNS blocklist feeds (named feeds, cache fallback, allow list, root helper)"
    teardown >/dev/null; setup >/dev/null; install_units
    rm -rf /var/lib/swirlgate/dns-block
    rm -f /var/lib/swirlgate/dns-block.d/blocklist.conf
    install -d -m 755 /var/lib/swirlgate/dns-block.d      # dnsmasq --test in validate wants the conf-dir to exist
    mkdir -p $BENCH/feeds; umask 077; mkdir -p $BENCH/tls; umask 022
    printf 'ads.a.test\npub.test\n' > $BENCH/feeds/a.txt
    printf 'track.b.test\n' > $BENCH/feeds/b.txt
    # feeds come from a local https server (8443 is taken by the console), so "dead feed" is under
    # the suite's control; its self-signed CA is trusted for the run and removed at the end.
    # teardown after this suite.
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=benchfeeds.invalid" \
        -addext "subjectAltName=DNS:benchfeeds.invalid" \
        -keyout $BENCH/tls/k.pem -out $BENCH/tls/c.pem >/dev/null 2>&1
    cp $BENCH/tls/c.pem /usr/local/share/ca-certificates/swirlgate-bench-feeds.crt; update-ca-certificates >/dev/null
    grep -q benchfeeds.invalid /etc/hosts || echo "127.0.0.1 benchfeeds.invalid" >> /etc/hosts
    cat > $BENCH/feedserver.py <<'PY'
import http.server, os, ssl, sys
os.chdir(sys.argv[1])
s = http.server.HTTPServer(("127.0.0.1", 18443), http.server.SimpleHTTPRequestHandler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[2], sys.argv[3])
s.socket = ctx.wrap_socket(s.socket, server_side=True)
s.serve_forever()
PY
    # an interrupted run (Ctrl-C, dropped ssh) must not leave the CA trusted, the hosts entry or
    # an orphan on 18443
    trap 'kill $(cat $BENCH/feed.pid 2>/dev/null) 2>/dev/null; rm -f /usr/local/share/ca-certificates/swirlgate-bench-feeds.crt $BENCH/feed.pid; sed -i "/benchfeeds.invalid/d" /etc/hosts; update-ca-certificates >/dev/null 2>&1' EXIT
    feedsrv() { python3 $BENCH/feedserver.py $BENCH/feeds $BENCH/tls/c.pem $BENCH/tls/k.pem >$BENCH/feed.log 2>&1 & echo $! > $BENCH/feed.pid; sleep 1; }
    feedstop() { kill $(cat $BENCH/feed.pid 2>/dev/null) 2>/dev/null; rm -f $BENCH/feed.pid; sleep 1; }
    restart_dns() { systemctl reset-failed swirlgate-dnsmasq.service swirlgate-blocklist.service 2>/dev/null
                    systemctl restart swirlgate-dnsmasq.service; sleep 2; }
    { cat $BENCH/bench.toml; printf '\n[[dns.feed]]\nname = "fa"\nurl = "https://benchfeeds.invalid:18443/a.txt"\n\n[[dns.feed]]\nname = "fb"\nurl = "https://benchfeeds.invalid:18443/b.txt"\n'; } > $BENCH/bl.toml
    feedsrv
    ok "the local feed server answers and its CA is trusted" "curl -sf https://benchfeeds.invalid:18443/a.txt | grep -q ads.a.test"
    $CTL apply --window 300 $BENCH/bl.toml >/dev/null && $CTL confirm >/dev/null
    ok "the root helper fetches both feeds and prints state" "sudo -u swirlgate swirlgate priv blocklist-update | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d[\"feeds\"][\"fa\"][\"entries\"] == 2 and d[\"feeds\"][\"fb\"][\"entries\"] == 1'"
    restart_dns
    dhcp c_home >/dev/null
    eq "feed fa's name answers NXDOMAIN" "in_ c_home dig +time=2 +tries=1 @192.168.40.1 ads.a.test | grep -o 'status: [A-Z]*'" "status: NXDOMAIN"
    eq "feed fb's name answers NXDOMAIN" "in_ c_home dig +time=2 +tries=1 @192.168.40.1 track.b.test | grep -o 'status: [A-Z]*'" "status: NXDOMAIN"
    eq "subdomains of a blocked name too" "in_ c_home dig +time=2 +tries=1 @192.168.40.1 x.ads.a.test | grep -o 'status: [A-Z]*'" "status: NXDOMAIN"
    ok "other names still resolve" "in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 nas.example.org | grep -q 192.168.50.6"
    echo "-- a dead feed falls back to its cache"
    feedstop
    ok "the update succeeds with the server down" "sudo -u swirlgate swirlgate priv blocklist-update >/dev/null"
    eq "state: fa came from the cache, error recorded" "python3 -c 'import json;d=json.load(open(\"/var/lib/swirlgate/dns-block/state.json\"))[\"feeds\"][\"fa\"];print(d[\"from_cache\"] and bool(d[\"error\"]))'" "True"
    eq "ads.a.test is still blocked" "in_ c_home dig +time=2 +tries=1 @192.168.40.1 ads.a.test | grep -o 'status: [A-Z]*'" "status: NXDOMAIN"
    echo "-- a dead feed with no cache is skipped, not a freeze"
    printf 'ads.a.test\npub.test\nfresh.a.test\n' > $BENCH/feeds/a.txt
    feedsrv
    { cat $BENCH/bl.toml; printf '\n[[dns.feed]]\nname = "fc"\nurl = "https://benchfeeds.invalid:18443/gone.txt"\n'; } > $BENCH/bl2.toml
    $CTL apply --window 300 $BENCH/bl2.toml >/dev/null && $CTL confirm >/dev/null
    ok "the build runs (exit 0) with the uncached feed dead" "sudo -u swirlgate swirlgate priv blocklist-update >/dev/null"
    eq "state: fc is an error with no cache" "python3 -c 'import json;d=json.load(open(\"/var/lib/swirlgate/dns-block/state.json\"))[\"feeds\"][\"fc\"];print(bool(d[\"error\"]) and not d[\"from_cache\"])'" "True"
    eq "the other feed was updated: fresh.a.test is blocked" "in_ c_home dig +time=2 +tries=1 @192.168.40.1 fresh.a.test | grep -o 'status: [A-Z]*'" "status: NXDOMAIN"
    echo "-- a feed edited to a much shorter list adopts it"
    for i in $(seq 1 50); do echo "long$i.a.test"; done > $BENCH/feeds/long.txt
    printf 'short.a.test\n' > $BENCH/feeds/short.txt
    sed 's|/a\.txt"|/long.txt"|' $BENCH/bl2.toml > $BENCH/bl-long.toml
    $CTL apply --window 300 $BENCH/bl-long.toml >/dev/null && $CTL confirm >/dev/null
    swirlgate priv blocklist-update >/dev/null
    ok "the long list is in the build" "grep -q 'local=/long50.a.test/' /var/lib/swirlgate/dns-block.d/blocklist.conf"
    sed 's|/a\.txt"|/short.txt"|' $BENCH/bl2.toml > $BENCH/bl-short.toml
    $CTL apply --window 300 $BENCH/bl-short.toml >/dev/null && $CTL confirm >/dev/null
    ok "after the edit the long list holds until the next fetch" "grep -q 'local=/long50.a.test/' /var/lib/swirlgate/dns-block.d/blocklist.conf"
    swirlgate priv blocklist-update >/dev/null
    ok "then the short one is in the build" "grep -q 'local=/short.a.test/' /var/lib/swirlgate/dns-block.d/blocklist.conf"
    no "and the long one is not" "grep -q 'long50.a.test' /var/lib/swirlgate/dns-block.d/blocklist.conf"
    $CTL apply --window 300 $BENCH/bl2.toml >/dev/null && $CTL confirm >/dev/null
    swirlgate priv blocklist-update >/dev/null
    echo "-- the allow list lands through Apply, without the feed server"
    feedstop
    sed 's/^rebind_domains = .*/&\nallow = ["pub.test"]/' $BENCH/bl2.toml > $BENCH/bl3.toml
    grep -q 'allow = ' $BENCH/bl3.toml || echo "WARN: allow not set"
    PID1=$(systemctl show -p MainPID --value swirlgate-dnsmasq.service)
    $CTL apply --window 300 $BENCH/bl3.toml >/dev/null && $CTL confirm >/dev/null
    sleep 2       # no manual restart: the blocklist changed and dnsmasq.conf did not, so Apply itself
                  # must have try-restarted dnsmasq — restarting by hand here would hide that
    PID2=$(systemctl show -p MainPID --value swirlgate-dnsmasq.service)
    ok "Apply restarted dnsmasq itself" "[ '$PID1' != 0 ] && [ '$PID1' != '$PID2' ] && [ '$PID2' != '0' ]"
    eq "the allowed name resolves (rebuilt from caches, offline)" "in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 pub.test" "9.9.9.9"
    eq "the rest of the list stays blocked" "in_ c_home dig +time=2 +tries=1 @192.168.40.1 ads.a.test | grep -o 'status: [A-Z]*'" "status: NXDOMAIN"
    feedstop; rm -rf $BENCH/tls $BENCH/feeds
    rm -f /usr/local/share/ca-certificates/swirlgate-bench-feeds.crt; update-ca-certificates >/dev/null
    sed -i '/benchfeeds.invalid/d' /etc/hosts
    trap - EXIT
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

vlan_test() {
    echo "== VLANs (lan6 as a trunk: guest = VLAN 20 in zone home, cams = VLAN 30 in zone iot)"
    teardown >/dev/null; setup >/dev/null; install_units
    { cat $BENCH/bench.toml; cat <<'TOML'

[[vlan]]
name = "guest"
port = "lan6"
id = 20

[[vlan]]
name = "cams"
port = "lan6"
id = 30

[[network]]
name = "guest"
ports = ["guest"]
address = "10.20.0.1/24"
zone = "home"

[[network]]
name = "cams"
ports = ["cams"]
address = "10.30.0.1/24"
zone = "iot"

[dhcp.guest]
[dhcp.cams]
TOML
    } > $BENCH/vlan.toml
    $CTL apply --window 300 $BENCH/vlan.toml >/dev/null && $CTL confirm >/dev/null
    systemctl restart swirlgate-dnsmasq.service; sleep 3
    eq "guest is VLAN 20 on lan6" "ip -d -o link show guest | grep -o 'vlan protocol 802.1Q id [0-9]*'" "vlan protocol 802.1Q id 20"
    ok "lan6 is up as a trunk" "ip link show lan6 | grep -q 'state UP'"
    for v in 20 30; do
        in_ c_spare ip link add link c0 name c0.$v type vlan id $v; in_ c_spare ip link set c0.$v up
    done
    vdhcp() { in_ c_spare busybox udhcpc -i "$1" -n -q -t 4 -T 2 -s $REPO/tests/vm/udhcpc.sh; }
    ok "tagged 20 gets a guest lease" "vdhcp c0.20 && in_ c_spare ip -4 addr show c0.20 | grep -q 'inet 10.20.0.'"
    ok "tagged 30 gets a cams lease" "vdhcp c0.30 && in_ c_spare ip -4 addr show c0.30 | grep -q 'inet 10.30.0.'"
    no "untagged on the trunk gets nothing" "vdhcp c0"
    # The fake upstream routes only 192.168.0.0/16 back to swirlgate.
    in_ up ip route replace 10.20.0.0/24 via 100.64.0.2; in_ up ip route replace 10.30.0.0/24 via 100.64.0.2
    in_ c_spare ip route replace 198.51.100.0/24 via 10.20.0.1 dev c0.20
    ok "guest (home zone) reaches the internet" "in_ c_spare nc -z -w2 198.51.100.1 80"
    in_ c_spare ip route replace 198.51.100.0/24 via 10.30.0.1 dev c0.30
    ok "cams (iot zone) reaches the internet" "in_ c_spare nc -z -w2 198.51.100.1 80"
    ok "the firewall sees the VLAN device" "nft list chain inet swirlgate input | grep -q '\"cams\"'"
    echo "-- changing a VLAN id recreates the device"
    sed 's/^id = 30$/id = 31/' $BENCH/vlan.toml > $BENCH/vlan2.toml
    $CTL apply --window 300 $BENCH/vlan2.toml >/dev/null && $CTL confirm >/dev/null; sleep 3
    eq "cams is now VLAN 31" "ip -d -o link show cams | grep -o 'vlan protocol 802.1Q id [0-9]*'" "vlan protocol 802.1Q id 31"
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

ntp_test() {
    echo "== NTP (chrony; home answered, iot not)"
    teardown >/dev/null; setup >/dev/null; install_units
    rm -f /tmp/ntpsrv.*
    { cat $BENCH/bench.toml; printf '\n[ntp]\nservers = ["100.64.0.1"]\nserve = ["home"]\n'; } > $BENCH/ntp.toml
    $CTL apply --window 300 $BENCH/ntp.toml >/dev/null && $CTL confirm >/dev/null
    systemctl restart swirlgate-dnsmasq.service; sleep 3
    ok "sources drop-in written" "grep -q 'server 100.64.0.1 iburst prefer' /etc/chrony/sources.d/swirlgate.sources"
    ok "allow drop-in written" "grep -q 'allow 192.168.40.0/24' /etc/chrony/conf.d/swirlgate.conf"
    ok "chrony knows the configured server" "chronyc -n sources | grep -q 100.64.0.1"
    ok "the Debian pool stays as a fallback" "chronyc -n sources | grep -qv 100.64.0.1"
    dhcp c_home >/dev/null; dhcp c_iot >/dev/null
    eq "DHCP tells home clients to use swirlgate (option 42)" "cat /tmp/ntpsrv.c0.c_home" "192.168.40.1"
    no "iot gets no NTP server" "test -s /tmp/ntpsrv.c0.c_iot"
    ok "home client gets an NTP answer from swirlgate" "in_ c_home python3 $REPO/tests/vm/sntp.py 192.168.40.1"
    no "iot client gets none" "in_ c_iot python3 $REPO/tests/vm/sntp.py 192.168.30.1"
    echo "-- section removed: back to Debian's defaults"
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null; sleep 2
    no "drop-ins removed" "ls /etc/chrony/sources.d/swirlgate.sources /etc/chrony/conf.d/swirlgate.conf"
    no "chrony no longer has the server" "chronyc -n sources | grep -q 100.64.0.1"
    ok "chrony still running" "systemctl is-active chrony.service"
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

chrony_online() {   # a source that just came online is counted under its first burst, not under online
    chronyc activity | awk '/ sources (online|doing burst \(return to online\))$/ { on += $1 } / sources (offline|doing burst \(return to offline\))$/ { off += $1 } END { exit !(on > 0 && off == 0) }'
}
hooks_refused_nothing() {   # what the ppp hooks printed
    ok "$1: the hooks ran and logged" "test -s /var/log/ppp-ipupdown.log"
    no "$1: no hook was refused anything" "grep -iE 'read-only file system|operation not permitted|permission denied|bad system call|no such file' /var/log/ppp-ipupdown.log"
}
isp_up() {   # the ISP: pppoe-server on u0, "$1" the DNS server it hands out
    sed -i '/# swirlgate-bench$/d' /etc/ppp/chap-secrets
    echo '"benchuser" * "benchpass" * # swirlgate-bench' >> /etc/ppp/chap-secrets
    printf 'require-chap\nnodefaultroute\nlcp-echo-interval 10\nlcp-echo-failure 2\nmtu 1492\nmru 1492\nms-dns %s\n' "$1" > $BENCH/srv.options
    in_ up /usr/sbin/pppoe-server -I u0 -L 10.64.0.1 -R 10.64.0.10 -N 2 -O $BENCH/srv.options
}
isp_dns() { sed -i "s/^ms-dns .*/ms-dns $1/" $BENCH/srv.options; }   # from the next session on
plain_resolver() {
    # The step that writes /etc/resolv.conf stands aside while systemd-resolved runs or its resolvconf is there, and an
    # installed box has neither: a plain file and no resolvconf for the length of the suite (teardown restores)
    if systemctl is-active -q systemd-resolved; then
        cp -P /etc/resolv.conf $BENCH/resolv.saved; cat /etc/resolv.conf > $BENCH/resolv.text
        systemctl stop systemd-resolved; rm /etc/resolv.conf; cp $BENCH/resolv.text /etc/resolv.conf; chmod 644 /etc/resolv.conf
        if [ -e /usr/sbin/resolvconf ]; then mv /usr/sbin/resolvconf $BENCH/resolvconf.saved; fi
    fi
    rm -f /etc/resolv.conf.pppd-backup.ppp-*
    cp /etc/resolv.conf $BENCH/resolv.plain
}
# The control group is joined by hand: `nsenter --join-cgroup` (util-linux 2.41) puts another file in the place of standard
# input, and a check whose question comes on stdin (the list of sockets) then asks nothing.
inside() (   # unit, command…: run it where the unit's main process is, as its user, with its groups and capabilities (not its seccomp)
    pid=$(systemctl show -p MainPID --value "$1") cg=/sys/fs/cgroup$(systemctl show -p ControlGroup --value "$1"); shift
    uid=$(pstat $pid Uid) gid=$(pstat $pid Gid) groups=$(sed -n 's/^Groups:[[:space:]]*//p' /proc/$pid/status | xargs | tr ' ' ,)
    if [ -n "$groups" ]; then groups=--groups=$groups; else groups=--clear-groups; fi
    ambient=; [ "$(pstat $pid CapAmb)" = 0000000000000000 ] || ambient="--inh-caps=-all,+net_admin,+net_raw --ambient-caps=-all,+net_admin,+net_raw"
    echo $BASHPID > "$cg/cgroup.procs" || exit 125
    exec nsenter -t "$pid" -a setpriv --reuid=$uid --regid=$gid $groups --bounding-set=-all,+net_admin,+net_raw $ambient --no-new-privs "$@"
)
tries() { local unit=$1; shift; inside "$unit" python3 - "$@" < $REPO/tests/vm/pppd_inside.py; }      # what a taken-over pppd would
reachable() {   # unit; paths on stdin: the sockets among them a connect() from inside gets to
    inside "$1" python3 -c 'import socket, sys
for path in sys.stdin.read().split():
    for kind in (socket.SOCK_STREAM, socket.SOCK_SEQPACKET, socket.SOCK_DGRAM):
        try:
            socket.socket(socket.AF_UNIX, kind).connect(path); print(path); break
        except OSError: pass'
}
reachable_sockets() {   # unit: the same of all the host's listening sockets
    ss -xlH | awk '{print $5}' | grep '^/' | sort -u > $BENCH/sockets
    reachable "$1" < $BENCH/sockets
}
confined() {   # unit: a taken-over pppd gets no root from the box
    local f
    ok "the control: the host itself may ask systemd" "systemd-run --quiet --wait true"
    no "$1: systemd-run from inside" "inside $1 systemd-run --quiet --wait true"
    no "$1: systemctl restart from inside" "inside $1 systemctl restart systemd-timesyncd.service"
    no "$1: busctl from inside" "inside $1 busctl list"
    eq "$1: the control: what a process inside is given on stdin arrives" "echo given | inside $1 cat" "given"
    # a socket of the host in the one directory the unit shares with it
    f=/run/swirlgate/uplink-dns/.bench.sock
    python3 -c 'import os, socket, sys, time; s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); os.chmod(sys.argv[1], 0o666); s.listen(); time.sleep(30)' $f &
    eq "$1: the control: a socket it does share is found, and one that is not there is not" \
       "wait_for 5 'test -S $f'; printf '%s\\n' $f $f.none | reachable $1" "$f"
    kill $!; rm -f $f
    eq "$1: none of the host's sockets is reachable from inside" "reachable_sockets $1" ""
    ok "the control: the host had sockets to try" "[ \$(wc -l < $BENCH/sockets) -gt 5 ]"
    eq "$1: no other process is seen from inside" "inside $1 cat /proc/1/comm" "pppd"
    no "$1: no way into another process's /run" "inside $1 sh -c 'ls -d /proc/[0-9]*/root/run/systemd/private'"
    for f in /etc /etc/cron.d /etc/ppp /etc/ppp/ip-up.d /etc/systemd/system /usr /usr/bin /var/lib/swirlgate /var/log /root /dev /dev/shm /sys/kernel; do
        no "$1: no file can be made in $f" "inside $1 sh -c '{ : > $f/bench-probe; } 2>/dev/null'"
    done
    for f in / /dev /dev/shm /sys /sys/kernel/debug /proc/sys; do      # the mount itself: the mode bits of /sys would refuse too
        eq "$1: $f is mounted read-only" "inside $1 awk -v at=$f '\$5 == at { o = \$6 } END { print substr(o, 1, 3) }' /proc/self/mountinfo" "ro,"
    done
    for f in /proc/sys/kernel/core_pattern /proc/sys/kernel/modprobe /sys/kernel/uevent_helper /etc/passwd /etc/shadow /etc/resolv.conf; do
        no "$1: $f cannot be written" "inside $1 sh -c ': >> $f'"        # opened, not asked for: access() leaves capabilities out
    done
    setsid -f script -qfc 'tty > /run/swirlgate-bench/pts; sleep 20' /dev/null </dev/null >/dev/null 2>&1     # someone's login, as root
    wait_for 5 "test -s $BENCH/pts"
    ok "the control: root on the host opens another terminal" "python3 -c 'import os,sys; os.open(sys.argv[1], os.O_RDWR | os.O_NOCTTY)' \$(cat $BENCH/pts)"
    for f in $(cat $BENCH/pts) /dev/ptmx /dev/tty0 /dev/kmsg; do
        no "$1: $f cannot be opened" "inside $1 python3 -c 'import os,sys; os.open(sys.argv[1], os.O_RDWR | os.O_NOCTTY)' $f"
    done
    for f in /dev/ppp /dev/null; do
        ok "$1: $f can" "inside $1 python3 -c 'import os,sys; os.open(sys.argv[1], os.O_RDWR)' $f"
    done
    eq "systemd's debug shell is masked: a forged device event could start it" "systemctl is-enabled debug-shell.service" "masked"
    inside "$1" sh -c 'mkdir -p /run/systemd/system && : > /run/systemd/system/bench-probe.service; : > /run/swirlgate/bench-probe'
    no "$1: what it makes in /run is not in the host's" "ls /run/systemd/system/bench-probe.service /run/swirlgate/bench-probe"
    ok "$1: the session's forwarding switch can be written" "inside $1 sh -c 'cat /proc/sys/net/ipv4/conf/ppp-wan/forwarding > /proc/sys/net/ipv4/conf/ppp-wan/forwarding'"
    ok "$1: so can the notes" "inside $1 sh -c ': > /run/swirlgate/uplink-dns/.bench-probe && rm /run/swirlgate/uplink-dns/.bench-probe'"
}
no_root_left() {   # unit, its password file: a taken-over pppd has the network and nothing of what uid 0 gives
    local unit=$1 secret=$2 pid f dir forged=/devices/virtual/mem/full at="" planted=() probe=bench-uid0-$$
    pid=$(systemctl show -p MainPID --value $unit)
    eq "$unit: the control: what is tried from inside has pppd's own user, groups and capabilities" \
       "inside $unit grep -E '^(Uid|Gid|Groups|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs):' /proc/self/status | xargs" \
       "$(grep -E '^(Uid|Gid|Groups|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs):' /proc/$pid/status | xargs)"
    echo "-- $unit: files"
    for dir in /etc/swirlgate /etc/swirlgate/wireguard /etc/swirlgate/openvpn /etc/swirlgate/sources /var/lib/swirlgate \
               /var/lib/swirlgate/console-keys /etc/ssl/private /etc/ppp /etc/ppp/peers /etc/systemd/network; do
        [ -d $dir ] || continue
        f=$dir/.bench-root-only; (umask 077; echo secret > $f); planted+=("$f")
    done
    chgrp dip /etc/ppp/peers/.bench-root-only; chmod 640 /etc/ppp/peers/.bench-root-only
    for f in "${planted[@]}" /etc/shadow /etc/ssh/ssh_host_ed25519_key /etc/ppp/chap-secrets /var/lib/swirlgate/console/tls.key; do
        ok "the control: $f is there and is not for everyone" "test -s $f && ! setpriv --reuid=65534 --regid=65534 --clear-groups cat $f"
        no "$unit: $f cannot be read" "inside $unit cat $f"
    done
    at=$(tries $unit readable | sort | awk 'NR <= 12 { print } END { if (NR > 12) print "and", NR - 12, "more" }' | xargs)
    eq "$unit: of all files an ordinary user cannot read, its own session's password is the only one it can" "echo '$at'" \
       "$secret /run/credentials/$unit/pppoe.secret"
    rm -f "${planted[@]}"
    echo "-- $unit: device events"
    printf '[Service]\nType=oneshot\nExecStart=/usr/bin/touch %s/forged\n' $BENCH > /run/systemd/system/bench-forged.service
    systemctl daemon-reload; rm -f $BENCH/forged
    eq "$unit: a forged device event can be sent from inside" "tries $unit forge $forged bench-forged.service" "sent"
    sleep 3
    no "$unit: and starts no unit" "test -e $BENCH/forged"
    # the same event from a uid 0 with no capability but the one it takes to send it. A device systemd knows by now asks for nothing
    [ ! -e $BENCH/forged ] || { rm -f $BENCH/forged; forged=/devices/virtual/mem/zero; }
    setpriv --bounding-set=-all,+net_admin python3 $REPO/tests/vm/pppd_inside.py forge $forged bench-forged.service >/dev/null
    ok "the control: the same event from uid 0 does" "wait_for 5 test -e $BENCH/forged"
    rm -f /run/systemd/system/bench-forged.service $BENCH/forged; systemctl daemon-reload
    echo "-- $unit: sockets that trust uid 0"
    python3 $REPO/tests/vm/pppd_inside.py serve $probe & f=$!; sleep 1
    eq "the control: a server that trusts uid 0 serves root" "python3 $REPO/tests/vm/pppd_inside.py ask $probe" "at your service"
    eq "$unit: and does not take it for root, where it can reach one (an abstract socket)" "tries $unit ask $probe" "not root"
    kill $f
    eq "$unit: none of the host's sockets is reachable from inside" "reachable_sockets $unit" ""
}
without_root() {     # one session up: what a pppd that is not root needs of the box, and what is there when that is missing
    local d=/run/swirlgate/uplink-dns hook=/etc/ppp/ip-up.d/bench-mine t
    echo "-- a note another user's hook left half-way"
    systemctl stop swirlgate-uplink-dns.path; rm -f $d/ppp-wan $d/.changed; echo "nameserver 198" > $d/.ppp-wan.tmp
    note up 10.64.0.1
    eq "one of root's does not stop pppd's user" "cat $d/ppp-wan; stat -c %U $d/ppp-wan; ls -A $d | grep -c tmp" "nameserver 10.64.0.1
swirlgate-ppp
0"
    rm -f $d/ppp-wan $d/.changed $d/.ppp-wan.tmp; setpriv --reuid=swirlgate-ppp --regid=swirlgate-ppp --clear-groups sh -c "echo 'nameserver 198' > $d/.ppp-wan.tmp"
    PPP_IFACE=ppp-wan DNS1=10.64.0.1 DNS2='' setpriv --bounding-set=-all,+net_admin,+net_raw sh /etc/ppp/ip-up.d/swirlgate-uplink-dns
    eq "one of pppd's user does not stop a session of an older version, root without the right to write everywhere" \
       "cat $d/ppp-wan; stat -c %U $d/ppp-wan; ls -A $d | grep -c tmp" "nameserver 10.64.0.1
root
0"
    systemctl start swirlgate-uplink-dns.path
    echo "-- an owner's script for root alone"
    printf '#!/bin/sh\n[ "$PPP_IFACE" = ppp-wan ] || exit 0      # the fake ISP runs it too\necho ran >> /run/swirlgate/uplink-dns/.bench-ran\nsetpriv --reuid=65534 true 2>/dev/null && echo gave-up >> /run/swirlgate/uplink-dns/.bench-ran\nexit 0\n' > $hook
    chmod 700 $hook; systemctl restart swirlgate-pppoe.service
    ok "the session comes up" "wait_for 40 session_new 10.64.0.1"
    no "without the script" "test -e $d/.bench-ran"
    ok "which the doctor says" "$CTL doctor --json | grep -q 'passes over what that user may not run or read: $hook'"
    chmod 755 $hook; systemctl restart swirlgate-pppoe.service; wait_for 40 session_new 10.64.0.1
    eq "opened, it runs, and is refused when it asks to be another user" "cat $d/.bench-ran" "ran"
    ok "and the doctor is content" "$CTL doctor --json | grep -q 'pppd can run and read what is kept for it'"
    rm -f $hook $d/.bench-ran
    echo "-- the user is not there: an upgrade that was cut off before its last step"
    systemctl stop swirlgate-pppoe.service; userdel swirlgate-ppp; groupdel swirlgate-ppp 2>/dev/null
    no "the control: there is no such user or group" "getent passwd swirlgate-ppp || getent group swirlgate-ppp"
    systemctl start swirlgate-pppoe.service
    ok "the session's start makes it and dials" "wait_for 40 session_new 10.64.0.1"
    eq "as the package does: no shell, no home, no password" "getent passwd swirlgate-ppp | cut -d: -f6,7; passwd -S swirlgate-ppp | cut -d' ' -f2" "/nonexistent:/usr/sbin/nologin
L"
    eq "its pppd may run Debian's by the group dip" "id -nG $(id -u swirlgate-ppp); sed -n 's/^Groups:[[:space:]]*//p' /proc/\$(systemctl show -p MainPID --value swirlgate-pppoe.service)/status | tr ' ' '\n' | grep -cx \$(getent group dip | cut -d: -f3)" "swirlgate-ppp
1"
    echo "-- the device's node is not there, and comes with the module"
    udevadm control --reload          # the rule names the group by its number, and it has another now
    systemctl stop swirlgate-pppoe.service; pkill -x pppoe-server; in_ up pkill pppd; sleep 2
    wait_for 20 'for m in pppoe pppox ppp_async ppp_deflate bsd_comp ppp_mppe ppp_generic; do modprobe -r $m; done; ! lsmod | grep -q ^ppp_generic'
    rm -f /dev/ppp
    no "the control: neither module nor node" "lsmod | grep -q ^ppp_generic || test -e /dev/ppp"
    modprobe ppp_generic; udevadm settle
    eq "udev opens it to pppd's group" "stat -c '%a %U %G' /dev/ppp" "660 root swirlgate-ppp"
    isp_up 10.64.0.1; systemctl start swirlgate-pppoe.service
    ok "and the session dials" "wait_for 60 session_new 10.64.0.1"
}
pppoe_sandbox_test() {      # the part of `pppoe` about what pppd can reach, alone
    echo "== what a taken-over pppd can reach"
    teardown >/dev/null; setup >/dev/null; install_units
    isp_up 10.64.0.1; pppoe_config; plain_resolver
    printf 'benchpass\n' | /usr/sbin/swirlgate-priv pppoe-password >/dev/null
    $CTL apply --window 300 $BENCH/pppoe.toml >/dev/null && $CTL confirm >/dev/null
    ok "the session is up" "wait_for 40 session_is 10.64.0.1"
    sandboxed swirlgate-pppoe.service 0000000000003000 user
    confined swirlgate-pppoe.service
    no_root_left swirlgate-pppoe.service /etc/swirlgate/pppoe.secret
    without_root
    sed -i '/# swirlgate-bench$/d' /etc/ppp/chap-secrets; rm -f /etc/swirlgate/pppoe.secret
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}
pppoe_line_test() {
    echo "== a PPPoE line with IPv6, on a tagged VLAN with a cloned MAC and an MTU of its own"
    teardown >/dev/null; setup >/dev/null; install_units
    in_ up ip link add link u0 name u0.35 type vlan id 35; in_ up ip link set u0.35 up
    isp_up 10.64.0.1; pkill -x pppoe-server
    printf '+ipv6\nipv6 ::1,::2\n' >> $BENCH/srv.options
    in_ up /usr/sbin/pppoe-server -I u0.35 -L 10.64.0.1 -R 10.64.0.10 -N 2 -O $BENCH/srv.options
    python3 - <<PY
import sys; sys.path.insert(0, "$REPO")
from pathlib import Path
from swirlgate import config
cfg, _ = config.load(Path("$BENCH/bench.toml"))
cfg.vlans.append(config.Vlan(name="isp", port="lan1", id=35))
next(p for p in cfg.ports if p.name == "lan1").clone_mac = "02:00:00:00:35:35"
w = cfg.network("wan"); w.proto, w.address, w.gateway, w.username, w.ports, w.mtu = "pppoe", None, None, "benchuser", ["isp"], 1480
w.ipv6, w.pd_length = "dhcpv6", 56
cfg.network("home").ipv6, cfg.network("home").subnet_id = "delegated", 1
cfg.routes = []; cfg.zone("wan").masquerade = True
Path("$BENCH/line.toml").write_text(config.dumps(cfg))
PY
    printf 'benchpass\n' | /usr/sbin/swirlgate-priv pppoe-password >/dev/null
    $CTL apply --window 300 $BENCH/line.toml >/dev/null && $CTL confirm >/dev/null
    ok "the session is up over the VLAN" "wait_for 40 \"ip -4 addr show ppp-wan | grep -q 'inet 10.64'\""
    local pid; pid=$(systemctl show -p MainPID --value swirlgate-pppoe.service)
    no "its pppd is not root" "[ \"\$(pstat $pid Uid)\" = 0 ]"
    ok "its packets carry the cloned MAC" "ip link show isp | grep -q 02:00:00:00:35:35 && journalctl -u swirlgate-pppoe.service -n 50 -o cat | grep -q 'via interface isp'"
    ok "and the PPP device the network's MTU" "ip link show ppp-wan | grep -q 'mtu 1480 '"
    ok "IPv6CP gave it a link-local address" "wait_for 20 \"ip -6 addr show ppp-wan scope link | grep -q 'fe80::.* peer fe80::'\""
    in_ up sysctl -qw net.ipv6.conf.all.forwarding=1; in_ up ip addr add 2001:db8:ffff::1/128 dev lo
    install -m 755 /usr/sbin/kea-dhcp6 /usr/local/sbin/kea-dhcp6-bench; mkdir -p $BENCH/kea
    line_isp6; dhcp c_home >/dev/null
    ok "networkd got a prefix over the session, home has its /64" "wait_for 60 \"ip -6 -o addr show dev lan3 scope global | grep -Eq 'inet6 2001:db8:1[0-9a-f]{2}:[0-9a-f]*1::1/64'\""
    ok "and the IPv6 default route goes out by it" "ip -6 route show default | grep -q 'dev ppp-wan'"
    ok "a client reaches the IPv6 internet through it" "v6_wait c_home 'inet6 2001:db8:1' 30; wait_for 10 'in_ c_home ping -6 -c1 -W3 2001:db8:ffff::1'"
    local i good=0
    for i in 1 2 3; do
        in_ up pkill -f 'pppd.*10.64.0.1'; in_ up pkill -f kea-dhcp6-bench; in_ up pkill radvd
        wait_for 30 "! ip -4 addr show ppp-wan | grep -q 'inet 10.64'"; wait_for 60 "ip -4 addr show ppp-wan | grep -q 'inet 10.64'"
        wait_for 20 "ip -6 addr show ppp-wan scope link | grep -q 'fe80::'"; line_isp6
        if wait_for 60 'in_ c_home ping -6 -c1 -W3 2001:db8:ffff::1'; then good=$((good+1)); fi
    done
    eq "after each of three redials by the same pppd IPv6 works again" "echo $good \$(systemctl show -p MainPID --value swirlgate-pppoe.service)" "3 $pid"
    refusals swirlgate-pppoe.service "$(date +%s -d '-10 min')"
    sed -i '/# swirlgate-bench$/d' /etc/ppp/chap-secrets
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    rm -f /etc/swirlgate/pppoe.secret; teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}
line_isp6() {   # the ISP's side of the session that is up: router advertisements, DHCPv6 and the delegated prefix's route
    local dev; dev=$(in_ up ip -4 -o addr show | grep "peer $(ip -4 -o addr show ppp-wan | awk '{print $4}')/" | awk '{print $2}' | head -1)
    # kea takes the address of the other end for this one's on a point-to-point device, and cannot bind it: a plain one instead
    in_ up ip -6 addr flush dev "$dev" scope link; in_ up ip -6 addr add fe80::1/64 dev "$dev" nodad
    printf 'interface %s { AdvSendAdvert on; UnicastOnly off; MinRtrAdvInterval 3; MaxRtrAdvInterval 6; AdvManagedFlag on; AdvOtherConfigFlag on; };\n' "$dev" > $BENCH/radvd.conf
    in_ up radvd -C $BENCH/radvd.conf -p $BENCH/radvd.pid -u root
    cat > $BENCH/kea6.json <<CONF
{"Dhcp6": {"interfaces-config": {"interfaces": ["$dev"], "service-sockets-max-retries": 100, "service-sockets-retry-wait-time": 1000},
  "lease-database": {"type": "memfile", "persist": false},
  "subnet6": [{"id": 1, "subnet": "2001:db8:0:ff::/64", "interface": "$dev", "pools": [{"pool": "2001:db8:0:ff::100-2001:db8:0:ff::1ff"}],
    "pd-pools": [{"prefix": "2001:db8:100::", "prefix-len": 40, "delegated-len": 56}]}],
  "loggers": [{"name": "kea-dhcp6", "output-options": [{"output": "stdout"}], "severity": "INFO"}]}}
CONF
    in_ up env KEA_PIDFILE_DIR=$BENCH/kea KEA_LOCKFILE_DIR=$BENCH/kea sh -c "kea-dhcp6-bench -c $BENCH/kea6.json >$BENCH/kea6.log 2>&1 &"
    in_ up ip -6 route replace 2001:db8:100::/40 dev "$dev"
}
session_is() {   # the DNS server the session was given: it is in dnsmasq's file and in resolv.conf, alone, and chrony is online
    [ "$(grep ^nameserver /run/swirlgate/uplink-resolv.conf)" = "nameserver $1" ] && [ "$(grep ^nameserver /etc/resolv.conf)" = "nameserver $1" ] \
        && chrony_online
}
# After a restart of the session's unit. session_is alone is still true of the session before: the step has not looked yet. The
# unit's stop waits until that session's device is gone, so an address is the new one's. The fake ISP holds a session's slot for
# some seconds and has two: a restart soon after another is refused at first, and pppd asks again five seconds later.
session_new() { ip -4 addr show ppp-wan | grep -q 'inet 10.64' && session_is "$1"; }
resolver_whole() {   # /etc/resolv.conf is the session's with one copy of the plain one beside it, or the plain one alone
    local beside; beside=$(ls -A /etc | grep -E '^[.]?resolv[.]conf[.]')
    if grep -q '^# PPP: ' /etc/resolv.conf; then
        [ "$beside" = resolv.conf.pppd-backup.ppp-wan ] && cmp /etc/$beside $BENCH/resolv.plain
    else
        [ -z "$beside" ] && cmp /etc/resolv.conf $BENCH/resolv.plain
    fi
}
session_gone() { ! grep -q ^nameserver /run/swirlgate/uplink-resolv.conf && cmp -s /etc/resolv.conf $BENCH/resolv.plain; }
note() {   # up|down, server: what pppd runs at a session's change, by hand
    PPP_IFACE=ppp-wan DNS1=${2:-} DNS2='' setpriv --reuid=swirlgate-ppp --regid=swirlgate-ppp --clear-groups sh /etc/ppp/ip-$1.d/swirlgate-uplink-dns
}
hostile_note() {   # what, how to make it ($n is its path): ignored, one line said, nothing else moves
    local n=/run/swirlgate/uplink-dns/ppp-wan t
    rm -rf /run/swirlgate/uplink-dns/*; journalctl --sync; t=$(date +%s.%N)
    eval "$2"; : > /run/swirlgate/uplink-dns/.changed
    ok "$1: the note was looked at" "wait_for 20 '! test -e /run/swirlgate/uplink-dns/.changed'"
    sleep 1.5; journalctl --sync
    ok "$1: nothing of it is used" session_gone
    eq "$1: one line in the journal" "journalctl -u swirlgate-uplink-dns.service --since @$t -o cat | grep -c 'notes ignored'" "1"
    no "$1: the step did not fail" "systemctl is-failed swirlgate-uplink-dns.service swirlgate-uplink-dns.path"
    eq "$1: chrony was not bothered" "journalctl -u swirlgate-chrony-onoffline.service --since @$t -o cat | grep -c Starting" "0"
}

pppoe_test() {
    echo "== PPPoE (swirlgate dials the fake upstream's pppoe-server on lan1)"
    teardown >/dev/null; setup >/dev/null; install_units
    isp_up 10.64.0.1
    python3 - <<PY
import sys; sys.path.insert(0, "$REPO")
from pathlib import Path
from swirlgate import config
cfg, _ = config.load(Path("$BENCH/bench.toml"))
w = cfg.network("wan"); w.proto, w.address, w.gateway, w.username = "pppoe", None, None, "benchuser"
cfg.routes = []                       # nothing is reached "via" a neighbour on a PPP link
cfg.zone("wan").masquerade = True
cfg.sqm = config.Sqm(network="wan", download=20, upload=10)     # shaped below the ppp device
cfg.upnp = config.Upnp(networks=["home"])
Path("$BENCH/pppoe.toml").write_text(config.dumps(cfg))
PY
    plain_resolver
    # pppd runs the hooks with their output thrown away; Debian's ip-up and ip-down log it to this file when it exists
    local hooklog=/var/log/ppp-ipupdown.log; : > $hooklog
    ok "the control: chrony has sources to mark" "chronyc activity | grep -q '^[1-9][0-9]* sources online'"
    chronyc offline >/dev/null; rm -f /etc/ppp/resolv.conf
    local since; since=$(date +%s)
    printf 'benchpass\n' | /usr/sbin/swirlgate-priv pppoe-password >/dev/null
    eq "password stored root-only" "stat -c '%a %U' /etc/swirlgate/pppoe.secret" "600 root"
    $CTL apply --window 300 $BENCH/pppoe.toml >/dev/null && $CTL confirm >/dev/null
    systemctl restart swirlgate-dnsmasq.service
    for i in $(seq 1 30); do ip -4 addr show ppp-wan 2>/dev/null | grep -q 'inet ' && break; sleep 1; done
    # one of the pool's two: when the server's answer comes too late, pppd asks again and gets the second
    ok "ppp-wan is up with the ISP's address" "ip -4 addr show ppp-wan | grep -Eq 'inet 10[.]64[.]0[.]1[01] peer 10[.]64[.]0[.]1/'"
    ok "the default route goes out by ppp-wan" "ip route show default | grep -q 'dev ppp-wan'"
    eq "forwarding is on for ppp-wan" "cat /proc/sys/net/ipv4/conf/ppp-wan/forwarding" "1"
    sandboxed swirlgate-pppoe.service 0000000000003000 user
    ok "the ip-up hook wrote the ISP's DNS server" "wait_for 10 \"grep -qx 'nameserver 10.64.0.1' /run/swirlgate/uplink-dns/ppp-wan\""
    ok "and it reaches the servers file dnsmasq reads" "wait_for 10 \"grep -qx 'nameserver 10.64.0.1' /run/swirlgate/uplink-resolv.conf\""
    ok "the session's server is in /etc/resolv.conf" "wait_for 10 \"grep -qx 'nameserver 10.64.0.1' /etc/resolv.conf\""
    eq "which everyone can still read" "stat -L -c %a /etc/resolv.conf" "644"
    ok "the ip-up had chrony's sources marked online" "wait_for 20 chrony_online"
    no "pppd writes no file of servers of its own" "test -e /etc/ppp/resolv.conf"
    confined swirlgate-pppoe.service
    no_root_left swirlgate-pppoe.service /etc/swirlgate/pppoe.secret
    no "the password is not in the rendered options" "grep -q benchpass /run/swirlgate/pppoe.options"
    ok "MSS clamping in the ruleset" "nft list chain inet swirlgate mangle_forward | grep -q 'oifname \"ppp-wan\".*maxseg size set rt mtu'"
    dhcp c_home >/dev/null
    ok "home reaches the internet through PPPoE (masqueraded)" "in_ c_home nc -z -w3 198.51.100.1 80"
    UPPP=$(in_ up ip -4 -o addr show | grep "peer $(ip -4 -o addr show ppp-wan | awk '{print $4}')/" | awk '{print $2}' | head -1)     # this session's
    in_ up timeout 8 tcpdump -lni "$UPPP" -c 1 'tcp[tcpflags] & tcp-syn != 0' 2>/dev/null > $BENCH/syn.txt &
    sleep 2; in_ c_home nc -z -w3 198.51.100.1 80; wait
    ok "a 1500-MTU client's SYN arrives clamped to MSS 1452" "grep -q 'mss 1452' $BENCH/syn.txt"
    in_ up sh -c "iperf3 -s -B 198.51.100.1 -D"; sleep 1
    UPM=$(in_ c_home iperf3 -c 198.51.100.1 -t 4 -J | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"]/1e6))')
    ok "SQM on lan1 shapes the PPPoE traffic too (up ${UPM} Mbit/s)" "[ $UPM -ge 7 ] && [ $UPM -le 11 ]"
    in_ up pkill iperf3
    echo "-- the session drops: pppd redials"
    in_ up pkill -f 'pppd.*10.64.0.1' ; sleep 2
    for i in $(seq 1 40); do ip -4 addr show ppp-wan 2>/dev/null | grep -q 'inet 10.64' && break; sleep 1; done
    ok "ppp-wan is back" "ip -4 addr show ppp-wan | grep -q 'inet 10.64.0.1'"
    ok "and traffic flows again" "in_ c_home nc -z -w3 198.51.100.1 80"
    ok "and the box asks the session's server, chrony is online" "wait_for 20 session_is 10.64.0.1"
    echo "-- a new secret restarts the session"
    local before; before=$(systemctl show -p MainPID --value swirlgate-pppoe.service)
    systemctl stop swirlgate-pppoe.service
    ok "ip-down took the server out of dnsmasq's file and /etc/resolv.conf is as it was" "wait_for 20 session_gone"
    sleep 1; chronyc offline >/dev/null
    ok "the control: every source is offline" "chronyc activity | grep -q '^0 sources online'"
    local engine; engine=$(systemctl show -p InvocationID --value swirlgate-upnp.service)
    ok "the control: the port-mapping engine is running" "systemctl is-active swirlgate-upnp.service"
    systemctl start swirlgate-pppoe.service
    ok "a restarted pppd's ip-up marks them online again" "wait_for 40 chrony_online"
    ok "and restarts the port-mapping engine, whose session it is" \
       "wait_for 20 '[ \"\$(systemctl show -p InvocationID --value swirlgate-upnp.service)\" != $engine ] && systemctl is-active swirlgate-upnp.service'"
    before=$(systemctl show -p MainPID --value swirlgate-pppoe.service)
    printf 'benchpass\n' | /usr/sbin/swirlgate-priv pppoe-password >/dev/null
    no "pppd was restarted" "[ \"\$(systemctl show -p MainPID --value swirlgate-pppoe.service)\" = $before ]"
    ok "and dials again" "wait_for 40 \"ip -4 addr show ppp-wan | grep -q 'inet 10.64'\""
    echo "-- the session bounces ten times, each time with another server"
    local i good=0
    for i in $(seq 1 10); do
        isp_dns 10.64.1.$i; systemctl reset-failed swirlgate-pppoe.service; systemctl restart swirlgate-pppoe.service   # not the start limit's test
        [ $((i % 3)) = 0 ] && { sleep 0.$i; systemctl restart swirlgate-pppoe.service; }     # cut short while it dials
        if wait_for 40 session_is 10.64.1.$i; then good=$((good+1)); else echo "      bounce $i: $(grep -h ^nameserver /run/swirlgate/uplink-resolv.conf /etc/resolv.conf | tr '\n' ' ')"; fi
    done
    eq "after every bounce the box asks the session's server and chrony is online" "echo $good" "10"
    local old old_pid t0; systemctl stop swirlgate-pppoe.service; old=$(ip route show default | head -1); systemctl start swirlgate-pppoe.service
    wait_for 40 session_is 10.64.1.10; isp_dns 10.64.1.11; kill -9 $(systemctl show -p MainPID --value swirlgate-pppoe.service)
    ok "a pppd that dies by itself is started again" "wait_for 60 session_is 10.64.1.11"
    # systemd's "Supervising process ... which is not our child" says that it may miss the end of such a process. It does not
    for i in $(seq 1 40); do
        journalctl --sync; t0=$(date +%s.%N); systemctl reset-failed swirlgate-pppoe.service; systemctl restart swirlgate-pppoe.service; sleep 0.5; journalctl --sync
        journalctl -u swirlgate-pppoe.service --since @$t0 -o cat | grep -q 'not our child' && break
    done
    ok "the control: a session systemd takes for no child of its own (start $i)" "[ $i -lt 40 ]"
    wait_for 40 session_new 10.64.1.11; old_pid=$(systemctl show -p MainPID --value swirlgate-pppoe.service); kill -9 $old_pid
    ok "its pppd dies: systemd notices and starts another" \
       "wait_for 30 '[ \"\$(systemctl show -p NRestarts --value swirlgate-pppoe.service)\" -ge 1 ] && systemctl is-active -q swirlgate-pppoe.service'"
    ok "which dials" "wait_for 60 session_new 10.64.1.11"
    # what no pppd can do that was killed: bring back the default route it had replaced
    systemctl stop swirlgate-pppoe.service; [ -z "$old" ] || ip route replace $old; systemctl start swirlgate-pppoe.service
    wait_for 40 session_is 10.64.1.11
    journalctl --sync
    no "every pppd before it was asked to end and none killed" "killed_pppds $since | grep ."
    # the guide's path unit and service, as printed there, through five quick redials
    for i in path service; do
        awk -v f="# /etc/systemd/system/wan-changed.$i" '$0 == f { on = 1; next } on && /^```/ { exit } on' \
            $REPO/docs/guides/uplink.md > /etc/systemd/system/wan-changed.$i
    done
    printf '#!/bin/sh\necho x >> /run/swirlgate-bench/wan-changed\n' > /usr/local/sbin/wan-changed; chmod 755 /usr/local/sbin/wan-changed
    systemctl daemon-reload; systemctl enable --now wan-changed.path >/dev/null 2>&1
    five_redials
    ok "the guide's own path unit still watches after five quick redials ($(wc -l < $BENCH/wan-changed) starts)" "systemctl is-active wan-changed.path"
    no "and its service did not fail" "systemctl is-failed wan-changed.service"
    sed -i '/^StartLimitIntervalSec=0$/d' /etc/systemd/system/wan-changed.service; systemctl daemon-reload; five_redials
    ok "the control: without its StartLimitIntervalSec=0 the same redials fail it" "systemctl is-failed wan-changed.path"
    systemctl reset-failed wan-changed.path wan-changed.service 2>/dev/null
    systemctl disable --now wan-changed.path >/dev/null 2>&1
    rm -f /etc/systemd/system/wan-changed.path /etc/systemd/system/wan-changed.service /usr/local/sbin/wan-changed; systemctl daemon-reload
    t0=$(date +%s); good=0
    for i in $(seq 1 10); do      # a stop in the first moments of a start, before pppd has a handler for the signal
        systemctl reset-failed swirlgate-pppoe.service; systemctl start swirlgate-pppoe.service; systemctl stop swirlgate-pppoe.service
        [ "$(systemctl show -p Result --value swirlgate-pppoe.service)" = success ] && ! cat /sys/fs/cgroup/system.slice/swirlgate-pppoe.service/cgroup.procs 2>/dev/null | grep -q . && good=$((good+1))
    done
    eq "a session stopped as soon as it is started ends cleanly" "echo $good" "10"
    ok "and at once ($(($(date +%s) - t0)) s for ten)" "[ $(($(date +%s) - t0)) -lt 60 ]"
    journalctl --sync
    no "still no pppd was killed" "killed_pppds $t0 | grep ."
    systemctl start swirlgate-pppoe.service; wait_for 40 session_is 10.64.1.11
    good=0
    for i in $(seq 1 10); do      # changes a few hundredths of a second apart, the last one at another point of the step's run each time
        for _ in 1 2 3; do note down; note up 10.64.2.$i; done; sleep 0.$i; note down; note up 10.64.3.$i
        if wait_for 15 session_is 10.64.3.$i; then good=$((good+1)); else echo "      burst $i: $(grep -h ^nameserver /run/swirlgate/uplink-resolv.conf /etc/resolv.conf | tr '\n' ' ')"; fi
    done
    eq "after every burst of changes the last one stands" "echo $good" "10"
    good=0
    for i in $(seq 1 10); do
        note up 10.64.3.$i; sleep 0.$i; note down
        if wait_for 15 session_gone; then good=$((good+1)); fi
    done
    eq "and when the last change is an ip-down, everything is undone" "echo $good" "10"
    no "neither the step nor its path unit failed" "systemctl is-failed swirlgate-uplink-dns.service swirlgate-uplink-dns.path"
    # the stop of the package's prerm, at forty moments from a third of the time between an ip-up and the step's end to just after it
    systemctl stop swirlgate-pppoe.service; wait_for 20 session_gone; sleep 2
    local took; took=$(date +%s%N); note up 10.64.3.1; for i in $(seq 1 500); do session_is 10.64.3.1 && break; sleep 0.01; done
    took=$((($(date +%s%N) - took) / 1000000)); good=0; local ran=0
    for i in $(seq 1 40); do
        note down; wait_for 15 session_gone; sleep 0.5
        note up 10.64.3.1; sleep $(printf '%d.%03d' $((took * (i + 16) / 50 / 1000)) $((took * (i + 16) / 50 % 1000)))
        systemctl stop swirlgate-uplink-dns.path swirlgate-uplink-dns.service
        [ -e /run/swirlgate/uplink-dns/.changed ] || ran=$((ran+1))      # the step takes it away first of all
        if resolver_whole; then good=$((good+1)); else echo "      stop $i: $(ls -A /etc | grep 'resolv[.]conf' | tr '\n' ' ')"; rm -f /etc/.resolv.conf.* /etc/resolv.conf.pppd-backup.*; cp $BENCH/resolv.plain /etc/resolv.conf; fi
        systemctl reset-failed swirlgate-uplink-dns.service swirlgate-uplink-dns.path 2>/dev/null     # and their start limits
        systemctl start swirlgate-uplink-dns.path
    done
    eq "a step stopped at any moment of its $took ms leaves no half of its files" "echo $good" "40"
    note down; wait_for 15 session_gone; note up 10.64.3.2
    ok "the control: the step was at work at the stop (in $ran of 40), and it works on" "[ $ran -ge 20 ] && wait_for 15 session_is 10.64.3.2"
    note down; wait_for 15 session_gone
    echo "-- notes a hostile pppd could leave"
    systemctl stop swirlgate-pppoe.service; wait_for 20 session_gone; sleep 2
    echo 'nameserver 10.66.6.6' > $BENCH/planted
    hostile_note "a link" 'ln -s $BENCH/planted $n'
    hostile_note "a FIFO" 'mkfifo $n'
    hostile_note "a name that is no session" 'cp $BENCH/planted /run/swirlgate/uplink-dns/ppp-other'
    hostile_note "a 10 MiB file" 'yes "nameserver 10.66.6.6" | head -c 10485760 > $n'
    # a file with a line that names no server is a session's note all the same: the line is left out
    rm -rf /run/swirlgate/uplink-dns/*; journalctl --sync; local t; t=$(date +%s.%N)
    printf 'nameserver $(touch /run/swirlgate-bench/ran)\nnameserver 127.0.0.1\nserver=/x/10.66.6.6\n' > /run/swirlgate/uplink-dns/ppp-wan
    : > /run/swirlgate/uplink-dns/.changed; sleep 4; journalctl --sync
    ok "a server that is no address: nothing of it is used" session_gone
    no "and nothing of it is run" "test -e $BENCH/ran"
    eq "and one line in the journal" "journalctl -u swirlgate-uplink-dns.service --since @$t -o cat | grep -c 'notes ignored'" "1"
    mkdir -p /run/swirlgate/uplink-dns/.changed/x; t=$(date +%s.%N); sleep 12
    ok "a marker that cannot be taken away starts the step less than twice a second" \
       "[ \$(journalctl -u swirlgate-uplink-dns.service --since @$t -o cat | grep -c Starting) -le 24 ]"
    no "and fails nothing" "systemctl is-failed swirlgate-uplink-dns.service swirlgate-uplink-dns.path"
    rm -rf /run/swirlgate/uplink-dns/.changed /run/swirlgate/uplink-dns/*; sleep 5
    : > /run/swirlgate/uplink-dns/.changed; chmod 000 /run/swirlgate/uplink-dns; t=$(date +%s.%N); sleep 12
    ok "and so does a notes directory that is closed to it" \
       "[ \$(journalctl -u swirlgate-uplink-dns.service --since @$t -o cat | grep -c Starting) -le 6 ]"
    chmod 775 /run/swirlgate/uplink-dns
    ok "open again, the step takes the marker away" "wait_for 15 '! test -e /run/swirlgate/uplink-dns/.changed'"
    rm -rf /run/swirlgate/uplink-dns/.changed /run/swirlgate/uplink-dns/*
    isp_dns 10.64.0.1; systemctl start swirlgate-pppoe.service
    ok "the session is back" "wait_for 40 session_is 10.64.0.1"
    refusals swirlgate-pppoe.service $since
    refusals swirlgate-uplink-dns.service $since 'PPPoE session notes ignored: Permission denied'
    hooks_refused_nothing "one session"
    echo "-- a second PPPoE uplink: the first line's password goes with it, and nobody writes a secret file"
    second_isp; multi_config
    local n
    since=$(date +%s); : > $hooklog
    $CTL apply --window 300 $BENCH/multi.toml > $BENCH/apply.out 2>&1
    ok "the apply names the line without a password and the command that stores it" \
       "grep -q '^warning: network wan2: .*: sudo swirlgate pppoe-password --network wan2\$' $BENCH/apply.out"
    no "and not the line that has one" "grep -q 'warning: network wan:' $BENCH/apply.out"
    ok "the first line is up again as one of several" "wait_for 60 \"ip -4 addr show ppp-wan | grep -q 'inet 10.64'\""
    eq "by its own unit" "systemctl is-active swirlgate-pppoe@wan.service" "active"
    eq "its password is root's alone" "stat -c '%a %U' /etc/swirlgate/pppoe-wan.secret" "600 root"
    ok "while the change is on trial the old file is still there" "test -f /etc/swirlgate/pppoe.secret"
    $CTL rollback >/dev/null
    ok "a rollback: the one session is up" "wait_for 60 session_is 10.64.0.1 && systemctl is-active -q swirlgate-pppoe.service"
    eq "and the password files are those from before" "cd /etc/swirlgate && ls pppoe*.secret" "pppoe.secret"
    printf 'benchpass\n' | $CTL pppoe-password --network wan2 >/dev/null
    $CTL apply --window 300 $BENCH/multi.toml > $BENCH/apply.out 2>&1 && $CTL confirm >/dev/null
    no "with both passwords stored it says nothing of them" "grep -q 'no PPPoE password' $BENCH/apply.out"
    eq "confirmed: a file for each session, and the old one is gone" "cd /etc/swirlgate && ls pppoe*.secret | xargs" "pppoe-wan.secret pppoe-wan2.secret"
    echo "-- two PPPoE uplinks with [multiwan]: a session unit each, and the box's own resolver"
    for n in wan wan2; do
        ok "ppp-$n is up" "wait_for 60 \"ip -4 addr show ppp-$n | grep -q 'inet 10.6'\""
        sandboxed swirlgate-pppoe@$n.service 0000000000003000 user
        no "ppp-$n: systemd-run from inside" "inside swirlgate-pppoe@$n.service systemd-run --quiet --wait true"
        eq "ppp-$n: the control: what a process inside is given on stdin arrives" "echo given | inside swirlgate-pppoe@$n.service cat" "given"
        eq "ppp-$n: none of the host's sockets is reachable from inside" "reachable_sockets swirlgate-pppoe@$n.service" ""
        eq "forwarding is on for ppp-$n" "cat /proc/sys/net/ipv4/conf/ppp-$n/forwarding" "1"
        ok "ppp-$n's servers are in the uplink DNS directory" "wait_for 10 \"grep -q '^nameserver 10.6' /run/swirlgate/uplink-dns/ppp-$n\""
    done
    no_root_left swirlgate-pppoe@wan.service /etc/swirlgate/pppoe-wan.secret
    no "ppp-wan: the other session's password cannot be read" "inside swirlgate-pppoe@wan.service cat /etc/swirlgate/pppoe-wan2.secret"
    no "the single-session unit is stopped" "systemctl is-active -q swirlgate-pppoe.service"
    ok "the box asks its own resolver" "wait_for 20 \"head -1 /etc/resolv.conf | grep -q '^# swirlgate: with several uplinks'\""
    eq "and keeps the file from before the sessions" "cat /var/lib/swirlgate/multiwan/resolv.conf.orig" "$(cat $BENCH/resolv.plain)"
    # the notes alone, with the multi-uplink service (which would put the file back too) out of the way
    systemctl stop swirlgate-multiwan.service swirlgate-pppoe@wan2.service; sleep 3
    ok "one session down: its server is gone, the other's stays" \
       "wait_for 10 \"grep -q '@ppp-wan\$' /run/swirlgate/uplink-servers.conf && ! grep -q '@ppp-wan2\$' /run/swirlgate/uplink-servers.conf\""
    rm -f /var/lib/swirlgate/multiwan/resolv.conf.orig; echo "nameserver 192.0.2.53" > /etc/resolv.conf
    systemctl start swirlgate-pppoe@wan2.service
    ok "a session that comes up has the box ask its own resolver again" \
       "wait_for 40 \"head -1 /etc/resolv.conf | grep -q '^# swirlgate: with several uplinks'\""
    ok "and the replaced file was kept" "grep -qx 'nameserver 192.0.2.53' /var/lib/swirlgate/multiwan/resolv.conf.orig"
    ok "both sessions' servers reach dnsmasq's file" \
       "wait_for 10 \"grep -q '@ppp-wan\$' /run/swirlgate/uplink-servers.conf && grep -q '@ppp-wan2\$' /run/swirlgate/uplink-servers.conf\""
    cp $BENCH/resolv.plain /var/lib/swirlgate/multiwan/resolv.conf.orig
    systemctl start swirlgate-multiwan.service
    for n in wan wan2; do refusals swirlgate-pppoe@$n.service $since; done
    hooks_refused_nothing "two sessions"
    echo "-- back to one PPPoE uplink"
    $CTL apply --window 300 $BENCH/pppoe.toml > $BENCH/apply.out 2>&1
    ok "the remaining line is up" "wait_for 60 session_is 10.64.0.1"
    $CTL rollback >/dev/null
    for n in wan wan2; do ok "a rollback: ppp-$n is up" "wait_for 60 \"ip -4 addr show ppp-$n | grep -q 'inet 10.6'\""; done
    eq "and the password files are those from before" "cd /etc/swirlgate && ls pppoe*.secret | xargs" "pppoe-wan.secret pppoe-wan2.secret"
    $CTL apply --window 300 $BENCH/pppoe.toml >/dev/null 2>&1 && $CTL confirm >/dev/null
    ok "applied again and confirmed, the line is up" "wait_for 60 session_is 10.64.0.1 && systemctl is-active -q swirlgate-pppoe.service"
    eq "with the one file" "cd /etc/swirlgate && ls pppoe*.secret" "pppoe.secret"
    journalctl --sync
    no "no password reached the journal" "journalctl --since @$since -o cat | grep -q benchpass"
    echo "-- back to the static wan"
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null; sleep 3
    no "swirlgate-pppoe is stopped" "systemctl is-active swirlgate-pppoe.service"
    eq "cleanly (pppd's exit status 5 is not a failure)" "systemctl is-active swirlgate-pppoe.service" "inactive"
    ok "/etc/resolv.conf is as it was before the first session" "wait_for 10 cmp /etc/resolv.conf $BENCH/resolv.plain"
    for n in wan wan2; do
        eq "so are the two sessions of before: $n" "systemctl show -p Result --value swirlgate-pppoe@$n.service" "success"
    done
    journalctl --sync
    no "and no pppd was killed" "killed_pppds $since 'swirlgate-pppoe@*' | grep ."
    no "ppp-wan is gone" "ip link show ppp-wan"
    ok "the old default route is back on eth0" "ip route show default | grep -q 'dev eth0'"
    no "no MSS chain without PPPoE" "nft list chain inet swirlgate mangle_forward"
    sed -i '/# swirlgate-bench$/d' /etc/ppp/chap-secrets; rm -f /etc/swirlgate/pppoe.secret /etc/swirlgate/pppoe-wan*.secret
    ip link del lan7 2>/dev/null; rm -f $hooklog
    restore_resolver
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

pppoe_config() {   # pppoe.toml: the bench's config with the uplink dialled
    python3 - <<PY
import sys; sys.path.insert(0, "$REPO")
from pathlib import Path
from swirlgate import config
cfg, _ = config.load(Path("$BENCH/bench.toml"))
w = cfg.network("wan"); w.proto, w.address, w.gateway, w.username = "pppoe", None, None, "benchuser"
cfg.routes = []
cfg.dns.upstream = []
cfg.zone("wan").masquerade = True
Path("$BENCH/pppoe.toml").write_text(config.dumps(cfg))
PY
}
multi_config() {   # multi.toml: a second session on lan7, and [multiwan], whose probe targets answer in the upstream netns on either
    # line: the default ones are on the internet, which no session of the bench leads to, and both uplinks would be down for good
    python3 - <<PY
import sys; sys.path.insert(0, "$REPO")
from pathlib import Path
from swirlgate import config
cfg, _ = config.load(Path("$BENCH/pppoe.toml"))
import dataclasses
cfg.sqm = cfg.upnp = None
cfg.ports.append(config.Port("lan7", "02:00:00:00:00:07"))
cfg.networks.append(dataclasses.replace(cfg.network("wan"), name="wan2", ports=["lan7"]))
cfg.multiwan = config.Multiwan(probe_targets=["198.51.100.1", "10.9.0.2"])
Path("$BENCH/multi.toml").write_text(config.dumps(cfg))
PY
}
given() { in_ up nft list counter ip bench "$1" | awk '/packets/ { print $2 }'; }
sharing() {   # what, least each line carries, then what to run: the connections to port 80 that reached the internet by each line
    local what=$1 least=$2 a b; shift 2
    in_ up nft -f - <<NFT
table ip bench
delete table ip bench
table ip bench {
    counter wan {}
    counter wan2 {}
    chain input {
        type filter hook input priority 0;
        ct state new tcp dport 80 ip saddr 10.64.0.0/16 counter name wan
        ct state new tcp dport 80 ip saddr 10.65.0.0/16 counter name wan2
    }
}
NFT
    eval "$*"; a=$(given wan); b=$(given wan2)
    ok "$what: wan carried $a, wan2 carried $b" "[ $a -ge $least ] && [ $b -ge $least ]"
}
fetches() {   # client, resolver, how many at once: each looks the name up first, then connects to the one address
    local i
    for i in $(seq "$3"); do
        in_ "$1" sh -c "dig +short +time=2 +tries=1 @$2 nas.example.org >/dev/null 2>&1; nc -z -w3 198.51.100.1 80" 2>/dev/null &
    done; wait
}
in_turn() { local i; for i in $(seq "$3"); do fetches "$1" "$2" 1; done; }
multiwan_share_test() {
    echo "== two PPPoE uplinks: new connections are shared, whatever else the clients ask the box"
    teardown >/dev/null; setup >/dev/null; install_units
    isp_up 10.64.0.1; pppoe_config; second_isp; multi_config; plain_resolver
    local n
    for n in wan wan2; do printf 'benchpass\n' | $CTL pppoe-password --network $n >/dev/null; done
    python3 - <<PY
import sys; sys.path.insert(0, "$REPO")
from pathlib import Path
from swirlgate import config
cfg, _ = config.load(Path("$BENCH/multi.toml"))
cfg.zone("iot").force_dns = True
Path("$BENCH/share.toml").write_text(config.dumps(cfg))
PY
    systemctl stop swirlgate-render.service         # as on a box installed and not rebooted since: it has not run in this boot
    $CTL apply --window 300 $BENCH/share.toml >/dev/null
    eq "the first apply of a boot starts the service" "systemctl is-active swirlgate-multiwan.service" "active"
    eq "and does not run the boot's render" "systemctl is-active swirlgate-render.service" "inactive"
    ok "what it rendered is there while it is on trial" \
       "test -f /run/swirlgate/multiwan-settings.json && test -f /run/swirlgate/nftables.nft && test -f /run/systemd/network/40-swirlgate-wan2.network"
    $CTL confirm >/dev/null
    # The VM's own default route would win over the uplinks' for a connection that has none yet
    while ip route show default | grep -q 'dev eth0'; do ip route del default dev eth0; done
    ok "both uplinks take new connections" "wait_for 90 'nft list chain ip swirlgate_multiwan prerouting | grep -q \"numgen inc mod 2\"'"
    dhcp c_home >/dev/null; dhcp c_iot >/dev/null
    wait_for 30 'in_ c_home nc -z -w3 198.51.100.1 80 && in_ c_iot nc -z -w3 198.51.100.1 80'
    sharing "the control: 12 connections with no lookup" 6 'for i in $(seq 12); do in_ c_home nc -z -w3 198.51.100.1 80 2>/dev/null; done'
    sharing "12 times a lookup at the box, then a connection" 6 'in_turn c_home 192.168.40.1 12'
    sharing "12 times a lookup at an outside server, which force_dns answers, then a connection" 6 'in_turn c_iot 198.51.100.53 12'
    # an announcement before every connection, as a television or a phone sends them
    sharing "12 times a broadcast, then a connection" 6 \
        'for i in $(seq 12); do in_ c_home python3 -c "import socket as s; u = s.socket(s.AF_INET, s.SOCK_DGRAM); u.setsockopt(s.SOL_SOCKET, s.SO_BROADCAST, 1); u.sendto(b\"x\", (\"255.255.255.255\", 6667))"; in_ c_home nc -z -w3 198.51.100.1 80 2>/dev/null; done'
    sharing "two clients, 12 downloads each at the same moment, one with a lookup of either kind" 8 'fetches c_home 192.168.40.1 12 & fetches c_iot 198.51.100.53 12 & wait'
    sed -i '/# swirlgate-bench$/d' /etc/ppp/chap-secrets
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    rm -f /etc/swirlgate/pppoe*.secret; ip link del lan7 2>/dev/null; restore_resolver
    networkctl reconfigure eth0; ok "the VM has its own way out again" "wait_for 20 \"ip route show default | grep -q 'dev eth0'\""
    chronyc online >/dev/null       # each source starts with a burst; the next suite wants them past it
    ok "and its time sources" "wait_for 40 \"chronyc activity | grep -q '^[1-9][0-9]* sources online'\""
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}
tunnel_config() {   # the peer's uplink, as TOML: tunnel.toml is multi.toml with a tunnel to the upstream netns by that uplink
    python3 - "$1" <<PY
import sys; sys.path.insert(0, "$REPO")
import json
from pathlib import Path
from swirlgate import config
cfg, _ = config.load(Path("$BENCH/multi.toml"))
cfg.wireguard.append(config.Wireguard(name="wg7", address="10.77.0.1/24", zone="home"))
cfg.wireguard_peers.append(config.WireguardPeer(interface="wg7", name="far", public_key=Path("$BENCH/up.pub").read_text().strip(),
                                                allowed_ips=["10.77.0.2/32"], endpoint="198.51.100.1:51820", keepalive=1,
                                                uplink=json.loads(sys.argv[1])))
Path("$BENCH/tunnel.toml").write_text(config.dumps(cfg))
PY
}
tunnel_from() { in_ up wg show wgup endpoints | awk '{ print $2 }'; }     # the address the far side last heard the box from
tunnel_alive() { ping -c1 -W2 10.77.0.2 >/dev/null 2>&1; }     # the far side answers through the tunnel
multiwan_tunnel_test() {
    echo "== two PPPoE uplinks and a tunnel the box dials: the peer's uplink decides the line"
    teardown >/dev/null; setup >/dev/null; install_units
    isp_up 10.64.0.1; pppoe_config; second_isp; multi_config; plain_resolver
    local n
    for n in wan wan2; do printf 'benchpass\n' | $CTL pppoe-password --network $n >/dev/null; done
    umask 077; wg genkey > $BENCH/up.key; wg pubkey < $BENCH/up.key > $BENCH/up.pub; umask 022
    tunnel_config '"wan2"'
    $CTL apply --window 300 $BENCH/tunnel.toml >/dev/null && $CTL confirm >/dev/null
    while ip route show default | grep -q 'dev eth0'; do ip route del default dev eth0; done
    ok "both uplinks take new connections" "wait_for 90 'nft list chain ip swirlgate_multiwan prerouting | grep -q \"numgen inc mod 2\"'"
    in_ up ip link add wgup type wireguard
    in_ up wg set wgup private-key $BENCH/up.key listen-port 51820 peer "$(wg show wg7 public-key)" allowed-ips 10.77.0.1/32
    in_ up ip addr add 10.77.0.2/24 dev wgup; in_ up ip link set wgup up
    ok "the tunnel is up" "wait_for 30 tunnel_alive"
    ok "and comes from wan2's address" "wait_for 10 \"tunnel_from | grep -q '^10\\.65\\.'\""
    ok "it carries: the far side answers through it" "ping -c1 -W3 10.77.0.2"
    eq "the rule is the tunnel's and is the box's own: nothing in prerouting" "nft list chain ip swirlgate_multiwan prerouting | grep -c 'rule WG0'" "0"
    ok "swirlgate uplinks names it as the tunnel" "$CTL uplinks | grep -q 'tunnel wg7/far .*active'"
    echo "-- the key names the other line"
    tunnel_config '"wan"'
    $CTL apply --window 300 $BENCH/tunnel.toml >/dev/null && $CTL confirm >/dev/null
    ok "the running tunnel moves to wan's address without a restart of anything" "wait_for 20 \"tunnel_from | grep -q '^10\\.64\\.'\""
    ok "and is alive there" "wait_for 20 tunnel_alive"
    echo "-- a preference: wan2, then wan"
    tunnel_config '["wan2", "wan"]'
    $CTL apply --window 300 $BENCH/tunnel.toml >/dev/null && $CTL confirm >/dev/null
    ok "back on wan2" "wait_for 20 \"tunnel_from | grep -q '^10\\.65\\.'\""
    systemctl stop swirlgate-pppoe@wan2.service
    ok "wan2 gone: the tunnel moves to wan" "wait_for 40 \"tunnel_from | grep -q '^10\\.64\\.'\" && wait_for 20 tunnel_alive"
    systemctl start swirlgate-pppoe@wan2.service
    ok "wan2 back: the tunnel returns to it" "wait_for 90 \"tunnel_from | grep -q '^10\\.65\\.'\" && wait_for 20 tunnel_alive"
    echo "-- one line only, and it goes"
    tunnel_config '"wan2"'
    $CTL apply --window 300 $BENCH/tunnel.toml >/dev/null && $CTL confirm >/dev/null
    ok "the control: alive on wan2" "wait_for 30 tunnel_alive && tunnel_from | grep -q '^10\\.65\\.'"
    systemctl stop swirlgate-pppoe@wan2.service
    ok "the rule blocks" "wait_for 40 \"$CTL uplinks | grep -qi 'tunnel wg7/far .*blocking'\""
    sleep 12
    no "the tunnel is not alive by the other line" "tunnel_alive"
    no "and the far side never heard it from wan" "tunnel_from | grep -q '^10\\.64\\.'"
    ok "while a client's connection still leaves by wan" "dhcp c_home >/dev/null; wait_for 20 'in_ c_home nc -z -w3 198.51.100.1 80'"
    systemctl start swirlgate-pppoe@wan2.service
    ok "wan2 back: the tunnel is alive again" "wait_for 90 tunnel_alive"
    in_ up ip link del wgup 2>/dev/null
    sed -i '/# swirlgate-bench$/d' /etc/ppp/chap-secrets
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    rm -f /etc/swirlgate/pppoe*.secret /etc/swirlgate/wireguard/wg7.*; ip link del lan7 2>/dev/null; restore_resolver
    networkctl reconfigure eth0; ok "the VM has its own way out again" "wait_for 20 \"ip route show default | grep -q 'dev eth0'\""
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}
ours_left() {   # what [multiwan] has in the kernel: rules of its band, the uplinks' tables, its routes in main, the copies on lo
    ip -4 rule show | grep -E '^[1-3][0-9][0-9]:'
    ip -4 route show table all | grep -E 'table 10[1-8]( |$)|proto 250( |$)'
    ip -4 -o addr show dev lo | grep 'lo:uplink'
    nft list tables | grep multiwan
}
purge_and_look() {   # what
    ok "$1: the control: rules, tables and routes are there" "wait_for 30 'ip -4 rule show | grep -q ^300: && ip -4 route show table 101 | grep -q default && ip -4 route show table main proto 250 | grep -q default'"
    ok "$1: and the box asks its own resolver" "wait_for 20 \"head -1 /etc/resolv.conf | grep -q '^# swirlgate: with several uplinks'\""
    apt-get purge -y -q swirlgate >/dev/null 2>&1
    no "$1: the package is gone" "dpkg -s swirlgate"
    eq "$1: nothing of [multiwan] is left" "ours_left" ""
    ok "$1: the box has its resolver file back" "cmp /etc/resolv.conf $BENCH.keep/resolv.plain"
    tar -C / -xf $BENCH.keep/state.tar
    env -u PYTHONPATH DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$DEB" >/dev/null 2>&1; systemctl daemon-reload
}
multiwan_purge_test() {
    echo "== apt purge while several uplinks are in use"
    local DEB n; DEB=$REPO/dist/swirlgate_$(dpkg-query -W -f '${Version}' swirlgate)_all.deb
    [ -f "$DEB" ] || { echo "FAIL  $DEB is missing"; return 1; }
    teardown >/dev/null; setup >/dev/null; mkdir -p $BENCH.keep
    tar -C / --exclude=var/lib/swirlgate/debug-shell -cf $BENCH.keep/state.tar etc/swirlgate var/lib/swirlgate 2>/dev/null
    # networkd told to keep what is not its own: what goes is then the purge's doing
    mkdir -p /run/systemd/networkd.conf.d
    printf '[Network]\nManageForeignRoutingPolicyRules=no\nManageForeignRoutes=no\n' > /run/systemd/networkd.conf.d/90-bench.conf
    systemctl restart systemd-networkd
    isp_up 10.64.0.1; pppoe_config; second_isp; multi_config; plain_resolver; cp $BENCH/resolv.plain $BENCH.keep/
    for n in wan wan2; do printf 'benchpass\n' | $CTL pppoe-password --network $n >/dev/null; done
    $CTL apply --window 300 $BENCH/multi.toml >/dev/null 2>&1 && $CTL confirm >/dev/null
    ok "two PPPoE uplinks: the sessions' addresses are on lo too" "wait_for 60 '[ \$(ip -4 -o addr show dev lo | grep -c lo:uplink) = 2 ]'"
    purge_and_look "two PPPoE uplinks"
    teardown >/dev/null; setup >/dev/null; plain_resolver
    ip link add lan7 address 02:00:00:00:00:07 type veth peer name u1 netns up
    in_ up ip link set u1 up; in_ up ip addr add 10.65.0.1/24 dev u1
    python3 - <<PY
import dataclasses, sys; sys.path.insert(0, "$REPO")
from pathlib import Path
from swirlgate import config
cfg, _ = config.load(Path("$BENCH/bench.toml"))
w = cfg.network("wan"); w.gateway = "100.64.0.1"; cfg.routes = []
cfg.ports.append(config.Port("lan7", "02:00:00:00:00:07"))
cfg.networks.append(dataclasses.replace(w, name="wan2", ports=["lan7"], address="10.65.0.2/24", gateway="10.65.0.1"))
cfg.multiwan = config.Multiwan(probe_targets=["198.51.100.1", "10.9.0.2"])
Path("$BENCH/static.toml").write_text(config.dumps(cfg))
PY
    $CTL apply --window 300 $BENCH/static.toml >/dev/null 2>&1 && $CTL confirm >/dev/null
    purge_and_look "two static uplinks"
    rm -rf $BENCH.keep /run/systemd/networkd.conf.d/90-bench.conf; systemctl restart systemd-networkd
    sed -i '/# swirlgate-bench$/d' /etc/ppp/chap-secrets; rm -f /etc/swirlgate/pppoe*.secret
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}
second_isp() {   # pppoe-server on u1 behind lan7
    ip link add lan7 address 02:00:00:00:00:07 type veth peer name u1 netns up
    in_ up ip link set u1 up
    sed 's/10\.64\.0\.1/10.65.0.1/' $BENCH/srv.options > $BENCH/srv2.options
    in_ up /usr/sbin/pppoe-server -I u1 -L 10.65.0.1 -R 10.65.0.10 -N 2 -O $BENCH/srv2.options
}

# A cold boot with the session configured. The ISP has to be there before the network is, as a real one is: a unit of the
# bench brings it up. The box gets no other default route (eth0 keeps its address, not its route) and one NTP source by
# address, behind the ISP, because no name can be looked up there.
ARMED=/var/lib/swirlgate-bench/pppoe-reboot
pppoe_reboot_arm() {   # single|multi
    local n
    teardown >/dev/null; setup >/dev/null; mkdir -p $ARMED; echo "$1" > $ARMED/mode
    if [ -f "${SWIRLGATE_BENCH_OLD_DEB:-}" ] && [ -f "${SWIRLGATE_BENCH_NEW_DEB:-}" ]; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y -q --allow-downgrades --reinstall "$SWIRLGATE_BENCH_OLD_DEB" >/dev/null 2>&1
    fi
    isp_up 10.64.0.1; pppoe_config
    plain_resolver
    printf 'benchpass\n' | env -u PYTHONPATH /usr/sbin/swirlgate-priv pppoe-password >/dev/null
    env -u PYTHONPATH swirlgate apply --window 300 $BENCH/pppoe.toml >/dev/null && env -u PYTHONPATH swirlgate confirm >/dev/null
    wait_for 40 session_is 10.64.0.1 || { echo "FAIL  no session before the reboot"; return 1; }
    if [ -f "${SWIRLGATE_BENCH_OLD_DEB:-}" ] && [ -f "${SWIRLGATE_BENCH_NEW_DEB:-}" ]; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y -q --allow-downgrades --reinstall "$SWIRLGATE_BENCH_NEW_DEB" >/dev/null 2>&1
        echo "the session of the older package is still up under the newer one: $(systemctl is-active swirlgate-pppoe.service)"
    fi
    if [ "$1" = multi ]; then
        second_isp; multi_config
        printf 'benchpass\n' | env -u PYTHONPATH swirlgate pppoe-password --network wan2 >/dev/null
        env -u PYTHONPATH swirlgate apply --window 300 $BENCH/multi.toml >/dev/null && env -u PYTHONPATH swirlgate confirm >/dev/null
        cp $BENCH/srv2.options $ARMED/
    fi
    cp $BENCH/srv.options $BENCH/resolv.plain $ARMED/
    if [ -e $BENCH/resolv.saved ] || [ -L $BENCH/resolv.saved ]; then
        cp -P $BENCH/resolv.saved $ARMED/; cp -P $BENCH/resolvconf.saved $ARMED/ 2>/dev/null
        systemctl mask systemd-resolved.service >/dev/null 2>&1
    fi
    echo "server 198.51.100.1 iburst" > /etc/chrony/sources.d/swirlgate-bench.sources
    for n in /run/systemd/network/*-netplan-eth0.network; do
        [ -f "$n" ] && awk '/^\[/ { skip = ($0 == "[Route]") } !skip' "$n" | grep -v '^Gateway=' > /etc/systemd/network/${n##*/} \
            && chmod 644 /etc/systemd/network/${n##*/}
    done
    cat > /etc/systemd/system/swirlgate-bench-isp.service <<UNIT
[Unit]
DefaultDependencies=no
# Nothing of sysinit.target or local-fs.target waits for this, directly or by way of swirlgate-render.service: a boot that
# waited there ended in emergency mode, without sshd. networkd waits, at most until the timeout.
After=systemd-remount-fs.service systemd-udev-trigger.service swirlgate-render.service
Before=network-pre.target systemd-networkd.service
Wants=network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
# for one boot: whatever goes wrong, the next one is without it
ExecStartPre=/bin/rm -f /etc/systemd/system/multi-user.target.wants/swirlgate-bench-isp.service
ExecStart=/bin/bash $REPO/tests/vm/bench.sh isp-boot
TimeoutStartSec=60
[Install]
WantedBy=multi-user.target
UNIT
    # What networkd finds: the egress chains, and the links, when it starts. It takes a device over once udev is done with it.
    cat > /etc/systemd/system/swirlgate-bench-egress.service <<UNIT
[Unit]
DefaultDependencies=no
After=systemd-remount-fs.service swirlgate-firewall.service swirlgate-bench-isp.service
Before=systemd-networkd.service
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'udevadm settle -t 10; python3 -m swirlgate.egress list > $ARMED/egress; ip -br link show up > $ARMED/links'
TimeoutStartSec=20
[Install]
WantedBy=multi-user.target
UNIT
    # A boot that does not get as far as sshd undoes the setup and boots again: nobody stands at the bench. Nothing waits for it.
    cat > /etc/systemd/system/swirlgate-bench-rescue.service <<UNIT
[Unit]
DefaultDependencies=no
[Service]
ExecStart=/bin/sh -c 'sleep 300; systemctl is-active -q ssh.service && exit 0; rm -f /etc/systemd/system/*.wants/swirlgate-bench-*.service; touch $ARMED/rescued; sync; systemctl --force reboot'
[Install]
WantedBy=sysinit.target
UNIT
    systemctl daemon-reload; rm -f $ARMED/egress $ARMED/links
    systemctl enable swirlgate-bench-isp.service swirlgate-bench-egress.service swirlgate-bench-rescue.service >/dev/null 2>&1
    systemd-analyze verify swirlgate-bench-isp.service swirlgate-bench-egress.service swirlgate-bench-rescue.service 2>&1 | grep swirlgate-bench && { echo "FAIL  the bench's units are not sound: not rebooting"; return 1; }
    cat /proc/sys/kernel/random/boot_id > $ARMED/boot_id
    echo "armed ($1): rebooting — wait for SSH to come back, then run: bench.sh pppoe-reboot-check"
    sync; systemctl reboot
}
isp_boot() {
    setup >/dev/null; cp $ARMED/resolv.plain $BENCH/
    for f in resolv.saved resolvconf.saved; do if [ -e $ARMED/$f ] || [ -L $ARMED/$f ]; then cp -P $ARMED/$f $BENCH/; fi; done
    isp_up 10.64.0.1
    if [ "$(cat $ARMED/mode)" = multi ]; then second_isp; fi
}
# every chain of the file was on its device when networkd started, and none of those devices was up before
egress_early() {
    [ "$(grep -c 'bound$' $ARMED/egress)" -ge 2 ] && ! grep -v 'bound$' $ARMED/egress && ! grep -wF "$(cut -f1 $ARMED/egress)" $ARMED/links
}
egress_after_boot() {   # a chain of a device that is not there (the bench's ports, in a boot without them) has nothing to be bound to
    eq "every egress chain is bound now" "python3 -m swirlgate.egress list | cut -f2 | grep -v '^no device\$' | sort -u" "bound"
    no "no attach that udev ran in this boot failed" "journalctl -b --no-pager | grep 'swirlgate.egress attach.*failed'"
}
uplinks_up() { [ "$(swirlgate uplinks | grep -cE '^wan2? +up ')" = 2 ] && ! swirlgate uplinks | grep -E 'WARNING|error:'; }
path_waits() { [ "$(systemctl show -p SubState --value swirlgate-uplink-dns.path)" = waiting ]; }
two_up() { ip route show default | grep -q 'dev ppp-wan ' && ip route show default | grep -q 'dev ppp-wan2 '; }
pppoe_reboot_check() {
    local mode n; mode=$(cat $ARMED/mode 2>/dev/null) || { echo "nothing is armed"; return 1; }
    echo "== a cold boot with $([ "$mode" = single ] && echo "one PPPoE session" || echo "two PPPoE sessions and [multiwan]"), nobody signed in to help"
    ok "no rescue was needed" "! test -e $ARMED/rescued"
    ok "this is another boot" "! cmp /proc/sys/kernel/random/boot_id $ARMED/boot_id"
    ok "every egress chain was bound to its device before a link came up" "egress_early"
    egress_after_boot
    timeout 90 systemctl is-system-running --wait >/dev/null 2>&1
    echo "      up $(cut -d. -f1 /proc/uptime) s"
    if [ "$mode" = single ]; then
        ok "the session is up: dnsmasq's file, resolv.conf, chrony" "wait_for 60 session_is 10.64.0.1"
        eq "the default route goes out by it, and there is no other" "ip route show default | grep -o 'dev [a-z0-9-]*'" "dev ppp-wan"
        ok "the path unit waits for the next change" "wait_for 10 path_waits"
        confined swirlgate-pppoe.service               # writes a note of its own
    else
        ok "both sessions are up, each with its default route" "wait_for 60 two_up"
        ok "swirlgate uplinks: every uplink is up" "wait_for 30 uplinks_up"
        ok "and the doctor's multiwan line is OK" "swirlgate doctor | grep -q '^OK  *multiwan .*wan up.*wan2 up'"
        ok "both sessions' servers are in dnsmasq's file" \
           "wait_for 20 \"grep -q '@ppp-wan\$' /run/swirlgate/uplink-servers.conf && grep -q '@ppp-wan2\$' /run/swirlgate/uplink-servers.conf\""
        ok "the box asks its own resolver" "head -1 /etc/resolv.conf | grep -q '^# swirlgate: with several uplinks'"
        ok "chrony is online" "wait_for 20 chrony_online"
    fi
    ok "the path unit is back to waiting" "wait_for 10 path_waits"
    eq "no unit failed" "systemctl list-units --failed --plain --no-legend | awk '{print \$1}'" ""
    if [ "$mode" = multi ]; then
        for n in wan wan2; do
            systemctl stop swirlgate-pppoe@$n.service; sleep 5
            ok "ppp-$n away: chrony stays online by the other line" "wait_for 10 chrony_online"
            systemctl start swirlgate-pppoe@$n.service; wait_for 40 two_up; sleep 60
            ok "ppp-$n back: chrony is online a minute later" "chrony_online"
        done
        systemctl stop swirlgate-pppoe@wan.service swirlgate-pppoe@wan2.service; sleep 5
        no "the control: with both away it is offline" "chrony_online"
        systemctl start swirlgate-pppoe@wan.service swirlgate-pppoe@wan2.service; wait_for 40 two_up; sleep 60
        ok "both back: chrony is online a minute later" "chrony_online"
    fi
    pppoe_reboot_clean
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}
pppoe_reboot_clean() {   # after the check, or by hand when the check never ran
    local f; mkdir -p $BENCH
    for f in resolv.saved resolvconf.saved; do
        if [ -L $ARMED/$f ] && ! [ -L $BENCH/$f ]; then cp -P $ARMED/$f $BENCH/; fi
    done
    systemctl disable --now swirlgate-bench-rescue.service >/dev/null 2>&1; systemctl disable swirlgate-bench-isp.service swirlgate-bench-egress.service >/dev/null 2>&1
    rm -f /etc/systemd/system/swirlgate-bench-isp.service /etc/systemd/system/swirlgate-bench-egress.service /etc/systemd/system/swirlgate-bench-rescue.service
    systemctl stop swirlgate-pppoe.service 2>/dev/null
    rm -f /etc/chrony/sources.d/swirlgate-bench.sources /etc/systemd/network/*-netplan-eth0.network
    rm -f /etc/swirlgate/pppoe.secret /etc/swirlgate/pppoe-wan.secret /etc/swirlgate/pppoe-wan2.secret
    sed -i '/# swirlgate-bench$/d' /etc/ppp/chap-secrets
    rm -f /var/lib/swirlgate/multiwan/resolv.conf.orig /etc/resolv.conf.pppd-backup.ppp-*
    systemctl unmask systemd-resolved.service >/dev/null 2>&1; systemctl daemon-reload
    teardown >/dev/null; systemctl stop swirlgate-bench-isp.service 2>/dev/null
    systemctl restart chrony.service; networkctl reload; networkctl reconfigure eth0
    rm -rf $ARMED
}

pppoe_upgrade_two() {     # the part of pppoe-upgrade with two sessions: one is restarted after the upgrade, the other goes on as it was
    echo "-- two sessions, one of them restarted after the upgrade"
    teardown >/dev/null; setup >/dev/null; $install "$SWIRLGATE_BENCH_OLD_DEB" >/dev/null 2>&1; systemctl daemon-reload
    isp_up 10.64.0.1; pppoe_config; second_isp; multi_config; plain_resolver
    local n old=/run/swirlgate/uplink-dns/ppp-wan2
    for n in wan wan2; do printf 'benchpass\n' | env -u PYTHONPATH swirlgate pppoe-password --network $n >/dev/null; done
    # it has run in this boot, as on a box in service: in older versions the start of [multiwan] ran it otherwise, and it
    # took away what the apply had just rendered (after an earlier suite's purge it has not)
    systemctl start swirlgate-render.service
    $swg apply --window 300 $BENCH/multi.toml >/dev/null && $swg confirm >/dev/null
    ok "both are up under the old package" "wait_for 60 'test -s /run/swirlgate/uplink-dns/ppp-wan && test -s $old'"
    pid=$(systemctl show -p MainPID --value swirlgate-pppoe@wan2.service)
    eq "with a pppd that is root" "pstat $pid Uid" "0"
    $install "$SWIRLGATE_BENCH_NEW_DEB" >/dev/null 2>&1
    eq "the upgrade left it running" "systemctl show -p MainPID --value swirlgate-pppoe@wan2.service" "$pid"
    systemctl restart swirlgate-pppoe@wan.service
    ok "the restarted one has its note, of a pppd that is not root" "wait_for 40 '[ \"\$(stat -c %U /run/swirlgate/uplink-dns/ppp-wan)\" = swirlgate-ppp ]'"
    pkill -f 'pppoe-server -I u1'; in_ up pkill -f 'pppd.*10.65.0.1'
    ok "the other, still root's, takes its note away when its line drops" "wait_for 60 '! test -e $old'"
    in_ up /usr/sbin/pppoe-server -I u1 -L 10.65.0.1 -R 10.65.0.10 -N 2 -O $BENCH/srv2.options
    ok "and makes it again at the redial" "wait_for 60 test -s $old"
    eq "by the old process" "systemctl show -p MainPID --value swirlgate-pppoe@wan2.service; stat -c %U $old" "$pid
root"
    ok "the box has both sessions' servers" "wait_for 15 'grep -q @ppp-wan\$ /run/swirlgate/uplink-servers.conf && grep -q @ppp-wan2\$ /run/swirlgate/uplink-servers.conf'"
    # killed, it takes nothing away: the next one, which is not root, has to replace a note of root's
    kill -9 "$pid"
    ok "after a kill its successor replaces root's note" "wait_for 60 '[ \"\$(stat -c %U $old)\" = swirlgate-ppp ]'"
    $swg apply --window 300 $BENCH/bench.toml >/dev/null 2>&1 && $swg confirm >/dev/null
    ip link del lan7 2>/dev/null; restore_resolver
}
pppoe_downgrade_two() {   # the way back with two sessions up, whose pppds are not root
    echo "-- two sessions, and the older package under them"
    teardown >/dev/null; setup >/dev/null; $install "$SWIRLGATE_BENCH_NEW_DEB" >/dev/null 2>&1; systemctl daemon-reload
    isp_up 10.64.0.1; pppoe_config; second_isp; multi_config; plain_resolver
    local n d=/run/swirlgate/uplink-dns f=/run/swirlgate/uplink-servers.conf
    for n in wan wan2; do printf 'benchpass\n' | env -u PYTHONPATH swirlgate pppoe-password --network $n >/dev/null; done
    systemctl start swirlgate-render.service
    $swg apply --window 300 $BENCH/multi.toml >/dev/null && $swg confirm >/dev/null
    ok "both are up, with notes of pppd's user" "wait_for 60 '[ \"\$(stat -c %U $d/ppp-wan $d/ppp-wan2 | xargs)\" = \"swirlgate-ppp swirlgate-ppp\" ]'"
    ok "the box has both sessions' servers" "wait_for 15 'grep -q @ppp-wan\$ $f && grep -q @ppp-wan2\$ $f'"
    $install "$SWIRLGATE_BENCH_OLD_DEB" > $BENCH/down.out 2>&1; systemctl daemon-reload; sleep 3
    eq "the older package is installed" "grep -c ^User= /usr/lib/systemd/system/swirlgate-pppoe@.service" "0"
    eq "it says once what to start again" "tr -d '\r' < $BENCH/down.out | grep -o 'sudo systemctl restart swirlgate-pppoe.*'" \
       "sudo systemctl restart swirlgate-pppoe@wan.service swirlgate-pppoe@wan2.service"
    ok "it still has both sessions' servers" "grep -q @ppp-wan\$ $f && grep -q @ppp-wan2\$ $f"
    for n in wan wan2; do
        systemctl restart swirlgate-pppoe@$n.service
        ok "ppp-$n started again: its pppd is root's, and so is its note" \
           "wait_for 40 '[ \"\$(stat -c %U $d/ppp-$n)\" = root ] && [ \"\$(pstat \$(systemctl show -p MainPID --value swirlgate-pppoe@$n.service) Uid)\" = 0 ]' && wait_for 20 'grep -q @ppp-$n\$ $f'"
    done
    $swg apply --window 300 $BENCH/bench.toml >/dev/null 2>&1 && $swg confirm >/dev/null
    ip link del lan7 2>/dev/null; restore_resolver
}
pppoe_upgrade_test() {
    echo "== an upgrade under a running PPPoE session"
    if [ ! -f "${SWIRLGATE_BENCH_OLD_DEB:-}" ] || [ ! -f "${SWIRLGATE_BENCH_NEW_DEB:-}" ]; then
        skip "pppoe-upgrade needs SWIRLGATE_BENCH_OLD_DEB and SWIRLGATE_BENCH_NEW_DEB"; return 0
    fi
    # the installed packages' own code throughout, never the copy in $REPO
    local swg="env -u PYTHONPATH swirlgate" install="env DEBIAN_FRONTEND=noninteractive apt-get install -y -q --allow-downgrades --reinstall"
    local pid
    pppoe_upgrade_two
    pppoe_downgrade_two
    echo "-- one session"
    teardown >/dev/null; setup >/dev/null
    $install "$SWIRLGATE_BENCH_OLD_DEB" >/dev/null 2>&1; systemctl daemon-reload
    echo "      old: $(dpkg-query -W swirlgate)"
    if dpkg --compare-versions "$(dpkg-query -W -f '${Version}' swirlgate)" lt 0.0.63; then
        ok "the old package has Debian's hooks in place" "test -x /etc/ppp/ip-up.d/0000usepeerdns && test -x /etc/ppp/ip-down.d/0000usepeerdns"
    fi
    isp_up 10.64.0.1
    pppoe_config
    plain_resolver
    printf 'benchpass\n' | env -u PYTHONPATH /usr/sbin/swirlgate-priv pppoe-password >/dev/null
    $swg apply --window 300 $BENCH/pppoe.toml >/dev/null && $swg confirm >/dev/null
    ok "the old package's session is up" "wait_for 40 session_is 10.64.0.1"
    pid=$(systemctl show -p MainPID --value swirlgate-pppoe.service)
    echo "      $(grep -E '^(CapBnd|NoNewPrivs|Seccomp):' /proc/$pid/status | tr '\t\n' '  ')"
    $install "$SWIRLGATE_BENCH_NEW_DEB" 2>&1 | grep -i 'swirlgate: could not' ; sleep 2
    echo "      new: $(dpkg-query -W swirlgate)"
    eq "the upgrade left pppd running" "systemctl show -p MainPID --value swirlgate-pppoe.service" "$pid"
    ok "Debian's hooks stand aside, the dropped ones are gone" \
       "! ls /etc/ppp/ip-up.d/0000usepeerdns /etc/ppp/ip-down.d/0000usepeerdns /etc/ppp/ip-*.d/swirlgate-resolv /etc/ppp/ip-*.d/swirlgate-upnp /etc/ppp/ip-*.d/swirlgate-chrony 2>/dev/null | grep -q ."
    eq "run-parts runs swirlgate's note and nothing of Debian's but chrony's" "run-parts --test /etc/ppp/ip-up.d | sed 's#.*/##' | tr '\n' ' '" "chrony swirlgate-forwarding swirlgate-uplink-dns "
    ok "the box still asks the session's server" "wait_for 10 session_is 10.64.0.1"
    isp_dns 10.64.0.7; chronyc offline >/dev/null
    pkill -x pppoe-server; in_ up pkill -f 'pppd.*10.64.0.1'     # no server for a while: a redial takes a tenth of a second
    ok "the old pppd's ip-down is seen" "wait_for 60 session_gone"
    isp_up 10.64.0.7
    ok "and its ip-up: the new server, chrony online" "wait_for 60 session_is 10.64.0.7"
    eq "still the old process" "systemctl show -p MainPID --value swirlgate-pppoe.service" "$pid"
    eq "and still root, as its version started it" "pstat $pid Uid" "0"
    ok "which the doctor says" "$swg doctor --json | grep -q 'swirlgate-pppoe.service runs as root'"
    systemctl restart swirlgate-pppoe.service
    ok "a restart takes the new sandbox and comes up" "wait_for 40 session_new 10.64.0.7"
    no "its pppd is not root" "[ \"\$(pstat \$(systemctl show -p MainPID --value swirlgate-pppoe.service) Uid)\" = 0 ]"
    no "and the doctor has nothing more to say about it" "$swg doctor --json | grep -q 'swirlgate-pppoe.service runs as root'"
    no "which has no systemd in it" "inside swirlgate-pppoe.service systemctl restart systemd-timesyncd.service"
    echo "-- the package goes while the session is up"
    env -u PYTHONPATH apt-get remove -y -q swirlgate >/dev/null 2>&1
    ok "Debian's hooks are back" "test -x /etc/ppp/ip-up.d/0000usepeerdns && test -x /etc/ppp/ip-down.d/0000usepeerdns"
    no "and no diversion is left" "dpkg-divert --list '*usepeerdns*' | grep -q ."
    ok "the session is still up" "ip -4 addr show ppp-wan | grep -q 'inet 10.64'"
    ok "and the box has its file back" "cmp /etc/resolv.conf $BENCH/resolv.plain"
    systemctl stop swirlgate-pppoe.service; wait_for 20 '! ip link show ppp-wan'; sleep 1
    ok "the end of the session changes nothing about it" "cmp /etc/resolv.conf $BENCH/resolv.plain && resolver_whole"
    $install "$SWIRLGATE_BENCH_NEW_DEB" >/dev/null 2>&1; systemctl daemon-reload
    ok "installed again, they stand aside again" "! test -e /etc/ppp/ip-up.d/0000usepeerdns && test -e /etc/ppp/ip-up.d/0000usepeerdns.swirlgate.disabled"
    systemctl start swirlgate-pppoe.service
    ok "and a session is served again" "wait_for 40 session_new 10.64.0.7"
    echo "-- the package goes at the moment the session is started again"
    systemctl restart swirlgate-pppoe.service
    env -u PYTHONPATH apt-get remove -y -q swirlgate >/dev/null 2>&1
    ok "the box has its file back, and nothing beside it" "cmp /etc/resolv.conf $BENCH/resolv.plain && resolver_whole"
    ok "the session comes up without the package" "wait_for 40 \"ip -4 addr show ppp-wan | grep -q 'inet 10.64'\""
    systemctl stop swirlgate-pppoe.service; wait_for 20 '! ip link show ppp-wan'; sleep 1
    ok "neither its start nor its end changes the file" "cmp /etc/resolv.conf $BENCH/resolv.plain && resolver_whole"
    $install "$SWIRLGATE_BENCH_NEW_DEB" >/dev/null 2>&1; systemctl daemon-reload; systemctl start swirlgate-pppoe.service
    ok "installed again, a session is served again" "wait_for 40 session_new 10.64.0.7"
    echo "-- a purge while the session is up"
    mkdir -p $BENCH.keep; cp $BENCH/resolv.plain $BENCH.keep/; tar -C / --exclude=var/lib/swirlgate/debug-shell -cf $BENCH.keep/state.tar etc/swirlgate var/lib/swirlgate 2>/dev/null
    env -u PYTHONPATH apt-get purge -y -q swirlgate >/dev/null 2>&1
    no "the session is gone" "ip link show ppp-wan"
    ok "the box has its file back" "cmp /etc/resolv.conf $BENCH.keep/resolv.plain && ! ls -A /etc | grep -qE '^[.]?resolv[.]conf[.]'"
    ok "and Debian's hooks" "test -x /etc/ppp/ip-up.d/0000usepeerdns && test -x /etc/ppp/ip-down.d/0000usepeerdns"
    eq "and systemd's debug shell as it was before the package" "systemctl is-enabled debug-shell.service" "disabled"
    tar -C / -xf $BENCH.keep/state.tar; rm -rf $BENCH.keep
    $install "$SWIRLGATE_BENCH_NEW_DEB" >/dev/null 2>&1; systemctl daemon-reload
    eq "installed again, it is masked again" "systemctl is-enabled debug-shell.service" "masked"
    sed -i '/# swirlgate-bench$/d' /etc/ppp/chap-secrets; rm -f /etc/swirlgate/pppoe*.secret
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

sqm_test() {
    echo "== SQM (cake on lan1: 20 down / 10 up)"
    teardown >/dev/null; setup >/dev/null; install_units
    { cat $BENCH/bench.toml; printf '\n[sqm]\nnetwork = "wan"\ndownload = 20\nupload = 10\n'; } > $BENCH/sqm.toml
    $CTL apply --window 300 $BENCH/sqm.toml >/dev/null && $CTL confirm >/dev/null
    systemctl restart swirlgate-dnsmasq.service; sleep 2
    ok "without overhead, cake uses conservative (atm, 48)" "tc qdisc show dev lan1 root | grep -q 'cake.*bandwidth 10Mbit.*atm overhead 48'"
    { cat $BENCH/sqm.toml; echo 'overhead = 44'; } > $BENCH/sqm44.toml
    $CTL apply --window 300 $BENCH/sqm44.toml >/dev/null && $CTL confirm >/dev/null; sleep 2
    ok "with overhead = 44, cake shapes upload on lan1 with it" "tc qdisc show dev lan1 root | grep -q 'cake.*bandwidth 10Mbit.*overhead 44'"
    ok "ingress goes to ifb-wan" "tc filter show dev lan1 parent ffff: | grep -q 'mirred.*ifb-wan'"
    ok "cake shapes download on ifb-wan" "tc qdisc show dev ifb-wan | grep -q 'cake.*bandwidth 20Mbit.*ingress'"
    in_ up sh -c "iperf3 -s -B 198.51.100.1 -D"; sleep 1
    dhcp c_home >/dev/null
    bps() { in_ c_home iperf3 -c 198.51.100.1 -t 4 -J "$@" | python3 -c 'import json,sys; print(int(json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"]/1e6))'; }
    UPM=$(bps); DOWNM=$(bps -R)
    echo "   measured: up ${UPM} Mbit/s, down ${DOWNM} Mbit/s"
    ok "upload held near 10 Mbit/s" "[ $UPM -ge 7 ] && [ $UPM -le 11 ]"
    ok "download held near 20 Mbit/s" "[ $DOWNM -ge 14 ] && [ $DOWNM -le 21 ]"
    echo "-- section removed"
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null; sleep 2
    no "no cake on lan1" "tc qdisc show dev lan1 | grep -q cake"
    no "ifb-wan is gone" "ip link show ifb-wan"
    UNSHAPED=$(bps)
    ok "upload is unshaped again (${UNSHAPED} Mbit/s)" "[ $UNSHAPED -gt 50 ]"
    in_ up pkill iperf3
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

records_test() {
    echo "== local DNS records (built in)"
    teardown >/dev/null; setup >/dev/null; install_units
    { sed 's#^rebind_domains = .*#&\n\n[[dns.feed]]\nname = "bench"\nurl = "https://lists.invalid/bench.txt"#' $BENCH/bench.toml
      printf '\n[[dns_record]]\nname = "nas.lan"\nip = "192.168.50.3"\n'
      printf '\n[[dns_record]]\nname = "apps.lan"\nip = "192.168.50.6"\nsubdomains = true\n'
      printf '\n[[dns_record]]\nname = "pub.test"\nip = "192.168.50.7"\n'
      printf '\n[[dns_record]]\nname = "blocked.test"\nip = "192.168.50.8"\n'; } > $BENCH/rec.toml
    $CTL apply --window 300 $BENCH/rec.toml >/dev/null && $CTL confirm >/dev/null
    python3 -c 'import sys; sys.path.insert(0, "'$REPO'"); from swirlgate import blocklist, config
cfg, _ = config.load(); print(blocklist.update(cfg, get=lambda u: "0.0.0.0 pub.test\n"))' >/dev/null
    systemctl restart swirlgate-dnsmasq.service; sleep 2
    dhcp c_home >/dev/null
    eq "exact record" "in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 nas.lan" "192.168.50.3"
    eq "and its reverse lookup" "in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 -x 192.168.50.3" "nas.lan."
    no "exact means exact (x.nas.lan is not answered from the record)" "in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 x.nas.lan | grep -q 192.168.50.3"
    eq "subdomains record: the name" "in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 apps.lan" "192.168.50.6"
    eq "subdomains record: below it" "in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 a.b.apps.lan" "192.168.50.6"
    eq "a record wins over the blocklist" "in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 pub.test" "192.168.50.7"
    ok "other names still go upstream" "in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 nas.example.org | grep -q 192.168.50.6"
    echo "-- [dns] nxdomain"
    # one name answered NXDOMAIN by hand, and a policy instance for iot that must answer it too
    python3 - "$BENCH/rec.toml" > $BENCH/nx.toml <<'PY'
import pathlib, sys
from swirlgate import config
cfg, _ = config.load(pathlib.Path(sys.argv[1]))
cfg.dns.nxdomain = ["blocked.example"]
cfg.dns.feed.append(config.Feed(name="nxlist", url="https://feeds.invalid/nxlist", enabled=False))
cfg.dns.policy.append(config.DnsPolicy(name="nx", networks=["iot"], feeds=["nxlist"]))
print(config.dumps(cfg))
PY
    $CTL apply --window 300 $BENCH/nx.toml >/dev/null && $CTL confirm >/dev/null; sleep 2
    dhcp c_iot >/dev/null
    eq "the name itself answers NXDOMAIN" "in_ c_home dig +time=2 +tries=1 @192.168.40.1 blocked.example | grep -o 'status: [A-Z]*'" "status: NXDOMAIN"
    eq "and everything below it" "in_ c_home dig +time=2 +tries=1 @192.168.40.1 a.blocked.example | grep -o 'status: [A-Z]*'" "status: NXDOMAIN"
    eq "a policy instance answers it the same way" "in_ c_iot dig +time=2 +tries=1 @192.168.30.1 a.blocked.example | grep -o 'status: [A-Z]*'" "status: NXDOMAIN"
    eq "a name next to it still resolves" "in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 blocked.test" "192.168.50.8"
    python3 - "$BENCH/nx.toml" > $BENCH/nx-bad.toml <<'PY'
import pathlib, sys
from swirlgate import config
cfg, _ = config.load(pathlib.Path(sys.argv[1]))
cfg.dns_records.append(config.DnsRecord(name="under.blocked.example", ip="192.168.50.9"))
print(config.dumps(cfg))
PY
    ok "a record under an NXDOMAIN name is allowed (a carve-out)" "$CTL validate $BENCH/nx-bad.toml"
    $CTL apply --window 120 $BENCH/nx-bad.toml >/dev/null && $CTL confirm >/dev/null
    eq "and it answers, while its neighbours stay NXDOMAIN" \
       "in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 under.blocked.example" "192.168.50.9"
    eq "(a neighbour)" "in_ c_home dig +time=2 +tries=1 @192.168.40.1 x.blocked.example | grep -o 'status: [A-Z]*'" "status: NXDOMAIN"
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

# A timer that fired while a suite held the clock a year ahead met certificates that had "expired" and is left failed:
# run it again under the right clock, so that the suite leaves no failed unit behind.
after_clock_step() {
    systemctl is-failed -q swirlgate-addon-keys.service && systemctl start swirlgate-addon-keys.service
    return 0
}

doh_test() {
    echo "== DNS over HTTPS (dnscrypt-proxy behind dnsmasq)"
    test -f /usr/lib/systemd/system/swirlgate-doh.service || { echo "swirlgate-doh.service is not installed: install the .deb first"; return 1; }
    dpkg -s dnscrypt-proxy >/dev/null 2>&1 || apt-get install -y -q dnscrypt-proxy >/dev/null 2>&1
    command -v tcpdump >/dev/null || apt-get install -y -q tcpdump >/dev/null 2>&1
    teardown >/dev/null; setup >/dev/null; install_units
    ETH0=$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1)
    restart_dns() { systemctl restart swirlgate-dnsmasq.service; sleep 2; }
    # one A record from a client on home, straight from DoH (never from dnsmasq's cache)
    resolve() { in_ c_home dig +short +time=6 +tries=1 @192.168.40.1 "$1" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'; }
    # tcpdump -c 1 exits when it captures one packet: still running means nothing was seen
    sniffer() { tcpdump -ni eth0 -c 1 "$1" >/dev/null 2>&1 & echo $!; }
    # A query on port 53: any UDP packet, or a TCP segment that opens a connection or carries data. The bare ACK and RST
    # the kernel sends while an earlier resolver's closed connections die away are not queries.
    Q53='(udp port 53 or (tcp port 53 and tcp[tcpflags] & (tcp-syn|tcp-push) != 0))'
    ok "Debian's dnscrypt-proxy socket is masked" "systemctl is-enabled dnscrypt-proxy.socket 2>&1 | grep -q masked"
    { cat $BENCH/bench.toml; printf '\n[[dns.doh]]\nname = "cf"\nurl = "https://cloudflare-dns.com/dns-query"\nip = "1.1.1.1"\n\n[[dns.doh]]\nname = "g"\nurl = "https://dns.google/dns-query"\nip = "8.8.8.8"\n'; } > $BENCH/doh.toml
    $CTL apply --window 300 $BENCH/doh.toml >/dev/null && $CTL confirm >/dev/null || { echo "apply refused"; $CTL validate $BENCH/doh.toml; }
    sleep 3
    ok "swirlgate-doh is running" "systemctl is-active -q swirlgate-dnsmasq.service && systemctl is-active -q swirlgate-doh.service"
    ok "dnsmasq has one forwarder and it is the proxy" "grep -qx 'server=127.0.0.1#5053' /run/swirlgate/dnsmasq.conf && ! grep -q 'server=100.64.0.1' /run/swirlgate/dnsmasq.conf"
    ok "the proxy got both servers, no bootstrap resolver" "grep -q \"server_names = \\['cf', 'g'\\]\" /run/swirlgate/dnscrypt-proxy.toml && ! grep -q bootstrap /run/swirlgate/dnscrypt-proxy.toml"
    ok "the root helper says the proxy answers" "sudo -u swirlgate swirlgate priv doh-status | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d[\"active\"] and d[\"answered\"] and d[\"ms\"] >= 0'"
    echo "-- what leaves the box"
    dhcp c_home >/dev/null
    P53=$(sniffer "src host $ETH0 and $Q53")
    P443=$(sniffer "src host $ETH0 and tcp port 443 and (dst host 1.1.1.1 or dst host 8.8.8.8)")
    sleep 1
    resolve www.cloudflare.com
    sleep 3
    ok "nothing on port 53 leaves the box" "kill -0 $P53 2>/dev/null"
    ok "the query left on 443 to a DoH server" "! kill -0 $P443 2>/dev/null"
    kill $P53 $P443 2>/dev/null
    echo "-- the canary names"
    for n in use-application-dns.net mask.icloud.com mask-h2.icloud.com; do
        eq "canary $n answers NXDOMAIN" "in_ c_home dig +time=2 +tries=1 @192.168.40.1 $n | grep -o 'status: [A-Z]*'" "status: NXDOMAIN"
    done
    echo "-- one server blackholed: the other answers"
    trap 'nft delete table inet benchdoh >/dev/null 2>&1' EXIT     # an interrupted run must not
    nft add table inet benchdoh                                    # leave the uplink blackholed
    nft add chain inet benchdoh out '{ type filter hook output priority 0; policy accept; }'
    nft add rule inet benchdoh out ip daddr 1.1.1.1 drop
    systemctl restart swirlgate-doh.service; restart_dns      # the proxy chooses its live servers at startup
    ok "with Cloudflare blackholed it still resolves" "resolve one.one.one.one"
    echo "-- both blackholed: none = nothing resolves, plain = the upstream"
    nft add rule inet benchdoh out ip daddr 8.8.8.8 drop
    systemctl restart swirlgate-doh.service; restart_dns
    no "with both blackholed nothing resolves" "resolve www.google.com"
    P53=$(sniffer "src host $ETH0 and $Q53")
    sleep 1
    resolve www.google.com
    sleep 3
    ok "and still nothing on 53 left the box" "kill -0 $P53 2>/dev/null"; kill $P53 2>/dev/null
    sed 's/^\[dns\]$/[dns]\ndoh_fallback = "plain"/' $BENCH/doh.toml > $BENCH/dohp.toml
    grep -q doh_fallback $BENCH/dohp.toml || echo "WARN: doh_fallback not set"
    $CTL apply --window 300 $BENCH/dohp.toml >/dev/null && $CTL confirm >/dev/null
    ok "dnsmasq tries the proxy first, the plain upstream after" "grep -q '^strict-order$' /run/swirlgate/dnsmasq.conf"
    # dnsmasq waits its own 10 s on a silent 5053 before marking it dead, so the first query after
    # the switch is a timeout: eat that one, the next goes straight to dns.upstream.
    in_ c_home dig +short +time=1 +tries=1 @192.168.40.1 pub.test >/dev/null
    sleep 12
    ok "plain fallback resolves through dns.upstream" "in_ c_home dig +short +time=6 +tries=1 @192.168.40.1 pub.test | grep -qx 9.9.9.9"
    nft delete table inet benchdoh
    trap - EXIT
    systemctl restart swirlgate-doh.service; sleep 2      # it has both servers marked unreachable now
    echo "-- back to DoH only, DNS forcing, and the clock"
    $CTL apply --window 300 $BENCH/doh.toml >/dev/null && $CTL confirm >/dev/null
    python3 -c 'import sys; t=open(sys.argv[1]).read(); print(t.replace("[[zone]]\nname = \"home\"\ninput = \"reject\"", "[[zone]]\nname = \"home\"\ninput = \"reject\"\nforce_dns = true"))' $BENCH/doh.toml > $BENCH/dohf.toml
    grep -q "force_dns = true" $BENCH/dohf.toml || echo "WARN: force_dns not set"
    $CTL apply --window 300 $BENCH/dohf.toml >/dev/null && $CTL confirm >/dev/null
    sleep 2
    ok "a query to 8.8.8.8 is answered by swirlgate, through DoH" "in_ c_home dig +short +time=6 +tries=1 @8.8.8.8 www.cloudflare.com | grep -qE '^[0-9]+\.'"
    in_ up sh -c "nc -lk 198.51.100.1 853 </dev/null >/dev/null 2>&1 &"; sleep 1
    dhcp c_srv1 >/dev/null
    ok "853 is open upstream (so the next check means something)" "in_ c_srv1 nc -z -w2 198.51.100.1 853"
    no "DNS-over-TLS (853) is refused from home" "in_ c_home nc -z -w2 198.51.100.1 853"
    NOW=$(date +%s)
    systemctl stop chrony
    date -s "@$((NOW + 34000000))" >/dev/null
    systemctl restart swirlgate-doh.service; sleep 2
    no "a clock a year ahead breaks DoH: nothing resolves" "resolve one.one.one.one"
    ok "and swirlgate-priv doh-status says so" "sudo -u swirlgate swirlgate priv doh-status | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d[\"active\"] and not d[\"answered\"] and d[\"error\"]'"
    date -s "@$NOW" >/dev/null
    systemctl start chrony
    systemctl restart swirlgate-doh.service
    restart_dns          # dnsmasq still has 5053 marked dead from the broken-clock minutes
    ok "the clock is back and DoH answers again" "resolve one.one.one.one"
    echo "-- taking DoH away again"
    sed '/^\[\[dns.doh\]\]/,$d' $BENCH/dohf.toml > $BENCH/nodoh.toml
    $CTL apply --window 300 $BENCH/nodoh.toml >/dev/null && $CTL confirm >/dev/null
    sleep 2
    ok "the proxy config is gone and the unit stopped" "! test -e /run/swirlgate/dnscrypt-proxy.toml && ! systemctl is-active -q swirlgate-doh.service"
    ok "dnsmasq asks the plain upstream again" "grep -qx 'server=100.64.0.1' /run/swirlgate/dnsmasq.conf"
    ok "the canary lines are gone with it" "! grep -q use-application-dns /run/swirlgate/dnsmasq.conf"
    ok "and the fake upstream answers again" "in_ c_home dig +short +time=3 +tries=1 @192.168.40.1 pub.test | grep -qx 9.9.9.9"
    after_clock_step
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

unbound_test() {
    echo "== unbound add-on (the box's own resolver behind dnsmasq)"
    test -f /usr/lib/systemd/system/swirlgate-unbound.service || { echo "swirlgate-unbound.service is not installed: install the .deb first"; return 1; }
    command -v tcpdump >/dev/null || apt-get install -y -q tcpdump >/dev/null 2>&1
    # A network that sends every port 53 query to its own resolver (a router with DNS forcing, some providers) answers
    # for the root without the flag "aa"; Unbound cannot work behind it and every check below would fail for that.
    if ! dig +norecurse +time=5 +tries=2 @198.41.0.4 . SOA | grep -q 'flags:.* aa'; then
        echo "FAIL  this network does not let a query reach a root server (blocked, or answered by a resolver on the way)"; return 1
    fi
    teardown >/dev/null; setup >/dev/null; install_units
    local as_root=/usr/sbin/swirlgate-priv pid now
    a_of() { in_ c_home dig +short +time=8 +tries=2 "@${2:-192.168.40.1}" "$1" A | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'; }
    status_of() { in_ "${3:-c_home}" dig +time=8 +tries=2 "@${2:-192.168.40.1}" "$1" A | grep -o 'status: [A-Z]*'; }
    ub() { sudo -u swirlgate swirlgate priv unbound-status | python3 -c "import json,sys; d=json.load(sys.stdin); assert $1"; }
    level() { $CTL doctor --json | python3 -c 'import json,sys; print({x["name"]: x["level"] for x in json.load(sys.stdin)}[sys.argv[1]])' "$1"; }
    # the reference config with a policy on iot that blocks one name of its own, then the same without an upstream
    { cat $BENCH/bench.toml; printf '\n[[dns.policy]]\nname = "strict"\nnetworks = ["iot"]\nfeeds = []\nblock = ["ietf.org"]\n\n[[dns_record]]\nname = "unbound-bench.lan"\nip = "192.168.50.9"\n'; } > $BENCH/ub-off.toml
    { sed '/^upstream = /d' $BENCH/ub-off.toml; printf '\n[unbound]\nenabled = true\n'; } > $BENCH/ub.toml
    { cat $BENCH/ub-off.toml; printf '\n[unbound]\nenabled = true\n'; } > $BENCH/ub-both.toml
    { cat $BENCH/ub.toml; printf '\n[[dns.doh]]\nname = "q"\nurl = "https://dns.quad9.net/dns-query"\nip = "9.9.9.9"\n'; } > $BENCH/ub-doh.toml
    $CTL apply --window 300 $BENCH/ub-off.toml >/dev/null && $CTL confirm >/dev/null || { echo "apply refused"; $CTL validate $BENCH/ub-off.toml; }

    echo "-- the install"
    if ! dpkg -s unbound >/dev/null 2>&1; then
        ok "without the add-on the section is refused with the command" "$CTL validate $BENCH/ub.toml 2>&1 | grep -q 'addon-install unbound'"
    fi
    ok "addon-install through the root helper" "$as_root addon-install unbound | grep -q '\"installed\": true'"
    eq "Debian's units are masked" "systemctl is-enabled unbound.service unbound-resolvconf.service | tr '\n' ' '" "masked masked "
    no "nothing listens before it is switched on" "ss -H -lntu | grep -qE ':(5335|8953) '"
    eq "swirlgate's unit waits for the config" "systemctl is-enabled swirlgate-unbound.service; systemctl is-active swirlgate-unbound.service" "enabled
inactive"

    echo "-- next to a forwarder"
    no "with [dns] upstream it is refused" "$CTL apply --window 60 $BENCH/ub-both.toml"
    ok "and both settings are named" "$CTL validate $BENCH/ub-both.toml 2>&1 | grep -q 'unbound.enabled.*\[dns\] upstream'"
    no "with [[dns.doh]] it is refused" "$CTL apply --window 60 $BENCH/ub-doh.toml"
    ok "and both settings are named" "$CTL validate $BENCH/ub-doh.toml 2>&1 | grep -q 'unbound.enabled.*\[\[dns.doh\]\]'"

    { cat $BENCH/ub.toml; printf '\n[[wireguard]]\nname = "wg9"\naddress = "10.99.0.1/24"\nzone = "home"\nlisten_port = 5335\n'; } > $BENCH/ub-wg.toml
    ok "with a WireGuard server on its port it is refused, both named" "$CTL validate $BENCH/ub-wg.toml 2>&1 | grep -q 'unbound.enabled.*5335.*wg9'"

    echo "-- on"
    $CTL apply --window 300 $BENCH/ub.toml >/dev/null && $CTL confirm >/dev/null || { echo "apply refused"; $CTL validate $BENCH/ub.toml; }
    ok "swirlgate-unbound is running" "wait_for 15 systemctl is-active -q swirlgate-unbound.service"
    eq "dnsmasq has one forwarder and it is Unbound" "grep -h '^server=' /run/swirlgate/dnsmasq.conf /run/swirlgate/dnsmasq-policy-strict.conf | sort -u" "server=127.0.0.1#5335"
    eq "it listens on the loopback only" "ss -H -lntup | grep unbound | awk '{print \$1, \$5}' | sort | tr '\n' ' '" "tcp 127.0.0.1:5335 udp 127.0.0.1:5335 "
    dhcp c_home >/dev/null; dhcp c_iot >/dev/null
    no "a client cannot ask it past dnsmasq" "in_ c_home dig +time=2 +tries=1 @192.168.40.1 -p 5335 debian.org"

    echo "-- who is asked"
    # A restart empties both caches. tcpdump prints the name in each query: the root must be asked, and no resolver in
    # resolv.conf (which the box's own programs go on asking for other things) may see the client's.
    systemctl restart swirlgate-unbound.service; systemctl restart swirlgate-dnsmasq.service; sleep 2
    timeout 25 tcpdump -lni eth0 'udp dst port 53 or tcp dst port 53' > $BENCH/ub-dump.txt 2>/dev/null & pid=$!
    sleep 2
    ok "a signed name resolves for a client" "a_of nlnetlabs.nl"
    sleep 1; kill $pid 2>/dev/null; wait $pid 2>/dev/null
    awk '$3 == "A" { print $4 }' /usr/share/dns/root.hints | sed 's/\./\\./g; s/.*/> &\\.53:/' > $BENCH/ub-roots.txt
    ok "a root server was asked" "[ -s $BENCH/ub-roots.txt ] && grep -qf $BENCH/ub-roots.txt $BENCH/ub-dump.txt"
    no "and is not told the whole name" "grep -f $BENCH/ub-roots.txt $BENCH/ub-dump.txt | grep -qi nlnetlabs"
    ok "the name's own servers were" "grep -qi 'nlnetlabs' $BENCH/ub-dump.txt"
    awk '/^nameserver/ { print $2 }' /etc/resolv.conf /run/systemd/resolve/resolv.conf 2>/dev/null | grep -v '^127\.' | sort -u | sed 's/\./\\./g; s/.*/> &\\.53:/' > $BENCH/ub-forwarders.txt
    if [ -s $BENCH/ub-forwarders.txt ]; then
        no "no forwarder saw it" "grep -f $BENCH/ub-forwarders.txt $BENCH/ub-dump.txt | grep -qi nlnetlabs"
    else skip "no forwarder saw it (this machine names none)"; fi

    echo "-- validation"
    eq "a name with a broken signature is refused" "status_of dnssec-failed.org" "status: SERVFAIL"
    # +cd: "do not check". The data is there, so what refused it above was the signature and not an unreachable server.
    eq "and it is there when nobody checks" "dig +cd +time=8 +tries=2 @127.0.0.1 -p 5335 dnssec-failed.org A | grep -o 'status: [A-Z]*'" "status: NOERROR"
    ok "the root helper says it answers and validates" "ub 'd[\"active\"] and d[\"answered\"] and d[\"validating\"] and d[\"ms\"] >= 0'"
    ok "and names the one that failed, with a reason" "ub 'any(f[\"name\"] == \"dnssec-failed.org\" and f[\"reason\"] for f in d[\"failures\"])'"
    eq "doctor: unbound" "level unbound" "ok"
    eq "doctor: dns-servers" "level dns-servers" "ok"
    no "doctor: listen does not complain about it" "$CTL doctor | grep -q 'unexpected:.*unbound'"

    echo "-- what stays dnsmasq's"
    eq "a local record" "in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 unbound-bench.lan" "192.168.50.9"
    eq "a policy's blocked name, on its network" "status_of ietf.org 192.168.30.1 c_iot" "status: NXDOMAIN"
    eq "the same name on another network" "status_of ietf.org" "status: NOERROR"
    ok "the policy's other names come from Unbound" "in_ c_iot dig +short +time=8 +tries=2 @192.168.30.1 debian.org | grep -qE '^[0-9]'"
    python3 -c 'import sys; t=open(sys.argv[1]).read(); print(t.replace("[[zone]]\nname = \"home\"\ninput = \"reject\"", "[[zone]]\nname = \"home\"\ninput = \"reject\"\nforce_dns = true"))' $BENCH/ub.toml > $BENCH/ubf.toml
    grep -q "force_dns = true" $BENCH/ubf.toml || echo "WARN: force_dns not set"
    $CTL apply --window 300 $BENCH/ubf.toml >/dev/null && $CTL confirm >/dev/null; sleep 2
    eq "a query to 8.8.8.8 is answered by swirlgate, validated" "status_of dnssec-failed.org 8.8.8.8" "status: SERVFAIL"
    ok "and a good name through it" "a_of internetsociety.org 8.8.8.8"

    echo "-- the unit"
    sandboxed swirlgate-unbound.service 0000000000000000 user
    pid=$(systemctl show -p MainPID --value swirlgate-unbound.service)
    ok "Debian's AppArmor profile confines it" "grep -q '^unbound (enforce)' /proc/$pid/attr/current"
    no "AppArmor refused it nothing" "journalctl -k -b --since '-10min' | grep -i 'apparmor=\"DENIED\"' | grep -q 'profile=\"unbound\"'"
    ok "it sees the rendered file and not Debian's" "nsenter -t $pid -m cat /etc/unbound/unbound.conf | cmp - /run/swirlgate/unbound/unbound.conf"
    ok "Unbound keeps the root key itself (it can write there)" "wait_for 20 grep -q autotrust /var/lib/unbound/root.key && [ \"\$(stat -c %U /var/lib/unbound/root.key)\" = unbound ]"
    eq "doctor: sandbox" "level sandbox" "ok"
    eq "its memory is limited" "cat /sys/fs/cgroup/system.slice/swirlgate-unbound.service/memory.max" "268435456"
    ok "and it stays well below" "[ \$(cat /sys/fs/cgroup/system.slice/swirlgate-unbound.service/memory.peak) -lt 134217728 ]"
    # Unbound does not start on a key file it cannot read, and it is the only resolver: the start puts Debian's in its place
    systemctl stop swirlgate-unbound.service; echo "not a key" > /var/lib/unbound/root.key
    no "control: Unbound's own check refuses the damaged root key" "unbound-checkconf /run/swirlgate/unbound/unbound.conf"
    systemctl restart swirlgate-unbound.service; systemctl restart swirlgate-dnsmasq.service; sleep 2
    ok "a damaged root key: names resolve after a restart" "wait_for 15 a_of debian.org"
    no "the damaged file is gone" "grep -q 'not a key' /var/lib/unbound/root.key"
    ok "and answers are validated" "ub 'd[\"answered\"] and d[\"validating\"]'"
    # 600 s between two statistics: a shorter one for a moment, on a copy of the file
    sed -i 's/statistics-interval: 600/statistics-interval: 5/' /run/swirlgate/unbound/unbound.conf
    # a name dnsmasq has not kept from an earlier check, or the query never reaches Unbound
    systemctl restart swirlgate-unbound.service; sleep 1; a_of isc.org; sleep 7
    ok_saw "the totals reach the console" "ub 'd[\"queries\"] >= 1 and d[\"cached\"] is not None'" \
           "sudo -u swirlgate swirlgate priv unbound-status; journalctl -u swirlgate-unbound.service -n 12 --no-pager -o cat"
    no "the tables of times are kept out of the journal" "journalctl -u swirlgate-unbound.service --since '-30s' -o cat | grep -qE 'histogram|requestlist|lower\(secs\)'"
    sed -i 's/statistics-interval: 5$/statistics-interval: 600/' /run/swirlgate/unbound/unbound.conf
    systemctl restart swirlgate-unbound.service; sleep 1

    echo "-- a name server at an inside address"
    # a delegation as an outsider could write it, on a copy of the file: a zone whose only server is a device on srv
    in_ c_srv1 ip addr add 192.168.50.77/24 dev c0
    cp /run/swirlgate/unbound/unbound.conf $BENCH/ub-conf.txt
    printf '\nserver:\n    domain-insecure: "inside-glue.example"\nstub-zone:\n    name: "inside-glue.example"\n    stub-addr: 192.168.50.77\n' >> /run/swirlgate/unbound/unbound.conf
    ub_seen() {   # does a query reach the device?
        timeout 8 ip netns exec c_srv1 tcpdump -lnc 1 -i c0 'dst host 192.168.50.77 and udp dst port 53' > $BENCH/ub-inside.txt 2>/dev/null & pid=$!
        sleep 2; dig +time=2 +tries=1 @127.0.0.1 -p 5335 "$1.inside-glue.example" >/dev/null; wait $pid; grep -q inside-glue $BENCH/ub-inside.txt
    }
    systemctl restart swirlgate-unbound.service; sleep 1
    no "the box asks no device behind it" "ub_seen first"
    # each of these names fails at once and writes a line; the unit's limit lets a few hundred of them through
    now=$(date +%s)
    python3 - <<'PY'
import socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2); s.connect(("127.0.0.1", 5335))
for i in range(4000):
    name = b"".join(bytes([len(x)]) + x for x in (b"n%d" % i, b"inside-glue", b"example")) + b"\0"
    s.send(struct.pack(">HHHHHH", i, 0x0100, 1, 0, 0, 0) + name + b"\0\1\0\1")
    try: s.recv(4096)
    except OSError: pass
PY
    sleep 2
    ok "names that fail are in the journal" "journalctl -u swirlgate-unbound.service --since @$now -o cat | grep -q 'SERVFAIL <n0.inside-glue'"
    ok "but not each one of thousands" "[ \$(journalctl -u swirlgate-unbound.service --since @$now -o cat | grep -c 'SERVFAIL <n') -lt 2500 ]"
    sleep 31        # the limit's window; the next line after it makes journald say what it left out
    sed -i '/do-not-query-address/d' /run/swirlgate/unbound/unbound.conf; systemctl restart swirlgate-unbound.service; sleep 1
    ok "control: without the list it would" "ub_seen second"
    ok "the journal says that lines were left out" "journalctl -u systemd-journald.service --since @$now -o cat | grep -q 'Suppressed .* messages from swirlgate-unbound.service'"
    cat $BENCH/ub-conf.txt > /run/swirlgate/unbound/unbound.conf; systemctl restart swirlgate-unbound.service; sleep 1
    in_ c_srv1 ip addr del 192.168.50.77/24 dev c0

    echo "-- a wrong clock"
    now=$(date +%s)
    systemctl stop chrony
    trap 'systemctl start chrony; chronyc makestep >/dev/null 2>&1' EXIT     # an interrupted run must not leave the clock wrong
    date -s "@$((now + 34000000))" >/dev/null
    sleep 5; systemctl restart swirlgate-dnsmasq.service; sleep 2
    no "a clock a year ahead: a signed name does not resolve" "a_of nlnetlabs.nl"
    ok "the time servers' names do" "a_of 2.debian.pool.ntp.org"
    eq "doctor: unbound" "level unbound" "warn"
    date -s "@$((now + 30))" >/dev/null
    systemctl start chrony; trap - EXIT
    ok "with the clock right again it resolves without a hand (the clock timer)" "wait_for 30 a_of nlnetlabs.nl"

    echo "-- the removal is refused while names depend on it"
    no "addon-remove is refused" "$as_root addon-remove unbound"
    ok "and names the setting" "$as_root addon-remove unbound | grep -q '\[unbound\] enabled'"
    ok "nothing was stopped" "systemctl is-active -q swirlgate-unbound.service && a_of debian.org"

    echo "-- off, and the removal"
    $CTL apply --window 300 $BENCH/ub-off.toml >/dev/null && $CTL confirm >/dev/null; sleep 2
    ok "the config is gone and the unit stopped" "! test -e /run/swirlgate/unbound/unbound.conf && ! systemctl is-active -q swirlgate-unbound.service"
    eq "dnsmasq asks the upstream from before" "grep '^server=' /run/swirlgate/dnsmasq.conf" "server=100.64.0.1"
    ok "which answers" "in_ c_home dig +short +time=3 +tries=1 @192.168.40.1 pub.test | grep -qx 9.9.9.9"
    ok "addon-remove" "$as_root addon-remove unbound | grep -q '\"installed\": false'"
    ok "the package is gone" "! test -e /usr/sbin/unbound"
    ok "Debian's units are not left masked" "! systemctl is-enabled unbound.service 2>&1 | grep -q masked"
    ok "no unit of it has failed" "! systemctl --failed --no-legend | grep -q unbound"
    ok "dnsmasq still resolves" "in_ c_home dig +short +time=3 +tries=1 @192.168.40.1 pub.test | grep -qx 9.9.9.9"
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    rm -f $BENCH/ub-*.txt $BENCH/ub*.toml
    teardown >/dev/null
    after_clock_step
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

# zeekctl as Zeek's own user: as root it would source what that user can write
zctl() { setpriv --reuid=swirlgate-zeek --regid=swirlgate-zeek --init-groups /opt/zeek/bin/zeekctl "$@"; }
zeek_pids() {   # empty when the unit has no cgroup: without a path the read would be the whole system's
    local g; g=$(systemctl show -p ControlGroup --value swirlgate-zeek.service)
    [ -z "$g" ] || cat "/sys/fs/cgroup$g/cgroup.procs" 2>/dev/null
}
zeek_field() { awk -v k="$2:" '$1 == k { print $2 }' "/proc/$1/status" 2>/dev/null; }
zeek_up() {   # the unit is active and the given number of workers runs
    wait_for 120 "systemctl is-active -q swirlgate-zeek.service && [ \$(zctl status 2>/dev/null | grep -c '^worker-.*running') = $1 ]"
}
zeek_confined() {   # label: what the live processes hold, whatever the unit file says
    local p uid caps bad_uid=0 bad_caps=0 bad_nnp=0 bad_sec=0 n=0 workers=0 bad_workers=0 cmd
    for p in $(zeek_pids); do
        uid=$(awk '/^Uid:/ { print $2 }' /proc/$p/status 2>/dev/null) || continue
        [ -n "$uid" ] || continue
        n=$((n+1)); caps=$(zeek_field $p CapEff)
        cmd=$(tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null)
        echo "      pid $p uid $uid CapEff $caps CapBnd $(zeek_field $p CapBnd) NoNewPrivs $(zeek_field $p NoNewPrivs) Seccomp $(zeek_field $p Seccomp) | ${cmd:0:90}"
        [ "$uid" != 0 ] || bad_uid=$((bad_uid+1))
        case $caps in 0000000000000000|0000000000002000) ;; *) bad_caps=$((bad_caps+1)) ;; esac
        [ "$(zeek_field $p CapBnd)" = 0000000000002000 ] || bad_caps=$((bad_caps+1))
        [ "$(zeek_field $p NoNewPrivs)" = 1 ] || bad_nnp=$((bad_nnp+1))
        [ "$(zeek_field $p Seccomp)" = 2 ] || bad_sec=$((bad_sec+1))
        case $cmd in *"/zeek "*"-p worker-"*) workers=$((workers+1))
            [ "$caps" = 0000000000002000 ] || bad_workers=$((bad_workers+1)) ;; esac
    done
    ok "$1: the cgroup has processes and none is root" "[ $n -gt 0 ] && [ $bad_uid = 0 ]"
    ok "$1: every worker holds CAP_NET_RAW and nothing else" "[ $workers -gt 0 ] && [ $bad_workers = 0 ]"
    ok "$1: no process holds or can gain another capability" "[ $bad_caps = 0 ]"
    ok "$1: every process has NoNewPrivs and a syscall filter" "[ $bad_nnp = 0 ] && [ $bad_sec = 0 ]"
}

zeek_test() {
    echo "== zeek add-on (OBS repository)"
    ok "addon-install zeek through the root helper" "/usr/sbin/swirlgate-priv addon-install zeek | grep -q '\"installed\": true'"
    ok "repo key pinned by fingerprint" "gpg --show-keys --with-colons /usr/share/keyrings/swirlgate-zeek.gpg | grep -q F9FA0223B56B116C363737EF5DA57BDD6DD785CA"
    ok "apt pinning: the repo may give only zeek packages" "apt-cache policy libssl3t64 | grep -q -v opensuse && ! apt-cache policy libssl3t64 | grep -q download.opensuse.org"
    ok "config wired by symlinks" "test \"\$(readlink /opt/zeek/etc/node.cfg)\" = /run/swirlgate/zeek/node.cfg"
    teardown >/dev/null; setup >/dev/null
    { cat $BENCH/bench.toml; printf '\n[zeek]\nenabled = true\nnetworks = ["iot", "home", "srv"]\n'; } > $BENCH/zeek.toml
    $CTL apply --window 300 $BENCH/zeek.toml >/dev/null && $CTL confirm >/dev/null
    systemctl restart swirlgate-dnsmasq.service
    for i in $(seq 1 60); do systemctl is-active -q swirlgate-zeek.service && break; sleep 2; done
    ok "swirlgate-zeek is running" "systemctl is-active swirlgate-zeek.service"
    eq "three workers" "zctl status 2>/dev/null | grep -c '^worker-.*running'" "3"
    dhcp c_iot >/dev/null; dhcp c_home >/dev/null; dhcp c_srv1 >/dev/null
    in_ c_iot nc -z -w2 198.51.100.1 80; in_ c_home nc -z -w2 198.51.100.1 80; in_ c_srv1 nc -z -w2 198.51.100.1 80
    in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 pub.test >/dev/null
    sleep 25
    ok "conn.log has the iot client" "grep -q \"\\\"id.orig_h\\\":\\\"$(addr c_iot)\\\"\" /opt/zeek/logs/current/conn.log"
    ok "conn.log has the home client" "grep -q \"\\\"id.orig_h\\\":\\\"$(addr c_home)\\\"\" /opt/zeek/logs/current/conn.log"
    ok "conn.log has the srv client (bridge)" "grep -q '\"id.orig_h\":\"192.168.50.6\"' /opt/zeek/logs/current/conn.log"
    ok "dns.log saw the query" "grep -q pub.test /opt/zeek/logs/current/dns.log"
    ok "logs are JSON with community-id" "head -1 /opt/zeek/logs/current/conn.log | grep -q community_id"
    ok "broker listens on loopback only" "! ss -ltnp | grep zeek | grep -vq '127.0.0.1'"

    echo "-- a scan from inside, through the brain's scans tool"
    # the iot client knocks on 40 addresses of the home network (port 445) and 60 ports of the box:
    # unanswered or refused, the shape of an nmap sweep; nc stands in for nmap (no extra package)
    local SCANNER; SCANNER=$(addr c_iot)
    for i in $(seq 100 139); do in_ c_iot nc -z -w1 192.168.40.$i 445 >/dev/null 2>&1 & done
    for p in $(seq 1000 1059); do in_ c_iot nc -z -w1 192.168.40.1 $p >/dev/null 2>&1 & done
    wait
    # Zeek logs an unanswered attempt once it expires: give it up to 90 s
    sweep_logged() { [ "$(grep -c "\"id.orig_h\":\"$SCANNER\".*\"id.resp_h\":\"192.168.40.1[0-3][0-9]\"" \
                         /opt/zeek/logs/current/conn.log)" -ge 30 ]; }
    # The logger writes in batches, and the two halves of the scan can come in different ones.
    ports_logged() { [ "$(grep "\"id.orig_h\":\"$SCANNER\".*\"id.resp_h\":\"192.168.40.1\"," /opt/zeek/logs/current/conn.log \
                         | grep -oE '"id.resp_p":10[0-5][0-9],' | sort -u | wc -l)" -ge 50 ]; }
    ok "conn.log has the sweep" "wait_for 90 sweep_logged"
    ok "and the port scan" "wait_for 90 ports_logged"
    /usr/sbin/swirlgate-priv addon-summary
    ok "zeek-scans.json is root:swirlgate 0640" "[ \"\$(stat -c '%U:%G %a' /var/lib/swirlgate/zeek-scans.json)\" = 'root:swirlgate 640' ]"
    no "the world-readable summary holds no address" "grep -q '192\\.168\\.' /var/lib/swirlgate/addon-summary.json"
    ok "the helper verb lists the origin (as the console asks)" \
       "sudo -u swirlgate swirlgate priv zeek-scans | python3 -c 'import json,sys; d=json.load(sys.stdin); o=[x for x in d[\"origins\"] if x[\"origin\"]==\"$SCANNER\"][0]; assert o[\"responders\"]>=10 and o[\"failed\"]*10>=o[\"conns\"]*7, o'"
    cat > $BENCH/scans-tool.py <<'PY'
import json, sys
from pathlib import Path
from swirlgate import mcp
from swirlgate.web.staging import root_priv
text = Path("/etc/swirlgate/swirlgate.toml").read_text()
out = mcp._scans(mcp.Context(running_text=lambda: text, priv=root_priv, sys_root=Path("/")), {})
mine = [o for o in out["origins"] if o["origin"] == sys.argv[1]]
assert out["available"] and mine and mine[0]["responders"] >= 10, out
assert mine[0]["max_responder_ports"] >= 50 and "192.168.40.1" in mine[0]["top_responders"], mine
PY
    ok "the scans tool lists the origin, a sweep and a port scan" "sudo -u swirlgate python3 $BENCH/scans-tool.py $SCANNER"
    echo "-- no root, and nothing of its own to rewrite"
    zeek_confined "first start"
    systemd-analyze security swirlgate-zeek.service --no-pager | tail -1
    eq "the zeek user can write nothing under /opt/zeek/bin, lib, share, etc, /etc or /usr" \
       "setpriv --reuid=swirlgate-zeek --regid=swirlgate-zeek --init-groups find /opt/zeek/bin /opt/zeek/lib /opt/zeek/share /opt/zeek/etc /etc /usr -writable ! -type l 2>/dev/null | head -3" ""
    eq "spool and logs are zeek's, closed to others" "stat -c '%U:%G %a' /opt/zeek/spool /opt/zeek/logs | sort -u" "swirlgate-zeek:swirlgate-zeek 750"
    ok "zeek-status through the helper lists running workers" \
       "swirlgate priv zeek-status | python3 -c 'import json,sys; n=json.load(sys.stdin)[\"nodes\"]; assert sum(x[\"type\"]==\"worker\" and x[\"status\"]==\"running\" for x in n)==3, n'"
    ok "no syscall or permission refusal in the unit's journal" \
       "! journalctl -u swirlgate-zeek.service -b --no-pager | grep -iE 'permission denied|operation not permitted'"

    echo "-- a change of the watched networks restarts Zeek on the new node.cfg"
    local before; before=$(zeek_pids | sort | md5sum)
    sed 's/^networks = \["iot", "home", "srv"\]/networks = ["iot", "home"]/' $BENCH/zeek.toml > $BENCH/zeek2.toml
    $CTL apply --window 300 $BENCH/zeek2.toml >/dev/null && $CTL confirm >/dev/null
    ok "two workers after the change" "zeek_up 2"
    ok "they are new processes" "[ \"\$(zeek_pids | sort | md5sum)\" != \"$before\" ]"
    $CTL apply --window 300 $BENCH/zeek.toml >/dev/null && $CTL confirm >/dev/null
    ok "three workers again" "zeek_up 3"

    echo "-- kill -9, then a restart"
    local victim
    victim=$(zctl status 2>/dev/null | awk '$1 ~ /^worker-iot/ { print $5 }')
    kill -9 $victim; sleep 5
    echo "      after killing a worker: unit $(systemctl is-active swirlgate-zeek.service)"
    victim=$(zctl status 2>/dev/null | awk '$1 == "manager" { print $5 }')
    kill -9 $victim; sleep 40
    echo "      after killing the manager: unit $(systemctl is-active swirlgate-zeek.service)"
    systemctl reset-failed swirlgate-zeek.service 2>/dev/null; systemctl restart swirlgate-zeek.service
    ok "a restart comes back after the manager was killed" "zeek_up 3 && zctl status | grep -q '^manager .*running'"

    echo "-- rotation moves logs and the trim deletes old ones"
    cp -p /opt/zeek/etc/zeekctl.cfg $BENCH/zeekctl.cfg.saved
    sed -i 's/^LogRotationInterval = .*/LogRotationInterval = 60/' /opt/zeek/etc/zeekctl.cfg
    systemctl reset-failed swirlgate-zeek.service; systemctl restart swirlgate-zeek.service; zeek_up 3
    touch $BENCH/rotation-mark
    in_ c_iot nc -z -w2 198.51.100.1 80
    ok "a rotated conn.log appears in a dated directory" \
       "wait_for 180 \"find /opt/zeek/logs -path '*/20??-??-??/conn.*' -newer $BENCH/rotation-mark | grep -q .\""
    cp -p $BENCH/zeekctl.cfg.saved /opt/zeek/etc/zeekctl.cfg
    local cap; cap=$(python3 -c 'import json; print(json.load(open("/run/swirlgate/storage.json"))["addon_mib"])')
    setpriv --reuid=swirlgate-zeek --regid=swirlgate-zeek --init-groups sh -c "umask 027; mkdir -p /opt/zeek/logs/2000-01-01 && truncate -s $((cap + 1))M /opt/zeek/logs/2000-01-01/old.log && touch -d 2000-01-01 /opt/zeek/logs/2000-01-01/old.log"
    systemctl start swirlgate-logtrim.service
    no "the log trim removed the old file" "test -e /opt/zeek/logs/2000-01-01/old.log"

    echo "-- a hostile log directory"
    local real; real=$(readlink /opt/zeek/logs/current)
    local as_zeek="setpriv --reuid=swirlgate-zeek --regid=swirlgate-zeek --init-groups"
    mkdir -p $BENCH/outside; echo keep > $BENCH/outside/secret.log
    $as_zeek ln -sfn $BENCH/outside /opt/zeek/logs/current
    no "zeek-status lists no log from a directory outside the spool" "swirlgate priv zeek-status | grep -q secret"
    ok "the minute summary runs" "timeout 60 systemctl start swirlgate-addon-summary.service"
    ok "the log trim runs" "systemctl start swirlgate-logtrim.service"
    ok "and leaves what is outside" "test -e $BENCH/outside/secret.log"
    $as_zeek ln -sfn "$real" /opt/zeek/logs/current
    $as_zeek mkfifo /opt/zeek/logs/current/pipe.log
    listed() { swirlgate priv zeek-status | python3 -c 'import json,sys; n=[x["name"] for x in json.load(sys.stdin)["logs"]]; print(n); assert n and "pipe" not in n'; }
    ok "with the link back the logs are listed, without the pipe" "wait_for 90 listed"      # some rotate every minute
    rm -rf /opt/zeek/logs/current/pipe.log $BENCH/outside
    priv_ro_verbs

    echo "-- the upgrade path and a reinstall of the vendor packages"
    systemctl stop swirlgate-zeek.service
    chown -R root:root /opt/zeek/spool /opt/zeek/logs
    rm -f /opt/zeek/share/zeekctl/scripts/zeekctl-config.sh
    systemctl reset-failed swirlgate-zeek.service; systemctl start swirlgate-zeek.service
    ok "root-owned spool and logs are taken over at the next start" "zeek_up 3"
    ok "the package reinstalls" "env -u PYTHONPATH DEBIAN_FRONTEND=noninteractive apt-get install --reinstall -y -q zeek-lts-core zeekctl-lts"
    systemctl reset-failed swirlgate-zeek.service; systemctl restart swirlgate-zeek.service
    ok "Zeek starts after the reinstall" "zeek_up 3"
    zeek_confined "after the reinstall"

    echo "-- the vendor's postinst changes spool/tmp by name: a link planted there is not followed"
    local APT="env -u PYTHONPATH DEBIAN_FRONTEND=noninteractive apt-get install --reinstall -y -q"
    ok "zeekctl alone reinstalls under a running Zeek" "$APT zeekctl-lts"
    ok "and the running Zeek keeps its directories" \
       "setpriv --reuid=swirlgate-zeek --regid=swirlgate-zeek --init-groups sh -c 'test -w /opt/zeek/spool && test -w /opt/zeek/spool/tmp && test -w /opt/zeek/logs'"
    install -d -m 755 $BENCH/victim
    plant() { setpriv --reuid=swirlgate-zeek --regid=swirlgate-zeek --init-groups sh -c "rm -rf /opt/zeek/spool/tmp && ln -s $BENCH/victim /opt/zeek/spool/tmp"; }
    ok "Zeek's user can plant the link" "plant && [ -L /opt/zeek/spool/tmp ]"
    ok "the package reinstalls over it" "$APT zeekctl-lts"
    eq "the directory it pointed to is untouched" "stat -c '%U:%G %a' $BENCH/victim" "root:root 755"
    ok "spool/tmp is a directory again" "[ -d /opt/zeek/spool/tmp ] && [ ! -L /opt/zeek/spool/tmp ]"
    systemctl stop swirlgate-zeek.service; plant
    systemctl reset-failed swirlgate-zeek.service; systemctl start swirlgate-zeek.service
    ok "a start removes a planted link too" "zeek_up 3 && [ ! -L /opt/zeek/spool/tmp ]"
    eq "still untouched" "stat -c '%U:%G %a' $BENCH/victim" "root:root 755"

    echo "-- a first upgrade: no user yet, and the cluster of the earlier unit runs as root"
    systemctl stop swirlgate-zeek.service
    userdel swirlgate-zeek
    chown -R root:zeek /opt/zeek/spool /opt/zeek/logs
    cp -p /usr/lib/systemd/system/swirlgate-zeek.service $BENCH/zeek.unit
    cat > /usr/lib/systemd/system/swirlgate-zeek.service <<'UNIT'
[Unit]
Description=swirlgate: Zeek network monitor
After=network.target swirlgate-render.service
ConditionPathExists=/run/swirlgate/zeek/on
ConditionPathExists=/opt/zeek/bin/zeekctl

[Service]
Type=forking
Environment=PATH=/opt/zeek/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStartPre=/opt/zeek/bin/zeekctl cleanup --all
ExecStartPre=/opt/zeek/bin/zeekctl install
ExecStart=/opt/zeek/bin/zeekctl start
ExecStop=-/opt/zeek/bin/zeekctl stop
TimeoutStartSec=180
UNIT
    systemctl daemon-reload; systemctl reset-failed swirlgate-zeek.service; systemctl start swirlgate-zeek.service
    ok "the earlier cluster runs as root" "wait_for 60 'pgrep -u 0 -x zeek' && ! getent passwd swirlgate-zeek"
    # as dpkg does: the new unit file is in place, systemd has not read it, the postinst runs
    cp -p $BENCH/zeek.unit /usr/lib/systemd/system/swirlgate-zeek.service
    ok "the package's postinst runs with no hand step" \
       "env -u PYTHONPATH DEBIAN_FRONTEND=noninteractive DPKG_MAINTSCRIPT_NAME=postinst DPKG_MAINTSCRIPT_PACKAGE=swirlgate /var/lib/dpkg/info/swirlgate.postinst configure $(dpkg-query -W -f='${Version}' swirlgate)"
    ok "it made the user" "getent passwd swirlgate-zeek"
    ok "the new cluster runs" "zeek_up 3"
    no "no Zeek process is left as root" "pgrep -u 0 -x zeek"
    zeek_confined "after the upgrade"

    echo "-- log storage in RAM: a root-owned tmpfs over logs and spool"
    systemctl stop swirlgate-zeek.service
    local d
    for d in /opt/zeek/logs /opt/zeek/spool; do mount -t tmpfs -o size=64M,mode=0755,nosuid,nodev,noexec tmpfs $d; done
    systemctl reset-failed swirlgate-zeek.service; systemctl start swirlgate-zeek.service
    ok "Zeek starts on fresh tmpfs mounts" "zeek_up 3"
    systemctl stop swirlgate-zeek.service
    umount /opt/zeek/logs /opt/zeek/spool
    systemctl reset-failed swirlgate-zeek.service; systemctl start swirlgate-zeek.service
    ok "and on the disk directories again" "zeek_up 3"

    echo "-- log storage in RAM: the mounts are the engine's from the start"
    sed '0,/^\[system\]/s//[system]\nlogs = "ram"/' $BENCH/zeek.toml > $BENCH/zeek-ram.toml
    $CTL apply --window 300 $BENCH/zeek-ram.toml >/dev/null && $CTL confirm >/dev/null
    for d in /opt/zeek/logs /opt/zeek/spool; do
        eq "$d is a tmpfs with zeek's uid" "findmnt -rno FSTYPE,OPTIONS $d | grep -c \"^tmpfs .*uid=$(id -u swirlgate-zeek)\"" "1"
    done
    ok "Zeek runs on them" "zeek_up 3"
    systemctl stop swirlgate-zeek.service; umount /opt/zeek/logs /opt/zeek/spool
    systemctl start --no-block swirlgate-zeek.service; sleep 3
    /usr/sbin/swirlgate-priv logs-tune
    ok "mounted while Zeek starts: it comes up" "zeek_up 3"
    in_ c_iot nc -z -w2 198.51.100.1 80; in_ c_home nc -z -w2 198.51.100.1 80
    ok "and writes to the mounts" "findmnt -rno FSTYPE /opt/zeek/spool | grep -qx tmpfs && wait_for 90 'test -s /opt/zeek/logs/current/conn.log'"
    [ -s /opt/zeek/logs/current/conn.log ] || { findmnt -rno TARGET,FSTYPE,OPTIONS | grep zeek; ls -laR /opt/zeek/logs /opt/zeek/spool | head -60; }
    $CTL apply --window 300 $BENCH/zeek.toml >/dev/null && $CTL confirm >/dev/null
    ok "and on the disk directories again" "zeek_up 3"

    echo "-- Zeek off: the tool says so"
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    ok "removing [zeek] leaves no Zeek process" "wait_for 60 '! pgrep -x zeek' && [ -z \"\$(zeek_pids)\" ]"
    eq "the scans tool without [zeek]" \
       "sudo -u swirlgate python3 -c 'import json; from pathlib import Path; from swirlgate import mcp; from swirlgate.web.staging import root_priv; t=Path(\"/etc/swirlgate/swirlgate.toml\").read_text(); print(mcp._scans(mcp.Context(running_text=lambda: t, priv=root_priv, sys_root=Path(\"/\")), {})[\"note\"])'" \
       "Zeek is not running on any network ([zeek] is off in the running configuration)"
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

nf_running() {   # exactly n pmacctd core processes are alive, one per watched network, each of them
                 # the process its pidfile names. pmacctd rewrites its own argv (ps shows
                 # "pmacctd: Core Process [default]"), so the core is told from its nfprobe child by
                 # that title rather than by a command line, and the pidfile is checked to be a live
                 # pmacctd — a pidfile left behind by a killed core must not count.
    local n=$1 files p alive
    for _ in $(seq 1 40); do
        [ "$(pgrep -f '[p]macctd: Core Process' | wc -l)" -eq "$n" ] || { sleep 1; continue; }
        files=( /run/swirlgate-netflow/*.pid )
        if [ "${#files[@]}" -eq "$n" ]; then
            alive=1
            for p in "${files[@]}"; do
                readlink "/proc/$(cat "$p" 2>/dev/null)/exe" 2>/dev/null |
                    grep -qx /usr/sbin/pmacctd || alive=0
            done
            [ "$alive" = 1 ] && return 0
        fi
        sleep 1
    done
    return 1
}

nf_flush() {   # pmacctd has no control socket: a flush is SIGTERM to the core, which exports what it has
               # cached on the way out. The core hands its aggregation cache to the nfprobe plugin on a
               # timer of its own, so a flow started just before the signal is not in that cache yet and is
               # lost: wait a few seconds first. The runner notices the child is gone, so the unit restarts
               # the set behind it.
    sleep 5
    local n
    for n in "$@"; do kill -TERM "$(cat /run/swirlgate-netflow/$n.pid)" 2>/dev/null; done
    sleep 2
}

nf_counters() {   # every instance has numbers to show. The verb pokes the cores and then reads the
                  # unit's journal, so a journalctl that fails for a moment over a rotated journal
                  # empties the answer; the numbers being there a moment later is still the check.
    local _
    for _ in $(seq 1 5); do
        /usr/sbin/swirlgate-priv netflow-status | python3 -c '
import json, sys
d = json.load(sys.stdin)
seen = bool(d["instances"]) and all(i["stats"]["received_by_interface"] is not None
                                    for i in d["instances"])
exit(0 if seen else 1)' && return 0
        sleep 2
    done
    return 1
}

export_netflow() {   # the NetFlow half: one pmacctd per watched network (dev/NOTES-pmacctd.md)
    local MGMT=$1
    python3 $REPO/tests/vm/nfrecv.py --addr "$MGMT" --port 2055 --out $BENCH/nfrecv.jsonl >/dev/null 2>&1 &
    echo $! > $BENCH/nfrecv.pid
    sleep 1
    ok "the collector is listening" "ss -lun | grep -q $MGMT:2055"
    echo "-- one network"
    local since; since=$(date +%s)
    $CTL apply --window 300 $BENCH/nf1.toml >/dev/null && $CTL confirm >/dev/null; sleep 3
    ok "swirlgate-netflow is active" "systemctl is-active -q swirlgate-netflow.service"
    eq "nothing else on the box exports: one core and one plugin" "pgrep -c pmacct" "2"
    ok "exactly one pmacctd core, and it is pmacctd" "nf_running 1"
    eq "with one nfprobe plugin behind it" "pgrep -cf '[p]macctd: Netflow Probe Plugin'" "1"
    ok "that config watches iot's device" "grep -q '^pcap_interface: lan2$' /run/swirlgate/netflow/iot.conf"
    ok "and sends version 9 to this VM" "grep -q '^nfprobe_receiver: $MGMT:2055$' /run/swirlgate/netflow/iot.conf &&
        grep -q '^nfprobe_version: 9$' /run/swirlgate/netflow/iot.conf"
    sandboxed swirlgate-netflow.service 0000000000002000 user
    no "no pmacct process runs as root" "pgrep -u 0 pmacct"
    ok "the core is the one the config names, by pidfile" "grep -q '^pidfile: /run/swirlgate-netflow/iot.pid$' /run/swirlgate/netflow/iot.conf &&
        [ \"$(cat /run/swirlgate-netflow/iot.pid)\" = \"$(pgrep -f '[p]macctd: Core Process')\" ]"
    dhcp c_iot >/dev/null
    local IOT; IOT=$(addr c_iot)
    in_ c_iot nc -z -w2 198.51.100.1 80 >/dev/null
    nf_flush iot
    ok "a v9 datagram carries that flow" "python3 $REPO/tests/vm/nffind.py $BENCH/nfrecv.jsonl --version 9 --src $IOT --dst 198.51.100.1"
    ok "the unit brought the set back" "nf_running 1"
    echo "-- a config an older version rendered, its pidfile where this unit cannot write"
    sed -i 's|^pidfile: .*|pidfile: /run/swirlgate/netflow/iot.pid|' /run/swirlgate/netflow/iot.conf
    systemctl restart swirlgate-netflow.service; sleep 3
    ok "the core runs" "nf_running 1"
    eq "and its pidfile is where the status page looks" "cat /run/swirlgate-netflow/iot.pid" "$(pgrep -f '[p]macctd: Core Process')"
    ok "with counters" "nf_counters"
    echo "-- two networks: the filter, and a watcher that dies"
    $CTL apply --window 300 $BENCH/nf2.toml >/dev/null && $CTL confirm >/dev/null; sleep 3
    : > $BENCH/nfrecv.jsonl                       # what follows must be about this phase
    ok "two pmacctd, one per network" "nf_running 2"
    dhcp c_srv1 >/dev/null; dhcp c_iot >/dev/null; IOT=$(addr c_iot)
    in_ c_srv1 ping -c2 -W2 $IOT >/dev/null
    in_ c_iot nc -z -w2 198.51.100.1 80 >/dev/null
    nf_flush iot srv
    ok "the listener still catches a real flow" "python3 $REPO/tests/vm/nffind.py $BENCH/nfrecv.jsonl --src $IOT --dst 198.51.100.1"
    no "the swirlgate-to-swirlgate pair is not exported" "python3 $REPO/tests/vm/nffind.py $BENCH/nfrecv.jsonl --src $(addr c_srv1) --dst $IOT"
    ok "and the set is back on its own" "nf_running 2"
    local BEFORE; BEFORE=$(systemctl show -p NRestarts --value swirlgate-netflow.service)
    kill -9 "$(cat /run/swirlgate-netflow/srv.pid)"                  # the runner cannot notice a clean exit
    sleep 15
    eq "the unit restarted the set" "systemctl show -p NRestarts --value swirlgate-netflow.service" "$((BEFORE + 1))"
    ok "both watchers are back" "nf_running 2"
    refusals swirlgate-netflow.service $since
    echo "-- section removed"
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null; sleep 3
    no "swirlgate-netflow is not running" "systemctl is-active -q swirlgate-netflow.service"
    eq "no pmacctd left, plugin children included" "pgrep -c pmacct || true" "0"
    # the empty config directory may stay behind; what must not survive is the JSON, the rendered configs and the pidfiles
    no "the JSON and the rendered configs are gone" "test -e /run/swirlgate/netflow.json ||
        ls /run/swirlgate/netflow/*.conf /run/swirlgate-netflow/*.pid"
    echo "-- the web verb"
    $CTL apply --window 300 $BENCH/nf2.toml >/dev/null && $CTL confirm >/dev/null
    ok "and it is running" "nf_running 2"
    ok "netflow-status says the unit is active" "/usr/sbin/swirlgate-priv netflow-status | grep -q '\"active\": true'"
    eq "one entry per instance" "/usr/sbin/swirlgate-priv netflow-status | python3 -c 'import json,sys;print(len(json.load(sys.stdin)[\"instances\"]))'" "2"
    ok "with pmacctd's own counters in it" "nf_counters"
    echo "-- an Apply that changes nothing about flows"
    # nothing changed, so nothing restarts, and the status verb still finds the cores by their pidfiles
    local PIDS; PIDS=$(cat /run/swirlgate-netflow/*.pid | sort | tr '\n' ' ')
    $CTL apply --window 300 $BENCH/nf2.toml >/dev/null && $CTL confirm >/dev/null; sleep 3
    eq "the same pmacctd cores are still running" "cat /run/swirlgate-netflow/*.pid | sort | tr '\n' ' '" "$PIDS"
    ok "and their counters are still readable" "nf_counters"
    echo "-- a quiet interface"
    $CTL apply --window 300 $BENCH/nf1.toml >/dev/null && $CTL confirm >/dev/null
    ok "one watcher, and nothing on it" "nf_running 1"
    : > $BENCH/nfrecv.jsonl
    sleep 300                                     # five minutes with no traffic at all
    in_ c_iot ping -c6 -W1 198.51.100.1 >/dev/null
    # maxlife is 300 s and nfprobe scans for expired flows once a minute, so the bound swirlgate quotes
    # is six minutes (dev/NOTES-pmacctd.md).
    ok "the record arrives within six minutes of the flow starting" "wait_for 375 'python3 $REPO/tests/vm/nffind.py $BENCH/nfrecv.jsonl --src $(addr c_iot) --dst 198.51.100.1'"
}

export_journal() {
    local MGMT=$1
    journalctl --rotate >/dev/null 2>&1; journalctl --vacuum-size=5M >/dev/null 2>&1
    # The place the uploader stopped at in an earlier run is a sequence number. An unflushed journal in RAM that a
    # reboot took makes the numbers start lower again, and the uploader would wait until they pass that place.
    systemctl stop systemd-journal-upload.service; rm -f /var/lib/private/systemd/journal-upload/state
    mkdir -p /var/tmp/jr
    systemd-run --unit=swirlgate-journal-remote --collect /usr/lib/systemd/systemd-journal-remote \
        --listen-http=$MGMT:19532 --output=/var/tmp/jr/ >/dev/null
    local T1="bench-journal-$RANDOM-$RANDOM"
    $CTL apply --window 300 $BENCH/jr.toml >/dev/null && $CTL confirm >/dev/null; sleep 3
    ok "the uploader is active" "systemctl is-active -q systemd-journal-upload.service"
    ok "both drop-ins are under /run" "test -f /run/systemd/journal-upload.conf.d/swirlgate.conf -a -f /run/systemd/system/systemd-journal-upload.service.d/swirlgate.conf"
    logger -t swirlgate-bench "$T1"
    ok "the token reaches the collector within 30 s" "wait_for 30 'journalctl -q -D /var/tmp/jr/ | grep -q $T1'"
    echo "-- the collector goes away and comes back"
    local T2="bench-journal-$RANDOM-$RANDOM"
    systemctl stop swirlgate-journal-remote
    logger -t swirlgate-bench "$T2"
    sleep 60
    systemd-run --unit=swirlgate-journal-remote --collect /usr/lib/systemd/systemd-journal-remote \
        --listen-http=$MGMT:19532 --output=/var/tmp/jr/ >/dev/null
    ok "the second token arrives (cursor resume)" "wait_for 90 'journalctl -q -D /var/tmp/jr/ | grep -q $T2'"
    ok "the uploader stayed active" "systemctl is-active -q systemd-journal-upload.service"
    echo "-- section removed"
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null; sleep 3
    no "the uploader is stopped" "systemctl is-active -q systemd-journal-upload.service"
    no "both drop-ins are gone from /run" "ls /run/systemd/journal-upload.conf.d/swirlgate.conf /run/systemd/system/systemd-journal-upload.service.d/swirlgate.conf"
}

export_test() {
    echo "== export (journal upload to a collector on this VM)"
    teardown >/dev/null; setup >/dev/null; install_units
    if ! dpkg -s swirlgate >/dev/null 2>&1; then echo "FAIL  the export suite needs the .deb installed"; return 1; fi
    if ! [ -x /usr/lib/systemd/systemd-journal-remote ]; then echo "FAIL  apt install systemd-journal-remote on the VM first"; return 1; fi
    local MGMT; MGMT=$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1)
    if [ -z "$MGMT" ]; then echo "FAIL  no address on eth0: the collector has nowhere to listen"; return 1; fi
    python3 - <<PY
import sys; sys.path.insert(0, "$REPO")
from pathlib import Path
from swirlgate import config
cfg, _ = config.load(Path("$BENCH/bench.toml"))
cfg.netflow = config.Netflow(collector="$MGMT:2055", networks=["iot"])
Path("$BENCH/nf1.toml").write_text(config.dumps(cfg))
cfg.netflow.networks = ["iot", "srv"]
Path("$BENCH/nf2.toml").write_text(config.dumps(cfg))
cfg.netflow = None
cfg.journal_export = config.JournalExport(url="http://$MGMT:19532")
Path("$BENCH/jr.toml").write_text(config.dumps(cfg))
PY
    # the Depends field wraps in the control file: cut it out before looking
    ok "the package pulls in the exporter" "dpkg -s swirlgate | sed -n '/^Depends:/,/^Description:/p' | grep -q pmacct"
    no "and not softflowd" "dpkg -s swirlgate | sed -n '/^Depends:/,/^Description:/p' | grep -q softflowd"
    if dpkg -s softflowd >/dev/null 2>&1; then
        no "a mask of Debian's softflowd units left by an older swirlgate is undone" "systemctl is-enabled softflowd.service 2>/dev/null | grep -qx masked"
    fi
    for u in pmacctd nfacctd sfacctd uacctd; do
        ok "Debian's $u.service is masked, so nothing reads /etc/pmacct" "systemctl is-enabled $u.service 2>/dev/null | grep -qx masked"
    done
    ok "swirlgate enables its own netflow unit" "systemctl is-enabled -q swirlgate-netflow.service"
    export_journal "$MGMT"
    echo "-- NetFlow"
    export_netflow "$MGMT"
    echo "passed $PASS, failed $FAILS, skipped $SKIPS"; [ $FAILS -eq 0 ]
}

builtins_test() {
    echo "== built-ins: DNS forcing, quarantine, port forwarding, WireGuard"
    teardown >/dev/null; setup >/dev/null; install_units
    in_ c_srv2 ip link set c0 address 02:00:00:00:20:02
    umask 077; wg genkey > $BENCH/up.key; wg pubkey < $BENCH/up.key > $BENCH/up.pub; umask 022
    { sed '0,/^name = "home"\ninput/s//&/' $BENCH/bench.toml | python3 -c 'import sys; t=sys.stdin.read(); print(t.replace("[[zone]]\nname = \"home\"\ninput = \"reject\"", "[[zone]]\nname = \"home\"\ninput = \"reject\"\nforce_dns = true"))'
      cat <<TOML

[[quarantine]]
mac = "02:00:00:00:20:02"
name = "bench-quarantined"

[[redirect]]
name = "web8080"
src = "wan"
proto = "tcp"
src_dport = "8080"
dest_ip = "192.168.50.6"
dest_port = "443"

[[zone]]
name = "vpn"
input = "accept"

[[forwarding]]
src = "vpn"
dest = "srv"

[[rule]]
name = "wg-in"
src = "wan"
proto = "udp"
dest_port = "51822"
target = "accept"

[[wireguard]]
name = "wg0"
address = "10.13.14.1/24"
zone = "vpn"
listen_port = 51822

[[wireguard_peer]]
interface = "wg0"
name = "bench-up"
public_key = "$(cat $BENCH/up.pub)"
allowed_ips = ["10.13.14.2/32"]
TOML
    } > $BENCH/builtins.toml
    grep -q "force_dns = true" $BENCH/builtins.toml || echo "WARN: force_dns not set"
    $CTL apply --window 300 $BENCH/builtins.toml >/dev/null && $CTL confirm >/dev/null || { echo "apply refused"; $CTL validate $BENCH/builtins.toml; }
    systemctl restart swirlgate-dnsmasq.service; sleep 3
    dhcp c_home >/dev/null; dhcp c_srv1 >/dev/null
    echo "-- DNS forcing (home)"
    eq "a query to 1.1.1.1 is answered by swirlgate" "in_ c_home dig +short +time=2 +tries=1 @1.1.1.1 pub.test" "9.9.9.9"
    in_ up sh -c "nc -lk 198.51.100.1 853 </dev/null >/dev/null 2>&1 &"; sleep 1
    ok "853 is open upstream (so the next check means something)" "in_ c_srv1 nc -z -w2 198.51.100.1 853"
    no "DNS-over-TLS (853) is refused from home" "in_ c_home nc -z -w2 198.51.100.1 853"
    ok "ordinary traffic still flows" "in_ c_home nc -z -w2 198.51.100.1 80"
    echo "-- quarantine (srv2)"
    ok "the quarantined device still gets a lease" "dhcp c_srv2"
    no "but reaches nothing through swirlgate" "in_ c_srv2 nc -z -w2 198.51.100.1 80"
    no "and not the box either" "in_ c_srv2 nc -z -w2 192.168.50.1 22"
    ok "its neighbour is not affected" "in_ c_srv1 nc -z -w2 198.51.100.1 80"
    echo "-- port forwarding (wan:8080 → web:443)"
    ok "the forward works from upstream" "in_ up nc -z -w2 -s 198.51.100.1 100.64.0.2 8080"
    no "other ports stay closed" "in_ up nc -z -w2 -s 198.51.100.1 100.64.0.2 8081"
    echo "-- WireGuard (up netns ↔ swirlgate wg0)"
    eq "swirlgate made a private key, 640 root:systemd-network" "stat -c '%a %U:%G' /etc/swirlgate/wireguard/wg0.key" "640 root:systemd-network"
    ok "wg0 is up with its address" "ip -4 addr show wg0 | grep -q 10.13.14.1/24"
    HPUB=$(wg pubkey < /etc/swirlgate/wireguard/wg0.key)
    in_ up ip link add wgup type wireguard
    in_ up wg set wgup private-key $BENCH/up.key peer "$HPUB" endpoint 100.64.0.2:51822 allowed-ips 10.13.14.0/24,192.168.50.0/24
    in_ up ip addr add 10.13.14.2/24 dev wgup; in_ up ip link set wgup up
    in_ up ip route replace 192.168.50.0/24 dev wgup
    ok "tunnel up: ping swirlgate over wg0" "in_ up ping -c1 -W3 10.13.14.1"
    ok "vpn zone reaches srv through the tunnel" "in_ up nc -z -w3 -s 10.13.14.2 192.168.50.6 443"
    in_ up ip route replace 192.168.0.0/16 via 100.64.0.2
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

ovpn_cfg() {   # proto port client... — the bench config plus an [openvpn] in its own zone
    local proto=$1 port=$2; shift 2
    local list; list=$(printf '"%s", ' "$@"); list="[${list%, }]"
    cat $BENCH/bench.toml
    # 10.29 because the up netns already plays a 10.9.0.2 road warrior for the vpn-to-srv rule
    printf '\n[[zone]]\nname = "ovpn"\ninput = "reject"\nforward = "reject"\nforce_dns = true\n'
    printf '\n[[forwarding]]\nsrc = "ovpn"\ndest = "srv"\n'
    printf '\n[openvpn]\nzone = "ovpn"\nnetwork = "10.29.0.0/24"\nproto = "%s"\nport = %s\n' "$proto" "$port"
    # the bench drops the wan gateway (its default route stays on eth0), so no uplink: name the address
    printf 'host = "100.64.0.2"\nroutes = ["192.168.50.0/24"]\nclients = %s\n' "$list"
}

ovpn_client() {   # name log: a real OpenVPN client in the up netns with the profile swirlgate made
    $CTL openvpn-profile "$1" > $BENCH/$1.ovpn
    in_ up openvpn --config $BENCH/$1.ovpn --daemon "ovpn-$1" --writepid $BENCH/ovpn-$1.pid \
        --log $BENCH/$2 --dev "tun-$1" --route-noexec --route-nopull 2>/dev/null
}

ovpn_stop() { [ -f $BENCH/ovpn-$1.pid ] && kill "$(cat $BENCH/ovpn-$1.pid)" 2>/dev/null; rm -f $BENCH/ovpn-$1.pid; sleep 1; }

openvpn_test() {   # the server, its CA, a real client, a trial rolled back, a revoke, tcp 443, off
    echo "== openvpn add-on"
    ok "addon-install through the root helper" "/usr/sbin/swirlgate-priv addon-install openvpn | grep -q '\"installed\": true'"
    eq "Debian's openvpn.service stays masked" "systemctl is-enabled openvpn.service" "masked"
    teardown >/dev/null; setup >/dev/null
    rm -rf /etc/swirlgate/openvpn
    ovpn_cfg udp 1194 laptop phone > $BENCH/ovpn.toml
    $CTL apply --window 300 $BENCH/ovpn.toml >/dev/null && $CTL confirm >/dev/null
    systemctl restart swirlgate-dnsmasq.service
    ok "swirlgate-openvpn is running" "wait_for 15 systemctl is-active swirlgate-openvpn.service"
    ok "ovpn0 holds the pool's first address" "wait_for 10 \"ip -4 addr show ovpn0 | grep -q 10.29.0.1/24\""
    eq "the CA directory 711, its keys 600" "stat -c '%a' /etc/swirlgate/openvpn /etc/swirlgate/openvpn/ca.key /etc/swirlgate/openvpn/clients/laptop.key | tr '\n' ' '" "711 600 600 "
    ok "the server dropped to nobody" "ps -o user= -C openvpn | grep -qx nobody"
    ok "it listens on udp 1194" "ss -H -lnup | grep -q ':1194 .*openvpn'"
    echo "-- a client (udp)"
    ovpn_client laptop laptop.log
    ok "the profile dials the wan address" "grep -qx 'remote 100.64.0.2 1194' $BENCH/laptop.ovpn"
    ok "laptop connects" "wait_for 25 grep -q 'Initialization Sequence Completed' $BENCH/laptop.log"
    in_ up ip route replace 192.168.50.0/24 dev tun-laptop
    dhcp c_srv1 >/dev/null
    no "the zone's input policy (reject) holds for the box itself" "in_ up nc -z -w3 10.29.0.1 22"
    ok "srv is reached through the tunnel (zone forwarding)" "in_ up nc -z -w3 192.168.50.6 443"
    ok "DNS is answered on ovpn0" "in_ up dig +time=2 +tries=1 @10.29.0.1 example.invalid | grep -q 'status:'"
    no "home is not reached (no forwarding)" "in_ up nc -z -w3 192.168.40.1 22"
    ok "ovpn0 forwards (the unit turned it on)" "[ \"\$(cat /proc/sys/net/ipv4/conf/ovpn0/forwarding)\" = 1 ]"
    # the server writes its status file every 30 s
    ok "status shows laptop connected" "wait_for 40 \"/usr/sbin/swirlgate-priv openvpn-status | grep -q '\\\"virtual\\\": \\\"10.29.0.2\\\"'\""
    ok "doctor counts it" "$CTL doctor | grep -q 'openvpn .*1 connected'"
    ok "doctor: openvpn ok" "$CTL doctor --json | tr -d ' \n' | grep -q '\"name\":\"openvpn\",\"level\":\"ok\"'"
    ok "doctor: listen has no complaint about openvpn" "! $CTL doctor | grep -q 'unexpected:.*openvpn'"
    ovpn_stop laptop; in_ up ip route replace 192.168.0.0/16 via 100.64.0.2; in_ up ip route del 192.168.50.0/24 2>/dev/null
    echo "-- a trial without laptop, rolled back"
    # stat repeats its format per file; one mode per file, on one line
    eq "the allow-list is readable by nobody" "stat -c '%a' /run/swirlgate/openvpn /run/swirlgate/openvpn/ccd | tr '\\n' ' '" "755 755 "
    ok "laptop is on the allow-list" "test -f /run/swirlgate/openvpn/ccd/laptop"
    cp $BENCH/laptop.ovpn $BENCH/laptop-kept.ovpn
    local serial; serial=$(openssl x509 -noout -serial -in /etc/swirlgate/openvpn/clients/laptop.crt)
    ovpn_cfg udp 1194 phone > $BENCH/ovpn2.toml
    local since; since=$(date '+%Y-%m-%d %H:%M:%S')
    $CTL apply --window 300 $BENCH/ovpn2.toml >/dev/null
    no "on trial: laptop left the allow-list" "test -e /run/swirlgate/openvpn/ccd/laptop"
    no "on trial: the CRL lists no serial" "openssl crl -in /etc/swirlgate/openvpn/crl.pem -noout -text | grep -q 'Serial Number'"
    in_ up openvpn --config $BENCH/laptop-kept.ovpn --daemon ovpn-laptop-trial --writepid $BENCH/ovpn-laptop-trial.pid \
        --log $BENCH/laptop-trial.log --dev tun-trial --route-noexec --route-nopull 2>/dev/null
    no "on trial: the laptop profile is refused" "wait_for 20 grep -q 'Initialization Sequence Completed' $BENCH/laptop-trial.log"
    ok "the server refused it by the allow-list" "wait_for 10 \"journalctl -u swirlgate-openvpn --since '$since' --no-pager | grep -qiE 'client-config-dir authentication failed|ccd-exclusive'\""
    ovpn_stop laptop-trial
    $CTL rollback >/dev/null
    eq "after the rollback: the same certificate" "openssl x509 -noout -serial -in /etc/swirlgate/openvpn/clients/laptop.crt" "$serial"
    ok "after the rollback: laptop is on the allow-list" "test -f /run/swirlgate/openvpn/ccd/laptop"
    in_ up openvpn --config $BENCH/laptop-kept.ovpn --daemon ovpn-laptop-back --writepid $BENCH/ovpn-laptop-back.pid \
        --log $BENCH/laptop-back.log --dev tun-back --route-noexec --route-nopull 2>/dev/null
    ok "after the rollback: the same profile connects" "wait_for 25 grep -q 'Initialization Sequence Completed' $BENCH/laptop-back.log"
    ovpn_stop laptop-back
    echo "-- revoke laptop (confirmed)"
    since=$(date '+%Y-%m-%d %H:%M:%S')
    $CTL apply --window 300 $BENCH/ovpn2.toml >/dev/null && $CTL confirm > $BENCH/ovpn-confirm.out
    ok "confirm says what it revoked" "grep -q '^openvpn.revoke laptop ' $BENCH/ovpn-confirm.out"
    ok "the CRL lists a revoked serial" "openssl crl -in /etc/swirlgate/openvpn/crl.pem -noout -text | grep -q 'Serial Number'"
    no "no profile for a removed client" "$CTL openvpn-profile laptop"
    in_ up openvpn --config $BENCH/laptop.ovpn --daemon ovpn-laptop-old --writepid $BENCH/ovpn-laptop-old.pid \
        --log $BENCH/laptop2.log --dev tun-old --route-noexec --route-nopull 2>/dev/null
    no "the old laptop profile no longer connects" "wait_for 20 grep -q 'Initialization Sequence Completed' $BENCH/laptop2.log"
    ok "the server logged the revoked certificate" "wait_for 10 \"journalctl -u swirlgate-openvpn --since '$since' --no-pager | grep -qi revoked\""
    ok "phone still connects" "ovpn_client phone phone.log; wait_for 25 grep -q 'Initialization Sequence Completed' $BENCH/phone.log"
    ovpn_stop phone; ovpn_stop laptop-old
    echo "-- tcp 443"
    ovpn_cfg tcp 443 phone > $BENCH/ovpn3.toml
    $CTL apply --window 300 $BENCH/ovpn3.toml >/dev/null && $CTL confirm >/dev/null
    ok "it listens on tcp 443" "wait_for 15 \"ss -H -lntp | grep -q ':443 .*openvpn'\""
    ok "phone connects over tcp" "ovpn_client phone phone-tcp.log; wait_for 25 grep -q 'Initialization Sequence Completed' $BENCH/phone-tcp.log"
    ovpn_stop phone
    echo "-- off"
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    no "the server is stopped" "systemctl is-active swirlgate-openvpn.service"
    no "ovpn0 is gone" "ip link show ovpn0"
    no "no openvpn rule is left" "nft list table inet swirlgate | grep -q openvpn"
    ok "the CA stays on disk" "test -s /etc/swirlgate/openvpn/ca.key"
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

ups_cfg() {   # keys of [ups], one per argument: the bench config with a webhook channel and that table
    cat $BENCH/bench.toml
    printf '\n[[notify]]\nname = "upsbench"\nkind = "webhook"\nurl = "http://192.168.40.1:18081/hook"\nevents = ["system"]\n'
    printf '\n[[notify]]\nname = "upsurgent"\nkind = "webhook"\nurl = "http://192.168.40.1:18081/urgent"\nevents = ["system"]\nmin_severity = "urgent"\n'
    printf '\n[ups]\nenabled = true\n'; printf '%s\n' "$@"
}

ups_apply() { ups_cfg "$@" > $BENCH/ups.toml; $CTL apply --window 300 $BENCH/ups.toml >/dev/null && $CTL confirm >/dev/null; }

ups_sim() {   # NUT's status words: what the simulated UPS says from now on
    printf 'ups.status: %s\nbattery.charge: 88\nbattery.runtime: 1500\nups.load: 21\nups.mfr: Bench\nups.model: Simulated\n' "$1" > $BENCH/sim.dev
}

ups_says() {   # a python expression over `d`, the answer of the status verb
    /usr/sbin/swirlgate-priv ups-status | python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(not ($1))"
}

ups_told() { grep -qF "$*" $BENCH/ups-hook.jsonl; }      # "$*": wait_for evaluates its words again, without the quotes

ups_count() { grep -cF "$2" $BENCH/ups-hook.jsonl$1; }      # "" (the default channel) or .urgent, a title

ups_run() { systemctl show -p InvocationID --value swirlgate-upsmon.service; }

ups_password() {   # store it and wait for the monitor that uses it
    local before; before=$(ups_run)
    printf '%s\n' "$1" | /usr/sbin/swirlgate-priv ups-secret >/dev/null
    wait_for 40 "[ \"\$(ups_run)\" != '$before' ] && pgrep -x upsmon"
}

ups_clean() {   # the monitor first: with the drop-in gone, its next request would switch this machine off
    systemctl stop swirlgate-upsmon.service swirlgate-ups-shutdown.path 2>/dev/null
    systemctl stop bench-upsd.service bench-ups-driver.service swirlgate-upsd.service swirlgate-ups-driver.service 2>/dev/null
    rm -f /run/swirlgate-ups/shutdown /run/swirlgate-ups/killpower /run/swirlgate-ups/bench-marker
    rm -rf /run/systemd/system/swirlgate-ups-shutdown.service.d $BENCH/nut $BENCH/sim.dev
    systemctl daemon-reload
    [ -f $BENCH/ups-hook.pid ] && kill "$(cat $BENCH/ups-hook.pid)" 2>/dev/null; rm -f $BENCH/ups-hook.pid $BENCH/ups-hook.py
}

ups_test() {   # NUT's simulated UPS: state, messages, the shutdown (a marker file), both shapes, removal
    echo "== UPS add-on (dummy-ups; the shutdown command is replaced by a marker file)"
    [ -f /usr/lib/systemd/system/swirlgate-upsmon.service ] || { echo "FAIL  install the .deb first (swirlgate-upsmon.service)"; return 1; }
    ups_clean
    teardown >/dev/null; setup >/dev/null; install_units
    rm -rf /etc/swirlgate/ups
    rm -f /var/lib/swirlgate/notify/spool/*.json /var/lib/swirlgate/notify/state.json /var/lib/swirlgate/notify/ups-rate.json /var/lib/swirlgate/notify/ups-open.json
    # From here to ups_clean nothing in this suite may switch the machine off: the one unit that can runs `touch`.
    trap ups_clean EXIT
    mkdir -p /run/systemd/system/swirlgate-ups-shutdown.service.d
    printf '[Service]\nExecStart=\nExecStart=/usr/bin/touch /run/swirlgate-ups/bench-marker\n' > /run/systemd/system/swirlgate-ups-shutdown.service.d/99-bench.conf
    systemctl daemon-reload
    if ! systemctl show -p ExecStart swirlgate-ups-shutdown.service | grep -q bench-marker || systemctl show -p ExecStart swirlgate-ups-shutdown.service | grep -q poweroff; then
        echo "FAIL  the shutdown command could not be replaced; stopping before anything runs"; return 1
    fi

    echo "-- install"
    ok "addon-install through the root helper" "/usr/sbin/swirlgate-priv addon-install ups | grep -q '\"installed\": true'"
    local u
    for u in nut-server.service nut-monitor.service nut-driver-enumerator.service nut-driver-enumerator.path nut-driver.target nut.target; do
        eq "Debian's $u stays masked" "systemctl is-enabled $u" "masked"
    done
    no "no NUT process runs before there is a [ups]" "pgrep -u nut ."
    no "nut is not in the console's group" "id -nG nut | grep -qw swirlgate"
    ok "the udev rules give UPSes to the group nut" "grep -q 'GROUP=\"nut\"' /usr/lib/udev/rules.d/62-nut-usbups.rules"

    echo "-- what is refused"
    ups_cfg 'driver = "usbhid-ups"' 'server = "192.0.2.10"' 'user = "monitor"' > $BENCH/ups-both.toml
    ok "both shapes: refused, both named" "$CTL validate $BENCH/ups-both.toml 2>&1 | grep 'exclude each other' | grep driver | grep -q server"
    ups_cfg > $BENCH/ups-none.toml
    no "neither shape: refused" "$CTL validate $BENCH/ups-none.toml"

    echo "-- a UPS on this box"
    ups_sim "OL CHRG"
    ok "apply and confirm" "ups_apply 'driver = \"dummy-ups\"' 'port = \"$BENCH/sim.dev\"'"
    ok "the status says online" "wait_for 60 \"ups_says 'd[\\\"ups\\\"].get(\\\"state\\\") == \\\"online\\\"'\""
    ok "with charge, runtime and load" "ups_says 'd[\"ups\"][\"charge\"] == 88 and d[\"ups\"][\"runtime\"] == 1500 and d[\"ups\"][\"load\"] == 21'"
    ok "the three services run" "wait_for 40 \"ups_says 'all(d[\\\"units\\\"].values()) and len(d[\\\"units\\\"]) == 3'\""
    for u in swirlgate-ups-driver swirlgate-upsd swirlgate-upsmon; do sandboxed $u.service 0000000000000000 user; done
    no "no NUT process is root" "pgrep -u root -f '/usr/lib/nut/'"
    eq "upsd listens on loopback and nowhere else" "ss -H -lntp | awk '/\"upsd\"/ { print \$4 }' | sort -u" "127.0.0.1:3493"
    ok "doctor: ups ok" "$CTL doctor --json | tr -d ' \n' | grep -q '\"name\":\"ups\",\"level\":\"ok\"'"
    ok "doctor: listen has no complaint about upsd" "! $CTL doctor | grep -q 'unexpected:.*upsd'"
    ok "doctor: sandbox has no complaint about the UPS units" "! $CTL doctor | grep '^WARN *sandbox' | grep -q ups"
    eq "the box's own password is root's" "stat -c '%a %U:%G' /etc/swirlgate/ups /etc/swirlgate/ups/monitor.secret | tr '\n' ' '" "700 root:root 600 root:root "
    no "and is in no rendered file" "grep -rqF \"\$(cat /etc/swirlgate/ups/monitor.secret)\" /run/swirlgate"
    ok "upsmon signed in with it" "upsc -c ups@127.0.0.1 2>/dev/null | grep -q 127.0.0.1"
    no "nut cannot write to the notification spool" "runuser -u nut -- touch /var/lib/swirlgate/notify/spool/x.json"

    echo "-- the messages"
    cat > $BENCH/ups-hook.py <<'PY'
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

class Hook(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length") or 0)).decode("utf-8", "replace")
        with open(sys.argv[1] + (".urgent" if self.path == "/urgent" else ""), "a") as f:
            f.write(body + "\n")
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a):
        pass

HTTPServer(("192.168.40.1", 18081), Hook).serve_forever()
PY
    : > $BENCH/ups-hook.jsonl; : > $BENCH/ups-hook.jsonl.urgent
    python3 $BENCH/ups-hook.py $BENCH/ups-hook.jsonl >/dev/null 2>&1 & echo $! > $BENCH/ups-hook.pid
    ok "the listener holds 192.168.40.1:18081" "wait_for 10 'ss -ltn | grep -q 192.168.40.1:18081'"
    systemctl start swirlgate-notify.timer
    no "starting up sent no message (nothing was lost)" "ls /var/lib/swirlgate/notify/spool/*.json || ups_told UPS"
    ups_sim "OB DISCHRG"
    ok "on battery: told within 40 s" "wait_for 40 ups_told 'The power is out'"
    ok "with the battery's figures" "grep 'The power is out' $BENCH/ups-hook.jsonl | grep -q '88 %, enough for about 25 minutes'"
    ok "from the source ups, as a system warning" "grep 'The power is out' $BENCH/ups-hook.jsonl | grep '\"source\": \"ups\"' | grep '\"event\": \"system\"' | grep -q '\"severity\": \"warn\"'"
    ok "the status says battery" "ups_says 'd[\"ups\"][\"state\"] == \"battery\"'"
    ups_sim "OL CHRG"
    ok "power back: told within 40 s, to a channel that takes only warn and up" "wait_for 40 ups_told 'The power is back'"
    ok "as the info it is" "grep 'The power is back' $BENCH/ups-hook.jsonl | grep -q '\"severity\": \"info\"'"
    eq "the urgent-only channel heard neither" "cat $BENCH/ups-hook.jsonl.urgent" ""
    systemctl stop swirlgate-ups-driver.service
    ok "the driver gone: told within 60 s" "wait_for 60 ups_told 'The UPS does not answer'"
    ok "doctor warns" "$CTL doctor --json | tr -d ' \n' | grep -q '\"name\":\"ups\",\"level\":\"warn\"'"
    systemctl start swirlgate-ups-driver.service
    ok "the driver back: told within 60 s" "wait_for 60 ups_told 'The UPS answers again'"
    runuser -u nut -- touch /run/swirlgate-ups-events/1-1.HACKED /run/swirlgate-ups-events/anything
    ok "made-up events are cleared away" "wait_for 20 '[ -z \"\$(ls -A /run/swirlgate-ups-events)\" ]'"
    no "and say nothing" "ups_told HACKED"
    eq "the event unit has not failed" "systemctl is-failed swirlgate-ups-event.service" "inactive"

    echo "-- an entry that cannot be deleted does not keep the event service running for ever"
    runuser -u nut -- sh -c 'mkdir -p /run/swirlgate-ups-events/stuck && touch /run/swirlgate-ups-events/stuck/x'
    ok "the path unit gives up within two minutes" "wait_for 120 'systemctl is-failed swirlgate-ups-event.path'"
    ok "doctor says so" "$CTL doctor | grep -q 'swirlgate-ups-event.path not running'"
    # the limit counts the starts of the last minute, and a new start of the unit does not empty that count
    rm -rf /run/swirlgate-ups-events/stuck; sleep 61
    systemctl reset-failed swirlgate-ups-event.path swirlgate-notify.service; systemctl restart swirlgate-upsmon.service
    ok_saw "a restart of the monitor brings it back" "wait_for 40 'systemctl is-active swirlgate-ups-event.path' && wait_for 40 'pgrep -x upsmon'" \
           "systemctl status --no-pager -n 6 swirlgate-ups-event.path swirlgate-ups-event.service swirlgate-upsmon.service"

    echo "-- the program that makes the messages cannot reach the root helper, though it is the console's user"
    local EVENT_BOX=() line; while IFS= read -r line; do EVENT_BOX+=(-p "$line"); done < <(sed -n '/^\[Service\]/,$p' \
        /usr/lib/systemd/system/swirlgate-ups-event.service | grep -E '^[A-Za-z]+=' | grep -vE '^(Type|ExecStart|TimeoutStartSec)=')
    # more properties, then a command; --collect, as most of these fail on purpose and a failed unit would stay
    in_event_box() { systemd-run -q --wait --pipe --collect "${EVENT_BOX[@]}" "$@" </dev/null; }
    local KNOCK='import socket, sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1])'
    local CONSOLE; CONSOLE=$(systemctl show -p MainPID --value swirlgate-web.service)
    ok "a program runs in its sandbox" "in_event_box python3 -I -c pass"
    ok "the console's user reaches the socket without the sandbox" "runuser -u swirlgate -- python3 -I -c '$KNOCK' /run/swirlgate-priv.sock"
    local s; for s in swirlgate-priv.sock swirlgate-priv-ro.sock; do
        no "not $s" "in_event_box python3 -I -c '$KNOCK' /run/$s"
        no "nor by way of the console's own /run" "in_event_box python3 -I -c '$KNOCK' /proc/$CONSOLE/root/run/$s"
    done
    echo "      that way without PrivatePIDs=: $(in_event_box -p PrivatePIDs=no python3 -I -c "$KNOCK" /proc/$CONSOLE/root/run/swirlgate-priv.sock 2>&1 | tail -1 | sed 's/^$/open/')"

    echo "-- a link the monitor's user leaves for the next start leads nowhere"
    mkdir -p $BENCH/ups-rootdir; echo kept > $BENCH/ups-rootdir/file; chown -R root:root $BENCH/ups-rootdir
    no "nut cannot replace the directory of its news" "runuser -u nut -- mv /run/swirlgate-ups-events /run/swirlgate-ups-events.old"
    runuser -u nut -- sh -c "rm -rf /run/swirlgate-ups/events; ln -s $BENCH/ups-rootdir /run/swirlgate-ups/events"
    runuser -u nut -- ln -s $BENCH/ups-rootdir /run/swirlgate-ups-events/1-1.ONLINE
    local LINKED; LINKED=$(ups_run)
    pkill -KILL -x upsmon
    ok "the killed monitor is started again by systemd" "wait_for 60 '[ \"\$(ups_run)\" != \"$LINKED\" ] && pgrep -x upsmon'"
    eq "what the links point to is still root's" "stat -c %U:%G $BENCH/ups-rootdir $BENCH/ups-rootdir/file | tr '\n' ' '" "root:root root:root "
    rm -rf /run/swirlgate-ups/events $BENCH/ups-rootdir
    no "nothing has asked for a shutdown so far" "[ -e /run/swirlgate-ups/bench-marker ] || [ -e /run/swirlgate-ups/killpower ]"

    echo "-- low battery"
    ups_sim "OB LB"
    ok "the shutdown command runs within 60 s" "wait_for 60 '[ -e /run/swirlgate-ups/bench-marker ]'"
    ok "the low battery and the shutdown were told" "wait_for 20 \"ups_told 'The UPS battery is low' && ups_told 'The box is shutting down'\""
    ok "the flag for the UPS's own switch-off is there" "grep -q upsmon-shutdown-file /run/swirlgate-ups/killpower"
    no "the request is taken away" "[ -e /run/swirlgate-ups/shutdown ]"
    eq "upsmon ended by itself, not as a failure" "systemctl show -p Result --value swirlgate-upsmon.service" "success"
    ok "the last step is installed and leaves a reboot alone" "/usr/lib/systemd/system-shutdown/swirlgate-ups reboot"
    rm -f /run/swirlgate-ups/bench-marker /run/swirlgate-ups/killpower

    echo "-- one minute on battery (shutdown_after = 1), then a power cut that ends in time"
    ups_sim "OL"
    # the simulated driver reads its file every few seconds: a monitor started before that still sees the low battery
    ok "the simulated UPS is on mains power again" "wait_for 30 'upsc ups@127.0.0.1 ups.status 2>/dev/null | grep -qw OL'"
    # upsd keeps the forced-shutdown flag until it is restarted
    systemctl restart swirlgate-upsd.service
    wait_for 30 'upsc ups@127.0.0.1 ups.status 2>/dev/null | grep -qx OL'
    ups_apply 'driver = "dummy-ups"' "port = \"$BENCH/sim.dev\"" 'shutdown_after = 1'
    ok "the monitor watches again" "wait_for 60 'systemctl is-active swirlgate-upsmon.service' && wait_for 30 'pgrep -x upsmon'"
    # as after a power cut that switched the box off: NUT's monitor starts on mains power and says nothing about it
    ok "its start tells that the power is back" "wait_for 40 '[ \"\$(ups_count \"\" \"The power is back\")\" = 2 ]'"
    ok "also to the urgent-only channel, which heard of the low battery" "[ \"\$(ups_count .urgent 'The UPS battery is low')\" = 1 ] && wait_for 10 '[ \"\$(ups_count .urgent \"The power is back\")\" = 1 ]'"
    systemctl restart swirlgate-upsmon.service; sleep 15
    eq "another start on mains power says nothing" "ups_count '' 'The power is back'" "2"
    ups_sim "OL LB"
    ok "a low battery on mains power: told within 40 s as what it is" "wait_for 40 ups_told 'The UPS battery is low, with the power on'"
    eq "not as urgent" "ups_count .urgent 'The UPS battery is low'" "1"
    ups_sim "OL"; systemctl restart swirlgate-upsmon.service; sleep 15
    eq "and it opened no power cut that this start would end" "ups_count '' 'The power is back'" "2"

    echo "-- a UPS that keeps switching (made-up news, in the monitor's name)"
    local RATE=/var/lib/swirlgate/notify/ups-rate.json EV=/run/swirlgate-ups-events
    ups_news() { runuser -u nut -- touch "$EV/$(date +%s%N)-1.$1"; wait_for 20 "[ -z \"\$(ls -A $EV)\" ] && ! systemctl is-active -q swirlgate-ups-event.service"; sleep 2; }      # systemd starts the sender five times in ten seconds at most
    ok "the turn of the hour is watched for" "systemctl is-active swirlgate-ups-event.timer"
    rm -f $RATE
    for _ in $(seq 1 13); do ups_news ONBATT; ups_news ONLINE; done
    ok "after ten power cuts it says that it goes quiet" "wait_for 20 ups_told 'The UPS keeps switching between mains and battery'"
    eq "once" "ups_count '' 'The UPS keeps switching'" "1"
    eq "and after it no end either: ten more than before" "sleep 5; ups_count '' 'The power is back'" "12"
    python3 -c 'import json, sys; p = sys.argv[1]; d = json.load(open(p)); d["quiet"] = {k: h - 1 for k, h in d["quiet"].items()}; json.dump(d, open(p, "w"))' $RATE
    systemctl start swirlgate-ups-event.service
    ok "in the next hour it asks the UPS and tells that the power is back" "wait_for 20 '[ \"\$(ups_count \"\" \"The power is back\")\" = 13 ]'"
    rm -f $RATE
    sleep 6
    ups_sim "OB DISCHRG"; sleep 30; ups_sim "OL"; sleep 50
    no "power back after 30 s: no shutdown" "[ -e /run/swirlgate-ups/bench-marker ]"
    ups_sim "OB DISCHRG"; sleep 40
    no "after 40 s on battery: not yet" "[ -e /run/swirlgate-ups/bench-marker ]"
    ok "after a minute: the shutdown command runs" "wait_for 60 '[ -e /run/swirlgate-ups/bench-marker ]'"
    rm -f /run/swirlgate-ups/bench-marker /run/swirlgate-ups/killpower

    echo "-- another machine's NUT server (played by a second upsd on this one)"
    ups_sim "OL"
    install -d -o nut -g nut -m 750 $BENCH/nut $BENCH/nut/state
    printf '[rack]\n    driver = dummy-ups\n    port = %s/sim.dev\n' $BENCH > $BENCH/nut/ups.conf
    printf 'LISTEN 127.0.0.1 3493\n' > $BENCH/nut/upsd.conf
    printf '[monitor]\n    password = BenchNutPass1\n    upsmon secondary\n' > $BENCH/nut/upsd.users
    chown nut:nut $BENCH/nut/*; chmod 640 $BENCH/nut/*.conf $BENCH/nut/upsd.users
    ups_apply 'server = "127.0.0.1"' 'name = "rack"' 'user = "monitor"'
    no "the driver and the server of the first shape are stopped" "systemctl is-active swirlgate-ups-driver.service || systemctl is-active swirlgate-upsd.service"
    systemd-run -q --unit=bench-ups-driver --uid=nut --gid=nut -E NUT_CONFPATH=$BENCH/nut -E NUT_STATEPATH=$BENCH/nut/state /usr/lib/nut/dummy-ups -a rack -F
    sleep 2
    systemd-run -q --unit=bench-upsd --uid=nut --gid=nut -E NUT_CONFPATH=$BENCH/nut -E NUT_STATEPATH=$BENCH/nut/state /usr/lib/nut/upsd -F
    ok "its UPS is read, with no password stored" "wait_for 40 \"ups_says 'd[\\\"ups\\\"].get(\\\"state\\\") == \\\"online\\\" and not d[\\\"secret_set\\\"]'\""
    ok "doctor says that no password is stored" "$CTL doctor | grep -q 'no password is stored for the NUT server'"
    ups_password WrongNutPass9
    ok "a wrong password is reported" "wait_for 60 \"ups_says 'd[\\\"refused\\\"]'\""
    ok "by doctor too" "$CTL doctor | grep -q 'refused the monitor'"
    local INV; INV=$(ups_run)
    sleep 30
    eq "and not tried over and over: one refusal in 30 s, the same upsmon" \
       "echo \$(journalctl -q -o cat _SYSTEMD_INVOCATION_ID=$INV | grep -cE 'ACCESS-DENIED|Access denied') \$(ups_run)" "1 $INV"
    ok "the UPS is watched all the same" "ups_says 'd[\"ups\"][\"state\"] == \"online\" and d[\"units\"][\"monitor\"]'"
    ups_password BenchNutPass1
    ok "with the right one the server lists this client" "wait_for 60 'upsc -c rack@127.0.0.1 2>/dev/null | grep -q 127.0.0.1'"
    no "and nothing is refused any more" "ups_says 'd[\"refused\"]'"
    echo "-- who asks the server for the box: a server that hangs holds the client long enough to look at it"
    ups_asker() {   # a command that asks the UPS: the user, the bounding set and NoNewPrivs of the upsc it runs
        systemctl kill -s STOP bench-upsd.service
        "$@" >/dev/null 2>&1 &
        local job=$! pid=; for _ in $(seq 1 200); do pid=$(pgrep -x upsc | head -1); [ -n "$pid" ] && break; sleep 0.1; done
        [ -n "$pid" ] && echo "$(ps -o user= -p "$pid") $(pstat "$pid" CapBnd) $(pstat "$pid" NoNewPrivs)"
        systemctl kill -s CONT bench-upsd.service
        wait $job
    }
    eq "the status page's read: nut, with nothing to regain" "ups_asker $CTL priv ups-status" "nut 0000000000000000 1"
    eq "doctor's: the same" "ups_asker $CTL doctor" "nut 0000000000000000 1"
    ok "and the figures still come through the read-only helper" "wait_for 30 \"$CTL priv ups-status | tr -d ' ' | grep -q '\\\"state\\\":\\\"online\\\"'\""
    eq "the password is a file of its own, root's" "stat -c '%a %U:%G' /etc/swirlgate/ups/server.secret" "600 root:root"
    no "it is in no config, rendered file, log or process list" "grep -rqF BenchNutPass1 /etc/swirlgate/swirlgate.toml /run/swirlgate || journalctl -q --since -10min -u swirlgate-upsmon.service | grep -qF BenchNutPass1 || ps axww | grep -v grep | grep -qF BenchNutPass1"
    ups_sim "OB LB"
    ok "a low battery there ends in the shutdown command here" "wait_for 90 '[ -e /run/swirlgate-ups/bench-marker ]'"
    no "without the flag that switches a UPS off: it is not this box's" "[ -e /run/swirlgate-ups/killpower ]"
    rm -f /run/swirlgate-ups/bench-marker
    echo "-- a server that still says 'shut down', with the power back"
    ups_sim "OL FSD"; sleep 10
    ok "the server says so" "upsc rack@127.0.0.1 ups.status 2>/dev/null | grep -q FSD"
    rm -f /var/lib/swirlgate/notify/ups-rate.json
    systemctl restart --no-block swirlgate-upsmon.service; sleep 50
    no "a start on that answer runs no monitor" "pgrep -x upsmon"
    no "and asks for no shutdown" "[ -e /run/swirlgate-ups/bench-marker ]"
    eq "systemd keeps trying" "systemctl show -p ActiveState --value swirlgate-upsmon.service" "activating"
    eq "it is told, once" "ups_count '' 'The NUT server still tells the box to shut down'" "1"
    ok "doctor says what to do" "$CTL doctor | grep -q 'still tells its clients to shut down'"
    ups_sim "OL"
    ok "taken back: the monitor runs within a minute" "wait_for 60 'pgrep -x upsmon'"
    ups_sim "OB FSD"; sleep 5; rm -f /run/swirlgate-ups/bench-marker; systemctl restart --no-block swirlgate-upsmon.service
    ok "'shut down' on battery is followed at a start" "wait_for 60 '[ -e /run/swirlgate-ups/bench-marker ]'"
    rm -f /run/swirlgate-ups/bench-marker

    echo "-- off, and removed"
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    no "off: none of the services runs" "systemctl is-active swirlgate-ups-driver.service || systemctl is-active swirlgate-upsd.service || systemctl is-active swirlgate-upsmon.service"
    no "off: nothing watches for a shutdown request" "systemctl is-active swirlgate-ups-shutdown.path"
    no "off: no rendered file is left" "ls /run/swirlgate/ups/*"
    systemctl stop bench-upsd.service bench-ups-driver.service 2>/dev/null
    if [ -f "${SWIRLGATE_BENCH_OLD_DEB:-}" ] && [ -f "${SWIRLGATE_BENCH_NEW_DEB:-}" ]; then
        echo "-- down to a version without the add-on, and up again"
        local units="swirlgate-ups-driver.service swirlgate-upsd.service swirlgate-upsmon.service"
        local install="env -u PYTHONPATH DEBIAN_FRONTEND=noninteractive apt-get install -y -q --allow-downgrades --reinstall"
        $install "$SWIRLGATE_BENCH_OLD_DEB" >/dev/null 2>&1
        eq "the old version has none of the units" "ls /usr/lib/systemd/system | grep -c swirlgate-ups" "0"
        $install "$SWIRLGATE_BENCH_NEW_DEB" >/dev/null 2>&1; systemctl daemon-reload
        eq "after the upgrade the three start at the next boot again" "systemctl is-enabled $units | sort -u" "enabled"
        no "and none runs while [ups] is off" "systemctl is-active $units | grep -qx active"
    else
        skip "down and up again needs SWIRLGATE_BENCH_OLD_DEB and SWIRLGATE_BENCH_NEW_DEB"
    fi
    ok "removed with its data" "/usr/sbin/swirlgate-priv addon-remove-data ups </dev/null | grep -q '\"installed\": false'"
    no "the passwords are gone" "[ -e /etc/swirlgate/ups ]"
    no "no NUT process is left" "pgrep -u nut ."
    no "no unit has failed" "systemctl --failed --no-legend --plain | grep -E 'nut|ups'"
    no "Debian's units are unmasked again" "systemctl list-unit-files --state=masked --no-legend | grep -E '^nut'"
    ups_clean
    trap - EXIT
    rm -f $BENCH/ups-hook.jsonl $BENCH/ups-hook.jsonl.urgent /var/lib/swirlgate/notify/ups-open.json /var/lib/swirlgate/notify/spool/*.json /var/lib/swirlgate/notify/state.json /var/lib/swirlgate/notify/ups-rate.json
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

metrics_cfg() {   # networks (TOML), then more lines for the table — the bench config, a shaped uplink and [metrics]
    cat $BENCH/bench.toml
    printf '\n[sqm]\nnetwork = "wan"\ndownload = 20\nupload = 10\n'
    printf '\n[metrics]\nenabled = true\nnetworks = %s\n%s\n' "$1" "${2:-}"
}
metrics_apply() { $CTL apply --window 300 "$1" >/dev/null && $CTL confirm >/dev/null; }
scrape() { in_ "$1" curl -sf --max-time 5 "http://$2/metrics"; }   # ns address:port
# closed: the connection itself fails (curl 7 refused, 28 no answer); any HTTP answer, an error too, is not closed
metrics_closed() { in_ "$1" curl -s -o /dev/null --max-time 4 "http://$2/metrics"; case $? in 7|28) return 0 ;; esac; return 1; }
metric() { awk -v m="$2" '$1 == m { print $2 }' "$1"; }            # file, the sample's name with its labels
leases_in() {   # address prefix, first and last host number: the addresses leased now, from the DHCP server's own file
    awk -v now="$(date +%s)" -v net="$1" -v lo="$2" -v hi="$3" 'NF == 5 && index($3, net) == 1 && ($1 == 0 || $1 > now) {
        h = substr($3, length(net) + 1) + 0; if (h >= lo && h <= hi && !($3 in seen)) { seen[$3]; n++ } } END { print n + 0 }' \
        /var/lib/swirlgate/dnsmasq.leases
}
metrics_test() {   # the Prometheus exporters: who reaches them, what they say, off, removal
    local had= t0 since me ip leases pids
    echo "== metrics add-on"
    [ -x /usr/bin/prometheus-node-exporter ] && had=1
    teardown >/dev/null; setup >/dev/null; install_units
    since=$(date +%s)
    ok "addon-install through the root helper" "/usr/sbin/swirlgate-priv addon-install metrics | grep -q '\"installed\": true'"
    eq "Debian's prometheus-node-exporter.service is masked" "systemctl is-enabled prometheus-node-exporter.service" "masked"
    no "Debian's unit did not start" "journalctl -u prometheus-node-exporter.service --since @$since -o cat | grep -q Started"
    no "nothing listens before [metrics] is applied" "ss -H -lnt | grep -qE ':(9100|10099) '"
    do_apply >/dev/null
    in_ c_home busybox udhcpc -i c0 -n -q -t 4 -T 2 -x hostname:bench-tablet -s $REPO/tests/vm/udhcpc.sh >/dev/null 2>&1
    dhcp c_srv1 >/dev/null 2>&1
    me=$(addr c_home); ip=192.168.40.1
    ok "the test client's lease has its name" "grep -q 'bench-tablet' /var/lib/swirlgate/dnsmasq.leases"
    cat > $BENCH/promparse.py <<'PY'
import re, sys
text = sys.stdin.read()
assert text.endswith("\n") and text.strip(), "empty, or no newline at the end"
types, seen, current = {}, set(), None
for line in text.splitlines():
    if line.startswith("# TYPE "):
        _, _, current, kind = line.split(" ")
        assert current not in types, "two TYPE lines: " + current
        types[current] = kind
    elif line and not line.startswith("#"):
        m = re.fullmatch(r'([a-zA-Z_:][\w:]*)(\{(?:[a-zA-Z_]\w*="(?:[^"\\\n]|\\["\\n])*",?)*\})? (\S+)', line)
        assert m, "not a sample: " + line
        float(m[3])
        assert m[1] == current, "no TYPE of its own: " + line
        assert (m[1], m[2]) not in seen, "twice: " + line
        seen.add((m[1], m[2]))
assert seen
PY
    cat > $BENCH/metrics-hold.py <<'PY'
import socket, sys, time
host, how = sys.argv[1:]
held = []
for i in range(24):
    s = socket.socket(); s.settimeout(3)
    try:
        s.connect((host, (9100, 10099)[i % 2])); s.sendall(b"GET /metrics HTTP/1.1\r\nHost: x\r\n"); held.append(s)
    except OSError:
        s.close()
if how == "headers":
    for s in held:
        try:
            for n in range(97):
                s.sendall(b"X-%d: " % n + b"a" * 65000 + b"\r\n")
        except OSError:
            pass
    time.sleep(2)
print(len(held))
PY
    echo "-- on: networks = home, any source"
    metrics_cfg '["home"]' > $BENCH/metrics.toml
    ok "apply and confirm" "metrics_apply $BENCH/metrics.toml"
    ok "swirlgate-node-exporter runs" "wait_for 15 systemctl is-active swirlgate-node-exporter.service"
    ok "swirlgate-metrics runs" "wait_for 15 systemctl is-active swirlgate-metrics.service"
    ok "its timer came with it" "systemctl is-active swirlgate-metrics-snapshot.timer"
    ok "the first figures are there" "wait_for 20 test -s /run/swirlgate-metrics/snapshot.json"
    # a unit is "active" from the moment its process exists; the sockets follow a moment later
    wait_for 10 "ss -H -lnt 'sport = :9100' | grep -q . && ss -H -lnt 'sport = :10099' | grep -q ."
    eq "both listen on home's address and nowhere else" \
        "ss -H -lnt | awk '{print \$4}' | grep -E ':(9100|10099)\$' | sort | tr '\n' ' '" "$ip:10099 $ip:9100 "
    # the doctor's last run, so that its results are in the figures collected after it
    systemctl start swirlgate-watch.service; systemctl start swirlgate-metrics-snapshot.service
    # what Debian calls a USB adapter that the configuration does not name
    ip link add enx020000000077 type dummy
    ok "home scrapes the node exporter" "scrape c_home $ip:9100 > $BENCH/node.prom"
    ok "control: the interfaces are in it" "grep -q '^node_network_receive_bytes_total{device=\"br-srv\"}' $BENCH/node.prom"
    no "an interface named after its MAC is not" "grep -q 020000000077 $BENCH/node.prom"
    ip link del enx020000000077
    ok "home scrapes swirlgate's exporter" "scrape c_home $ip:10099 > $BENCH/own.prom"
    for f in node own; do
        ok "$f: the text parses" "python3 $BENCH/promparse.py < $BENCH/$f.prom"
        if command -v promtool >/dev/null; then ok "$f: promtool accepts it" "promtool check metrics < $BENCH/$f.prom"; fi
        no "$f: no MAC" "grep -qiE '([0-9a-f]{2}:){5}[0-9a-f]{2}' $BENCH/$f.prom"
        no "$f: neither the client's address nor its name" "grep -qE '$me|bench-tablet' $BENCH/$f.prom"
    done
    eq "the node exporter runs eleven collectors" "grep -c '^node_scrape_collector_success{' $BENCH/node.prom" "11"
    # a VM may have no sensors, and a kernel may have pressure figures switched off: those two then report no success
    eq "each finds what it reads" "sed -n 's/^node_scrape_collector_success{collector=\"\(.*\)\"} 0$/\1/p' $BENCH/node.prom | grep -vxE 'hwmon|pressure'" ""
    no "no disk's serial number" "grep '^node_disk_info' $BENCH/node.prom | grep -vq 'serial=\"\"'"
    eq "the root disk is not called read-only" "awk '/^node_filesystem_readonly/ && /mountpoint=\"\/\"/ {print \$NF}' $BENCH/node.prom" "0"
    eq "the figures are fresh" "metric $BENCH/own.prom swirlgate_snapshot_fresh" "1"
    ok "connections are counted" "[ \"\$(metric $BENCH/own.prom swirlgate_conntrack_entries)\" -gt 0 ]"
    # every setup makes a client with a new MAC, so the lease file still holds those of the runs of the last 12 hours
    leases=$(leases_in 192.168.40. 0 255)
    ok "the client's lease is one of home's" "[ ${leases:-0} -ge 1 ]"
    eq "the leases of home are those the DHCP server holds" "metric $BENCH/own.prom 'swirlgate_dhcp_leases{network=\"home\"}'" "$leases"
    eq "and the ones from its pool" "metric $BENCH/own.prom 'swirlgate_dhcp_pool_used_addresses{network=\"home\"}'" "$(leases_in 192.168.40. 100 249)"
    eq "the shaper's rate" "metric $BENCH/own.prom 'swirlgate_cake_rate_bits_per_second{network=\"wan\",direction=\"upload\"}'" "10000000"
    ok "the shaper's counters" "[ -n \"\$(metric $BENCH/own.prom 'swirlgate_cake_sent_bytes_total{network=\"wan\",direction=\"download\"}')\" ]"
    for u in swirlgate-metrics.service swirlgate-node-exporter.service; do
        eq "the gauge of $u" "metric $BENCH/own.prom 'swirlgate_addon_unit_up{addon=\"metrics\",unit=\"$u\"}'" "1"
    done
    ok "doctor results" "grep -q '^swirlgate_doctor_check_status{check=\"listen\"} [012]$' $BENCH/own.prom"
    ok "the time of the scrape is known" "/usr/sbin/swirlgate-priv metrics-status | grep -qE '\"last_scrape\": [0-9]+'"
    ok "doctor: metrics ok" "$CTL doctor --json | tr -d ' \n' | grep -q '\"name\":\"metrics\",\"level\":\"ok\"'"
    no "doctor: listen has no complaint about them" "$CTL doctor | grep -qE 'unexpected:.*(9100|10099)'"
    sandboxed swirlgate-node-exporter.service 0000000000000000 user
    sandboxed swirlgate-metrics.service 0000000000000000 user
    for u in swirlgate-node-exporter.service swirlgate-metrics.service swirlgate-metrics-snapshot.service; do refusals $u $since; done
    # what names the devices of the networks; the exporters' namespace does not have it
    for u in swirlgate-metrics.service swirlgate-node-exporter.service; do
        pids=$(systemctl show -p MainPID --value $u)
        for f in /var/lib/swirlgate/dnsmasq.leases /run/swirlgate/dnsmasq.conf /etc/swirlgate/swirlgate.toml; do
            ok "control: $f is on the box" "[ -s $f ]"
            no "$u cannot read it" "nsenter -t $pids -m setpriv --reuid=65534 --regid=65534 --clear-groups cat $f"
            no "nor could root there: it is not in its view" "nsenter -t $pids -m test -e $f"
        done
        ok "$u sees its own addresses and ports" "nsenter -t $pids -m setpriv --reuid=65534 --regid=65534 --clear-groups cat /run/swirlgate/metrics/listen.json"
    done
    eq "each may use half a processor core" "cat /sys/fs/cgroup/system.slice/swirlgate-metrics.service/cpu.max /sys/fs/cgroup/system.slice/swirlgate-node-exporter.service/cpu.max | xargs" "50000 100000 50000 100000"
    eq "the collecting job ends well" "systemctl show -p Result --value swirlgate-metrics-snapshot.service" "success"
    t0=$(metric $BENCH/own.prom swirlgate_conntrack_entries_limit)
    ok "the figures are collected again by themselves" "wait_for 45 \"[ \\\$(( \\\$(date +%s) - \\\$(stat -c %Y /run/swirlgate-metrics/snapshot.json) )) -le 2 ]\""
    eq "the limit is the kernel's" "cat /proc/sys/net/netfilter/nf_conntrack_max" "$t0"
    echo "-- who does not reach them"
    ok "control: srv does reach the box on home's address (its zone accepts)" "in_ c_srv1 ping -c 2 -W 2 $ip"
    for p in 9100 10099; do
        for a in 100.64.0.2 $ip; do ok "$p is closed from upstream at $a" "metrics_closed up $a:$p"; done
        for a in 192.168.50.1 $ip; do ok "$p is closed from srv at $a" "metrics_closed c_srv1 $a:$p"; done
    done
    echo "-- one device that asks for too much"
    pids=$(systemctl show -p MainPID --value swirlgate-metrics.service swirlgate-node-exporter.service | xargs)
    # connections that never finish their request; printed: how many of 24 the box took
    eq "of 24 connections one source has eight open to both ports together" "in_ c_home python3 $BENCH/metrics-hold.py $ip half" "8"
    for p in 9100 10099; do ok "$p answers again once they are gone" "wait_for 20 scrape c_home $ip:$p"; done
    # as many headers as a request can have, 64 KB each: 6 MB for one connection if they were kept
    in_ c_home python3 $BENCH/metrics-hold.py $ip headers >/dev/null
    for p in 9100 10099; do ok "$p answers after requests with 6 MB of headers" "wait_for 20 scrape c_home $ip:$p"; done
    eq "neither exporter was ended or restarted" "systemctl show -p MainPID --value swirlgate-metrics.service swirlgate-node-exporter.service | xargs" "$pids"
    # the net below that: an exporter that does reach its memory limit is ended and comes back. The limit is lowered for a
    # moment, without swap, which would take what is above it.
    systemctl set-property --runtime swirlgate-metrics.service MemorySwapMax=0
    systemctl set-property --runtime swirlgate-metrics.service MemoryMax=2M
    ok "at its memory limit the kernel ends it" "wait_for 20 \"in_ c_home curl -s -o /dev/null --max-time 2 http://$ip:10099/metrics; systemctl show -p Result --value swirlgate-metrics.service | grep -qx oom-kill\""
    systemctl revert swirlgate-metrics.service
    eq "the limit is the unit's again" "systemctl show -p MemoryMax --value swirlgate-metrics.service" "134217728"
    ok "and it comes back by itself" "wait_for 30 scrape c_home $ip:10099"
    ok "as a restart of systemd's" "[ \"\$(systemctl show -p NRestarts --value swirlgate-metrics.service)\" -ge 1 ]"
    echo "-- allow"
    metrics_cfg '["home"]' "allow = [\"$me\"]" > $BENCH/metrics2.toml
    ok "apply: only the client" "metrics_apply $BENCH/metrics2.toml"
    for p in 9100 10099; do ok "$p answers the named source" "wait_for 15 scrape c_home $ip:$p"; done
    metrics_cfg '["home"]' 'allow = ["192.168.40.250"]' > $BENCH/metrics3.toml
    ok "apply: only another address" "metrics_apply $BENCH/metrics3.toml"
    wait_for 15 systemctl is-active swirlgate-metrics.service
    for p in 9100 10099; do ok "$p is closed to a source that is not named" "metrics_closed c_home $ip:$p"; done
    # the same namespace with the named address: what closed it was the address
    in_ c_home ip addr add 192.168.40.250/24 dev c0
    for p in 9100 10099; do ok "$p answers the named address" "in_ c_home curl -sf --max-time 5 --interface 192.168.40.250 http://$ip:$p/metrics"; done
    in_ c_home ip addr del 192.168.40.250/24 dev c0
    echo "-- an address that the same apply makes"
    { metrics_cfg '["home", "late"]'; printf '\n[[vlan]]\nname = "late"\nport = "lan6"\nid = 70\n'
      printf '\n[[network]]\nname = "late"\nports = ["late"]\naddress = "192.168.70.1/24"\nzone = "home"\n'; } > $BENCH/metrics4.toml
    ok "apply: a VLAN and [metrics] on it at once" "metrics_apply $BENCH/metrics4.toml"
    in_ c_spare ip link add link c0 name c0.70 type vlan id 70; in_ c_spare ip addr add 192.168.70.9/24 dev c0.70; in_ c_spare ip link set c0.70 up
    for p in 9100 10099; do ok "$p answers on the VLAN" "wait_for 20 scrape c_spare 192.168.70.1:$p"; done
    eq "without a restart of either" "systemctl show -p NRestarts --value swirlgate-metrics.service swirlgate-node-exporter.service | grep -v '^$' | tr '\n' ' '" "0 0 "
    in_ c_spare ip link del c0.70
    echo "-- refused"
    metrics_cfg '["wan"]' > $BENCH/metrics5.toml
    # the bench takes the uplink's gateway out (its own default route stays on eth0): put back for this one check
    sed -i 's|^address = "100.64.0.2/30"$|&\ngateway = "100.64.0.1"|' $BENCH/metrics5.toml
    ok "an uplink is refused" "$CTL validate $BENCH/metrics5.toml 2>&1 | grep -q \"network 'wan' is an uplink\""
    echo "-- off"
    since=$(date +%s)
    ok "apply without [metrics]" "metrics_apply $BENCH/bench.toml"
    for u in swirlgate-node-exporter.service swirlgate-metrics.service swirlgate-metrics-snapshot.timer; do
        eq "$u is stopped, not failed" "systemctl is-active $u" "inactive"
    done
    no "nothing listens on the ports" "ss -H -lnt | grep -qE ':(9100|10099) '"
    for p in 9100 10099; do ok "$p is closed from home" "metrics_closed c_home $ip:$p"; done
    no "no rule is left" "nft list table inet swirlgate | grep -q metrics"
    echo "-- removal"
    ok "addon-remove through the root helper" "/usr/sbin/swirlgate-priv addon-remove metrics | grep -q '\"installed\": false'"
    no "the package is gone" "test -x /usr/bin/prometheus-node-exporter"
    no "Debian's unit is not left masked" "systemctl is-enabled prometheus-node-exporter.service | grep -q masked"
    no "our units are not enabled any more" "systemctl is-enabled swirlgate-metrics.service swirlgate-node-exporter.service | grep -qx enabled"
    no "nothing of it failed" "systemctl list-units --failed --plain --no-legend | grep -qE 'metrics|node-exporter'"
    ok "apply says what is missing" "$CTL apply --window 300 $BENCH/metrics.toml 2>&1 | grep -q 'addon-install metrics'"
    [ -n "$had" ] && /usr/sbin/swirlgate-priv addon-install metrics >/dev/null
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

uplinkdns_test() {   # no [dns] upstream → the servers the uplink learnt (DHCP option 6, PPPoE IPCP)
    echo "== DNS from the uplink"
    teardown >/dev/null; setup >/dev/null; install_units
    # a second resolver behind the uplink (198.51.100.1 is routed to it by [[route]] and the ppp default)
    in_ up dnsmasq --no-resolv --no-hosts --listen-address=198.51.100.1 --bind-interfaces \
        --address=/pub.test/8.8.4.4 --pid-file=$BENCH/up-dns2.pid
    up_dhcp() {   # the ISP's DHCP server on u0: the box's address, no router (eth0 keeps the default),
                  # option 6 = $1, and the second resolver's range by option 121 (a [[route]] via a
                  # neighbour is refused on a DHCP network)
        [ -f $BENCH/up-dhcp.pid ] && kill "$(cat $BENCH/up-dhcp.pid)" 2>/dev/null; sleep 1
        in_ up dnsmasq --port=0 --interface=u0 --bind-interfaces --dhcp-range=100.64.0.2,100.64.0.2,255.255.255.252,2m \
            --dhcp-option=3 --dhcp-option=6,"$1" --dhcp-option=121,198.51.100.0/24,100.64.0.1 --dhcp-leasefile=$BENCH/up-dhcp.leases --pid-file=$BENCH/up-dhcp.pid
    }
    up_dhcp 100.64.0.1
    python3 - <<PY
import sys; sys.path.insert(0, "$REPO")
from pathlib import Path
from swirlgate import config
cfg, _ = config.load(Path("$BENCH/bench.toml"))
w = cfg.network("wan"); w.proto, w.address, w.gateway = "dhcp", None, None
cfg.routes = []
cfg.dns.upstream = []
Path("$BENCH/updhcp.toml").write_text(config.dumps(cfg))
PY
    $CTL apply --window 300 $BENCH/updhcp.toml >/dev/null && $CTL confirm >/dev/null
    systemctl restart swirlgate-dnsmasq.service; sleep 2
    ok "the wan took the ISP's DHCP lease" "wait_for 30 \"ip -4 addr show lan1 | grep -q 'inet 100.64.0.2/30'\""
    ok "dnsmasq reads the uplink file, not no-resolv" "grep -qx 'resolv-file=/run/swirlgate/uplink-resolv.conf' /run/swirlgate/dnsmasq.conf"
    ok "the path unit is armed" "systemctl is-active swirlgate-uplink-dns.path"
    ok "the file has the server option 6 gave" "wait_for 20 \"grep -qx 'nameserver 100.64.0.1' /run/swirlgate/uplink-resolv.conf\""
    eq "the file is world-readable" "stat -c %a /run/swirlgate/uplink-resolv.conf" "644"
    dhcp c_home >/dev/null
    eq "a client resolves through it" "in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 pub.test" "9.9.9.9"
    PID=$(systemctl show -p MainPID --value swirlgate-dnsmasq.service)
    echo "-- the ISP changes its DNS server; the lease renews"
    up_dhcp 198.51.100.1
    networkctl renew lan1 >/dev/null 2>&1
    ok "the file follows the new lease" "wait_for 30 \"grep -qx 'nameserver 198.51.100.1' /run/swirlgate/uplink-resolv.conf\""
    no "and the old server is gone from it" "grep -qx 'nameserver 100.64.0.1' /run/swirlgate/uplink-resolv.conf"
    ok "a client gets the new server's answer" "wait_for 10 \"in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 fresh.pub.test >/dev/null; in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 pub.test | grep -qx 8.8.4.4\""
    eq "without a dnsmasq restart" "systemctl show -p MainPID --value swirlgate-dnsmasq.service" "$PID"
    python3 -m swirlgate.cli doctor --json > /tmp/swirlgate-bench-doctor.json 2>&1
    ok "doctor: learnt from the uplink, nothing else" "grep -q 'learnt from the uplink: 198.51.100.1\\\"' /tmp/swirlgate-bench-doctor.json"
    echo "-- PPPoE: the ISP's servers by IPCP"
    kill "$(cat $BENCH/up-dhcp.pid)" 2>/dev/null
    sed -i '/# swirlgate-bench$/d' /etc/ppp/chap-secrets
    echo '"benchuser" * "benchpass" * # swirlgate-bench' >> /etc/ppp/chap-secrets
    printf 'require-chap\nnodefaultroute\nms-dns 198.51.100.1\nlcp-echo-interval 10\nlcp-echo-failure 2\nmtu 1492\nmru 1492\n' > $BENCH/srv.options
    in_ up /usr/sbin/pppoe-server -I u0 -L 10.64.0.1 -R 10.64.0.10 -N 2 -O $BENCH/srv.options
    python3 - <<PY
import sys; sys.path.insert(0, "$REPO")
from pathlib import Path
from swirlgate import config
cfg, _ = config.load(Path("$BENCH/bench.toml"))
w = cfg.network("wan"); w.proto, w.address, w.gateway, w.username = "pppoe", None, None, "benchuser"
cfg.routes = []
cfg.zone("wan").masquerade = True
cfg.dns.upstream = []
Path("$BENCH/uppppoe.toml").write_text(config.dumps(cfg))
PY
    printf 'benchpass\n' | /usr/sbin/swirlgate-priv pppoe-password >/dev/null
    cp /etc/resolv.conf $BENCH/resolv.conf.before
    $CTL apply --window 300 $BENCH/uppppoe.toml >/dev/null && $CTL confirm >/dev/null
    ok "ppp-wan is up" "wait_for 30 \"ip -4 addr show ppp-wan | grep -q 'inet 10.64.0.10'\""
    ok "the hook wrote the IPCP server" "wait_for 10 \"grep -qx 'nameserver 198.51.100.1' /run/swirlgate/uplink-dns/ppp-wan\""
    ok "and it reached the file" "wait_for 10 \"grep -qx 'nameserver 198.51.100.1' /run/swirlgate/uplink-resolv.conf\""
    no "the DHCP lease's server is gone" "grep -qx 'nameserver 100.64.0.1' /run/swirlgate/uplink-resolv.conf"
    dhcp c_home >/dev/null
    ok "a client resolves through PPPoE" "wait_for 10 \"in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 pub.test | grep -qx 8.8.4.4\""
    echo "-- back to the static wan with [dns] upstream"
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null; sleep 3
    ok "ip-down removed the PPPoE servers" "wait_for 10 \"! test -e /run/swirlgate/uplink-dns/ppp-wan\""
    ok "dnsmasq is back on no-resolv" "grep -qx no-resolv /run/swirlgate/dnsmasq.conf"
    dhcp c_home >/dev/null
    eq "a client resolves through [dns] upstream again" "in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 pub.test" "9.9.9.9"
    cp $BENCH/resolv.conf.before /etc/resolv.conf 
    kill "$(cat $BENCH/up-dns2.pid)" 2>/dev/null
    sed -i '/# swirlgate-bench$/d' /etc/ppp/chap-secrets; rm -f /etc/swirlgate/pppoe.secret
    echo "-- the uplink's cable in the box's own LAN (home's switch)"
    uplink_check() { python3 -m swirlgate.cli doctor --json | python3 -c 'import json,sys; print(next(c["level"] + " " + c["detail"] for c in json.load(sys.stdin) if c["name"] == "uplink-address"))'; }
    in_ up ip link set u0 netns c_home
    in_ c_home sh -c 'ip link add sw type bridge; ip link set c0 master sw; ip link set u0 master sw; ip link set u0 up; ip link set sw up'
    $CTL apply --window 300 $BENCH/updhcp.toml >/dev/null && $CTL confirm >/dev/null
    ok "the uplink takes a lease from the box's own DHCP server" "wait_for 60 \"ip -4 addr show lan1 | grep -q 'inet 192.168.40.'\""
    ok "doctor fails and names the uplink and the network it is plugged into" "uplink_check | grep -q \"^fail uplink wan got its address 192.168.40.*own DHCP server: lan1 is plugged into the box's own network home\""
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

mac_test() {   # clone_mac on the uplink port — applied live (no reboot), seen by the upstream, and gone again
    echo "== port MAC clone"
    teardown >/dev/null; setup >/dev/null
    local own; own=$(cat /sys/class/net/lan1/address)
    # the bench's ports are veths named by setup: the .link never matches them, so this tests the live
    # path (.network [Link] MACAddress=), which is the one that changes a running box
    sed '/^name = "lan1"$/a clone_mac = "02:00:00:00:aa:01"' $BENCH/bench.toml > $BENCH/mac.toml
    $CTL apply --window 120 $BENCH/mac.toml >/dev/null && sleep 4 && $CTL confirm >/dev/null
    eq "lan1 carries the cloned MAC" "cat /sys/class/net/lan1/address" "02:00:00:00:aa:01"
    in_ up ping -c1 -W2 100.64.0.2 >/dev/null 2>&1    # wan drops ICMP; the ARP before it is the point
    ok "the upstream learned the cloned MAC" "in_ up ip neigh show 100.64.0.2 | grep -q 02:00:00:00:aa:01"
    ok "the .network has it" "grep -q '^MACAddress=02:00:00:00:aa:01' /run/systemd/network/*-swirlgate-*.network"
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && sleep 4 && $CTL confirm >/dev/null
    no "without clone_mac the .network has no MACAddress" "grep -q '^MACAddress=02:00:00:00:aa:01' /run/systemd/network/*-swirlgate-*.network"
    eq "and lan1 is back on its own MAC, no reboot" "cat /sys/class/net/lan1/address" "$own"
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

priv_test() {   # the console reaches root only through /run/swirlgate-priv.sock, and runs sandboxed
    [ -f /usr/lib/systemd/system/swirlgate-priv.socket ] || { echo "install the .deb first (swirlgate-priv.socket)"; return 1; }
    teardown >/dev/null; setup >/dev/null && do_apply >/dev/null || { echo "bench apply failed"; return 1; }
    echo "-- the socket"
    ok "swirlgate-priv.socket is listening" "systemctl is-active -q swirlgate-priv.socket"
    eq "the socket file is root:swirlgate 660" "stat -c '%U:%G %a' /run/swirlgate-priv.sock" "root:swirlgate 660"
    ok "the console user gets the helper's answer" "sudo -u swirlgate swirlgate priv state | python3 -c 'import json,sys; json.load(sys.stdin)'"
    no "a user outside the swirlgate group cannot connect" "setpriv --reuid=nobody --regid=nogroup --clear-groups swirlgate priv state"
    eq "a caller in the group but with another uid is refused by the helper" "setpriv --reuid=nobody --regid=swirlgate --clear-groups swirlgate priv state 2>&1 >/dev/null" "not allowed"
    eq "a root-only verb is refused for the console" "sudo -u swirlgate swirlgate priv boot >/dev/null 2>&1; echo \$?" "2"
    eq "so is an argument to a verb that takes none" "sudo -u swirlgate swirlgate priv state x >/dev/null 2>&1; echo \$?" "2"
    ok "each request ran as its own root unit, and left nothing behind" "! systemctl list-units --all --no-legend 'swirlgate-priv@*' | grep -q ."
    echo "-- the read-only helper"
    ok "swirlgate-priv-ro.socket is listening" "systemctl is-active -q swirlgate-priv-ro.socket"
    eq "its socket file is root:swirlgate 660" "stat -c '%U:%G %a' /run/swirlgate-priv-ro.sock" "root:swirlgate 660"
    ok "the console user reads state through it" "sudo -u swirlgate swirlgate priv state | python3 -c 'import json,sys; json.load(sys.stdin)'"
    eq "it refuses a verb that changes the box" "cd $REPO && python3 -c 'from swirlgate import privsock as p; print(p.request([\"confirm\"], path=p.SOCKET_RO)[0])'" "2"
    eq "the full helper refuses a read-only verb" "cd $REPO && python3 -c 'from swirlgate import privsock as p; print(p.request([\"state\"], path=p.SOCKET)[0])'" "2"
    ok "its unit has a read-only filesystem and no new privileges" "grep -qx ProtectSystem=strict /usr/lib/systemd/system/swirlgate-priv-ro@.service && grep -qx NoNewPrivileges=yes /usr/lib/systemd/system/swirlgate-priv-ro@.service"
    ok "every read-only verb answers as it does unsandboxed" "(cd $REPO && python3 tests/vm/priv_ro_compare.py) > $BENCH/ro-compare 2>&1"
    sed 's/^/      /' $BENCH/ro-compare          # what this run saw: a second one may not show the difference again
    ok "and left nothing behind" "! systemctl list-units --all --no-legend 'swirlgate-priv-ro@*' | grep -q ."
    echo "-- the login screen's text (it holds the setup code until the first account exists)"
    local SCREEN=/run/issue.d/50-swirlgate.issue
    chmod 644 $SCREEN; systemctl start swirlgate-issue.service
    eq "root's alone, also when it was wider before" "stat -c '%U %a' $SCREEN" "root 600"
    no "another user cannot read it" "setpriv --reuid=nobody --regid=nogroup --clear-groups cat $SCREEN"
    # agetty wants a terminal before it prints the text: `script` gives it one
    ok "the login prompt still shows it" "script -qec 'agetty --show-issue' /dev/null </dev/null | grep -q 'console  '"
    echo "-- the configuration and its history are not for every user"
    local F DNSST=/var/lib/swirlgate/dns-block/state.json
    { cat $BENCH/bench.toml; printf '\n[[notify]]\nname = "modes"\nkind = "webhook"\nurl = "https://hooks.example.com/x?token=BenchUrlToken"\nenabled = false\n'; } > $BENCH/modes.toml
    $CTL apply --window 300 $BENCH/modes.toml >/dev/null && $CTL confirm >/dev/null || { echo "FAIL  apply refused"; FAILS=$((FAILS+1)); }
    F=$(grep -l BenchUrlToken /var/lib/swirlgate/history/*.toml | tail -1)
    ok "the control: the confirmed text with the token is in the history" "[ -n '$F' ]"
    eq "the config, its history entry and state.json are root:swirlgate 640" \
       "stat -c '%U:%G %a' /etc/swirlgate/swirlgate.toml '$F' /var/lib/swirlgate/state.json | sort -u" "root:swirlgate 640"
    ok "the console's user reads all three" "sudo -u swirlgate cat /etc/swirlgate/swirlgate.toml '$F' /var/lib/swirlgate/state.json"
    eq "no other user finds the token in /etc, /run or /var/lib" \
       "setpriv --reuid=nobody --regid=nogroup --clear-groups grep -rls BenchUrlToken /etc /run/swirlgate /run/issue.d /run/systemd/network /run/systemd/system /var/lib" ""
    [ ! -f $DNSST ] || eq "the DNS feeds' record too" "stat -c '%U:%G %a' $DNSST" "root:swirlgate 640"
    chmod 644 /etc/swirlgate/swirlgate.toml "$F"
    ok "doctor names a file that went wide" "swirlgate doctor | grep -q '^WARN  private-files.*/etc/swirlgate/swirlgate.toml'"
    systemctl restart swirlgate-boot-state.service
    ok "what a boot runs closes it again" "swirlgate doctor | grep -q '^OK    private-files'"
    ok "the notification sender still runs" "systemctl start swirlgate-notify.service"
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    rm -f "$F" $BENCH/modes.toml
    echo "-- no sudo"
    no "the old sudoers file is gone" "test -e /etc/sudoers.d/swirlgate"
    no "the console user cannot sudo" "sudo -u swirlgate sudo -n true"
    echo "-- the console's sandbox"
    # The unit counts as started before the console listens (about 3 s later, more on a busy box): wait for its answer
    systemctl restart swirlgate-web.service
    wait_for 30 "python3 -c 'import ssl,urllib.request as u; u.urlopen(\"https://127.0.0.1:8443/healthz\", context=ssl._create_unverified_context())'"
    local pid; pid=$(systemctl show -p MainPID --value swirlgate-web.service)
    ok "the console is up" "[ \"$pid\" -gt 0 ] && python3 -c 'import ssl,urllib.request as u; u.urlopen(\"https://127.0.0.1:8443/healthz\", context=ssl._create_unverified_context())'"
    echo "-- the request-body guard in front of /login (python-multipart's open CVEs never reach the parser)"
    local L=https://127.0.0.1:8443/login
    lcode() { curl -sk -o /dev/null -w '%{http_code}' --max-time 5 "$@" $L; }
    eq "a multipart body is 415" "lcode -F username=a -F password=b" 415
    eq "a raw ';' in a form body is 400" "lcode -H 'content-type: application/x-www-form-urlencoded' --data-binary 'username=a;password=b'" 400
    eq "a body over 1 MiB is 413" "python3 -c 'print(\"a\"*1048577, end=\"\")' | lcode -H 'content-type: application/x-www-form-urlencoded' --data-binary @-" 413
    eq "a chunked body over 1 MiB is 413" "python3 -c 'print(\"a\"*1048577, end=\"\")' | lcode -H 'content-type: application/x-www-form-urlencoded' -H 'transfer-encoding: chunked' --data-binary @-" 413
    eq "1 MiB of ';'-separated fields answers at once (400 within 5 s)" "python3 -c 'print(\"a;\"*500000, end=\"\")' | lcode -H 'content-type: application/x-www-form-urlencoded' --data-binary @-" 400
    no "a normal sign-in form is not refused by the guard" "lcode --data-urlencode username=nobody --data-urlencode 'password=a;b' | grep -qE '^(400|413|415)$'"
    ok "and the console still answers" "python3 -c 'import ssl,urllib.request as u; u.urlopen(\"https://127.0.0.1:8443/healthz\", context=ssl._create_unverified_context())'"
    eq "no new privileges" "awk '/^NoNewPrivs/{print \$2}' /proc/$pid/status" "1"
    eq "no capabilities" "awk '/^CapBnd/{print \$2}' /proc/$pid/status" "0000000000000000"
    no "/etc is read-only in its namespace" "nsenter -t $pid -m touch /etc/swirlgate/.bench-probe"
    no "/run is read-only in its namespace" "nsenter -t $pid -m touch /run/swirlgate/.bench-probe"
    ok "its own state dir is writable" "nsenter -t $pid -m sh -c 'touch /var/lib/swirlgate/console/.bench-probe && rm /var/lib/swirlgate/console/.bench-probe'"
    local score; score=$(systemd-analyze security swirlgate-web.service 2>/dev/null | sed -n 's/.*Overall exposure level for [^:]*: \([0-9.]*\).*/\1/p')
    echo "      systemd-analyze security swirlgate-web: ${score:-?}"
    ok "exposure level under 3.0" "python3 -c 'import sys; sys.exit(0 if float(\"${score:-99}\") < 3.0 else 1)'"
    echo "-- doctor's sandbox check on the services that read the network"
    { cat $BENCH/bench.toml; printf '\n[netflow]\ncollector = "198.51.100.1:2055"\nnetworks = ["iot"]\n'; } > $BENCH/sandbox.toml
    $CTL apply --window 300 $BENCH/sandbox.toml >/dev/null && $CTL confirm >/dev/null; sleep 3
    local u
    for u in swirlgate-dnsmasq.service swirlgate-netflow.service; do
        pid=$(systemctl show -p MainPID --value $u)
        eq "$u: the live bounding set is the declared one" "pstat $pid CapBnd" \
           "$(cd $REPO && python3 -c "from swirlgate import doctor; print(format(doctor.SANDBOXED_UNITS['$u'][1], '016x'))")"
    done
    ok "doctor's sandbox check is green" "swirlgate doctor | grep -q '^OK    sandbox'"
    local drop=/run/systemd/system/swirlgate-dnsmasq.service.d
    install -d $drop; printf '[Service]\nCapabilityBoundingSet=~\n' > $drop/90-bench.conf
    systemctl daemon-reload; systemctl restart swirlgate-dnsmasq.service; sleep 1
    ok "a drop-in that widens the bounding set warns, naming the unit" "swirlgate doctor | grep -q '^WARN  sandbox.*swirlgate-dnsmasq.service'"
    rm -rf $drop; systemctl daemon-reload; systemctl restart swirlgate-dnsmasq.service; sleep 1
    ok "and is green again without it" "swirlgate doctor | grep -q '^OK    sandbox'"
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    echo "-- apply through the socket; the rollback timer does not depend on the console"
    { cat /etc/swirlgate/swirlgate.toml; echo "# bench"; } > /var/lib/swirlgate/console/staged.toml
    chown swirlgate:swirlgate /var/lib/swirlgate/console/staged.toml
    ok "the console user applies" "sudo -u swirlgate swirlgate priv apply"
    ok "the rollback timer is armed" "systemctl is-active -q swirlgate-rollback.timer"
    systemctl kill -s KILL swirlgate-web.service; sleep 1
    ok "killing the console leaves the timer armed" "systemctl is-active -q swirlgate-rollback.timer"
    ok "the console user rolls back" "sudo -u swirlgate swirlgate priv rollback"
    no "and the timer is gone" "systemctl is-active -q swirlgate-rollback.timer"
    rm -f /var/lib/swirlgate/console/staged.toml
    wait_for 20 "systemctl is-active -q swirlgate-web.service"
    echo "-- the console end to end (sign in, change a port, apply, confirm)"
    ok "web_e2e passes" "python3 $REPO/tests/vm/web_e2e.py"
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

hostname_test() {   # [system] hostname → /etc/hostname, the kernel's name, 127.0.1.1 — and back
    echo "== host name from the config"
    [ -x /usr/lib/swirlgate/hostname ] || { echo "install the .deb first (/usr/lib/swirlgate/hostname)"; return 1; }
    teardown >/dev/null; setup >/dev/null; install_units
    local own; own=$(hostname)
    sed 's/^\[system\]$/[system]\nhostname = "swirlgate-bench-name"/' $BENCH/bench.toml > $BENCH/name.toml
    grep -q '^hostname = "swirlgate-bench-name"' $BENCH/name.toml || printf '\n[system]\nhostname = "swirlgate-bench-name"\n' >> $BENCH/name.toml
    $CTL apply --window 120 $BENCH/name.toml >/dev/null && $CTL confirm >/dev/null
    eq "the kernel's host name follows the config" "hostname" "swirlgate-bench-name"
    eq "/etc/hostname holds it" "cat /etc/hostname" "swirlgate-bench-name"
    eq "one 127.0.1.1 line, with the new name" "grep -c '^127\.0\.1\.1[[:space:]].*swirlgate-bench-name' /etc/hosts" "1"
    ok "sudo resolves it (no 'unable to resolve host')" "! sudo -u nobody sudo -n true 2>&1 | grep -q 'unable to resolve'"
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    eq "without the key the name stays (nothing removes it)" "hostname" "swirlgate-bench-name"
    sed "s/^\\[system\\]\$/[system]\\nhostname = \"$own\"/" $BENCH/bench.toml > $BENCH/own.toml
    grep -q "^hostname = \"$own\"" $BENCH/own.toml || printf '\n[system]\nhostname = "%s"\n' "$own" >> $BENCH/own.toml
    $CTL apply --window 120 $BENCH/own.toml >/dev/null && $CTL confirm >/dev/null
    eq "and the VM's own name is back" "hostname" "$own"
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

tz_hour_utc() {   # zone, HH:MM → the hours nft shows for that wall-clock hour on that zone. nft
                  # turns `meta hour` into seconds when the table is loaded, reading the wall-clock
                  # hour through the zone the box had at that moment. Printed as HH:MM (the seconds
                  # nft may or may not show are left out of the match on purpose).
    local z=$1 hm=$2 off sign hh mm mins u h m
    off=$(TZ="$z" date +%z)
    sign=${off:0:1}; hh=${off:1:2}; mm=${off:3:2}
    mins=$((10#$hh * 60 + 10#$mm)); [ "$sign" = "-" ] && mins=$(( -mins ))
    h=${hm%:*}; m=${hm#*:}
    u=$(( (10#$h * 60 + 10#$m - mins) % 1440 )); [ "$u" -lt 0 ] && u=$((u + 1440))
    printf '%02d:%02d\n' $((u / 60)) $((u % 60))
}

system_test() {   # [system] timezone and keymap — the box's clock, the hours in the loaded
                  # ruleset, the console keyboard — and the VM's own values back afterwards
    echo "== time zone and keyboard from the config"
    [ -x /usr/lib/swirlgate/timezone ] || { echo "install the .deb first (/usr/lib/swirlgate/timezone)"; return 1; }
    command -v setupcon >/dev/null || { echo "console-setup is not installed (apt install console-setup)"; return 1; }
    teardown >/dev/null; setup >/dev/null; install_units
    # a marker left by an earlier run would make the first zone change look like no change
    rm -f /etc/swirlgate/timezone
    local own_tz own_kmap="" want now own
    own_tz=$(timedatectl show -p Timezone --value)
    if [ -f /etc/default/keyboard ]; then
        own_kmap=$(sed -n 's/^XKBLAYOUT="\([^"]*\)"$/\1/p' /etc/default/keyboard)
    fi
    # one rule with a time window (a same-day window: one nft line): the hours in the loaded table
    # say which clock nft read when the table was loaded. `nft list` prints them back on the box's
    # current zone, so every read here runs with TZ=UTC to see what the kernel holds.
    { cat $BENCH/bench.toml
      printf '\n[[rule]]\nname = "work-hours"\nsrc = "home"\ndest = "wan"\ntarget = "reject"\nstart_time = "09:00"\nstop_time = "17:00"\n'; } > $BENCH/tz.toml
    $CTL apply --window 120 $BENCH/tz.toml >/dev/null && $CTL confirm >/dev/null
    now=$(tz_hour_utc "$own_tz" 09:00)
    eq "the rule sits at 09:00 on the VM's own zone ($own_tz)" "TZ=UTC nft list table inet swirlgate | grep -Fc \"meta hour >= \\\"$now\\\"\"" "1"
    sed 's/^\[system\]$/[system]\ntimezone = "America\/New_York"/' $BENCH/tz.toml > $BENCH/ny.toml
    grep -q 'timezone = "America/New_York"' $BENCH/ny.toml || { echo "bench.toml has no [system] section to write the zone into"; return 1; }
    $CTL apply --window 120 $BENCH/ny.toml >/dev/null && $CTL confirm >/dev/null
    eq "timedatectl runs on the configured zone" "timedatectl show -p Timezone --value" "America/New_York"
    eq "/etc/swirlgate/timezone holds the name" "cat /etc/swirlgate/timezone" "America/New_York"
    want=$(tz_hour_utc "America/New_York" 09:00)
    eq "the loaded rule moved to the zone's UTC hours ($now -> $want)" "TZ=UTC nft list table inet swirlgate | grep -Fc \"meta hour >= \\\"$want\\\"\"" "1"
    [ "$now" = "$want" ] || eq "and its old hours are gone" "TZ=UTC nft list table inet swirlgate | grep -Fc \"meta hour >= \\\"$now\\\"\"" "0"
    # the keyboard: /etc/default/keyboard in Debian's format, taken up by setupcon
    sed 's/^\[system\]$/[system]\nkeymap = "de"/' $BENCH/ny.toml > $BENCH/kb.toml
    grep -q 'keymap = "de"' $BENCH/kb.toml || { echo "could not write the keymap under the [system] section"; return 1; }
    $CTL apply --window 120 $BENCH/kb.toml >/dev/null && $CTL confirm >/dev/null
    eq "/etc/default/keyboard holds the layout" "grep -Fx 'XKBLAYOUT=\"de\"' /etc/default/keyboard" 'XKBLAYOUT="de"'
    ok "in Debian's own format (model, empty variant, BACKSPACE)" "grep -Fx 'XKBMODEL=\"pc105\"' /etc/default/keyboard && grep -Fx 'XKBVARIANT=\"\"' /etc/default/keyboard && grep -Fx 'BACKSPACE=\"guess\"' /etc/default/keyboard"
    ok "setupcon is there to take it up (the module's reload command)" "command -v setupcon"
    # the VM's own values back: the zone it had, the layout it had (nothing is ever removed).
    # They go under the one [system] header: a second one would be a TOML error.
    own=$BENCH/own.toml
    sed -e '/^timezone = /d' -e '/^keymap = /d' $BENCH/kb.toml > $own
    sed -i "s|^\[system\]\$|[system]\\ntimezone = \"$own_tz\"|" $own
    if [ -n "$own_kmap" ]; then
        sed -i "s|^\[system\]\$|[system]\\nkeymap = \"$own_kmap\"|" $own
    fi
    grep -q "timezone = \"$own_tz\"" $own || { echo "could not write the VM's own zone back into the config"; return 1; }
    $CTL apply --window 120 $own >/dev/null && $CTL confirm >/dev/null
    eq "the VM's own zone is back" "timedatectl show -p Timezone --value" "$own_tz"
    eq "and the rule is back on its own hours" "TZ=UTC nft list table inet swirlgate | grep -Fc \"meta hour >= \\\"$now\\\"\"" "1"
    if [ -n "$own_kmap" ]; then
        eq "the VM's own keyboard is back" "grep -Fx \"XKBLAYOUT=\\\"$own_kmap\\\"\" /etc/default/keyboard" "XKBLAYOUT=\"$own_kmap\""
    else
        echo "PASS  the box had no /etc/default/keyboard of its own (ours stays; nothing removes it)"; PASS=$((PASS+1))
    fi
    rm -f $BENCH/tz.toml $BENCH/ny.toml $BENCH/kb.toml $own
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

module_lock_test() {   # [system] module_lock: the box is left with a locked kernel, which only a reboot opens
    local state=/proc/sys/kernel/modules_disabled unit=swirlgate-module-lock.service spare="" m
    echo "== the kernel's module lock"
    systemctl cat $unit >/dev/null 2>&1 || { echo "install the .deb first ($unit)"; return 1; }
    [ "$(cat $state)" = 0 ] || { echo "the kernel is locked already: reboot this host first"; return 1; }
    teardown >/dev/null; setup >/dev/null; install_units
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null || { echo "apply refused"; return 1; }
    eq "off by default: the kernel is open" "cat $state" "0"
    no "and doctor has no line about it" "$CTL doctor | grep -q ' module-lock '"
    # the module of a feature this config does not use, out of the kernel: only the unit's list can bring it back
    ip link del wg0 2>/dev/null; modprobe -r wireguard 2>/dev/null
    # networkd remembers the number the kernel gave WireGuard's netlink family and the module gets another one when
    # it is loaded again: a networkd that met the module before the unload would configure no interface afterwards
    systemctl restart systemd-networkd
    no "WireGuard's module is not loaded (the control)" "grep -q '^wireguard ' /proc/modules"
    # one that exists, is not loaded and is not on the list; it loads now, so that a refusal later is the lock's
    for m in dummy nlmon vcan team; do
        grep -q "^$m " /proc/modules && continue
        modprobe "$m" 2>/dev/null && modprobe -r "$m" 2>/dev/null && ! grep -q "^$m " /proc/modules && { spare=$m; break; }
    done
    ok "a module nobody listed could be loaded before (the control: ${spare:-none found})" "[ -n '$spare' ]"

    echo "-- switched on by an apply, no reboot"
    sed 's/^\[system\]$/[system]\nmodule_lock = true/' $BENCH/bench.toml > $BENCH/lock.toml
    grep -q '^module_lock = true' $BENCH/lock.toml || { echo "bench.toml has no [system] section to write the setting into"; return 1; }
    ok "the apply reports no failure" "$CTL apply --window 300 $BENCH/lock.toml > $BENCH/lock.out 2>&1 && $CTL confirm >/dev/null && ! grep -q $unit $BENCH/lock.out"
    eq "the kernel is locked" "cat $state" "1"
    ok "the unit is active" "systemctl is-active -q $unit"
    ok "it loaded WireGuard's module, which this config does not use" "grep -q '^wireguard ' /proc/modules"
    journalctl -u $unit -o cat --no-pager -n 12 | grep skipped | sed 's/^/      /'
    [ -n "$spare" ] && no "a module nobody listed is refused now ($spare)" "modprobe $spare"
    no "the lock cannot be opened, by root either" "echo 0 > $state"
    ok "doctor: module-lock is ok" "$CTL doctor | grep -q '^OK  *module-lock'"

    echo "-- a feature used for the first time with the lock closed"
    { cat $BENCH/lock.toml
      printf '\n[[zone]]\nname = "vpn"\ninput = "accept"\n\n[[wireguard]]\nname = "wg0"\naddress = "10.13.14.1/24"\nzone = "vpn"\nlisten_port = 51822\n'; } > $BENCH/lock-wg.toml
    ok "a WireGuard interface is applied" "$CTL apply --window 300 $BENCH/lock-wg.toml >/dev/null && $CTL confirm >/dev/null"
    ok "it comes up with its address" "wait_for 15 'ip -4 addr show wg0 | grep -q 10.13.14.1/24'"
    ok "and the kernel listens on its port" "wait_for 10 'wg show wg0 listen-port | grep -qx 51822'"

    echo "-- switched off"
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    eq "the kernel stays locked" "cat $state" "1"
    no "the unit is not active any more" "systemctl is-active -q $unit"
    ok "doctor says a reboot opens it" "$CTL doctor | grep -q '^WARN  *module-lock .*still locked.*until the next reboot'"
    rm -f /etc/swirlgate/wireguard/wg0.key
    teardown >/dev/null
    echo "NOTE  this host's kernel is locked until it reboots: reboot it before the next suite"
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

sshkeys_test() {   # [[ssh_key]] → /run/swirlgate/ssh/<user>.keys → a real login, and back out
    echo "== SSH keys from the console"
    [ -f /etc/ssh/sshd_config.d/09-swirlgate-keys.conf ] || { echo "install the .deb first (09-swirlgate-keys.conf)"; return 1; }
    teardown >/dev/null; setup >/dev/null; install_units
    local U=swirlgatebench IP; IP=$(ip -4 -o addr show dev eth0 | awk '{print $4}' | cut -d/ -f1)
    id $U >/dev/null 2>&1 || useradd -m -s /bin/bash $U
    rm -f $BENCH/k $BENCH/k.pub; ssh-keygen -q -t ed25519 -N '' -C bench -f $BENCH/k
    local S="ssh -i $BENCH/k -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5"
    ok "sshd reads swirlgate's key files" "sshd -T | grep -i '^authorizedkeysfile' | grep -qF /run/swirlgate/ssh/%u.keys"
    no "without a key the login is refused" "$S $U@$IP true"
    { cat $BENCH/bench.toml; printf '\n[[ssh_key]]\nuser = "%s"\nkey = "%s"\n' $U "$(cat $BENCH/k.pub)"; } > $BENCH/keys.toml
    $CTL apply --window 120 $BENCH/keys.toml >/dev/null && $CTL confirm >/dev/null
    eq "the key file is rendered, root 644" "stat -c '%U %a' /run/swirlgate/ssh/$U.keys" "root 644"
    ok "the key logs in" "$S $U@$IP true"
    ok "doctor's ssh-keys check is ok" "swirlgate doctor --json | python3 -c 'import json,sys; c={x[\"name\"]: x for x in json.load(sys.stdin)}; sys.exit(c[\"ssh-keys\"][\"level\"] != \"ok\")'"
    ok "the console's doctor verb answers with the same check" "sudo -u swirlgate swirlgate priv doctor | python3 -c 'import json,sys; sys.exit(not any(c[\"name\"] == \"ssh-keys\" for c in json.load(sys.stdin)[\"checks\"]))'"
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    no "the key file is gone with the section" "test -e /run/swirlgate/ssh/$U.keys"
    no "and the key no longer logs in" "$S $U@$IP true"
    userdel -r $U >/dev/null 2>&1; rm -f $BENCH/k $BENCH/k.pub
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

v6_config() {   # bench.toml + IPv6: wan dhcpv6 (PD /56), home + iot delegated (+ ULA), srv static inside,
                # DNS forcing on home; extra = more TOML appended (a rule)
    python3 - "$BENCH/bench.toml" <<'PY'
import sys
from swirlgate import config
cfg, errors = config.load(__import__("pathlib").Path(sys.argv[1]))
cfg.ipv6 = config.Ipv6(ula_prefix="fd00:be:ce::/48")
cfg.network("wan").ipv6, cfg.network("wan").pd_length = "dhcpv6", 56
for name, sid in (("home", 1), ("iot", 2)):
    cfg.network(name).ipv6, cfg.network(name).subnet_id = "delegated", sid
cfg.network("srv").ipv6, cfg.network("srv").address6 = "static", "2001:db8:0:50::1/64"
cfg.zone("home").force_dns = True
print(config.dumps(cfg))
PY
}

v6_isp() {      # the up netns plays an IPv6 ISP: radvd (RA, M+O) and kea-dhcp6 (an address + a /56)
    in_ up sysctl -qw net.ipv6.conf.all.forwarding=1
    in_ up ip addr add 2001:db8:0:ff::1/64 dev u0
    in_ up ip addr add 2001:db8:ffff::1/128 dev lo
    in_ up ip addr add 2001:db8:ffff::53/128 dev lo
    cat > $BENCH/radvd.conf <<CONF
interface u0 {
    AdvSendAdvert on; MinRtrAdvInterval 3; MaxRtrAdvInterval 6;
    AdvManagedFlag on; AdvOtherConfigFlag on;
    prefix 2001:db8:0:ff::/64 { AdvOnLink on; AdvAutonomous on; };
};
CONF
    in_ up radvd -C $BENCH/radvd.conf -p $BENCH/radvd.pid -u root
    # Debian's AppArmor profile for /usr/sbin/kea-dhcp6 allows only its own file names under
    # /etc/kea, /run/kea and /var/log/kea; the fake ISP runs a copy of the binary instead (profiles
    # attach by path), so it may keep everything under $BENCH. /run is noexec: /usr/local/sbin.
    # Kea itself (2.6.3) accepts a log file only under /var/log/kea: it logs to stdout instead.
    install -m 755 /usr/sbin/kea-dhcp6 /usr/local/sbin/kea-dhcp6-bench
    mkdir -p $BENCH/kea
    cat > $BENCH/kea6.json <<CONF
{"Dhcp6": {"interfaces-config": {"interfaces": ["u0"], "service-sockets-max-retries": 100,
                                   "service-sockets-retry-wait-time": 1000},
  "lease-database": {"type": "memfile", "persist": false},
  "preferred-lifetime": 3000, "valid-lifetime": 4000, "renew-timer": 1000, "rebind-timer": 2000,
  "subnet6": [{"id": 1, "subnet": "2001:db8:0:ff::/64", "interface": "u0",
    "pools": [{"pool": "2001:db8:0:ff::100-2001:db8:0:ff::1ff"}],
    "pd-pools": [{"prefix": "2001:db8:100::", "prefix-len": 40, "delegated-len": 56}]}],
  "loggers": [{"name": "kea-dhcp6", "output-options": [{"output": "stdout"}], "severity": "INFO"}]}}
CONF
    in_ up env KEA_PIDFILE_DIR=$BENCH/kea KEA_LOCKFILE_DIR=$BENCH/kea sh -c "kea-dhcp6-bench -c $BENCH/kea6.json >$BENCH/kea6.log 2>&1 &"
    # a server that writes down who connected: masquerade must not have touched an IPv6 source
    in_ up sh -c "python3 -c '
import socket
s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((\"2001:db8:ffff::1\", 80)); s.listen()
while True:
    c, a = s.accept(); open(\"$BENCH/peer6\", \"w\").write(a[0]); c.close()
' >/dev/null 2>&1 &"
}

v6_route_pd() { # the ISP routes the prefix it delegated to swirlgate's link-local on the uplink
    local ll; ll=$(ip -6 -o addr show dev lan1 scope link | awk '{print $4}' | cut -d/ -f1)
    [ -n "$ll" ] && in_ up ip -6 route replace 2001:db8:100::/40 via "$ll" dev u0
}

v6_wait() {     # ns pattern seconds: wait until a global address matching the pattern is usable —
                # past DAD: a tentative address cannot be a source yet (first pings and link-local
                # DNS fail with "address not available" otherwise)
    local i; for i in $(seq 1 "$3"); do
        in_ "$1" ip -6 -o addr show dev c0 scope global -tentative 2>/dev/null | grep -q "$2" \
            && [ -z "$(in_ "$1" ip -6 -o addr show dev c0 tentative 2>/dev/null)" ] && return 0
        sleep 1
    done; return 1
}

v6_test() {
    echo "== IPv6: DHCPv6-PD uplink, delegated + ULA + static inside, RA/RDNSS, firewall, anti-spoofing"
    teardown >/dev/null; setup >/dev/null; install_units
    local dns; dns=$(cat $BENCH/up-dns.pid); in_ up kill "$dns" 2>/dev/null
    wait_for 5 "[ ! -d /proc/$dns ]"        # the next one needs its address
    in_ up dnsmasq --no-resolv --no-hosts --listen-address=100.64.0.1 --bind-interfaces \
        --address=/nas.example.org/192.168.50.6 --address=/pub.test/9.9.9.9 --pid-file=$BENCH/up-dns.pid
    v6_isp
    v6_config > $BENCH/v6.toml
    $CTL apply --window 120 $BENCH/v6.toml >/dev/null && $CTL confirm >/dev/null || echo "apply refused"
    dhcp c_iot >/dev/null 2>&1; dhcp c_home >/dev/null 2>&1     # v4 first: udhcpc's script flushes c0
    local i; for i in $(seq 1 40); do ip -6 -o addr show dev lan3 scope global | grep -q 2001:db8:1 && break; sleep 1; done
    v6_route_pd

    echo "-- uplink"
    ok "wan has an address from the ISP's /64" "ip -6 -o addr show dev lan1 scope global | grep -q 2001:db8:0:ff:"
    ok "the IPv6 default route is the ISP's router on lan1" "ip -6 route show default | grep -q 'via fe80::.* dev lan1'"
    ok "kea delegated a /56 to swirlgate" "grep -q 'DHCP6_PD_LEASE_ALLOC\|PD_LEASE' $BENCH/kea6.log"
    echo "-- inside"
    ok "home has ::1 of its /64 from the delegated prefix" "ip -6 -o addr show dev lan3 scope global | grep -Eq 'inet6 2001:db8:1[0-9a-f]{2}:[0-9a-f]*1::1/64'"
    ok "iot has a different /64 (subnet 2)" "ip -6 -o addr show dev lan2 scope global | grep -Eq 'inet6 2001:db8:1[0-9a-f]{2}:[0-9a-f]*2::1/64'"
    ok "home has the ULA ::1" "ip -6 -o addr show dev lan3 | grep -q 'fd00:be:ce:1::1/64'"
    ok "srv has its static address" "ip -6 -o addr show dev br-srv | grep -q '2001:db8:0:50::1/64'"
    no "the bridge ports themselves have no IPv6 (not even link-local)" "ip -6 -o addr show dev lan4 | grep -q inet6"
    ok "c_home picks an address in the delegated /64 by SLAAC" "v6_wait c_home 'inet6 2001:db8:1' 30"
    ok "c_home picks a ULA address too" "v6_wait c_home 'inet6 fd00:be:ce:1:' 10"
    ok "c_iot (input = reject) still gets its RA: ND and RS pass the zone policy" "v6_wait c_iot 'inet6 2001:db8:1' 30"
    ok "c_srv1 gets an address from the static /64" "v6_wait c_srv1 'inet6 2001:db8:0:50:' 30"
    # networkd answers a solicitation from a link-local source only, as real clients send it. udhcpc's script has flushed
    # c0's own; from a global address rdisc6 sees a periodic RA at best, and those become rare.
    in_ c_home ip -6 addr add fe80::c1/64 dev c0 nodad
    ok "the RA names swirlgate's link-local as the DNS server (RDNSS)" "in_ c_home rdisc6 -1 c0 | grep -A1 -i 'recursive DNS' | grep -q fe80::"
    in_ c_home ip -6 addr del fe80::c1/64 dev c0
    local hll; hll=$(ip -6 -o addr show dev lan3 scope link | awk '{print $4}' | cut -d/ -f1)
    eq "DNS over IPv6 to swirlgate's link-local answers" "in_ c_home dig +short +time=3 +tries=1 @$hll%c0 nas.example.org" "192.168.50.6"
    echo "-- forwarding"
    ok "c_home reaches the IPv6 internet" "in_ c_home ping -6 -c1 -W3 2001:db8:ffff::1"
    local home6; home6=$(in_ c_home ip -6 -o addr show dev c0 scope global | awk '{print $4}' | cut -d/ -f1 | grep ^2001 | head -1)
    rm -f $BENCH/peer6
    in_ c_home sh -c "echo x | nc -6 -w3 2001:db8:ffff::1 80" >/dev/null 2>&1; sleep 1
    eq "no NAT66: the internet sees c_home's own address" "cat $BENCH/peer6" "$home6"
    in_ c_home sh -c "nc -6 -lk :: 2222 </dev/null >/dev/null 2>&1 &"; sleep 1
    no "the internet cannot open a connection to c_home (wan forward = drop)" "in_ up nc -6 -z -w3 $home6 2222"
    no "iot cannot reach home over IPv6 either (no forwarding)" "in_ c_iot nc -6 -z -w3 $home6 2222"
    eq "DNS forcing catches IPv6: a query to another server is answered by swirlgate" \
        "in_ c_home dig +short +time=3 +tries=1 @2001:db8:ffff::53 nas.example.org" "192.168.50.6"
    { cat $BENCH/v6.toml; printf '\n[[rule]]\nname = "wan-to-home6"\nsrc = "wan"\ndest = "home"\nproto = "tcp"\ndest_ip = "%s"\ndest_port = "2222"\ntarget = "accept"\n' "$home6"; } > $BENCH/v6r.toml
    $CTL apply --window 120 $BENCH/v6r.toml >/dev/null && $CTL confirm >/dev/null
    ok "a rule with an IPv6 dest_ip opens exactly that" "in_ up nc -6 -z -w3 $home6 2222"
    no "and nothing else on c_home" "in_ up nc -6 -z -w3 $home6 22"
    $CTL apply --window 120 $BENCH/v6.toml >/dev/null && $CTL confirm >/dev/null
    echo "-- anti-spoofing"
    in_ c_iot ip -6 addr add 2001:db8:100:1::99/128 dev c0 nodad
    in_ c_iot ip addr add 192.168.40.99/32 dev c0
    in_ up sh -c "timeout 6 tcpdump -nli u0 -c1 'icmp6 and src 2001:db8:100:1::99' > $BENCH/spoof6 2>/dev/null &"
    in_ up sh -c "timeout 6 tcpdump -nli u0 -c1 'icmp and src 192.168.40.99' > $BENCH/spoof4 2>/dev/null &"
    sleep 1
    in_ c_iot ping -6 -c2 -W1 -I 2001:db8:100:1::99 2001:db8:ffff::1 >/dev/null 2>&1
    in_ c_iot ping -c2 -W1 -I 192.168.40.99 198.51.100.1 >/dev/null 2>&1
    sleep 5
    no "iot cannot send with a home IPv6 source" "grep -q 2001:db8:100:1::99 $BENCH/spoof6"
    no "iot cannot send with a home IPv4 source" "grep -q 192.168.40.99 $BENCH/spoof4"
    # the spoofed addresses go again: otherwise the kernel may pick one as the source below
    in_ c_iot ip -6 addr del 2001:db8:100:1::99/128 dev c0; in_ c_iot ip addr del 192.168.40.99/32 dev c0
    ok "iot's own addresses still go out (v4)" "in_ c_iot ping -c1 -W3 198.51.100.1"
    ok "iot's own addresses still go out (v6)" "in_ c_iot ping -6 -c1 -W3 2001:db8:ffff::1"
    ok "a DHCP client (source 0.0.0.0) still gets a lease through the anti-spoofing chain" "dhcp c_iot"
    echo "-- off again"
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null; sleep 3
    no "IPv6 off: home has no global address left" "ip -6 -o addr show dev lan3 scope global | grep -q inet6"
    no "IPv6 off: no ND/ICMPv6 lines in the ruleset" "nft list table inet swirlgate | grep -q 'ipv6 nd'"
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

feeds_test() {   # [[block_feed]] ip + mac from an http server on the srv segment
    echo "== block feeds"
    teardown >/dev/null; setup >/dev/null; install_units
    mkdir -p $BENCH/www
    printf '198.51.100.1\n# a comment\n192.168.40.7\n' > $BENCH/www/ip.txt
    printf '%s\n' "$(in_ c_iot cat /sys/class/net/c0/address)" > $BENCH/www/mac.txt
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    dhcp c_iot >/dev/null 2>&1; dhcp c_home >/dev/null 2>&1; dhcp c_srv1 >/dev/null 2>&1
    in_ c_srv1 sh -c "cd $BENCH/www && python3 -m http.server 8080 --bind 192.168.50.6 >/dev/null 2>&1 &"; sleep 1
    ok "before: home reaches the internet host" "in_ c_home nc -z -w3 198.51.100.1 80"
    { cat $BENCH/bench.toml; printf '\n[[block_feed]]\nname = "ips"\nurl = "http://192.168.50.6:8080/ip.txt"\nkind = "ip"\nevery = "1m"\n\n[[block_feed]]\nname = "devs"\nurl = "http://192.168.50.6:8080/mac.txt"\nkind = "mac"\nevery = "1m"\n'; } > $BENCH/feeds.toml
    $CTL apply --window 120 $BENCH/feeds.toml >/dev/null && $CTL confirm >/dev/null
    ok "the sets exist after the apply" "nft list set inet swirlgate block_v4 && nft list set inet swirlgate quarantine_feed"
    systemctl start swirlgate-blockfeed.service
    ok "the ip feed is loaded" "nft list set inet swirlgate block_v4 | grep -q 198.51.100.1"
    no "an address inside one of swirlgate's networks is never loaded" "nft list set inet swirlgate block_v4 | grep -q 192.168.40.7"
    no "home can no longer reach the listed address" "in_ c_home nc -z -w3 198.51.100.1 80"
    no "the mac feed quarantines iot's device" "in_ c_iot ping -c1 -W2 198.51.100.1"
    ok "a quarantined device still gets a lease" "dhcp c_iot"
    eq "swirlgate-priv blockfeed-status counts them" "swirlgate priv blockfeed-status | python3 -c 'import json,sys; d=json.load(sys.stdin)[\"feeds\"]; print(d[\"ips\"][\"entries\"], d[\"devs\"][\"entries\"])'" "1 1"
    $CTL apply --window 120 $BENCH/feeds.toml >/dev/null && $CTL confirm >/dev/null
    ok "an apply refills the sets from the cache (the table was replaced)" "nft list set inet swirlgate block_v4 | grep -q 198.51.100.1"
    printf '198.51.100.77\n' > $BENCH/www/ip2.txt
    sed 's/^every = "1m"$/every = "7d"/' $BENCH/feeds.toml > $BENCH/feeds-week.toml
    $CTL apply --window 120 $BENCH/feeds-week.toml >/dev/null && $CTL confirm >/dev/null
    systemctl start swirlgate-blockfeed.service
    sed 's|/ip\.txt"|/ip2.txt"|' $BENCH/feeds-week.toml > $BENCH/feeds-edit.toml
    $CTL apply --window 120 $BENCH/feeds-edit.toml >/dev/null && $CTL confirm >/dev/null
    systemctl start swirlgate-blockfeed.service
    ok "a feed with every = 7d whose url was edited is fetched at the next run" "nft list set inet swirlgate block_v4 | grep -q 198.51.100.77"
    no "and the old url's address is out of the set" "nft list set inet swirlgate block_v4 | grep -qw 198.51.100.1"
    sed 's|/ip\.txt"|/mac.txt"|; s/^kind = "ip"$/kind = "mac"/' $BENCH/feeds-week.toml > $BENCH/feeds-kind.toml
    $CTL apply --window 120 $BENCH/feeds-kind.toml >/dev/null && $CTL confirm >/dev/null
    systemctl start swirlgate-blockfeed.service
    eq "and one whose kind was edited too" "swirlgate priv blockfeed-status | python3 -c 'import json,sys; r=json.load(sys.stdin)[\"feeds\"][\"ips\"]; print(r[\"kind\"], r[\"entries\"], r[\"error\"])'" "mac 1 None"
    $CTL apply --window 120 $BENCH/feeds.toml >/dev/null && $CTL confirm >/dev/null
    systemctl start swirlgate-blockfeed.service
    ok "back to the first list" "nft list set inet swirlgate block_v4 | grep -qw 198.51.100.1"
    ip netns pids c_srv1 | xargs -r kill; sleep 1
    python3 -m swirlgate.blockfeed update --force; sleep 1       # (the lists are not due again within this minute)
    ok "with the server gone the last good list stays" "nft list set inet swirlgate block_v4 | grep -q 198.51.100.1"
    ok "and the status says why" "swirlgate priv blockfeed-status | python3 -c 'import json,sys; sys.exit(not json.load(sys.stdin)[\"feeds\"][\"ips\"][\"error\"])'"
    no "no run of it ended as failed" "systemctl is-failed swirlgate-blockfeed.service"
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    no "without feeds the sets are gone" "nft list set inet swirlgate block_v4"
    ok "and home reaches the address again" "in_ c_home nc -z -w3 198.51.100.1 80"
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

zeek_intel_test() {   # [[zeek.intel]] from an https server in the up netns, a match for an address and one for a domain
    echo "== threat-intel feeds for Zeek"
    local HERE=1 DAT=/var/lib/swirlgate/zeek-intel/bench.dat LOGS=/opt/zeek/logs/current pids
    [ -x /opt/zeek/bin/zeekctl ] || { HERE=0; env -u PYTHONPATH swirlgate-priv addon-install zeek </dev/null >/dev/null; }
    teardown >/dev/null; setup >/dev/null; install_units
    systemctl stop swirlgate-zeek-intel.timer; rm -rf /var/lib/swirlgate/zeek-intel
    umask 077; mkdir -p $BENCH/tls; umask 022; mkdir -p $BENCH/intel
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=benchintel.invalid" -addext "subjectAltName=DNS:benchintel.invalid" \
        -keyout $BENCH/tls/ik.pem -out $BENCH/tls/ic.pem >/dev/null 2>&1
    # an interrupted run must not leave the CA trusted, the hosts entry, the console account or the timer stopped
    intel_undo() {
        rm -f /usr/local/share/ca-certificates/swirlgate-bench-intel.crt; sed -i "/benchintel.invalid/d" /etc/hosts
        update-ca-certificates >/dev/null 2>&1
        [ ! -e $BENCH/intel-page.py ] || sudo -u swirlgate env PYTHONPATH=/opt/swirlgate python3 $BENCH/intel-page.py drop >/dev/null 2>&1
        systemctl start swirlgate-zeek-intel.timer
    }
    trap intel_undo EXIT
    cp $BENCH/tls/ic.pem /usr/local/share/ca-certificates/swirlgate-bench-intel.crt; update-ca-certificates >/dev/null
    grep -q benchintel.invalid /etc/hosts || echo "100.64.0.1 benchintel.invalid" >> /etc/hosts
    printf '# bench\n198.51.100.1\nintel-one.test\n<b>not an indicator</b>\n192.168.0.0/16\n' > $BENCH/intel/list.txt
    cat > $BENCH/intel.py <<'PY'
import functools, http.server, ssl, sys
class H(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass
s = http.server.HTTPServer(("100.64.0.1", 18445), functools.partial(H, directory=sys.argv[3]))
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
s.socket = ctx.wrap_socket(s.socket, server_side=True)
s.serve_forever()
PY
    # the Zeek page as a signed-in viewer gets it: a console account for the run, and no password typed anywhere
    cat > $BENCH/intel-page.py <<'PY'
import secrets, ssl, sys, urllib.request
from swirlgate import db, users
from swirlgate.web import app
conn = db.connect()
for r in users.all_users(conn):
    if r["username"] == "bench-intel":
        users.delete(conn, r["id"], actor="bench")
if sys.argv[1] == "show":
    users.create(conn, "bench-intel", secrets.token_urlsafe(24), "viewer", actor="bench")
    row = next(r for r in users.all_users(conn) if r["username"] == "bench-intel")
    token = users.start_session(conn, users.User(row["id"], row["username"], row["role"]))
    req = urllib.request.Request("https://127.0.0.1:8443/zeek", headers={"Cookie": f"{app.SESSION_COOKIE}={token}"})
    print(urllib.request.urlopen(req, context=ssl._create_unverified_context()).read().decode())
PY
    page_row() { sudo -u swirlgate env PYTHONPATH=/opt/swirlgate python3 $BENCH/intel-page.py show | tr -d '\n' | grep -oE '<tr><td>bench</td>.*' | sed 's,</tr>.*,,'; }
    answer() { sudo -u swirlgate swirlgate priv zeek-intel | python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
    noticed() { grep '"note":"Intel::Notice"' $LOGS/notice.log | grep -q "\"sub\":\"$1\""; }
    matched() { grep "\"seen.indicator\":\"$1\"" $LOGS/intel.log | grep -q '"sources":\["bench"\]'; }
    touch_both() { in_ c_iot nc -z -w2 198.51.100.1 80; in_ c_iot dig +short +time=1 +tries=1 @192.168.30.1 $1 >/dev/null 2>&1; }

    { cat $BENCH/bench.toml; printf '\n[zeek]\nenabled = false\nnetworks = ["iot"]\n\n[[zeek.intel]]\nname = "bench"\nurl = "https://benchintel.invalid:18445/list.txt"\nevery = "1m"\n'; } > $BENCH/zintel-off.toml
    ok "a feed with Zeek off is refused with both named" "$CTL validate $BENCH/zintel-off.toml 2>&1 | grep 'zeek.intel' | grep -q 'enabled = true'"
    sed 's/^enabled = false$/enabled = true/' $BENCH/zintel-off.toml > $BENCH/zintel.toml
    $CTL apply --window 300 $BENCH/zintel.toml >/dev/null && $CTL confirm >/dev/null
    systemctl restart swirlgate-dnsmasq.service
    in_ up sh -c "python3 $BENCH/intel.py $BENCH/tls/ic.pem $BENCH/tls/ik.pem $BENCH/intel >/dev/null 2>&1 &"; sleep 1
    ok "the feed's server answers the box" "curl -sf https://benchintel.invalid:18445/list.txt | grep -q intel-one.test"
    ok "Zeek runs although no feed has arrived yet" "zeek_up 1"
    no "and its file is not there" "test -e $DAT"
    pids=$(zeek_pids | sort | md5sum)
    dhcp c_iot >/dev/null
    systemctl start swirlgate-zeek-intel.service
    eq "the file holds the two indicators, the feed's name and nothing else of its text" "sed 1d $DAT | tr '\t\n' ' |'" \
       "198.51.100.1 Intel::ADDR bench T F|intel-one.test Intel::DOMAIN bench T F|"
    ok "Zeek's user can read it" "setpriv --reuid=swirlgate-zeek --regid=swirlgate-zeek --init-groups test -r $DAT"
    sleep 15; touch_both intel-one.test
    ok "a notice for the address" "wait_for 60 noticed 198.51.100.1"
    ok "a notice for the domain" "wait_for 60 noticed intel-one.test"
    ok "intel.log names the feed as the source of both" "wait_for 30 'matched 198.51.100.1 && matched intel-one.test'"
    eq "Zeek was not restarted for it" "zeek_pids | sort | md5sum" "$pids"
    ok "the helper counts the matches and the skipped lines, asked as the console asks" "[ \"\$(answer 'd[\"matches\"][\"bench\"] >= 2, d[\"skipped\"][\"bench\"], d[\"complete\"]')\" = 'True 2 True' ]"
    ok "the page has the feed's row: its entries and its skipped lines" "page_row | grep '<td>2</td>' | grep -vq 'never fetched'"
    ok "the doctor is quiet about it" "$CTL doctor --json | python3 -c 'import json,sys; c={x[\"name\"]: x for x in json.load(sys.stdin)}[\"sources\"]; sys.exit(\"bench\" in c[\"detail\"])'"

    echo "-- a list that changes"
    printf '198.51.100.1\nintel-two.test\n' > $BENCH/intel/list.txt
    sleep 61; systemctl start swirlgate-zeek-intel.service
    ok "the file takes the old domain out" "grep -qP '^intel-one.test\tIntel::DOMAIN\tbench\tF\tT$' $DAT"
    sleep 15
    local before; before=$(grep -c intel-one.test $LOGS/intel.log)
    touch_both intel-one.test; touch_both intel-two.test
    ok "the new domain matches" "wait_for 60 matched intel-two.test"
    eq "the old one does not any more" "grep -c intel-one.test $LOGS/intel.log" "$before"
    eq "still the same processes" "zeek_pids | sort | md5sum" "$pids"
    no "Zeek's reader had nothing to say about the file" "grep -h bench.dat $LOGS/reporter.log | grep -qE 'Could not convert|Did not find requested field|Not enough fields'"

    echo "-- the feed is taken away"
    { cat $BENCH/bench.toml; printf '\n[zeek]\nenabled = true\nnetworks = ["iot"]\n'; } > $BENCH/zplain.toml
    $CTL apply --window 300 $BENCH/zplain.toml >/dev/null && $CTL confirm >/dev/null
    ok "Zeek is up again" "zeek_up 1"
    no "without the intel framework" "grep -qi intel /run/swirlgate/zeek/local.zeek"
    touch_both intel-two.test
    ok "the connection is logged" "wait_for 90 \"grep -q '198.51.100.1' $LOGS/conn.log\""
    no "and nothing matches: the new processes write no intel.log" "test -s $LOGS/intel.log"
    systemctl start swirlgate-zeek-intel.service
    eq "the next run removes its files" "ls -A /var/lib/swirlgate/zeek-intel" ""
    no "and after that the unit has nothing to do" "systemctl start swirlgate-zeek-intel.service; [ \"\$(systemctl show -p ConditionResult --value swirlgate-zeek-intel.service)\" = yes ]"
    intel_undo; trap - EXIT
    [ $HERE = 1 ] || env -u PYTHONPATH swirlgate-priv addon-remove zeek </dev/null >/dev/null
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

feeds_auth_test() {   # [[block_feed]] auth = "basic" against an https server in the up netns
    echo "== a block feed behind Basic auth"
    teardown >/dev/null; setup >/dev/null; install_units
    local SECRET=/etc/swirlgate/sources/block_feed/signed.secret SEEN=$BENCH/feedauth.seen SINCE
    rm -f $SECRET $SEEN; SINCE=$(date '+%Y-%m-%d %H:%M:%S')
    umask 077; mkdir -p $BENCH/tls; umask 022
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=benchauth.invalid" -addext "subjectAltName=DNS:benchauth.invalid" \
        -keyout $BENCH/tls/ak.pem -out $BENCH/tls/ac.pem >/dev/null 2>&1
    # an interrupted run must not leave the CA trusted, the hosts entry or the credential
    trap 'rm -f /usr/local/share/ca-certificates/swirlgate-bench-auth.crt /etc/swirlgate/sources/block_feed/signed.secret; sed -i "/benchauth.invalid/d" /etc/hosts; update-ca-certificates >/dev/null 2>&1' EXIT
    cp $BENCH/tls/ac.pem /usr/local/share/ca-certificates/swirlgate-bench-auth.crt; update-ca-certificates >/dev/null
    grep -q benchauth.invalid /etc/hosts || echo "100.64.0.1 benchauth.invalid" >> /etc/hosts
    cat > $BENCH/feedauth.py <<'PY'
import base64, http.server, ssl, sys
WANT = "Basic " + base64.b64encode(b"bench:hush-hush").decode()
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ok = self.headers.get("Authorization") == WANT
        with open(sys.argv[3], "a") as f:
            f.write(("signed" if ok else "refused") + "\n")
        self.send_response(200 if ok else 401)
        self.end_headers()
        self.wfile.write(b"203.0.113.77\n" if ok else b"")
    def log_message(self, *a):
        pass
s = http.server.HTTPServer(("100.64.0.1", 18444), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
s.socket = ctx.wrap_socket(s.socket, server_side=True)
s.serve_forever()
PY
    { cat $BENCH/bench.toml; printf '\n[[block_feed]]\nname = "signed"\nurl = "https://benchauth.invalid:18444/list.txt"\nauth = "basic"\nevery = "1d"\n'; } > $BENCH/feedauth.toml
    $CTL apply --window 120 $BENCH/feedauth.toml >/dev/null && $CTL confirm >/dev/null
    in_ up sh -c "python3 $BENCH/feedauth.py $BENCH/tls/ac.pem $BENCH/tls/ak.pem $SEEN >/dev/null 2>&1 &"; sleep 1
    eq "the server answers the box, and refuses it without the credential" "curl -s -o /dev/null -w '%{http_code}' https://benchauth.invalid:18444/list.txt" "401"
    rm -f $SEEN
    systemctl start swirlgate-blockfeed.service
    no "without a stored credential the server is not asked" "test -s $SEEN"
    no "and nothing is loaded" "nft list set inet swirlgate block_v4 | grep -q 203.0.113.77"
    ok "the doctor names the feed and the command" "$CTL doctor --json | python3 -c 'import json,sys; c={x[\"name\"]: x for x in json.load(sys.stdin)}[\"sources\"]; sys.exit(not (c[\"level\"] == \"warn\" and \"signed\" in c[\"detail\"] and \"block-feed-secret signed\" in c[\"fix\"]))'"
    no "a credential that is not user:password is refused" "echo hush-hush | $CTL block-feed-secret signed"
    ok "the command stores one from its input" "echo bench:hush-hush | $CTL block-feed-secret signed"
    eq "the file is root's and the console group's" "stat -c '%U:%G %a' $SECRET" "root:swirlgate 640"
    systemctl start swirlgate-blockfeed.service
    ok "with it the list is fetched and loaded at the next run" "nft list set inet swirlgate block_v4 | grep -q 203.0.113.77"
    eq "the server saw the credential and no request without it" "sort -u $SEEN" "signed"
    eq "the status row says so" "swirlgate priv sources-status | python3 -c 'import json,sys; r=[x for x in json.load(sys.stdin)[\"sources\"] if x[\"name\"] == \"signed\"][0]; print(r[\"entries\"], r[\"secret\"], r[\"error\"], r[\"updated\"] is not None)'" "1 True None True"
    ok "the doctor is quiet" "$CTL doctor --json | python3 -c 'import json,sys; c={x[\"name\"]: x for x in json.load(sys.stdin)}[\"sources\"]; sys.exit(\"signed\" in c[\"detail\"])'"
    no "the credential is in no state file, config or status answer" "{ cat /var/lib/swirlgate/block-feed/state.json /etc/swirlgate/swirlgate.toml; swirlgate priv sources-status; swirlgate priv blockfeed-status; } | grep -q -e hush-hush -e \"$(printf 'bench:hush-hush' | base64)\""
    no "nor in the journal" "journalctl --since '$SINCE' --no-pager | grep -v 'feedauth\|bench.sh' | grep -q -e hush-hush -e \"$(printf 'bench:hush-hush' | base64)\""
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    no "the confirm that drops the feed removes its credential" "test -e $SECRET"
    rm -f /usr/local/share/ca-certificates/swirlgate-bench-auth.crt; sed -i "/benchauth.invalid/d" /etc/hosts; update-ca-certificates >/dev/null 2>&1
    trap - EXIT
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

geoip_test() {   # [geoip] countries, from a local DB-IP-style CSV on srv (never the real feed)
    echo "== GeoIP countries"
    teardown >/dev/null; setup >/dev/null; install_units
    # The fake feed: DB-IP's CSV shape (start,end,country), one made-up country "TV" holding the
    # fake upstream's internet /24, swirlgate's own srv segment (which must never be loaded) and a
    # v6 range. Served by c_srv1 over http, exactly like the block feeds' lists.
    mkdir -p $BENCH/www
    printf 'start_ip,end_ip,country\n198.51.100.0,198.51.100.255,TV\n192.168.50.0,192.168.50.255,TV\n2001:db8:100::,2001:db8:100:ffff:ffff:ffff:ffff:ffff,TV\n' > $BENCH/www/dbip.csv
    gzip -c $BENCH/www/dbip.csv > $BENCH/www/dbip-country-lite.csv.gz
    GEOURL="http://192.168.50.6:8080/dbip-country-lite.csv.gz"
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    dhcp c_iot >/dev/null 2>&1; dhcp c_home >/dev/null 2>&1; dhcp c_srv1 >/dev/null 2>&1
    in_ c_srv1 sh -c "cd $BENCH/www && python3 -m http.server 8080 --bind 192.168.50.6 >/dev/null 2>&1 &"; sleep 1
    ok "before: home reaches the internet host" "in_ c_home nc -z -w3 198.51.100.1 80"
    ok "and home reaches the upstream DNS through the box" "in_ c_home dig +short +time=2 +tries=1 @100.64.0.1 pub.test | grep -qx 9.9.9.9"
    { cat $BENCH/bench.toml; printf '\n[geoip]\ncountries = ["TV"]\ndirection = "in"\nevery = "1d"\n'; } > $BENCH/geo.toml
    $CTL apply --window 120 $BENCH/geo.toml >/dev/null && $CTL confirm >/dev/null
    ok "the sets exist after the apply" "nft list set inet swirlgate geo_v4 && nft list set inet swirlgate geo_v6"
    ok "doctor warns while the file has never downloaded" "$CTL doctor --json | python3 -c 'import json,sys; c={x[\"name\"]: x for x in json.load(sys.stdin)}; sys.exit(c[\"geoip\"][\"level\"] != \"warn\")'"
    SWIRLGATE_GEOIP_URL=$GEOURL python3 -m swirlgate.blockfeed update --force
    ok "the country's range arrived in the v4 set" "nft list set inet swirlgate geo_v4 | grep -q '198\.51\.100'"
    ok "and in the v6 set" "nft list set inet swirlgate geo_v6 | grep -q '2001:db8:100'"
    no "swirlgate's own segment in the file is never loaded" "nft list set inet swirlgate geo_v4 | grep -q '192\.168\.50'"
    eq "the status row counts the ranges" "swirlgate priv blockfeed-status | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"geoip\"][\"geoip\"][\"entries\"])'" "2"
    ok "doctor is quiet once it downloaded" "$CTL doctor --json | python3 -c 'import json,sys; c={x[\"name\"]: x for x in json.load(sys.stdin)}; sys.exit(c[\"geoip\"][\"level\"] != \"ok\")'"
    no "home can no longer reach the country's address" "in_ c_home nc -z -w3 198.51.100.1 80"
    ok "the upstream DNS, a range the file says nothing about, still answers" "in_ c_home dig +short +time=2 +tries=1 @100.64.0.1 pub.test | grep -qx 9.9.9.9"
    sed 's/direction = "in"/direction = "both"/' $BENCH/geo.toml > $BENCH/geo-both.toml
    $CTL apply --window 120 $BENCH/geo-both.toml >/dev/null && $CTL confirm >/dev/null
    ok "an apply refills the sets from the cache (the table was replaced)" "nft list set inet swirlgate geo_v4 | grep -q '198\.51\.100'"
    # both vs in, live in the table: forward and output carry the daddr lines as well. (A live
    # difference between the two is not visible from inside: with `in`, the reply to the box's own
    # traffic already dies on the saddr line in input, the way a block feed's does.)
    ok "forward and output now carry the daddr lines too" "nft list chain inet swirlgate forward | grep -q 'ip daddr @geo_v4' && nft list chain inet swirlgate output | grep -q 'ip daddr @geo_v4'"
    ok "and the v6 ones" "nft list chain inet swirlgate output | grep -q 'ip6 daddr @geo_v6'"
    ip netns pids c_srv1 | xargs -r kill; sleep 1
    SWIRLGATE_GEOIP_URL=$GEOURL python3 -m swirlgate.blockfeed update --force; sleep 1
    ok "with the server gone the last good list stays" "nft list set inet swirlgate geo_v4 | grep -q '198\.51\.100'"
    ok "and the status says why" "swirlgate priv blockfeed-status | python3 -c 'import json,sys; sys.exit(not json.load(sys.stdin)[\"geoip\"][\"geoip\"].get(\"error\"))'"
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    no "without the section the sets are gone" "nft list set inet swirlgate geo_v4"
    ok "and home reaches the address again" "in_ c_home nc -z -w3 198.51.100.1 80"
    rm -rf $BENCH/www
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

notify_test() {   # [[notify]] webhook channels, the spool and the sender
    echo "== notifications (webhook channel, the spool, retry)"
    [ -f /usr/lib/systemd/system/swirlgate-notify.service ] || { echo "FAIL  install the .deb first (swirlgate-notify.service)"; return 1; }
    teardown >/dev/null; setup >/dev/null; install_units
    # The directories postinst made stay: the sender runs as swirlgate and needs the spool's
    # root:swirlgate 2770. Only what an earlier run left behind is cleared.
    rm -f /var/lib/swirlgate/notify/spool/*.json /var/lib/swirlgate/notify/state.json \
        /etc/swirlgate/notify/*.secret
    local PORT=18080 LOG=$BENCH/notify.jsonl
    # The listener's address is the box's own home network address, not 127.0.0.1: a webhook's http://
    # is allowed only to a private address that is not the loopback (config._check_fetch_url), so a
    # loopback URL is refused by the apply. lan3 takes its address from the apply, which is why the
    # listener starts after it.
    python3 - "$BENCH/bench.toml" "$PORT" > $BENCH/notify.toml <<'PY'
import pathlib, sys
from swirlgate import config
cfg, _ = config.load(pathlib.Path(sys.argv[1]))
cfg.notify = [config.Notify(name="bench", kind="webhook", url=f"http://192.168.40.1:{sys.argv[2]}/hook",
                            min_severity="info", events=["system"])]
print(config.dumps(cfg))
PY
    grep -q '192\.168\.40\.1:18080' $BENCH/notify.toml || { echo "FAIL  the channel did not land in the config"; $CTL validate $BENCH/notify.toml; return 1; }
    # The listener: `python3 -m http.server` does not take POST, so the suite writes its own. One JSON
    # line per request — method, path, every header, the body — and a 200 answer. Root, on the box's
    # own address; only the sender ever connects to it.
    cat > $BENCH/notify-hook.py <<'PY'
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

class Hook(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace")
        with open(self.server.out, "a") as f:
            f.write(json.dumps({"method": "POST", "path": self.path,
                                "headers": dict(self.headers), "body": body}) + "\n")
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a):
        pass

httpd = HTTPServer((sys.argv[1], int(sys.argv[2])), Hook)
httpd.out = sys.argv[3]
httpd.serve_forever()
PY
    hooksrv() { rm -f "$LOG"; python3 $BENCH/notify-hook.py 192.168.40.1 $PORT "$LOG" >/dev/null 2>&1 &
                echo $! > $BENCH/notify-hook.pid; wait_for 10 "ss -ltn | grep -q 192.168.40.1:$PORT"; }
    hookstop() { [ -f $BENCH/notify-hook.pid ] && kill "$(cat $BENCH/notify-hook.pid)" 2>/dev/null;
                 rm -f $BENCH/notify-hook.pid; sleep 1; }
    trap 'hookstop' EXIT
    # notify-status read one way: has bench an error text recorded?
    notify_err() { /usr/sbin/swirlgate-priv notify-status 2>/dev/null | grep -Eq '"last_error": *"[^"]'; }
    # bench.toml + the one [[notify]] channel, written through the config module (the way pppoe and
    # export build their variant): the URL must survive dumps' quoting, so it is checked after.
    $CTL apply --window 300 $BENCH/notify.toml >/dev/null && $CTL confirm >/dev/null \
        || { echo "FAIL  apply refused"; $CTL validate $BENCH/notify.toml; return 1; }
    ok "the channel is in the running config" "grep -q '\[\[notify\]\]' /etc/swirlgate/swirlgate.toml"
    eq "the spool is the directory postinst made (the sender needs its group)" \
       "stat -c '%a %U:%G' /var/lib/swirlgate/notify/spool" "2770 root:swirlgate"
    # The retry half below needs the timer, and a teardown — this suite's own or an earlier one's —
    # stopped it. Same as feeds_test starting swirlgate-blockfeed.service by hand.
    systemctl start swirlgate-notify.path swirlgate-notify.timer 2>/dev/null
    ok "the sender's timer is armed" "systemctl is-active -q swirlgate-notify.timer"
    hooksrv
    ok "the listener holds 192.168.40.1:$PORT" "ss -ltn | grep -q 192.168.40.1:$PORT"
    echo "-- the secret and the test message"
    eq "notify-status lists bench unused: no secret, nothing sent, an empty spool" \
       "/usr/sbin/swirlgate-priv notify-status | python3 -c 'import json,sys; d=json.load(sys.stdin); b=d[\"channels\"][\"bench\"]; print(b[\"sent\"], b[\"last_error\"], b[\"secret\"], d[\"spool\"])'" "0 None False 0"
    printf 'BenchBearerToken42\n' | /usr/sbin/swirlgate-priv notify-secret bench >/dev/null
    eq "the secret is a file of its own, 0640 root:swirlgate" "stat -c '%a %U:%G' /etc/swirlgate/notify/bench.secret" "640 root:swirlgate"
    ok "the token is not in the config" "! grep -q BenchBearerToken42 /etc/swirlgate/swirlgate.toml"
    ok "notify-status now says bench has a secret" "/usr/sbin/swirlgate-priv notify-status | python3 -c 'import json,sys; sys.exit(not json.load(sys.stdin)[\"channels\"][\"bench\"][\"secret\"])'"
    ok "notify-test queues one message and starts the sender" "/usr/sbin/swirlgate-priv notify-test bench"
    ok "the POST arrives within 60 s" "wait_for 60 'test -s $LOG'"
    ok "its JSON is title, text, severity, event, source, at, host" \
       "python3 -c 'import json,sys; b=json.loads(json.loads(open(sys.argv[1]).readline())[\"body\"]); sys.exit(sorted(b) != [\"at\",\"event\",\"host\",\"severity\",\"source\",\"text\",\"title\"])' $LOG"
    eq "a system message at info, from swirlgate" \
       "python3 -c 'import json,sys; b=json.loads(json.loads(open(sys.argv[1]).readline())[\"body\"]); print(b[\"severity\"], b[\"event\"], b[\"source\"])' $LOG" "info system swirlgate"
    eq "and its host key is this box's name" \
       "python3 -c 'import json,sys; print(json.loads(json.loads(open(sys.argv[1]).readline())[\"body\"])[\"host\"])' $LOG" "$(hostname)"
    ok "and it carries the bearer token the verb stored" "grep -q 'Bearer BenchBearerToken42' $LOG"
    ok "the state says bench sent one, with no error, and the spool is empty" \
       "wait_for 30 '/usr/sbin/swirlgate-priv notify-status 2>/dev/null | python3 -c \"import json,sys; d=json.load(sys.stdin); b=d[\\\"channels\\\"][\\\"bench\\\"]; sys.exit(b[\\\"sent\\\"] != 1 or b[\\\"last_error\\\"] is not None or d[\\\"spool\\\"] != 0)\"'"
    echo "-- the listener is gone: the spool holds the message, the state says why"
    hookstop
    ok "notify-test again, with nothing listening" "/usr/sbin/swirlgate-priv notify-test bench"
    ok "the sender records a last_error for bench within 90 s" "wait_for 90 notify_err"
    ok "the message is still in the spool" "ls /var/lib/swirlgate/notify/spool/*.json >/dev/null 2>&1"
    ok "and the error text does not repeat the token" "python3 -c 'import sys; sys.exit(\"BenchBearerToken42\" in open(\"/var/lib/swirlgate/notify/state.json\").read())'"
    echo "-- the listener is back: the minute timer retries it"
    hooksrv
    ok "it is delivered within 120 s" "wait_for 120 'grep -q BenchBearerToken42 $LOG'"
    ok "the spool is empty again" "wait_for 30 '! ls /var/lib/swirlgate/notify/spool/*.json 2>/dev/null'"
    ok "and the state shows the success after the error" \
       "wait_for 30 '/usr/sbin/swirlgate-priv notify-status 2>/dev/null | python3 -c \"import json,sys; b=json.load(sys.stdin)[\\\"channels\\\"][\\\"bench\\\"]; sys.exit(b[\\\"sent\\\"] != 2 or not b[\\\"last_success\\\"])\"'"
    echo "-- removing the channel takes its secret with it"
    echo "-- a state that cannot be written: the message goes out once"
    mv /var/lib/swirlgate/notify/state.json $BENCH/notify-state.json; mkdir /var/lib/swirlgate/notify/state.json
    python3 -I -c 'from swirlgate import notify; raise SystemExit(not notify.emit("system", "warn", "bench: told once", "", opens="bench"))'
    systemctl start swirlgate-notify.service; systemctl start swirlgate-notify.service
    eq "two runs of the sender, one message" "grep -c 'bench: told once' $LOG" "1"
    no "and it has left the spool" "ls /var/lib/swirlgate/notify/spool/*.json"
    rmdir /var/lib/swirlgate/notify/state.json; mv $BENCH/notify-state.json /var/lib/swirlgate/notify/state.json
    systemctl reset-failed swirlgate-notify.service
    python3 - "$BENCH/notify.toml" > $BENCH/no-notify.toml <<'PY'
import pathlib, sys
from swirlgate import config
cfg, _ = config.load(pathlib.Path(sys.argv[1]))
cfg.notify = []
print(config.dumps(cfg))
PY
    local NSUM; NSUM=$(md5sum < /etc/swirlgate/notify/bench.secret)
    $CTL apply --window 300 $BENCH/no-notify.toml >/dev/null; sleep 2
    eq "on trial the secret stays" "md5sum < /etc/swirlgate/notify/bench.secret" "$NSUM"
    $CTL rollback >/dev/null; sleep 2
    eq "and the rollback finds it byte for byte" "md5sum < /etc/swirlgate/notify/bench.secret" "$NSUM"
    $CTL apply --window 300 $BENCH/no-notify.toml >/dev/null && $CTL confirm >/dev/null; sleep 2
    no "the secret file is gone with the channel" "test -e /etc/swirlgate/notify/bench.secret"
    hookstop
    trap - EXIT
    rm -f $BENCH/notify-hook.py "$LOG" /var/lib/swirlgate/notify/spool/*.json \
        /var/lib/swirlgate/notify/state.json /etc/swirlgate/notify/*.secret
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

backup_config() {   # the lines of [backup] on stdin -> applied and confirmed
    { cat $BENCH/bench.toml; printf '\n[backup]\n'; cat; } > $BENCH/backup.toml
    $CTL apply --window 300 $BENCH/backup.toml >/dev/null && $CTL confirm >/dev/null
}
backup_run() { systemctl reset-failed swirlgate-backup.service 2>/dev/null; systemctl start swirlgate-backup.service; }
backup_says() { /usr/sbin/swirlgate-priv backup-status | python3 -c '
import json, sys
s = json.load(sys.stdin)["state"]; last = s.get("last") or {}
print({"error": last.get("error"), "ok": last.get("ok"), "count": len(s.get("archives") or []),
       "warning": last.get("warning"), "archive": last.get("archive")}[sys.argv[1]])' "$1"; }
BACKUP_IMG=/var/tmp/swirlgate-bench-usb.img BACKUP_DIR=/srv/swirlgate-bench-backup BACKUP_STATE=/var/lib/swirlgate/backup BACKUP_UNMASK=
BACKUP_WIDER=/etc/systemd/system/swirlgate-backup.service.d/bench-wider.conf BACKUP_FSTAB=/var/tmp/swirlgate-bench-fstab
BACKUP_RPCBIND= BACKUP_HOLD= BACKUP_TIMER=
backup_disk() {   # a command, run with the "USB disk" mounted at $BENCH/look
    # In a mount namespace of its own: the disk is never mounted on the box, which the product would refuse, and it is let
    # go even when umount is not. umount can be: "busy" while another service that is just starting copies the mounts.
    mkdir -p $BENCH/look
    unshare -m bash -c '
        mount "$1" "$2" || exit 9
        eval "$3"; r=$?
        umount "$2" || echo "backup_disk: umount refused; the namespace ends now" >&2
        exit $r' _ "$BDEV" $BENCH/look "$*"
}
backup_umount() {   # every mount at a directory of the box, however many are stacked; tried again while one is busy
    local n
    for n in $(seq 20); do
        findmnt -M "$1" >/dev/null || return 0
        umount "$1" 2>/dev/null || sleep 0.5
    done
    echo "still mounted at $1:"; findmnt -M "$1"; return 1
}
backup_loops() { losetup -l -n -O NAME,BACK-FILE | awk -v f=$BACKUP_IMG '$2 == f { print $1 }'; }     # also of a deleted image
backup_detach() {   # losetup -d only marks a device that is in use, so look whether it went
    local d n
    for n in $(seq 20); do
        [ -z "$(backup_loops)" ] && return 0
        for d in $(backup_loops); do losetup -d "$d" 2>/dev/null; done
        udevadm settle; [ -z "$(backup_loops)" ] || sleep 0.5
    done
    echo "still attached:"; losetup -l; return 1
}
backup_nfsd_stop() {
    pkill -TERM -f "[s]wirlgate-bench/nfsd.sh" 2>/dev/null || return 0
    wait_for 10 "! pgrep -f '[s]wirlgate-bench/nfsd.sh'" || pkill -KILL -f "[s]wirlgate-bench/nfsd.sh"
}
backup_clean() {   # what this suite, or one that was cut off, left on the box; "end": also the result of its own runs
    local u
    [ "${1:-}" = end ] && rm -rf $BACKUP_STATE
    [ -d $BACKUP_STATE.bench-aside ] && rm -rf $BACKUP_STATE && mv $BACKUP_STATE.bench-aside $BACKUP_STATE
    in_ up ip link set u0 up 2>/dev/null
    backup_nfsd_stop
    backup_umount $BENCH/look; backup_umount $BACKUP_DIR; backup_detach
    for u in $(losetup -n -O NAME -j $BACKUP_IMG.label); do losetup -d "$u"; done
    rm -rf $BACKUP_IMG $BACKUP_IMG.label $BACKUP_DIR
    [ -s $BACKUP_FSTAB ] && cat $BACKUP_FSTAB > /etc/fstab; rm -f $BACKUP_FSTAB
    [ -z "$BACKUP_HOLD" ] || apt-mark unhold $BACKUP_HOLD >/dev/null; BACKUP_HOLD=
    for u in $BACKUP_UNMASK; do systemctl unmask "$u" >/dev/null 2>&1; done
    BACKUP_UNMASK=
    for u in $BACKUP_RPCBIND; do systemctl "${u%%:*}" "${u#*:}" >/dev/null 2>&1; done      # enable:unit, start:unit
    BACKUP_RPCBIND=
    if [ -e $BACKUP_WIDER ]; then
        rm -f $BACKUP_WIDER; rmdir ${BACKUP_WIDER%/*} 2>/dev/null; systemctl daemon-reload
    fi
    if ls /run/systemd/system/swirlgate-backup.*.d/swirlgate.conf >/dev/null 2>&1; then
        rm -f /run/systemd/system/swirlgate-backup.*.d/swirlgate.conf; systemctl daemon-reload
    fi
    systemctl reset-failed swirlgate-backup.service 2>/dev/null
    if [ -n "$BACKUP_TIMER" ]; then          # its last run is now: it has none of the suite's hours to catch up on
        touch /var/lib/systemd/timers/stamp-swirlgate-backup.timer; systemctl start swirlgate-backup.timer
    fi
    BACKUP_TIMER=
}
backup_seen() {   # a pattern for /proc/<pid>/mountinfo: run the backup and note who sees such a mount while it goes on
    local w r p
    : > $BENCH/seen-host; : > $BENCH/seen-unit
    ( while :; do
        grep -hE "$1" /proc/1/mountinfo >> $BENCH/seen-host
        for p in $(pgrep -f 'swirlgate backup --scheduled'); do grep -hE "$1" /proc/$p/mountinfo >> $BENCH/seen-unit; done
    done ) 2>/dev/null & w=$!
    backup_run; r=$?
    kill $w 2>/dev/null; wait $w 2>/dev/null
    return $r
}
backup_saw() { echo "      the unit's own namespace had: $(sort -u $BENCH/seen-unit | tr '\n' ';' | grep . || echo 'nothing caught (a short run can slip through)')"; }
BACKUP_FAILS=0
backup_why() {   # after a group of checks: when one failed, what the box looks like
    [ $FAILS -gt $BACKUP_FAILS ] || return 0
    BACKUP_FAILS=$FAILS
    echo "      -- why: $1"
    echo "      last run: $(journalctl -u swirlgate-backup.service -n 6 -o cat --no-pager 2>&1 | tr '\n' ';')"
    echo "      state: $(cat $BACKUP_STATE/state.json 2>&1)"
    echo "      loop devices: $(losetup -l -n -O NAME,AUTOCLEAR,BACK-FILE | tr '\n' ';')"
    echo "      mounts of pid 1: $(grep -E ' - nfs|/dev/loop|swirlgate-b' /proc/1/mountinfo | tr '\n' ';')"
    echo "      mounts here:     $(grep -E ' - nfs|/dev/loop|swirlgate-b' /proc/self/mountinfo | tr '\n' ';')"
    [ ! -s $BENCH/seen-host ] || echo "      seen by pid 1 while a backup ran: $(sort -u $BENCH/seen-host | tr '\n' ';')"
    [ ! -s $BENCH/nfsd.log ] || echo "      server: $(tail -5 $BENCH/nfsd.log | tr '\n' ';')"
}
backup_nfsd() {   # the script of an NFS 4 server that lives in the up netns and in a mount namespace of its own
    cat > $BENCH/nfsd.sh <<'SH'
set -e
mount --make-rprivate /
mount -t tmpfs tmpfs /var/lib/nfs; touch /var/lib/nfs/etab /var/lib/nfs/rmtab; mkdir -p /var/lib/nfs/nfsdcltrack /var/lib/nfs/v4recovery
printf '%s 100.64.0.2(rw,sync,no_subtree_check,fsid=77,all_squash,anonuid=65534,anongid=65534)\n' "$1" > "$2/exports"
touch /etc/exports; mount --bind "$2/exports" /etc/exports
mount -t nfsd nfsd /proc/fs/nfsd
exportfs -ra
if [ -x /usr/sbin/nfsv4.exportd ]; then nfsv4.exportd -F & else rpc.mountd -N 2 -N 3 -F & fi
trap 'rpc.nfsd 0; exportfs -ua; kill %1; exit 0' TERM
rpc.nfsd -N 3 ${3:-} -G 10 -L 10 -H 198.51.100.1 2
while :; do sleep 1; done
SH
}
backup_test() {   # [backup]: the hour, a directory, a USB disk, an NFS share
    echo "== nightly backup"
    grep -q CAP_FOWNER /usr/lib/systemd/system/swirlgate-backup.service 2>/dev/null \
        || { echo "FAIL  install the .deb of this tree first (swirlgate-backup.service)"; return 1; }
    local PATH=$PATH:/usr/sbin:/sbin HOST DIR=$BACKUP_DIR STATE=$BACKUP_STATE UUID T0 IMG=$BACKUP_IMG
    backup_clean                              # before teardown: it empties $BENCH, a disk mounted there included
    trap 'backup_clean end >/dev/null' EXIT
    teardown >/dev/null; setup >/dev/null; install_units
    # The timer is persistent: an hour that has passed since its last run makes it run at once, beside the suite's own
    # runs. Stopped it starts nothing, an apply does not start it, and its loaded hour can still be read.
    if systemctl is-active -q swirlgate-backup.timer; then BACKUP_TIMER=1; systemctl stop swirlgate-backup.timer; fi
    HOST=$(python3 -c 'import socket; from swirlgate import backup_target; print(backup_target.default_folder(socket.gethostname()))')
    UUID=$(cat /proc/sys/kernel/random/uuid); BDEV=
    [ -d $STATE ] && mv $STATE $STATE.bench-aside
    rm -f /var/lib/swirlgate/notify/spool/*.json; mkdir -p $DIR; T0=$(date +%s)
    timer_at() { systemctl show -p TimersCalendar --value swirlgate-backup.timer | grep -q "OnCalendar=\*-\*-\* $1:00 "; }
    here() { find $DIR /run/swirlgate-backup /var/lib/swirlgate -name '*swirlgate-*' \( -name '*.tar.gz' -o -name '*.partial' \) 2>/dev/null | wc -l; }

    echo "-- the hour, and a directory"
    ok "a [backup] with dir and another hour applies" "printf 'dir = \"%s\"\ntime = \"22:45\"\n' $DIR | backup_config"
    ok "the loaded timer runs at that hour" "timer_at 22:45"
    no "and no longer at the packaged one" "timer_at 03:10"
    ok "the random delay stays" "systemctl show -p RandomizedDelayUSec --value swirlgate-backup.timer | grep -q 20min"
    ok "the backup into the directory runs in its sandbox" "backup_run"
    eq "one archive is there" "ls $DIR | grep -c '^swirlgate-.*\.tar\.gz$'" "1"
    ok "it holds the config and the console's database" \
       "tar -tzf $DIR/swirlgate-*.tar.gz > $BENCH/list && grep -qx etc/swirlgate/swirlgate.toml $BENCH/list && { [ ! -f /var/lib/swirlgate/console/swirlgate.db ] || grep -qx var/lib/swirlgate/console/swirlgate.db $BENCH/list; }"
    no "with a directory the unit may not mount" "systemctl show -p CapabilityBoundingSet --value swirlgate-backup.service | grep -qi sys_admin"
    no "nothing of the console's database became root's" "find /var/lib/swirlgate/console -name 'swirlgate.db*' -user root | grep -q ."
    ok "the doctor says that this is the box's own disk" "$CTL doctor | grep -E '^ *OK +backup ' | grep -q \"box's own disk\""
    ok "and finds the unit as narrow as a directory needs it" "$CTL doctor | grep -E '^ *OK +sandbox '"
    ok "a [backup] with keep = 2 applies" "printf 'dir = \"%s\"\nkeep = 2\n' $DIR | backup_config"
    touch $DIR/swirlgate-$HOST-20380101-000000.tar.gz $DIR/swirlgate-$HOST-20380102-000000.tar.gz
    ok "with archives of the future there a run still succeeds" "sleep 1; backup_run"
    ok "and the archive it names is there" "[ -s $DIR/\$(backup_says archive) ]"
    eq "two archives stay" "ls $DIR | grep -c '\.tar\.gz$'" "2"
    mkdir -p ${BACKUP_WIDER%/*}; printf '[Service]\nProtectSystem=no\n' > $BACKUP_WIDER; systemctl daemon-reload
    ok "the doctor sees a unit that was made wider" "$CTL doctor | grep -E '^ *WARN +sandbox ' | grep -q 'ProtectSystem=no'"
    rm -f $BACKUP_WIDER; rmdir ${BACKUP_WIDER%/*} 2>/dev/null; systemctl daemon-reload
    rm -f /run/systemd/system/swirlgate-backup.service.d/swirlgate.conf; systemctl daemon-reload
    ok "without the drop-in for the place the run fails" "! backup_run"
    ok "and the doctor names the file" "$CTL doctor | grep -E '^ *WARN +backup ' | grep -q 'swirlgate.conf is missing'"
    /usr/sbin/swirlgate-priv reactivate >/dev/null
    ok "the command it gives writes the file again, and the run succeeds" "[ -f /run/systemd/system/swirlgate-backup.service.d/swirlgate.conf ] && backup_run"
    ok "the default hour comes back" "printf 'dir = \"%s\"\n' $DIR | backup_config && timer_at 03:10"
    ok "a directory that is gone fails the run" "rm -rf $DIR; ! backup_run"
    no "and is not made" "[ -e $DIR ]"

    echo "-- a USB disk (loop device, ext4)"
    truncate -s 64M $IMG && mkfs.ext4 -q -U "$UUID" $IMG && BDEV=$(losetup -f --show $IMG)
    udevadm trigger --settle "$BDEV" 2>/dev/null; udevadm settle
    ok "the disk is there, by UUID" "lsblk -no UUID $BDEV | grep -qx $UUID"
    ok "a [backup] with the disk and keep = 2 applies" "printf 'target = \"usb\"\nusb_uuid = \"%s\"\nkeep = 2\n' $UUID | backup_config"
    ok "the unit may mount now" "systemctl show -p CapabilityBoundingSet --value swirlgate-backup.service | grep -qi sys_admin"
    ok "the backup to the disk succeeds" "backup_seen ' - ext4 $BDEV '"; backup_saw
    eq "while it ran nothing outside the unit saw the disk" "sort -u $BENCH/seen-host" ""
    no "no mount of the disk is left" "findmnt -S $BDEV"
    no "and none at the unit's mount point" "findmnt /run/swirlgate-backup"
    ok "the archive is in the host's folder, 0600, and unpacks" \
       "backup_disk 'f=\$(ls $BENCH/look/$HOST/swirlgate-*.tar.gz) && [ \$(stat -c %a \$f) = 600 ] && tar -tzf \$f | grep -qx etc/swirlgate/swirlgate.toml'"
    echo precious > $BENCH/victim
    ok "plant a link and an old file with an archive's name" \
       "backup_disk 'ln -s $BENCH/victim $BENCH/look/$HOST/swirlgate-$HOST-20010101-000000.tar.gz && touch $BENCH/look/$HOST/swirlgate-$HOST-20010102-000000.tar.gz'"
    backup_why "the first run"
    sleep 1; ok "a second run" "backup_run"; sleep 1; ok "a third run" "backup_run"
    eq "two archives stay, the old file is gone" "backup_disk 'find $BENCH/look/$HOST -type f | wc -l'" "2"
    ok "the link is still there and what it points to is whole" "backup_disk '[ -L $BENCH/look/$HOST/swirlgate-$HOST-20010101-000000.tar.gz ]' && grep -qx precious $BENCH/victim"
    eq "the kept result counts them without a mount" "backup_says count" "2"
    ok "the doctor is content" "$CTL doctor | grep -E '^ *OK +backup '"
    backup_why "three runs"
    ok "an old archive that nobody may delete" \
       "backup_disk 'touch $BENCH/look/$HOST/swirlgate-$HOST-20010103-000000.tar.gz && chattr +i $BENCH/look/$HOST/swirlgate-$HOST-20010103-000000.tar.gz'"
    ok "leaves the backup a good one" "sleep 1; backup_run && [ \"\$(backup_says ok)\" = True ]"
    ok "with a warning that names it" "backup_says warning | grep -q 'swirlgate-$HOST-20010103-000000.tar.gz: '"
    ok "which the doctor repeats" "$CTL doctor | grep -E '^ *WARN +backup ' | grep -q 'could not be deleted'"
    backup_disk "chattr -i $BENCH/look/$HOST/swirlgate-$HOST-20010103-000000.tar.gz && rm $BENCH/look/$HOST/swirlgate-$HOST-20010103-000000.tar.gz"
    backup_why "an archive that stays"
    ok "a folder that is a link is refused" \
       "mkdir -p $BENCH/elsewhere; backup_disk 'mv $BENCH/look/$HOST $BENCH/look/aside && ln -s $BENCH/elsewhere $BENCH/look/$HOST'; ! backup_run"
    eq "and nothing went through it" "ls $BENCH/elsewhere | wc -l" "0"
    backup_disk "rm $BENCH/look/$HOST && mv $BENCH/look/aside $BENCH/look/$HOST"
    mkdir -p $BENCH/look; mount "$BDEV" $BENCH/look
    ok "a disk that is mounted on the box already is refused" "! backup_run; backup_says error | grep -q 'already mounted'"
    ok "the box lets go of it again" "backup_umount $BENCH/look"
    ok "from a shell a target is refused: the mount would be the whole box's" "! swirlgate backup --scheduled && ! findmnt -S $BDEV"

    backup_why "the refusals"

    echo "-- a directory whose disk is not mounted any more"
    mkdir -p $DIR; mount "$BDEV" $DIR
    ok "a [backup] with the mounted directory applies" "printf 'dir = \"%s\"\n' $DIR | backup_config"
    ok "a run while the disk is mounted succeeds" "backup_run"
    ok "the disk goes" "backup_umount $DIR && [ -d $DIR ]"
    ok "the next run fails" "! backup_run"
    ok "and says why" "backup_says error | grep -q 'not mounted there'"
    eq "nothing was written into the empty mount point" "ls -A $DIR | wc -l" "0"
    ok "the doctor warns" "$CTL doctor | grep -E '^ *WARN +backup ' | grep -q 'not mounted there'"
    mount "$BDEV" $DIR
    ok "with the disk back a run succeeds" "sleep 1; backup_run"
    ok "the disk is let go for the next part" "backup_umount $DIR && rmdir $DIR"
    ok "the [backup] with the disk applies again" "printf 'target = \"usb\"\nusb_uuid = \"%s\"\nkeep = 2\n' $UUID | backup_config"
    backup_why "the mounted directory"

    # a failure is told once, when it follows a good run: the refusals above were this place's last results
    ok "a good run after the refusals" "backup_run"
    echo "-- the disk is pulled"
    ok "the loop device is gone" "backup_detach"; rm -f /var/lib/swirlgate/notify/spool/*.json
    ok "the run fails" "! backup_run"
    ok "with one clear line" "backup_says error | grep -q '$UUID.*is not plugged in'"
    eq "and nothing was written on the box" "here" "0"
    ok "a notification is queued" "grep -l 'The backup failed' /var/lib/swirlgate/notify/spool/*.json"
    ok "the doctor warns" "$CTL doctor | grep -E '^ *WARN +backup ' | grep -q 'not plugged in'"
    ok "the doctor finds the unit as narrow as it should be" "$CTL doctor | grep -E '^ *(OK|SKIP) +sandbox '"
    backup_why "the disk is pulled"

    echo "-- a disk with a label in an old code page"
    if command -v mkfs.vfat >/dev/null; then
        local LDEV; truncate -s 64M $IMG.label; mkfs.vfat -n BENCHLAB $IMG.label >/dev/null
        python3 - $IMG.label <<'PY'
import sys
with open(sys.argv[1], "r+b") as f:
    data = f.read()
    f.seek(0)
    f.write(data.replace(b"BENCHLAB", b"BENCH\x8eAB"))
PY
        LDEV=$(losetup -f --show $IMG.label); udevadm trigger --settle "$LDEV" 2>/dev/null; udevadm settle
        echo "      lsblk prints the label as: $(lsblk --json -o LABEL $LDEV | grep label | od -An -c | tr -s ' \n' ' ')"
        ok "the disks are still listed the way the page and the doctor read them" "python3 -c '
import sys
from swirlgate import apply, backup_target, doctor
for run in (apply.system_run, doctor._system_run):
    assert sys.argv[1] in [d.get(\"path\") for d in backup_target._devices(run)]' $LDEV"
        [ -z "$LDEV" ] || losetup -d "$LDEV"; rm -f $IMG.label
    else
        skip "a label in an old code page: no mkfs.vfat on this VM (dosfstools)"
    fi

    echo "-- an NFS share"
    if [ ! -x /usr/sbin/rpc.nfsd ] || [ ! -x /usr/sbin/exportfs ]; then
        skip "NFS: no nfs-kernel-server on this VM (apt install nfs-kernel-server, then disable it)"
        [ -e /usr/sbin/mount.nfs ] || no "a share is refused while the NFS client is not installed" \
            "printf 'target = \"nfs\"\nnfs_server = \"198.51.100.1\"\nnfs_export = \"/x\"\n' | backup_config"
    else
        # An rpcbind that is in use is not masked. What it was here before is noted, and given back at the end.
        if systemctl cat rpcbind.socket >/dev/null 2>&1 && ! systemctl is-enabled rpcbind.socket rpcbind.service 2>/dev/null | grep -q masked; then
            for u in rpcbind.socket rpcbind.service; do
                [ "$(systemctl is-enabled $u 2>/dev/null)" = enabled ] && BACKUP_RPCBIND="$BACKUP_RPCBIND enable:$u"
                [ "$(systemctl is-active $u 2>/dev/null)" = active ] && BACKUP_RPCBIND="$BACKUP_RPCBIND start:$u"
            done
            systemctl enable --now rpcbind.socket >/dev/null 2>&1
            ok "with an rpcbind in use the install is refused, with the reason" \
               "/usr/sbin/swirlgate-priv addon-install nfs-client | grep -q 'rpcbind is on this box already'"
            no "and nothing is masked" "systemctl is-enabled rpcbind.socket rpcbind.service | grep -q masked"
            systemctl disable --now rpcbind.socket rpcbind.service >/dev/null 2>&1
        else
            skip "an rpcbind in use: it is masked on this VM, or not there"
        fi
        # the packages are the VM's own here: at the end only the masks go, and only those that were not there before
        for u in rpcbind.service rpcbind.socket rpc-statd.service rpc-statd-notify.service nfs-blkmap.service; do
            systemctl is-enabled $u 2>/dev/null | grep -q masked || BACKUP_UNMASK="$BACKUP_UNMASK $u"; done
        ok "addon-install nfs-client through the root helper" "/usr/sbin/swirlgate-priv addon-install nfs-client | grep -q '\"installed\": true'"
        no "nothing listens on port 111" "ss -Hlntu 'sport = :111' | grep -q ."
        # Held, so that a removal that is not refused ends at apt and the VM keeps its packages.
        for u in nfs-common rpcbind; do apt-mark showhold | grep -qx $u || BACKUP_HOLD="$BACKUP_HOLD $u"; done
        [ -z "$BACKUP_HOLD" ] || apt-mark hold $BACKUP_HOLD >/dev/null
        cp /etc/fstab $BACKUP_FSTAB; echo "198.51.100.1:/x $BENCH/look nfs4 noauto 0 0" >> /etc/fstab
        ok "with an NFS line in /etc/fstab the removal is refused, with the reason" \
           "/usr/sbin/swirlgate-priv addon-remove nfs-client | grep -q 'mounts an NFS share by itself'"
        ok "and the masks are still there" "systemctl is-enabled rpcbind.socket | grep -q masked"
        cat $BACKUP_FSTAB > /etc/fstab; rm -f $BACKUP_FSTAB
        [ -z "$BACKUP_HOLD" ] || apt-mark unhold $BACKUP_HOLD >/dev/null; BACKUP_HOLD=
        mkdir -p $BENCH/export; chown 65534:65534 $BENCH/export; backup_nfsd
        ip netns exec up bash $BENCH/nfsd.sh $BENCH/export $BENCH > $BENCH/nfsd.log 2>&1 &
        ok "the server listens in the up netns" "wait_for 20 \"in_ up ss -Hltn 'sport = :2049' | grep -q .\""
        sleep 12                                                  # its grace period, in which it opens no file
        ok "a [backup] with the share applies" "printf 'target = \"nfs\"\nnfs_server = \"198.51.100.1\"\nnfs_export = \"%s\"\nkeep = 1\n' $BENCH/export | backup_config"
        cp /proc/1/mountinfo $BENCH/mounts-before
        ok "the backup to the share succeeds" "backup_seen ' - nfs4? '"; backup_saw
        no "no mount of the share that was seen has another version than 4.1" "grep -v 'vers=4\.1' $BENCH/seen-unit"
        listening() { ss -Hltn | awk '{ print $4 }' | sort -u; }
        listening > $BENCH/listen-before; : > $BENCH/listen-while; sleep 1
        ( while :; do listening >> $BENCH/listen-while; done ) & u=$!
        ok "and again" "backup_run"; listening >> $BENCH/listen-while; kill $u; wait $u 2>/dev/null
        eq "no port opened on the box for it" "sort -u $BENCH/listen-while | comm -13 $BENCH/listen-before -" ""
        ok "the doctor finds the unit as narrow as a share needs it" "$CTL doctor | grep -E '^ *OK +sandbox '"
        eq "one archive stays" "ls $BENCH/export/$HOST | grep -c '\.tar\.gz$'" "1"
        ok "it unpacks" "tar -tzf $BENCH/export/$HOST/swirlgate-*.tar.gz | grep -qx etc/swirlgate/swirlgate.toml"
        # Not `findmnt -t`: it ends with 0 also when it finds nothing. A share the VM itself mounts is not ours.
        nfs_new() { grep -hE ' - nfs4? ' /proc/1/mountinfo | grep -vxFf $BENCH/mounts-before; }
        eq "while it ran nothing outside the unit saw the share" "grep -vxFf $BENCH/mounts-before $BENCH/seen-host | sort -u" ""
        eq "no NFS mount is left" "nfs_new" ""
        backup_why "the share"
        backup_nfsd_stop
        ip netns exec up bash $BENCH/nfsd.sh $BENCH/export $BENCH "-N 4.1 -N 4.2" > $BENCH/nfsd.log 2>&1 &
        ok "a server that speaks only 4.0 is up" "wait_for 20 \"in_ up ss -Hltn 'sport = :2049' | grep -q .\""
        ok "the backup to it fails, and says that it is the version" "! backup_run; backup_says error | grep -q 'offers no NFS version 4.1'"
        mkdir -p $BENCH/look
        ok "(the server did answer: a mount with 4.0 works)" \
           "unshare -m mount -t nfs -o vers=4.0,soft,timeo=50,retrans=1,retry=0 198.51.100.1:$BENCH/export $BENCH/look"
        backup_why "a server of version 4.0"
        backup_nfsd_stop
        ip netns exec up bash $BENCH/nfsd.sh $BENCH/export $BENCH > $BENCH/nfsd.log 2>&1 &
        ok "the usual server is back" "wait_for 20 \"in_ up ss -Hltn 'sport = :2049' | grep -q .\"; sleep 12; backup_run"
        in_ up ip link set u0 down
        local T1; T1=$(date +%s)
        ok "a server that is gone fails the run" "! backup_run"
        ok "in under four minutes (took $(( $(date +%s) - T1 )) s)" "[ $(( $(date +%s) - T1 )) -lt 240 ]"
        ok "and the reason names the share" "backup_says error | grep -q 'the NFS share 198.51.100.1:'"
        backup_why "the server is gone"
        in_ up ip link set u0 up
        backup_nfsd_stop
    fi
    # an archive the suite made undeletable is named with the kernel's "Operation not permitted": that is no refusal of the sandbox
    no "no run was turned away by its sandbox" "journalctl -u swirlgate-backup.service --since @$T0 -o cat | grep -v 'could not be deleted' | grep -iE 'operation not permitted|bad system call|status=31'"

    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    no "without [backup] no drop-in is left" "ls /run/systemd/system/swirlgate-backup.*.d/swirlgate.conf"
    ok "the suite leaves no mount, no loop device and no server behind" \
       "backup_clean end && [ -z \"\$(backup_loops)\" ] && ! grep -q swirlgate-bench/ /proc/1/mountinfo && ! pgrep -f '[s]wirlgate-bench/nfsd.sh'"
    backup_why "cleaning up"
    rm -f /var/lib/swirlgate/notify/spool/*.json
    trap - EXIT
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS, skipped $SKIPS"; [ $FAILS -eq 0 ]
}

policy_test() {   # [[dns.policy]] — iot gets a stricter list from its own dnsmasq, home does not
    echo "== DNS policy"
    teardown >/dev/null; setup >/dev/null; install_units
    local since; since=$(date +%s)
    install -d /var/lib/swirlgate/dns-block/cache
    printf 'pub.test\n' > /var/lib/swirlgate/dns-block/cache/strictlist.names     # the feed's last good list
    { cat $BENCH/bench.toml; printf '\n[[dns.feed]]\nname = "strictlist"\nurl = "https://feeds.invalid/list"\nenabled = false\n\n[[dns.policy]]\nname = "strict"\nnetworks = ["iot"]\nfeeds = ["strictlist"]\n'; } > $BENCH/policy.toml
    $CTL apply --window 120 $BENCH/policy.toml >/dev/null && $CTL confirm >/dev/null; sleep 2
    dhcp c_iot >/dev/null 2>&1; dhcp c_home >/dev/null 2>&1
    ok "the policy instance runs" "systemctl is-active swirlgate-dnsmasq-policy@strict.service"
    ok "it listens on its own port, iot's address only" "ss -lnu | grep -q '192.168.30.1:5301'"
    sandboxed swirlgate-dnsmasq.service 00000000000034c0 user
    sandboxed swirlgate-dnsmasq-policy@strict.service 00000000000034c0 user
    eq "iot asks swirlgate: the policy list blocks pub.test" "in_ c_iot dig +short +time=2 +tries=1 @192.168.30.1 pub.test" ""
    eq "and says NXDOMAIN" "in_ c_iot dig +time=2 +tries=1 @192.168.30.1 pub.test | grep -o 'status: [A-Z]*'" "status: NXDOMAIN"
    eq "home asks swirlgate: the default (no list) answers" "in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 pub.test" "9.9.9.9"
    eq "iot still resolves other names through its instance" "in_ c_iot dig +short +time=2 +tries=1 @192.168.30.1 nas.example.org" "192.168.50.6"
    ok "iot still gets DHCP from the main instance" "dhcp c_iot"
    ok "the lease is in the lease file" "grep -q ' $(addr c_iot) ' /var/lib/swirlgate/dnsmasq.leases"
    ok "the main instance's ExecStartPost can still start policy instances" "systemctl stop swirlgate-dnsmasq-policy@strict.service && systemctl restart swirlgate-dnsmasq.service && wait_for 15 systemctl is-active -q swirlgate-dnsmasq-policy@strict.service"
    refusals swirlgate-dnsmasq.service $since
    refusals swirlgate-dnsmasq-policy@strict.service $since
    python3 - "$BENCH/policy.toml" > $BENCH/policy-f.toml <<'PY'
import pathlib, sys
from swirlgate import config
cfg, _ = config.load(pathlib.Path(sys.argv[1]))
cfg.zone("iot").force_dns = True
print(config.dumps(cfg))
PY
    $CTL apply --window 120 $BENCH/policy-f.toml >/dev/null && $CTL confirm >/dev/null; sleep 2
    eq "with force_dns a query to another server lands in the policy too" "in_ c_iot dig +short +time=2 +tries=1 @198.51.100.1 pub.test" ""
    eq "and is answered (not dropped)" "in_ c_iot dig +time=2 +tries=1 @198.51.100.1 nas.example.org +short" "192.168.50.6"
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null; sleep 2
    no "without the policy its instance is stopped" "systemctl is-active swirlgate-dnsmasq-policy@strict.service"
    eq "and iot gets the default answer again" "in_ c_iot dig +short +time=2 +tries=1 @192.168.30.1 pub.test" "9.9.9.9"
    rm -f /var/lib/swirlgate/dns-block/cache/strictlist.names
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

mdns_test() {   # [mdns] — avahi reflects an announcement from iot to home, and only between those
    echo "== mDNS reflector"
    dpkg -s avahi-daemon >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -q avahi-daemon >/dev/null 2>&1
    teardown >/dev/null; setup >/dev/null; install_units
    local since; since=$(date +%s)
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    dhcp c_iot >/dev/null 2>&1; dhcp c_home >/dev/null 2>&1; dhcp c_srv1 >/dev/null 2>&1
    { cat $BENCH/bench.toml; printf '\n[mdns]\nnetworks = ["iot", "home"]\n'; } > $BENCH/mdns.toml
    $CTL apply --window 120 $BENCH/mdns.toml >/dev/null && $CTL confirm >/dev/null; sleep 3
    ok "the reflector runs" "systemctl is-active swirlgate-mdns.service"
    sandboxed swirlgate-mdns.service 00000000000400c1 user
    ok "it has its D-Bus name" "busctl status org.freedesktop.Avahi"
    eq "Debian's avahi is masked while the section is on" "systemctl is-enabled avahi-daemon.service" "masked-runtime"
    ok "only iot and home are its interfaces" "grep -qx 'allow-interfaces=lan2,lan3' /run/swirlgate/avahi-daemon.conf"
    local iot; iot=$(addr c_iot)
    in_ c_home sh -c "timeout 8 tcpdump -nli c0 -c1 'udp port 5353' > $BENCH/mdns-home 2>/dev/null &"
    in_ c_srv1 sh -c "timeout 8 tcpdump -nli c0 -c1 'udp port 5353 and not src 192.168.50.6' > $BENCH/mdns-srv 2>/dev/null &"
    sleep 1; in_ c_iot python3 $REPO/tests/vm/mdns_send.py "$iot"; sleep 8
    ok "an announcement from iot reaches home (reflected)" "grep -q '_swirlgate-bench' $BENCH/mdns-home"
    no "and does not reach srv (not listed)" "grep -q '_swirlgate-bench' $BENCH/mdns-srv"
    refusals swirlgate-mdns.service $since
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null; sleep 2
    no "without the section the reflector stops" "systemctl is-active swirlgate-mdns.service"
    no "and Debian's avahi is not masked any more" "systemctl is-enabled avahi-daemon.service | grep -q masked"
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

names_settle() {   # the certificate unit an apply started has run: once more by hand finds nothing to do
    wait_for 30 "/usr/sbin/swirlgate-priv cert-renew | grep -q '\"action\": \"none\"'"
}

dns_flood_test() {   # one device's questions do not take the resolver from the others
    echo "== a flood of DNS questions from one address"
    local F="python3 $REPO/tests/vm/dns_flood.py" IOT=192.168.30.1 HOME_=192.168.40.1 fl got
    teardown >/dev/null; setup >/dev/null
    do_apply >/dev/null || { echo "FAIL  apply"; return 1; }
    kill "$(cat $BENCH/up-dns.pid)"; sleep 1
    in_ up sh -c "$F upstream 100.64.0.1 >/dev/null 2>&1 &"
    dhcp c_iot >/dev/null; dhcp c_home >/dev/null
    ok "a name the upstream answers resolves" "[ \"\$(in_ c_home $F ask $HOME_ 5)\" = 5 ]"
    ok "dnsmasq is told the figure the firewall's rate is sized for" "grep -qx dns-forward-max=3000 /run/swirlgate/dnsmasq.conf"
    # forty seconds: at 5000 a second the resolver's room is gone in under one without the limit, and the records
    # of the first questions are given up after ten, so by second thirty what is measured is the steady state
    in_ c_iot $F flood $IOT 5000 40 & fl=$!
    sleep 30
    got=$(in_ c_home $F ask $HOME_ 20)
    ok "thirty seconds into 5000 unanswered questions a second, another device still has its answers (got $got of 20)" "[ '$got' = 20 ]"
    ok "the firewall dropped the flood's excess" "nft list chain inet swirlgate input | grep 'dns: questions per address' | grep -vq 'packets 0 '"
    wait $fl
    ok "dnsmasq never reached its limit" "! journalctl -u swirlgate-dnsmasq.service --since -2min | grep -q 'Maximum number of concurrent DNS queries'"
    ok "the device that flooded is answered again within a minute of stopping" "wait_for 60 '[ \"\$(in_ c_iot $F ask $IOT 3)\" = 3 ]'"
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ "$FAILS" -eq 0 ]
}

console_names_test() {   # the self-signed console certificate names the box's addresses and keeps its key
    echo "== the names of the self-signed console certificate"
    [ -f /usr/lib/systemd/system/swirlgate-cert.service ] || { echo "FAIL  install the .deb first (swirlgate-cert.service)"; return 1; }
    systemctl is-active -q swirlgate-web.service || { echo "FAIL  the console is not running"; return 1; }
    local C=/var/lib/swirlgate/console K=/var/lib/swirlgate/console-keys OLD=192.168.30.1 NEW=192.168.33.1 KEY CHG FP SINCE
    peer() { echo | timeout 5 openssl s_client -connect 127.0.0.1:8443 2>/dev/null; }
    named() { peer | openssl x509 -noout -ext subjectAltName | tr ',' '\n' | sed -n 's/^ *IP Address://p'; }
    pub() { peer | openssl x509 -noout -pubkey; }
    # by the address, with the certificate as the only trust anchor and every check on
    trusted() { curl -s -o /dev/null --max-time 5 --cacert $BENCH/console.crt "https://$1:8443/"; }
    teardown >/dev/null; setup >/dev/null; install_units
    # the console may still be coming back from the units' install (or from a package installed just before the suite)
    wait_for 30 "[ -n \"\$(pub)\" ]"
    KEY=$(pub)
    ok "the console serves a certificate to begin with" "[ -n '$KEY' ]"
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null || { echo "FAIL  apply refused"; return 1; }
    ok "the served certificate names the LAN address $OLD" "wait_for 30 \"named | grep -qx '$OLD'\""
    ok "and the host name" "peer | openssl x509 -noout -ext subjectAltName | grep -qw \"DNS:$(hostname)\""
    ok "it may not sign others" "peer | openssl x509 -noout -ext basicConstraints | grep -q CA:FALSE"
    names_settle
    # The refusal means something only between two handshakes that succeed. SECLEVEL=0: the client really offers the old suite, whatever this system's own OpenSSL policy is.
    shakes() { echo | timeout 5 openssl s_client -connect 127.0.0.1:8443 "$@" 2>/dev/null | grep -q 'Cipher is [A-Z]'; }
    ok "TLS 1.2 with an authenticated cipher is accepted" "wait_for 15 shakes -tls1_2 -cipher ECDHE-ECDSA-AES256-GCM-SHA384"
    no "TLS 1.2 with CBC and SHA-1 only is refused" "shakes -tls1_2 -cipher ECDHE-ECDSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA:@SECLEVEL=0"
    ok "TLS 1.3 is accepted" "shakes -tls1_3"
    cp $C/tls.crt $BENCH/console.crt
    ok "a client that trusts it accepts $OLD without -k" "wait_for 15 trusted $OLD"

    sed "s#$OLD/24#$NEW/24#" $BENCH/bench.toml > $BENCH/names.toml
    no "the changed config differs from the first" "cmp -s $BENCH/bench.toml $BENCH/names.toml"
    $CTL apply --window 300 $BENCH/names.toml >/dev/null || { echo "FAIL  apply refused"; FAILS=$((FAILS+1)); }
    CHG=$(date +%s)
    ok "after an apply that changes the address the served certificate names $NEW" "wait_for 30 \"named | grep -qx '$NEW'\""
    echo "      served $(( $(date +%s) - CHG )) s after the apply returned"
    $CTL confirm >/dev/null
    no "and $OLD no more" "named | grep -qx '$OLD'"
    eq "the public key is the one from before" "pub" "$KEY"
    eq "the served pair is the console's own, the key for its user alone" "stat -c '%a %U' $C/tls.key $C/tls.crt | tr '\n' ' '" "600 swirlgate 644 swirlgate "
    [ -f $K/selfsigned.crt ] && ok "the saved pair has the same certificate" "cmp $K/selfsigned.crt $C/tls.crt"
    no "the certificate from before is not trusted for $NEW" "trusted $NEW"
    cp $C/tls.crt $BENCH/console.crt
    ok "the new one is, without -k" "trusted $NEW"
    no "and not for an address it does not name" "trusted 127.0.0.1"
    ok "the console is up" "systemctl is-active swirlgate-web.service"
    FP=$(peer | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2)
    ok "the box's own screen shows the new fingerprint" "wait_for 20 \"grep -rqF '$FP' /etc/issue /etc/issue.d /run/issue /run/issue.d\""

    # nothing to do: nothing is written, and the console is not restarted
    names_settle
    SINCE=$(systemctl show swirlgate-web.service -p ActiveEnterTimestampMonotonic --value)
    CHG=$(stat -c '%i %Y' $C/tls.crt)
    { cat $BENCH/names.toml; printf '\n[[dns_record]]\nname = "names.example.net"\nip = "198.51.100.1"\n'; } > $BENCH/other.toml
    $CTL apply --window 300 $BENCH/other.toml >/dev/null && $CTL confirm >/dev/null || { echo "FAIL  apply refused"; FAILS=$((FAILS+1)); }
    /usr/sbin/swirlgate-priv cert-renew >/dev/null
    sleep 6
    eq "an apply that changes no address leaves the certificate alone" "stat -c '%i %Y' $C/tls.crt" "$CHG"
    eq "and does not restart the console" "systemctl show swirlgate-web.service -p ActiveEnterTimestampMonotonic --value" "$SINCE"

    # A trial that is rolled back takes its names with it.
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null
    ok "a change on trial is named" "wait_for 30 \"named | grep -qx '$OLD'\""
    $CTL rollback >/dev/null
    ok "and the rollback names the confirmed address again" "wait_for 30 \"named | grep -qx '$NEW'\""
    eq "still the same key" "pub" "$KEY"
    # back to the addresses of the other suites, which is how the box was found
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    wait_for 30 "named | grep -qx '$OLD'"; names_settle
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

acme_test() {   # the console's certificate from Let's Encrypt STAGING (DNS-01, a zone and a token of the operator's)
    echo "== console certificate (acme, Let's Encrypt staging)"
    # Neither the zone nor the token belongs in this repository: both come from the environment.
    if [ -z "${SWIRLGATE_BENCH_ACME_ZONE:-}" ] || [ ! -r "${SWIRLGATE_BENCH_ACME_TOKEN_FILE:-/nonexistent}" ]; then
        skip "acme: set SWIRLGATE_BENCH_ACME_ZONE and SWIRLGATE_BENCH_ACME_TOKEN_FILE to run this suite"
        return 0
    fi
    [ -f /usr/lib/systemd/system/swirlgate-cert.service ] || { echo "FAIL  install the .deb first (swirlgate-cert.service)"; return 1; }
    local NAME="bench-$(date +%s).$SWIRLGATE_BENCH_ACME_ZONE" C=/var/lib/swirlgate/console K=/var/lib/swirlgate/console-keys
    teardown >/dev/null; setup >/dev/null; install_units
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq certbot python3-certbot-dns-cloudflare >/dev/null 2>&1 \
        || { echo "FAIL  apt could not install certbot and its Cloudflare plugin"; return 1; }
    fp() { openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2; }
    served() { echo | openssl s_client -connect 127.0.0.1:8443 2>/dev/null | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2; }
    # The self-signed certificate names the box's addresses: let it settle on this config's before it is remembered.
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    names_settle
    local ORIG; ORIG=$(fp $C/tls.crt)
    wait_for 30 "[ \"\$(served)\" = \"$ORIG\" ]"
    python3 - "$BENCH/bench.toml" "$NAME" > $BENCH/acme.toml <<'PY'
import pathlib, sys
from swirlgate import config
cfg, _ = config.load(pathlib.Path(sys.argv[1]))
cfg.console = config.Console(tls="acme", name=sys.argv[2], staging=True)
print(config.dumps(cfg))
PY
    grep -q "tls = \"acme\"" $BENCH/acme.toml || { echo "FAIL  [console] did not land in the config"; $CTL validate $BENCH/acme.toml; return 1; }
    $CTL apply --window 300 $BENCH/acme.toml >/dev/null && $CTL confirm >/dev/null \
        || { echo "FAIL  apply refused"; $CTL validate $BENCH/acme.toml; return 1; }
    ok "[console] is in the running config" "grep -q '^\[console\]' /etc/swirlgate/swirlgate.toml"
    ok "no certificate yet is no failure: the install-time one is still served" "[ \"\$(served)\" = \"$ORIG\" ]"
    # The token: stdin, root 0600, never in the running config, the history or the journal.
    local TOKEN; TOKEN=$(tr -d '\n' < "$SWIRLGATE_BENCH_ACME_TOKEN_FILE")
    printf '%s\n' "$TOKEN" | /usr/sbin/swirlgate-priv acme-secret cloudflare >/dev/null
    eq "the token file is root-only" "stat -c '%a %U' /etc/swirlgate/acme.secret" "600 root"
    no "the token is not in the running config" "grep -q '$TOKEN' /etc/swirlgate/swirlgate.toml"
    no "nor in the config history" "grep -rq '$TOKEN' /var/lib/swirlgate/history"
    no "nor in the journal" "journalctl -u swirlgate-priv@* --no-pager | grep -q '$TOKEN'"
    # Issue: DNS-01 against staging takes up to a couple of minutes.
    local OUT; OUT=$(/usr/sbin/swirlgate-priv cert-renew 2>&1); echo "      cert-renew: $OUT"
    ok "cert-renew issued a certificate" "echo '$OUT' | grep -q '\"action\": \"issued\"'"
    ok "its issuer is Let's Encrypt staging" "openssl x509 -in $C/tls.crt -noout -issuer | grep -qi staging"
    ok "and it names $NAME" "openssl x509 -in $C/tls.crt -noout -ext subjectAltName | grep -q 'DNS:$NAME'"
    ok "the install-time pair was kept aside" "[ \"\$(fp $K/selfsigned.crt)\" = \"$ORIG\" ]"
    ok "the certificate is for the console's own key (a client that pinned the key still trusts the console)" \
       "[ \"\$(openssl x509 -in $C/tls.crt -noout -pubkey)\" = \"\$(openssl x509 -in $K/selfsigned.crt -noout -pubkey)\" ]"
    eq "the key file is the one installed" "cmp $C/tls.key $K/selfsigned.key && echo same" "same"
    eq "the key is the console's own, root-readable only through its owner" "stat -c '%a %U' $C/tls.key" "600 swirlgate"
    wait_for 30 "[ \"\$(served)\" = \"\$(fp $C/tls.crt)\" ]"
    ok "the console serves the new certificate on 8443 after its delayed restart" "[ \"\$(served)\" = \"\$(fp $C/tls.crt)\" ]"
    ok "the web unit is active (never left without TLS)" "systemctl is-active swirlgate-web.service"
    # A second run: nothing is due, nothing changes, the console is not restarted.
    local SINCE; SINCE=$(systemctl show swirlgate-web.service -p ActiveEnterTimestampMonotonic --value)
    OUT=$(/usr/sbin/swirlgate-priv cert-renew 2>&1)
    ok "a second cert-renew finds nothing due" "echo '$OUT' | grep -q '\"action\": \"current\"'"
    sleep 6
    eq "and the console was not restarted" "systemctl show swirlgate-web.service -p ActiveEnterTimestampMonotonic --value" "$SINCE"
    ok "the status verb knows the certificate and the token, and prints no token" \
       "/usr/sbin/swirlgate-priv cert-status | grep -q '\"secret_set\": true' && ! /usr/sbin/swirlgate-priv cert-status | grep -q '$TOKEN'"
    # A failure keeps what is served: a wrong token and a new name (so a new lineage is needed).
    local GOOD; GOOD=$(served)
    printf '%s\n' "not-a-real-token-0123456789" | /usr/sbin/swirlgate-priv acme-secret cloudflare >/dev/null
    sed -i "s/^name = .*/name = \"other-$NAME\"/" $BENCH/acme.toml
    $CTL apply --window 300 $BENCH/acme.toml >/dev/null && $CTL confirm >/dev/null
    OUT=$(/usr/sbin/swirlgate-priv cert-renew 2>&1) && echo "FAIL  a wrong token was accepted" && FAILS=$((FAILS+1))
    ok "a failed issuance says why" "/usr/sbin/swirlgate-priv cert-status | grep -q '\"ok\": false'"
    eq "and the console still serves the certificate it had" "served" "$GOOD"
    ok "doctor warns about it (console-cert)" "$CTL doctor --json | grep -A2 '\"console-cert\"' | grep -q '\"warn\"'"
    # Back to the self-signed certificate.
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    wait_for 60 "[ \"\$(served)\" = \"$ORIG\" ]"
    ok "without [console] the install-time certificate is served again" "[ \"\$(served)\" = \"$ORIG\" ]"
    rm -f /etc/swirlgate/acme.secret
    certbot delete --cert-name swirlgate-console --non-interactive >/dev/null 2>&1
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

crowdsec_config() {   # bench.toml + ssh, the console and a port forward open on wan, + [crowdsec] ($1)
    cat $BENCH/bench.toml
    printf '\n[[rule]]\nname = "wan-ssh"\nsrc = "wan"\nproto = "tcp"\ndest_port = "22,8443"\ntarget = "accept"\n'
    printf '\n[[redirect]]\nname = "fwd-ssh"\nproto = "tcp"\nsrc_dport = "2222"\ndest_ip = "192.168.50.6"\ndest_port = "22"\n'
    printf '\n[crowdsec]\ncommunity = "off"\nban = "30m"\nsources = ["sshd", "console"]\nallow = ["198.51.100.14"]\n%s\n' "$1"
}
cs_in_set() { nft list set inet swirlgate_crowdsec ban_v4 | grep -qw "$1"; }
cs_wan_config() {   # crowdsec_config ($1), the wan network an uplink again, + [canary] with the lines in $2
    crowdsec_config "$1" | sed 's|^address = "100.64.0.2/30"$|&\ngateway = "100.64.0.1"|'
    printf '\n[canary]\n%s\n' "$2"
}
# the uplink's gateway brings a default route into the fake upstream: the test machine's own must stay the only one
cs_wan_apply() { cs_apply "$1"; ip route del default via 100.64.0.1 2>/dev/null; true; }
cs_udp_from() {   # source, port: three datagrams from the up netns
    in_ up python3 -c "import socket
s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('$1', 0))
for _ in range(3): s.sendto(b'x', ('100.64.0.2', $2))"
}
cs_touch() { in_ up timeout 5 nc -z -w2 -s "$1" 100.64.0.2 "$2" >/dev/null 2>&1; true; }
cs_flood() {   # count: that many SYNs to a decoy port from the up netns, each from another forged source in 198.18.0.0/24
    in_ up python3 - "$1" <<'PY'
import socket, struct, sys
def csum(b):
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
out, dst = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW), socket.inet_aton("100.64.0.2")
for i in range(1, int(sys.argv[1]) + 1):
    src = socket.inet_aton(f"198.18.0.{i}")
    tcp = lambda c: struct.pack("!HHIIBBHHH", 40000 + i, 2323, 1, 0, 5 << 4, 2, 64240, c, 0)
    seg = tcp(csum(src + dst + struct.pack("!BBH", 0, 6, 20) + tcp(0)))
    out.sendto(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, i, 0, 64, 6, 0, src, dst) + seg, ("100.64.0.2", 0))
PY
}
cs_explain() { timeout 60 cscli explain --type syslog --log "Jan  1 00:00:00 gw kernel: $1" 2>&1; }
cs_items_linked() { ls /etc/crowdsec/{parsers/s01-parse,parsers/s02-enrich,scenarios}/ | grep -c '^swirlgate-.*canary'; }
cs_logged() { journalctl -k --since "@$1" --no-pager | grep -q "swirlgate-canary-wan .*SRC=$2 "; }
cs_ssh_fail() {   # source address: eight invalid-user logins, as fast as sshd lets them
    for i in $(seq 1 8); do
        in_ up timeout 5 ssh -b "$1" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o ConnectTimeout=3 "nouser$i@100.64.0.2" true >/dev/null 2>&1
    done
}
cs_console_fail() {   # source address: eight wrong passwords at the console's login form
    for i in $(seq 1 8); do
        in_ up curl -sk --interface "$1" -m 5 -o /dev/null -H "Origin: https://100.64.0.2:8443" \
            -d "username=admin&password=wrong$i" https://100.64.0.2:8443/login
    done
}
cs_apply() { $CTL apply --window 300 "$1" >/dev/null && $CTL confirm >/dev/null; }
cs_community() {   # crowdsec_config ($2) with community = $1 instead of the off it writes
    crowdsec_config "$2" | sed "s/^community = \"off\"$/community = \"$1\"/"
}
CS_SECRET=/etc/swirlgate/sources/crowdsec/console.secret
CS_CREDS=/etc/crowdsec/online_api_credentials.yaml
CS_STASH_DIR=/var/lib/swirlgate-bench          # bench-owned, 0700: what a run borrows and gives back
CAPI_STASH=$CS_STASH_DIR/capi-credentials.yaml # this VM's one Central API identity, 0600 root
CS_SECRET_STASH=$CS_STASH_DIR/console.secret   # the Console enrollment secret, if the box has one, 0600

crowdsec_test() {   # CrowdSec add-on (dev/NOTES-crowdsec.md)
    # everything that reaches CrowdSec's Central API (CAPI) is opt-in with SWIRLGATE_BENCH_CAPI=1.
    # A pre-flight request then decides whether CAPI answers this IP at all: 400 means it read the empty
    # body (it answers), 403 means it refuses the IP before reading anything, and then every
    # CAPI part skips with that one line instead of failing a dozen checks.
    local capi=0 capi_why="set SWIRLGATE_BENCH_CAPI=1 to test against CrowdSec's Central API"
    # one Central API identity per test machine, kept in a bench-owned stash. Whatever the box already
    # had registered goes there at the start (so the "no registration at install" checks see an empty
    # live file) and comes back at the end, so a run never registers a second machine.
    mkdir -p $CS_STASH_DIR; chmod 700 $CS_STASH_DIR
    local capi_stashed=0 capi_login0="" capi_login1=""
    [ -f $CAPI_STASH ] && capi_stashed=1
    if [ -s $CS_CREDS ] && [ $capi_stashed -eq 0 ]; then
        cp -p $CS_CREDS $CAPI_STASH; chmod 600 $CAPI_STASH; capi_stashed=1
    fi
    : > $CS_CREDS                             # emptied, not removed: the vendor config.yaml names it and crowdsec will not start without it
    # the same for the Console enrollment secret — a box enrolled in an earlier run has one, and
    # the "no secret file" checks below need it out of the way. It comes back at the end.
    if [ -e $CS_SECRET ]; then mv $CS_SECRET $CS_SECRET_STASH; chmod 600 $CS_SECRET_STASH; fi

    if [ "${SWIRLGATE_BENCH_CAPI:-}" = 1 ]; then
        local code; code=$(curl -s -o /dev/null -w '%{http_code}' -m 15 -X POST \
            -H 'Content-Type: application/json' -d '{}' https://api.crowdsec.net/v3/watchers)
        if [ "$code" = 400 ]; then
            capi=1
        elif [ "$code" = 403 ]; then
            capi_why="CrowdSec's Central API refuses this IP (403)"
        else
            capi_why="CrowdSec's Central API did not answer as expected (http $code)"
        fi
    fi
    local since; since=$(date +%s)
    echo "== crowdsec add-on"
    dpkg -s openssh-client >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -q openssh-client >/dev/null 2>&1
    teardown >/dev/null; setup >/dev/null; install_units
    for a in 11 12 13 14 15; do in_ up ip addr add 198.51.100.$a/32 dev lo; done
    if ! dpkg -s crowdsec-firewall-bouncer-nftables >/dev/null 2>&1; then
        # on a box with no [crowdsec] the engine stays off, so any cscli call that needs the local
        # API waits it out (minutes). The install must finish in well under that.
        local t0=$SECONDS
        ok "addon-install through the root helper" "/usr/sbin/swirlgate-priv addon-install crowdsec | grep -q '\"installed\": true'"
        local dt=$(( SECONDS - t0 ))
        ok "addon-install finishes on a box with no [crowdsec] in under 90 s (took $dt s)" "[ $dt -lt 90 ]"
    else
        skip "addon-install (already installed: run on a fresh snapshot to test it)"
    fi
    no "with no [crowdsec] the engine does not run" "systemctl is-active crowdsec.service"
    no "nor the bouncer" "systemctl is-active crowdsec-firewall-bouncer.service"
    ok "the package configured cleanly" "dpkg -s crowdsec-firewall-bouncer-nftables | grep -q 'Status: install ok installed'"
    no "no Central API registration at install" "test -s /etc/crowdsec/online_api_credentials.yaml"
    ok "swirlgate's console parser is linked" "cscli parsers list -o raw | grep -q swirlgate/console-logs"

    crowdsec_config 'portscan = ["wan"]' > $BENCH/cs.toml
    cs_apply $BENCH/cs.toml
    dhcp c_home >/dev/null 2>&1; dhcp c_srv1 >/dev/null 2>&1
    cscli decisions delete --all >/dev/null 2>&1
    ok "engine up" "wait_for 30 systemctl is-active --quiet crowdsec.service"
    ok "bouncer up" "wait_for 30 systemctl is-active --quiet crowdsec-firewall-bouncer.service"
    ok "its table is there" "nft list table inet swirlgate_crowdsec"
    ok "the allow set has the inside networks and the allow entry" "nft list set inet swirlgate_crowdsec allow_v4 | grep -q 192.168.40.0/24 && nft list set inet swirlgate_crowdsec allow_v4 | grep -q 198.51.100.14"
    ok "the swirlgate allowlist has them too" "cscli allowlists inspect swirlgate -o json | grep -q 198.51.100.14"
    no "the hub's private-address whitelist is not installed" "cscli parsers list | grep -q crowdsecurity/whitelists"
    ok "the LAPI listens on loopback only" "ss -lnt | grep -q '127.0.0.1:8080'"
    no "doctor does not flag CrowdSec's listeners" "swirlgate doctor | grep '^WARN  listen' | grep -q crowdsec"
    ok "before: the attacker reaches ssh" "in_ up nc -z -w3 -s 198.51.100.11 100.64.0.2 22"
    ok "before: and the port forward" "in_ up nc -z -w3 -s 198.51.100.11 100.64.0.2 2222"

    echo "== sshd"
    cs_ssh_fail 198.51.100.11
    ok "ssh brute force → ban" "wait_for 30 cs_in_set 198.51.100.11"
    no "the banned address no longer reaches ssh" "in_ up nc -z -w3 -s 198.51.100.11 100.64.0.2 22"
    no "nor the port forward" "in_ up nc -z -w3 -s 198.51.100.11 100.64.0.2 2222"
    ok "another address still does" "in_ up nc -z -w3 -s 198.51.100.13 100.64.0.2 22"
    ok "outbound off: home still reaches the banned address" "in_ c_home nc -z -w3 198.51.100.1 80"
    cs_ssh_fail 198.51.100.14
    sleep 5
    no "an allow-listed address is never banned" "cs_in_set 198.51.100.14"
    for i in $(seq 1 8); do in_ c_home timeout 5 ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=3 "nouser$i@192.168.40.1" true >/dev/null 2>&1; done
    sleep 5
    no "an inside address is never banned" "cscli alerts list -o json | grep -q 192.168.40."

    echo "== console"
    cs_console_fail 198.51.100.12
    ok "console password guessing → ban" "wait_for 30 cs_in_set 198.51.100.12"
    ok "by swirlgate's scenario" "cscli alerts list -o json | grep -q swirlgate/console-bf"

    echo "== port scan"
    in_ up python3 $REPO/tests/vm/scan.py 198.51.100.13 100.64.0.2 3000 40
    ok "the drops are logged" "journalctl -k --since '-2min' --no-pager | grep -q 'swirlgate-drop .*SRC=198.51.100.13'"
    ok "port scan → ban" "wait_for 40 cs_in_set 198.51.100.13"

    echo "== apply, rollback, unban"
    cs_apply $BENCH/cs.toml
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null 2>&1; $CTL rollback >/dev/null 2>&1; sleep 3
    ok "bans survive an unrelated apply and a rollback" "cs_in_set 198.51.100.11 && cs_in_set 198.51.100.12"
    cscli decisions delete --ip 198.51.100.11 >/dev/null
    ok "cscli unban → the set lets it go" "wait_for 15 '! cs_in_set 198.51.100.11'"
    ok "and it reaches ssh again" "in_ up nc -z -w3 -s 198.51.100.11 100.64.0.2 22"
    ok "swirlgate-priv crowdsec-unban answers ok" "swirlgate priv crowdsec-unban 198.51.100.12 | grep -q '\"ok\": true'"
    ok "unban through the root helper" "wait_for 15 '! cs_in_set 198.51.100.12'"
    no "it refuses something that is not an address" "swirlgate priv crowdsec-unban -- '--all'"
    ok "crowdsec-status answers with the bans" "swirlgate priv crowdsec-status | grep -q '\"bans\"'"

    echo "== outbound on"
    cscli decisions add --ip 198.51.100.1 -d 10m -R bench >/dev/null
    crowdsec_config 'portscan = ["wan"]
outbound = true' > $BENCH/cs-out.toml
    cs_apply $BENCH/cs-out.toml
    ok "the decision is in the set" "wait_for 15 cs_in_set 198.51.100.1"
    no "outbound on: home cannot reach a banned address" "in_ c_home nc -z -w3 198.51.100.1 80"
    cs_apply $BENCH/cs.toml
    ok "outbound off again: it can" "in_ c_home nc -z -w3 198.51.100.1 80"

    echo "== restarts"
    systemctl restart crowdsec-firewall-bouncer.service; sleep 5
    ok "a bouncer restart refills the set" "cs_in_set 198.51.100.1"
    nft delete table inet swirlgate_crowdsec
    rm -f /run/swirlgate/crowdsec/table.nft
    cs_apply $BENCH/cs.toml
    ok "a lost table comes back with an apply, bans and all" "wait_for 20 cs_in_set 198.51.100.1"
    sed -i 's/allow = \["198.51.100.14"\]/allow = []/' $BENCH/cs.toml
    cs_apply $BENCH/cs.toml
    no "an allow entry removed from the config leaves the allowlist" "cscli allowlists inspect swirlgate -o json | grep -q 198.51.100.14"
    no "and the nft set" "nft list set inet swirlgate_crowdsec allow_v4 | grep -q 198.51.100.14"

    echo "== sandbox"
    sandboxed crowdsec.service 0000000000000004 root
    sandboxed crowdsec-firewall-bouncer.service 0000000000001000 root
    local u
    # the control: with the two sockets back, the same command from inside the engine's namespace gets its unit
    local drop=/run/systemd/system/crowdsec.service.d
    install -d $drop; printf '[Service]\nInaccessiblePaths=\n' > $drop/90-bench.conf
    systemctl daemon-reload; systemctl restart crowdsec.service
    ok "the control: without them hidden it can" \
       "nsenter -t $(systemctl show -p MainPID --value crowdsec.service) -m -- systemd-run --wait --quiet true"
    rm -rf $drop; systemctl daemon-reload; systemctl restart crowdsec.service crowdsec-firewall-bouncer.service; sleep 5
    for u in crowdsec.service crowdsec-firewall-bouncer.service; do
        no "$u: systemd cannot be asked for an unrestricted unit from inside it" \
           "nsenter -t $(systemctl show -p MainPID --value $u) -m -- systemd-run --wait --quiet true"
        no "$u: nor over the system bus" \
           "nsenter -t $(systemctl show -p MainPID --value $u) -m -- busctl --system --no-pager list"
    done
    eq "the engine's hub step before start succeeded" \
       "systemctl show -p ExecStartPre crowdsec.service | grep -c 'crowdsec_sync.*status=0'" "1"
    ok "the engine reloads" "systemctl reload crowdsec.service && sleep 3 && systemctl is-active -q crowdsec.service"
    ok "the hub update unit runs" "systemctl start crowdsec-hubupdate.service"
    # The vendor's maintainer scripts restart and reconfigure on every install. apt may configure the bouncer while the
    # engine is still stopped, which fails the bouncer's start whatever sandbox it has: the second pass finishes it.
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 install --reinstall -y -q crowdsec crowdsec-firewall-bouncer-nftables >/dev/null 2>&1 || true
    wait_for 60 systemctl is-active --quiet crowdsec.service
    ok "both packages reinstall with the drop-ins in place" "DEBIAN_FRONTEND=noninteractive dpkg --configure -a"
    ok "the engine is up after it" "wait_for 60 systemctl is-active --quiet crowdsec.service"
    ok "and the bouncer" "wait_for 60 systemctl is-active --quiet crowdsec-firewall-bouncer.service"
    refusals crowdsec.service $since
    refusals crowdsec-firewall-bouncer.service $since

    echo "== canary: decoy ports towards the internet"
    local a from started notify_was wan_key='wan_tcp_ports = "2323,3389"'
    started=$(date +%s)
    # the sender stays still, so that a notice this block causes is in the spool to be seen
    notify_was=$(systemctl is-active swirlgate-notify.timer)
    systemctl stop swirlgate-notify.timer swirlgate-notify.service 2>/dev/null
    rm -f /var/lib/swirlgate/notify/spool/*.json
    for a in 21 22 23 24; do in_ up ip addr add 198.51.100.$a/32 dev lo 2>/dev/null; done
    for a in 14 21 22 23 24; do cscli decisions delete --ip 198.51.100.$a >/dev/null 2>&1; done
    rm -f /var/lib/swirlgate/canary.json
    cs_wan_config '' "$wan_key" > $BENCH/cs-canary.toml
    cs_wan_apply $BENCH/cs-canary.toml
    ok "the log rule is in the wan zone's input chain" "nft list chain inet swirlgate input_wan | grep -q swirlgate-canary-wan"
    ok "the kernel journal is acquired for it" "grep -q _TRANSPORT=kernel /run/swirlgate/crowdsec/acquis.d/canary.yaml"
    ok "the parsers are loaded" "cscli parsers list -o raw | grep -q swirlgate/wan-canary-logs && cscli parsers list -o raw | grep -q swirlgate/wan-canary-whitelist"
    ok "the scenario is loaded" "cscli scenarios list -o raw | grep -q swirlgate/wan-canary"
    ok "engine up with them" "wait_for 30 systemctl is-active --quiet crowdsec.service"
    ok "the uplink's gateway is in the allowlist" "cscli allowlists inspect swirlgate -o json | grep -q 100.64.0.1"
    sleep 5    # the journal reader of a restarted engine starts at its end
    from=$(date +%s)
    cs_udp_from 198.51.100.22 2323
    cs_touch 198.51.100.21 2323
    ok "a TCP attempt at a decoy port is logged" "wait_for 10 cs_logged $from 198.51.100.21"
    ok "and its source is banned: the bouncer's set has it" "wait_for 30 cs_in_set 198.51.100.21"
    ok "by swirlgate's scenario" "cscli alerts list -o json | grep -q swirlgate/wan-canary"
    no "the banned source no longer reaches ssh" "in_ up nc -z -w3 -s 198.51.100.21 100.64.0.2 22"
    no "a UDP datagram to a decoy port is not logged" "cs_logged $from 198.51.100.22"
    no "nor banned" "cs_in_set 198.51.100.22"
    from=$(date +%s)
    cs_touch 198.51.100.14 3389
    cs_touch 10.9.0.2 3389
    cs_touch 198.51.100.24 81
    ok "an allow-listed source's touch is logged" "wait_for 10 cs_logged $from 198.51.100.14"
    ok "a private source's too" "wait_for 10 cs_logged $from 10.9.0.2"
    sleep 10
    no "the allow-listed source is not banned" "cs_in_set 198.51.100.14"
    no "nor the private one" "cs_in_set 10.9.0.2"
    no "a port that is no decoy bans nothing" "cs_in_set 198.51.100.24"
    systemctl start swirlgate-canary.service
    eq "the internet side is one audit row" "python3 -c 'import sqlite3; print(sqlite3.connect(\"/var/lib/swirlgate/console/swirlgate.db\").execute(\"select count(*) from audit where actor = ? and at >= $started\", (\"canary-wan\",)).fetchone()[0])'" "1"
    no "and no notice was queued for it" "grep -rqs swirlgate-canary /var/lib/swirlgate/notify/spool"
    eq "the reader did not fail" "systemctl show -p Result --value swirlgate-canary.service" "success"
    cs_touch 198.51.100.24 2323
    wait_for 10 cs_logged $started 198.51.100.24; sleep 2
    systemctl start swirlgate-canary.service
    eq "a later source the same day adds no row" "python3 -c 'import sqlite3; print(sqlite3.connect(\"/var/lib/swirlgate/console/swirlgate.db\").execute(\"select count(*) from audit where actor = ? and at >= $started\", (\"canary-wan\",)).fetchone()[0])'" "1"
    ok "it waits in the state, which the console's user can read" "setpriv --reuid=swirlgate --regid=swirlgate --clear-groups python3 -c 'import json,sys; sys.exit(not json.load(open(\"/var/lib/swirlgate/canary.json\"))[\"wan\"][\"attempts\"])'"
    no "still no notice" "grep -rqs swirlgate-canary /var/lib/swirlgate/notify/spool"
    [ "$notify_was" = active ] && systemctl start swirlgate-notify.timer
    ok "the internet side is a canary hit" "python3 -c 'import sqlite3,sys; r=sqlite3.connect(\"/var/lib/swirlgate/console/swirlgate.db\").execute(\"select detail from audit where action = ? and actor = ?\", (\"canary.hit\", \"canary-wan\")).fetchall(); sys.exit(not any(\"198.51.100.21\" in x[0] for x in r))'"
    ok "doctor is content with the canary" "swirlgate doctor | grep -q '^OK  *canary .*internet-side'"

    local hit='swirlgate-canary-wan IN=x SRC=203.0.113.9 DST=1.1.1.1 PROTO=TCP SPT=1 DPT=1' flood
    ok_saw "the firewall's own line reaches the scenario" "cs_explain '$hit' | grep -q '🟢 swirlgate/wan-canary$'" "cs_explain '$hit'"
    no "the same text as the name of a USB device reaches neither the parser nor the scenario" \
       "cs_explain 'usb 1-1: Product: $hit' | grep -q '🟢 swirlgate/wan-canary'"
    no "nor does the text after a line break in such a name, as the journal prints it" \
       "cscli explain --type syslog --log '                Jan  1 00:00:00 gw kernel: $hit' 2>&1 | grep -q '🟢 swirlgate/wan-canary$'"

    # what goes live first: with an allowlist that cannot be written the scenario stays out, and the next run links it
    rm -f /etc/crowdsec/parsers/s01-parse/swirlgate-canary.yaml /etc/crowdsec/parsers/s02-enrich/swirlgate-canary-whitelist.yaml \
          /etc/crowdsec/scenarios/swirlgate-wan-canary.yaml
    # not under /run: nothing can be run from there, and the search would go on to the real cscli
    local SHIM; SHIM=$(mktemp -d /var/tmp/swirlgate-bench-shim.XXXXXX)
    printf '#!/bin/sh\ncase "$*" in *allowlists*) exit 1 ;; esac\nexec %s "$@"\n' "$(command -v cscli)" > $SHIM/cscli
    chmod 755 $SHIM $SHIM/cscli
    ok "an allowlist that cannot be written is said" "PATH=$SHIM:$PATH python3 -m swirlgate.crowdsec_sync --bouncer-key 2>&1 | grep -q 'ban nothing yet'"
    eq "and nothing of the decoy is linked" "cs_items_linked" "0"
    rm -rf $SHIM
    ok "the next run writes it" "python3 -m swirlgate.crowdsec_sync --bouncer-key"
    eq "and links the parsers and the scenario" "cs_items_linked" "3"
    ok "engine up with them again" "wait_for 30 systemctl is-active --quiet crowdsec.service"
    sleep 25    # the journal reader is at its end, and the limit for all sources is full again

    # the firewall drops a source it has no way back to on that uplink before any rule sees it: the forged ones get one
    local WANDEV; WANDEV=$(ip -o route get 100.64.0.1 | sed -n 's/.* dev \([^ ]*\).*/\1/p')
    ip route replace 198.18.0.0/24 via 100.64.0.1 dev "$WANDEV"
    from=$(date +%s)
    cs_flood 100
    sleep 10
    ip route del 198.18.0.0/24 via 100.64.0.1 dev "$WANDEV"
    flood=$(journalctl -k --since "@$from" --no-pager | grep -c 'swirlgate-canary-wan .*SRC=198\.18\.0\.')
    ok "of 100 forged sources at once some are logged (saw $flood)" "[ $flood -ge 10 ]"
    ok "and at most the 20 at once plus one a second (saw $flood)" "[ $flood -le 32 ]"
    ok "no more of them are banned than were logged" "[ \$(nft list set inet swirlgate_crowdsec ban_v4 | grep -o '198\.18\.0\.[0-9]*' | sort -u | wc -l) -le $flood ]"
    cscli decisions delete --scenario swirlgate/wan-canary >/dev/null 2>&1

    cs_wan_config 'outbound = true' "$wan_key" > $BENCH/cs-canary-out.toml
    ok "together with outbound = true it is refused, both named" "$CTL validate $BENCH/cs-canary-out.toml 2>&1 | grep 'canary.wan_tcp_ports' | grep -q 'crowdsec.outbound'"

    cs_wan_config 'portscan = ["wan"]' "$wan_key" > $BENCH/cs-canary-scan.toml
    cs_wan_apply $BENCH/cs-canary-scan.toml
    no "with portscan on, the journal is acquired once" "test -e /run/swirlgate/crowdsec/acquis.d/canary.yaml"
    wait_for 30 systemctl is-active --quiet crowdsec.service; sleep 5
    cs_touch 198.51.100.23 2323
    ok "and a decoy port still bans, the hub's iptables parser beside swirlgate's" "wait_for 30 cs_in_set 198.51.100.23"

    cs_wan_config '' 'wan_tcp_ports = "2323"' | sed '/^\[crowdsec\]$/,/^\[canary\]$/{/^\[canary\]$/!d}' > $BENCH/canary-only.toml
    cs_wan_apply $BENCH/canary-only.toml
    ok "without CrowdSec the doctor says nothing will ban" "swirlgate doctor | grep '^WARN  *canary' | grep -q 'nothing will ban'"

    cs_wan_config '' 'tcp_ports = "2323"
networks = ["home"]' > $BENCH/cs-canary-off.toml
    cs_wan_apply $BENCH/cs-canary-off.toml
    no "the key off: no log rule" "nft list chain inet swirlgate input_wan | grep -q swirlgate-canary-wan"
    no "no acquisition" "test -e /run/swirlgate/crowdsec/acquis.d/canary.yaml"
    no "and the parsers and scenario are unlinked" "ls /etc/crowdsec/parsers/s01-parse/swirlgate-canary.yaml /etc/crowdsec/parsers/s02-enrich/swirlgate-canary-whitelist.yaml /etc/crowdsec/scenarios/swirlgate-wan-canary.yaml 2>/dev/null | grep -q ."
    ok "the engine still runs" "wait_for 30 systemctl is-active --quiet crowdsec.service"
    for a in 21 23; do cscli decisions delete --ip 198.51.100.$a >/dev/null 2>&1; done
    rm -f /var/lib/swirlgate/canary.json
    cs_apply $BENCH/cs.toml

    echo "== removal"
    cs_apply $BENCH/bench.toml
    no "without the section the engine stops" "systemctl is-active crowdsec.service"
    no "and the bouncer" "systemctl is-active crowdsec-firewall-bouncer.service"
    no "and the table is gone" "nft list table inet swirlgate_crowdsec"
    no "and the .local overrides" "test -e /etc/crowdsec/config.yaml.local"
    no "nothing was ever registered with the Central API" "test -s /etc/crowdsec/online_api_credentials.yaml"

    # the Console blocklists switch. These run after the removal checks above,
    # because community = "share" registers this box with the Central API — and it only does that with
    # SWIRLGATE_BENCH_CAPI=1, when CAPI answered this IP in the pre-flight above.
    cs_community share '' > $BENCH/cs-bl.toml
    cs_community share 'blocklists = false' > $BENCH/cs-bl-off.toml
    cs_community off '' > $BENCH/cs-bl-none.toml
    if [ $capi -eq 0 ]; then
        skip "Console blocklists ($capi_why)"
        skip "decisions, one row per list ($capi_why)"
        cs_apply $BENCH/cs-bl-none.toml   # community = off: the timing checks below work with it
        wait_for 30 systemctl is-active --quiet crowdsec.service
    else
        # this VM's own Central API identity goes back into the live file before the first share
        # apply, so crowdsec_sync sees a registered box and does not register a second machine. With no
        # stash, that one apply registers, and its result becomes the stash (below).
        if [ -f $CAPI_STASH ]; then cp -p $CAPI_STASH $CS_CREDS; chmod 600 $CS_CREDS; fi
        capi_login0=$(grep -m1 '^[[:space:]]*login:' $CS_CREDS || true)

        echo "== Console blocklists"
        cs_apply $BENCH/cs-bl.toml
        ok "share, blocklists left at its default: pull.blocklists is on" "grep -q 'blocklists: true' /etc/crowdsec/config.yaml.local"
        ok "engine up with the Central API on" "wait_for 30 systemctl is-active --quiet crowdsec.service"
        cs_apply $BENCH/cs-bl-off.toml
        ok "blocklists = false: pull.blocklists is off" "grep -q 'blocklists: false' /etc/crowdsec/config.yaml.local"
        ok "engine still up" "wait_for 30 systemctl is-active --quiet crowdsec.service"
        # community = "off" and no blocklists key: the default (true) must not reach the file, the
        # Console's lists come through the Central API, which is off here.
        cs_apply $BENCH/cs-bl-none.toml
        ok "off with no blocklists key: still false" "grep -q 'blocklists: false' /etc/crowdsec/config.yaml.local"
        ok "engine up with the Central API off" "wait_for 30 systemctl is-active --quiet crowdsec.service"

        echo "== decisions, one row per list"
        # crowdsec-status answers lists ([{name, count, last}]) and capi.enrolled.
        cs_apply $BENCH/cs-bl.toml      # community = share again, so the community list is pulled
        ok "crowdsec-status answers lists as an array" "/usr/sbin/swirlgate-priv crowdsec-status | jq -e '.lists | type == \"array\"'"
        ok "and capi says whether the box is enrolled" "/usr/sbin/swirlgate-priv crowdsec-status | jq -e '.capi | has(\"enrolled\")'"
    fi

    # jq is not a swirlgate dependency; the test machine reaches the real internet on eth0, so install it
    # if the image lacks it. The timing checks below use it whether or not the CAPI parts ran.
    command -v jq >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y -q jq >/dev/null 2>&1

    echo "== how long the CrowdSec page's call takes"
    # status() sends its six cscli calls at once, takes the counts from metrics and keeps the two answers
    # from CrowdSec's servers for 5 minutes, so the call is one round trip. A test VM is slow:
    # the ceiling here is 1.5 s.
    swirlgate priv crowdsec-status >/dev/null 2>&1              # the first one fills the capi cache
    local t0=$(date +%s%N)
    swirlgate priv crowdsec-status >/dev/null 2>&1
    local dt=$(( ( $(date +%s%N) - t0 ) / 1000000 ))
    ok "crowdsec-status answers in under 1.5 s (took $dt ms)" "[ $dt -lt 1500 ]"
    ok "and its list rows carry counts, not addresses" "swirlgate priv crowdsec-status | jq -e '.lists | all(.count | type == \"number\")'"
    # cscli's own wording is what _enrolled() reads, and it has changed between releases: print it
    # once so the run shows what this cscli says (its output names the machine, it holds no secret).
    echo "      cscli capi status: $(cscli capi status 2>&1)"

    echo "== enrollment refusals"
    # the key is checked before cscli runs, so a bad key never touches the Central API and never
    # leaves the secret file behind. The key is never printed: check the exit code and the error.
    # the key check comes first in the verb, so all of this works with community = off — the
    # share apply below (which does reach CAPI) only happens when the CAPI parts are on.
    cs_apply $BENCH/cs-bl-none.toml
    [ $capi -eq 1 ] && cs_apply $BENCH/cs-bl.toml   # share: only when the CAPI parts are on
    eq "a short key is refused with exit 2" "/usr/sbin/swirlgate-priv crowdsec-enroll <<< short >/dev/null; echo \$?" 2
    ok "and the error says what a key looks like" "/usr/sbin/swirlgate-priv crowdsec-enroll <<< short | grep -q 'letters and digits'"
    no "no secret file after a refused key" "test -e $CS_SECRET"
    # A well-formed key with community = off: enrollment goes through the Central API, so it is
    # refused before cscli runs (the file must not be written either).
    cs_apply $BENCH/cs-bl-none.toml
    eq "a good key with community off is refused with exit 2" "/usr/sbin/swirlgate-priv crowdsec-enroll <<< ABCDEFGHIJ0123456789 >/dev/null; echo \$?" 2
    ok "and the error names community" "/usr/sbin/swirlgate-priv crowdsec-enroll <<< ABCDEFGHIJ0123456789 | grep -q 'set community to share or receive'"
    no "and no secret file" "test -e $CS_SECRET"

    echo "== a real enrollment (needs SWIRLGATE_BENCH_CAPI=1 and SWIRLGATE_BENCH_CS_KEY)"
    # Optional: SWIRLGATE_BENCH_CS_KEY is the enrollment key the Console shows (Machines → Enroll a
    # machine). It is never echoed and never an argument; the key stays out of this run's output.
    if [ $capi -eq 0 ]; then
        skip "real enrollment ($capi_why)"
    elif [ -z "${SWIRLGATE_BENCH_CS_KEY:-}" ]; then
        skip "no Console key (set SWIRLGATE_BENCH_CS_KEY to test enrollment for real)"
    else
        cs_apply $BENCH/cs-bl.toml
        local out rc
        out=$(printf '%s\n' "$SWIRLGATE_BENCH_CS_KEY" | /usr/sbin/swirlgate-priv crowdsec-enroll); rc=$?
        ok "the verb accepts a real key (exit 0)" "test $rc -eq 0"
        ok "its answer says enrolled" "printf '%s' \"\$out\" | jq -e '.enrolled == true'"
        eq "the secret file is 0600 root" "stat -c '%a %U' $CS_SECRET" "600 root"
        ok "the verb's own answer does not carry the key" "! printf '%s' \"\$out\" | grep -qF \"\$SWIRLGATE_BENCH_CS_KEY\""
        ok "and the engine's journal does not either" "! journalctl -u crowdsec --since '-2min' --no-pager | grep -qF \"\$SWIRLGATE_BENCH_CS_KEY\""
        # crowdsec 1.8.2 lists no console_management option in the table; its JSON says it as
        # console.decision_management
        ok "console management stayed off" "cscli console status -o json | jq -e '.console.decision_management == false'"
        # what cscli says about the Console, with the key filtered out in case it repeats it
        echo "      cscli console status: $(cscli console status 2>&1 | sed "s|$SWIRLGATE_BENCH_CS_KEY|…|g")"
        rm -f $CS_SECRET          # the key is the owner's: do not leave it on the bench
    fi

    # the counter — the live credentials file's login before the first CAPI apply and after the
    # last. A box that came in with an identity must still have that same one: at most one registration
    # per run, and none at all when the stash existed.
    if [ $capi -eq 1 ]; then
        capi_login1=$(grep -m1 '^[[:space:]]*login:' $CS_CREDS || true)
        [ -s $CS_CREDS ] && [ ! -f $CAPI_STASH ] && { cp -p $CS_CREDS $CAPI_STASH; chmod 600 $CAPI_STASH; }
        ok "registered at most once" "[ $capi_stashed -eq 0 ] || [ \"$capi_login1\" = \"$capi_login0\" ]"
        echo "      CAPI registrations this run: $([ "$capi_login1" = "$capi_login0" ] && echo 0 || echo 1)"
    fi

    # Leave the box as the suite found it: the section off again, and the Central API credentials put
    # back from the stash — the test machine keeps one identity instead of registering a new machine on
    # every run (an instance registered on app.crowdsec.net is removed there by the owner; the test machine
    # reaches the real internet through eth0).
    cs_apply $BENCH/bench.toml
    if [ -f $CAPI_STASH ]; then
        cp -p $CAPI_STASH $CS_CREDS; chmod 600 $CS_CREDS   # the VM's one identity, back where crowdsec reads it
    else
        : > $CS_CREDS   # nothing was ever registered here: emptied, not removed — the vendor config.yaml names it and crowdsec will not start without it
    fi
    # and the Console enrollment secret goes back where the owner left it (the real-enrollment part
    # above removed the file it wrote: the key is the owner's, it does not stay on the bench).
    if [ -e $CS_SECRET_STASH ]; then mv $CS_SECRET_STASH $CS_SECRET; chmod 600 $CS_SECRET; fi
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

counters_test() {   # per-network and per-device byte counters
    echo "== traffic counters"
    teardown >/dev/null; setup >/dev/null; install_units
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    dhcp c_home >/dev/null 2>&1
    local mac; mac=$(in_ c_home cat /sys/class/net/c0/address)
    in_ up sh -c "timeout 15 nc -l 198.51.100.1 9000 >/dev/null 2>&1 &"; sleep 1
    in_ c_home sh -c "head -c 2000000 /dev/zero | nc -w3 -q1 198.51.100.1 9000" >/dev/null 2>&1
    local out; out=$(swirlgate priv counters)
    ok "home's out counter saw the upload (over 2 MB)" "echo '$out' | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(d[\"networks\"][\"home\"][\"out\"] < 2000000)'"
    ok "wan's in counter saw it leave" "echo '$out' | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(d[\"networks\"][\"wan\"][\"in\"] < 2000000)'"
    ok "c_home's MAC has its own counter" "echo '$out' | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(not any(x[\"mac\"] == \"$mac\" and x[\"bytes\"] > 2000000 for x in d[\"devices\"]))'"
    no "iot moved nothing" "echo '$out' | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(d[\"networks\"][\"iot\"][\"out\"] == 0)'"
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    ok "an apply that changes nothing keeps the table (and its counts)" "swirlgate priv counters | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(d[\"networks\"][\"home\"][\"out\"] < 2000000)'"
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

updates_test() {   # the pending list, the transient-unit upgrade, hooks, interrupted, reboot
    echo "== updates (local file: repo, no network)"
    APTREPO=/var/lib/swirlgate-bench-apt STATE=/var/lib/swirlgate/upgrade
    HOOKS=/usr/lib/swirlgate/upgrade.d SRC=/etc/apt/sources.list.d/swirlgate-bench.list
    UPD_TMP=$(mktemp -d)
    cleanup_updates() {
        systemctl stop swirlgate-upgrade.service >/dev/null 2>&1 || true
        rm -f "$SRC" "$HOOKS/pre/90-bench-fail" "$HOOKS/pre/90-bench-sleep" "$HOOKS/pre/90-bench-hold" \
              /run/reboot-required /run/reboot-required.pkgs
        rm -rf "$APTREPO" "$UPD_TMP"
        rm -f "$STATE/current.json" "$STATE/apt.out"   # left on purpose by a killed run
        apt-get update -q >/dev/null 2>&1 || true     # the lists without our test source again
        dpkg -r swirlgate-bench-dummy >/dev/null 2>&1 || true
    }
    trap cleanup_updates EXIT
    install_units
    if ! command -v dpkg-scanpackages >/dev/null; then
        echo "SKIP  the updates suite needs dpkg-dev (dpkg-scanpackages) on the bench"
        return 0
    fi
    # the runner script and the hook directories: from the .deb normally, from the repo if not
    if [ ! -x /usr/lib/swirlgate/upgrade ]; then
        install -d /usr/lib/swirlgate "$HOOKS/pre" "$HOOKS/post"
        install -m 755 "$REPO/packaging/lib/upgrade" /usr/lib/swirlgate/upgrade
    fi
    install -d "$HOOKS/pre" "$HOOKS/post"

    build_dummy() {   # version — a package that does nothing, dpkg-deb only, no network
        local d="$UPD_TMP/dummy-$1"
        mkdir -p "$d/DEBIAN"
        printf 'Package: swirlgate-bench-dummy\nVersion: %s\nArchitecture: all\nMaintainer: swirlgate bench <bench@swirlgate.test>\nPriority: optional\nDescription: a package that does nothing\n The updates bench suite needs one that can be upgraded.\n' "$1" > "$d/DEBIAN/control"
        dpkg-deb --root-owner-group --build "$d" "$APTREPO/swirlgate-bench-dummy_$1_all.deb" >/dev/null
    }
    rescan() {   # a flat file: repo needs its own index: Packages + a Release apt can check
        ( cd "$APTREPO"
          dpkg-scanpackages . /dev/null > Packages
          printf 'Origin: swirlgate-bench\nLabel: swirlgate-bench\nSuite: bench\nCodename: bench\nSHA256:\n' > Release
          printf ' %s %d %s\n' "$(sha256sum Packages | cut -d" " -f1)" "$(stat -c %s Packages)" "Packages" >> Release
        )
        printf 'deb [trusted=yes] file:%s ./\n' "$APTREPO" > "$SRC"    # trusted only for this test source
        ok "the package lists refreshed" "$CTL priv updates-refresh >/dev/null"
    }

    mkdir -p "$APTREPO"
    build_dummy 1.0
    dpkg -i "$APTREPO/swirlgate-bench-dummy_1.0_all.deb" >/dev/null
    build_dummy 1.1
    rescan

    echo "-- 1. the pending list"
    ok "status lists swirlgate-bench-dummy 1.0 -> 1.1, not security" \
       "$CTL priv updates-status | python3 -c 'import json,sys; d=json.load(sys.stdin); p=[x for x in d[\"pending\"] if x[\"name\"]==\"swirlgate-bench-dummy\"]; sys.exit(not (p and p[0][\"from\"]==\"1.0\" and p[0][\"to\"]==\"1.1\" and not p[0][\"security\"]))'"
    ok "and its errors list is empty" \
       "$CTL priv updates-status | python3 -c 'import json,sys; sys.exit(json.load(sys.stdin)[\"errors\"] != [])'"

    wait_unit() {   # the transient unit, up to 10 minutes (an upgrade is the whole set)
        local n=0
        # a oneshot unit is "activating" while its script runs, never "active"
        while case $(systemctl is-active swirlgate-upgrade.service) in active|activating|deactivating) true ;; *) false ;; esac; do
            n=$((n+1)); [ $n -gt 600 ] && return 1; sleep 1
        done
        return 0
    }

    echo "-- 2. the upgrade in the transient unit"
    # hold the run for a few seconds: on an up-to-date bench apt finishes before the checks look
    printf '#!/bin/sh\nsleep 8\n' > "$HOOKS/pre/90-bench-hold"
    chmod 755 "$HOOKS/pre/90-bench-hold"
    ok "updates-run starts it" "$CTL priv updates-run >/dev/null"
    sleep 2      # the unit needs a moment to show up before is-active answers for it
    ok "status says busy while it runs" \
       "$CTL priv updates-status | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(not d[\"busy\"][\"busy\"])'"
    eq "a second updates-run is refused (exit 2)" "$CTL priv updates-run >/dev/null 2>&1; echo \$?" "2"
    ok "the refusal names what is busy" \
       "$CTL priv updates-run 2>&1 | python3 -c 'import json,sys; sys.exit(\"swirlgate-upgrade\" not in json.load(sys.stdin).get(\"refused\",\"\"))'"
    wait_unit
    rm -f "$HOOKS/pre/90-bench-hold"
    echo "-- 3. after the run"
    eq "1.1 is installed" "dpkg-query -f '\${Version}' -W swirlgate-bench-dummy" "1.1"
    ok "last.json: outcome ok, the package listed" \
       "python3 -c 'import json,sys; d=json.load(open(\"$STATE/last.json\")); sys.exit(0 if d[\"outcome\"]==\"ok\" and \"swirlgate-bench-dummy\" in d[\"packages\"] else 1)'"
    ok "current.json is gone and last.log exists (0600)" \
       "[ ! -e $STATE/current.json ] && [ \$(stat -c %a $STATE/last.log) = 600 ]"

    echo "-- 4. a pre hook that fails stops the upgrade"
    build_dummy 1.2
    rescan
    printf '#!/bin/sh\nexit 1\n' > "$HOOKS/pre/90-bench-fail"
    chmod 755 "$HOOKS/pre/90-bench-fail"
    ok "updates-run starts (the hook only fails inside it)" "$CTL priv updates-run >/dev/null"
    wait_unit
    ok "the outcome names the hook" \
       "python3 -c 'import json,sys; sys.exit(json.load(open(\"$STATE/last.json\"))[\"outcome\"] != \"failed: 90-bench-fail\")'"
    eq "nothing was upgraded" "dpkg-query -f '\${Version}' -W swirlgate-bench-dummy" "1.1"
    rm -f "$HOOKS/pre/90-bench-fail"

    echo "-- 5. a run killed mid-way is interrupted"
    printf '#!/bin/sh\nsleep 60\n' > "$HOOKS/pre/90-bench-sleep"
    chmod 755 "$HOOKS/pre/90-bench-sleep"
    ok "updates-run starts" "$CTL priv updates-run >/dev/null"
    sleep 3
    ok "status says busy, by our unit" \
       "$CTL priv updates-status | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(\"swirlgate-upgrade.service\" not in d[\"busy\"][\"active_units\"])'"
    systemctl kill --kill-who=main swirlgate-upgrade.service >/dev/null 2>&1
    wait_unit
    ok "status reports it interrupted, with its start time" \
       "$CTL priv updates-status | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(d[\"upgrade\"][\"interrupted\"] is None)'"
    ok "swirlgate updates says so in words too" "$CTL updates 2>/dev/null | grep -q 'ended without writing a record'"

    echo "-- 6. the reboot marker (the bench itself is never rebooted)"
    printf '' > /run/reboot-required
    printf 'update-notifier-common:linux-image-amd64\n' > /run/reboot-required.pkgs
    ok "status shows the marker and the package that asked" \
       "$CTL priv updates-status | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(not (d[\"reboot\"][\"required\"] and d[\"reboot\"][\"packages\"]==[\"linux-image-amd64\"]))'"
    ok "updates-run starts (the sleep hook keeps it busy)" "$CTL priv updates-run >/dev/null"
    sleep 3
    eq "reboot is refused while a run is busy (exit 2)" "$CTL priv reboot >/dev/null 2>&1; echo \$?" "2"
    ok "the refusal says why" "$CTL priv reboot 2>&1 | grep -q swirlgate-upgrade.service"
    systemctl kill --kill-who=main swirlgate-upgrade.service >/dev/null 2>&1
    wait_unit
    ok "the bench was not rebooted (the marker is still here)" "test -e /run/reboot-required"

    echo "-- 7. cleanup"
    cleanup_updates
    trap - EXIT
    ok "the test source is gone" "! grep -rqs swirlgate-bench-apt /etc/apt/sources.list /etc/apt/sources.list.d/"
    ok "the dummy package is gone" "! dpkg -l swirlgate-bench-dummy 2>/dev/null | grep -q '^i'"
    ok "no hooks left" "! ls $HOOKS/pre/90-bench-* 2>/dev/null | grep -q ."
    ok "no reboot marker left" "! test -e /run/reboot-required"
    ok "status is quiet again (no busy, no interrupted)" \
       "$CTL priv updates-status | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(d[\"busy\"][\"busy\"] or d[\"upgrade\"][\"interrupted\"] is not None)'"
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

# --- the btrfs root, snapper's pairs, and the rollback by rename ------------------------------
#
# `bench.sh snapshots` ends by staging a rollback and rebooting the box — the way reboot-arm does:
# wait for SSH to come back, then run `bench.sh snapshots-check`, which checks the box that came
# back and frees the old root. It skips with one line on a box whose / is not btrfs (the test machine is
# ext4; the rename it tests has nothing to rename there).

SNAPCHECK="python3 $REPO/tests/vm/snapcheck.py"
snap() { swirlgate priv snapshots-status | $SNAPCHECK "$@"; }   # exit 0 = yes, 1 = no
snap_id() { btrfs subvolume show "$1" | awk '/Subvolume ID/ {print $3}'; }
snap_pair() {   # a pre, a post, and at least $1 snapshots in all (the apt hook's pair arrived)
    snap pre >/dev/null && snap post >/dev/null && test "$(snap count)" -ge "$1"
}
root_id_top() {   # what @rootfs is in the top level, read the way snapshots.py reads it
    mkdir -p /run/swirlgate-btrfs-top
    mount -o subvolid=5,ro "$(findmnt -n -o SOURCE / | sed 's/\[.*//')" /run/swirlgate-btrfs-top || return 1
    local id; id=$(snap_id /run/swirlgate-btrfs-top/@rootfs)
    umount /run/swirlgate-btrfs-top
    echo "$id"
}

snapshots_test() {
    if ! findmnt -n -o FSTYPE / | grep -q btrfs; then
        echo "SKIP  snapshots: / is $(findmnt -n -o FSTYPE /), not btrfs — no OS rollback to test"
        return 0
    fi
    echo "== snapshots and the OS rollback (btrfs); this run ends by rebooting the box"
    install_units
    command -v snapper >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -q snapper >/dev/null 2>&1

    echo "-- the layout and snapper's config"
    ok "snapshots-status says the layout is the one rollback accepts" "snap layout"
    ok "the snapper root config is there" "test -f /etc/snapper/configs/root"
    ok "and its timeline is off (swirlgate's install sets TIMELINE_CREATE=no)" \
       "grep -qE '^TIMELINE_CREATE=\"?no' /etc/snapper/configs/root"
    ok "/ is btrfs on @rootfs" "findmnt -n -o OPTIONS / | grep -q 'subvol=/@rootfs'"
    ok "and /.snapshots is a mount of its own" "findmnt -n -o TARGET /.snapshots | grep -qx /.snapshots"

    echo "-- an apt run makes a pre/post pair"
    apt-get remove -y -q sl >/dev/null 2>&1
    local before_n; before_n=$(snap count)
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q sl >/dev/null 2>&1
    ok "sl is installed" "dpkg -s sl | grep -q 'Status: install ok installed'"
    ok "a new pre and a new post are listed, both described apt" \
       "wait_for 60 'snap_pair $((before_n + 2))'"
    local pre; pre=$(snap pre)
    ok "the newest apt pre has a number we can roll back to ($pre)" "test -n '$pre'"
    # the numbers and the target, kept where a rollback cannot reach them: /var/lib/swirlgate is a
    # subvolume of its own, so they survive the reboot and snapshots-check reads them there
    snap numbers > /var/lib/swirlgate/bench-snapshots-before
    printf '%s\n' "$pre" > /var/lib/swirlgate/bench-snapshots-target
    ls /var/lib/swirlgate/history 2>/dev/null | wc -l > /var/lib/swirlgate/bench-snapshots-history

    echo "-- stage it, refuse a second one, cancel it"
    ok "snapshots-rollback #$pre stages it" "swirlgate priv snapshots-rollback $pre | grep -q '\"old_root\"'"
    ok "status says staged, to #$pre" "snap staged-is $pre"
    ok "the root it moved aside is kept under its before- name" "snap staged-root @rootfs.before-$pre-"
    no "a second rollback while one is staged is refused" "swirlgate priv snapshots-rollback $pre"
    ok "and the refusal says reboot or cancel" \
       "swirlgate priv snapshots-rollback $pre 2>&1 | grep -q 'already staged'"
    local staged_old; staged_old=$(snap oldroot "@rootfs.before-$pre-")
    ok "the root it moved aside is already in the old-roots listing" "test -n '$staged_old'"
    no "deleting that name while the rollback is staged is refused" "swirlgate priv snapshots-drop-old-root '$staged_old'"
    ok "and the refusal says reboot or cancel first" \
       "swirlgate priv snapshots-drop-old-root '$staged_old' 2>&1 | grep -q 'rollback is staged'"
    ok "snapshots-rollback-cancel undoes it" "swirlgate priv snapshots-rollback-cancel | grep -q '\"cancelled\"'"
    ok "nothing is staged any more" "! snap staged"
    eq "and @rootfs is the subvolume this box runs on again" "root_id_top" "$(snap_id /)"
    ok "and the record is gone" "! test -e /var/lib/swirlgate/rollback.json"

    echo "-- the refusals"
    local post; post=$(snap post)
    no "a post number (#$post) is refused" "swirlgate priv snapshots-rollback $post"
    ok "and it names the pre to use instead" \
       "swirlgate priv snapshots-rollback $post 2>&1 | grep -q 'roll back to the pre'"
    no "snapshot 0 is refused" "swirlgate priv snapshots-rollback 0"
    no "a number with no snapshot behind it is refused" "swirlgate priv snapshots-rollback 999999"
    no "@rootfs itself is refused for deleting" "swirlgate priv snapshots-drop-old-root @rootfs"
    no "and a name that is not in the listing" "swirlgate priv snapshots-drop-old-root '@rootfs.before-1-20000101-000000'"

    echo "-- stage again and reboot into it (the run ends here; snapshots-check after the box is back)"
    ok "staged again" "swirlgate priv snapshots-rollback $pre | grep -q '\"old_root\"'"
    ok "the record is where the next boot will find it" "test -e /var/lib/swirlgate/rollback.json"
    echo "armed: rollback to #$pre staged, rebooting — wait for SSH to come back, then run: bench.sh snapshots-check"
    systemctl reboot
}

snapshots_check() {   # the second half, after the reboot into the staged rollback
    if ! findmnt -n -o FSTYPE / | grep -q btrfs; then
        echo "SKIP  snapshots: / is $(findmnt -n -o FSTYPE /), not btrfs — no OS rollback to test"
        return 0
    fi
    if [ ! -e /var/lib/swirlgate/bench-snapshots-target ]; then
        echo "FAIL  snapshots-check: nothing is staged for it (/var/lib/swirlgate/bench-snapshots-target is gone — run bench.sh snapshots first)"
        return 1
    fi
    echo "== snapshots: the box that came back from the rollback"
    install_units
    local pre; pre=$(cat /var/lib/swirlgate/bench-snapshots-target)

    echo "-- the system is the one from before sl was installed"
    no "the package installed after the snapshot is gone" "dpkg -s sl | grep -q 'Status: install ok installed'"
    ok "status says this box rolled back to #$pre" "snap done-is $pre"
    ok "and nothing is staged" "! snap staged"

    echo "-- what did not go back"
    ok "every snapshot is still listed (the rename left @snapshots where it is)" \
       "snap has-numbers /var/lib/swirlgate/bench-snapshots-before"
    # the files this suite wrote there before the reboot are proof enough that it did not go back
    # (a box that never confirmed a config has no history/ to look at)
    ok "/var/lib/swirlgate survived (what the suite wrote there before the reboot is still there)" \
       "test -s /var/lib/swirlgate/bench-snapshots-before"
    eq "and the config history has the same number of entries after the reboot" \
       "ls /var/lib/swirlgate/history 2>/dev/null | wc -l" "$(cat /var/lib/swirlgate/bench-snapshots-history 2>/dev/null)"
    ok "and the console's accounts are still there" "test -s /var/lib/swirlgate/console/swirlgate.db && swirlgate users"
    ok "doctor has no failing check on the box that came back" "! swirlgate doctor | grep -q '^FAIL'"

    echo "-- the old root, then it is gone"
    ok "the old root is listed under its before- name" "snap oldroot @rootfs.before-$pre-"
    local old; old=$(snap oldroot "@rootfs.before-$pre-")
    ok "snapshots-drop-old-root '$old' deletes it" "swirlgate priv snapshots-drop-old-root '$old' | grep -q '\"deleted\"'"
    ok "and it is gone from old_roots" "! snap oldroot '$old'"
    ok "the box still boots its root (layout ok after the delete)" "snap layout"
    rm -f /var/lib/swirlgate/bench-snapshots-target /var/lib/swirlgate/bench-snapshots-before /var/lib/swirlgate/bench-snapshots-history
    echo "passed $PASS, failed $FAILS, skipped $SKIPS"; [ $FAILS -eq 0 ]
}

wg_test() {   # a peer's preshared key — made on the box, kept if written by hand, never printed
    echo "== WireGuard preshared keys"
    teardown >/dev/null; setup >/dev/null; install_units
    umask 077
    wg genkey > $BENCH/up.key; wg pubkey < $BENCH/up.key > $BENCH/up.pub
    wg genkey > $BENCH/bad.key; wg pubkey < $BENCH/bad.key > $BENCH/bad.pub
    wg genpsk > $BENCH/wrong.psk
    wg genkey > $BENCH/plain.key; wg pubkey < $BENCH/plain.key > $BENCH/plain.pub
    umask 022
    # the way an owner moves a peer over from another box: its key is written before the apply
    wg genpsk > $BENCH/hand.psk
    install -d /etc/swirlgate/wireguard
    rm -f /etc/swirlgate/wireguard/wg0.bench-*.psk      # no leftovers from an earlier run of this suite
    install -m 640 -o root -g systemd-network $BENCH/hand.psk /etc/swirlgate/wireguard/wg0.bench-bad.psk
    { cat $BENCH/bench.toml; cat <<TOML

[[zone]]
name = "vpn"
input = "accept"

[[forwarding]]
src = "vpn"
dest = "srv"

[[rule]]
name = "wg-in"
src = "wan"
proto = "udp"
dest_port = "51822"
target = "accept"

[[wireguard]]
name = "wg0"
address = "10.13.14.1/24"
zone = "vpn"
listen_port = 51822

[[wireguard_peer]]
interface = "wg0"
name = "bench-up"
public_key = "$(cat $BENCH/up.pub)"
allowed_ips = ["10.13.14.2/32"]
preshared_key = true

[[wireguard_peer]]
interface = "wg0"
name = "bench-bad"
public_key = "$(cat $BENCH/bad.pub)"
allowed_ips = ["10.13.14.3/32"]
preshared_key = true

[[wireguard_peer]]
interface = "wg0"
name = "bench-plain"
public_key = "$(cat $BENCH/plain.pub)"
allowed_ips = ["10.13.14.4/32"]
TOML
    } > $BENCH/wg.toml
    $CTL apply --window 300 $BENCH/wg.toml >/dev/null && $CTL confirm >/dev/null \
        || { echo "apply refused"; $CTL validate $BENCH/wg.toml; return 1; }
    sleep 3
    echo "-- the files"
    ok "wg0 is up with its address" "ip -4 addr show wg0 | grep -q 10.13.14.1/24"
    eq "swirlgate made the missing .psk, 640 root:systemd-network" \
       "stat -c '%a %U:%G' /etc/swirlgate/wireguard/wg0.bench-up.psk" "640 root:systemd-network"
    eq "the .psk written by hand before the apply is kept as it is" \
       "cat /etc/swirlgate/wireguard/wg0.bench-bad.psk" "$(cat $BENCH/hand.psk)"
    ok "the netdev points at both files" \
       "grep -qx 'PresharedKeyFile=/etc/swirlgate/wireguard/wg0.bench-bad.psk' /run/systemd/network/50-swirlgate-wg0.netdev"
    no "wg show gives bench-up a key, not (none)" \
       "wg show wg0 preshared-keys | grep -F \"$(cat $BENCH/up.pub)\" | grep -q '(none)'"
    eq "and nothing for the peer without the flag" \
       "wg show wg0 preshared-keys | grep -F \"$(cat $BENCH/plain.pub)\" | grep -c '(none)'" "1"
    eq "so exactly two peers have a key" "wg show wg0 preshared-keys | grep -vc '(none)'" "2"
    echo "-- swirlgate wg-psk, and who may not ask"
    eq "wg-psk prints the key the file holds" "$CTL wg-psk wg0 bench-up" "$(cat /etc/swirlgate/wireguard/wg0.bench-up.psk)"
    no "a peer without preshared_key is refused" "$CTL wg-psk wg0 bench-plain 2>/dev/null"
    no "and an interface or peer that is not in the running config" "$CTL wg-psk wg9 nobody 2>/dev/null"
    if [ -S /run/swirlgate-priv.sock ]; then
        no "the console user cannot ask for a preshared key" "sudo -u swirlgate swirlgate priv wg-psk wg0 bench-up"
        no "and wg-status never prints one" \
           "sudo -u swirlgate swirlgate priv wg-status | grep -qF \"$(cat /etc/swirlgate/wireguard/wg0.bench-up.psk)\""
    else
        skip "the wg-psk socket checks (install the .deb for those)"
    fi
    echo "-- handshakes (up netns ↔ swirlgate wg0)"
    HPUB=$(wg pubkey < /etc/swirlgate/wireguard/wg0.key)
    dhcp c_srv1 >/dev/null
    in_ up ip link add wgup type wireguard
    in_ up wg set wgup private-key $BENCH/up.key peer "$HPUB" \
        preshared-key /etc/swirlgate/wireguard/wg0.bench-up.psk endpoint 100.64.0.2:51822 \
        allowed-ips 10.13.14.0/24,192.168.50.0/24
    in_ up ip addr add 10.13.14.2/24 dev wgup; in_ up ip link set wgup up
    in_ up ip route replace 192.168.50.0/24 dev wgup
    ok "the same psk on both ends: tunnel up, ping swirlgate" "in_ up ping -c1 -W3 10.13.14.1"
    ok "and srv through the tunnel" "in_ up nc -z -w3 -s 10.13.14.2 192.168.50.6 443"
    in_ up ip link add wgbad type wireguard
    in_ up wg set wgbad private-key $BENCH/bad.key peer "$HPUB" \
        preshared-key $BENCH/wrong.psk endpoint 100.64.0.2:51822 allowed-ips 10.13.14.0/24
    in_ up ip addr add 10.13.14.3/24 dev wgbad; in_ up ip link set wgbad up
    no "a wrong psk: no tunnel" "in_ up ping -c2 -W3 -I wgbad 10.13.14.1"
    in_ up wg set wgbad peer "$HPUB" preshared-key $BENCH/hand.psk
    ok "the hand-written key works: the file apply kept is the one networkd uses" \
       "in_ up ping -c1 -W3 -I wgbad 10.13.14.1"
    echo "-- removing the peer leaves the key alone"
    python3 - "$BENCH/wg.toml" > $BENCH/wg2.toml <<'PY'
import pathlib, sys
from swirlgate import config
cfg, _ = config.load(pathlib.Path(sys.argv[1]))
cfg.wireguard_peers = [p for p in cfg.wireguard_peers if p.name != "bench-bad"]
print(config.dumps(cfg))
PY
    $CTL apply --window 300 $BENCH/wg2.toml >/dev/null && $CTL confirm >/dev/null; sleep 2
    ok "the .psk outlives the peer; deleting it is a human decision" \
       "test -f /etc/swirlgate/wireguard/wg0.bench-bad.psk"
    # leave nothing for the next suite: these are the files this one made or wrote
    rm -f /etc/swirlgate/wireguard/wg0.bench-*.psk /etc/swirlgate/wireguard/wg0.key
    echo "passed $PASS, failed $FAILS, skipped $SKIPS"; [ $FAILS -eq 0 ]
}

actions_test() {   # timed actions — a block that survives an apply, a release, a kernel-expired isolate
    echo "== timed actions"
    teardown >/dev/null; setup >/dev/null; install_units
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    dhcp c_iot >/dev/null 2>&1; dhcp c_home >/dev/null 2>&1
    ok "before: home reaches the internet host" "in_ c_home nc -z -w3 198.51.100.1 80"
    ok "the five sets are declared, empty" "(for s in act_block_v4 act_block_v6 act_pair_v4 act_pair_v6 act_isolate; do nft list set inet swirlgate \$s || exit 1; done)"
    no "a refused target (loopback) is not added" "$CTL action block 127.0.0.1 --minutes 5"
    no "nor the box's own address" "$CTL action block 192.168.40.1 --minutes 5"

    echo "-- block, then an apply that has nothing to do with it"
    ok "action block starts one" "$CTL action block 198.51.100.1 --minutes 30 --reason bench"
    no "home can no longer reach the address" "in_ c_home nc -z -w3 198.51.100.1 80"
    ok "it is in the set, with a timeout" "nft list set inet swirlgate act_block_v4 | grep -q '198\.51\.100\.1 timeout 30m'"
    ok "action list shows it" "$CTL action list | grep -q 198.51.100.1"
    ok "the audit log has the line" "python3 -c 'import sqlite3,sys; r=sqlite3.connect(\"/var/lib/swirlgate/console/swirlgate.db\").execute(\"select detail from audit where action = ?\", (\"action.add\",)).fetchall(); sys.exit(not any(x[0].startswith(\"block_ip 198.51.100.1 30\") for x in r))'"
    { cat $BENCH/bench.toml; printf '\n[[quarantine]]\nmac = "02:00:00:00:99:99"\nname = "unrelated"\n'; } > $BENCH/actions.toml
    sleep 3
    $CTL apply --window 120 $BENCH/actions.toml >/dev/null && $CTL confirm >/dev/null
    ok "the apply replaced the table: the unrelated change is in" "nft list set inet swirlgate quarantine | grep -q 02:00:00:00:99:99"
    ok "and the block is still there" "nft list set inet swirlgate act_block_v4 | grep -q 198.51.100.1"
    no "home still cannot reach the address" "in_ c_home nc -z -w3 198.51.100.1 80"
    ok "with less time left than it started with" "$CTL priv actions-status | python3 -c 'import json,sys; d=json.load(sys.stdin)[\"live\"]; sys.exit(not (len(d) == 1 and 0 < d[0][\"seconds_left\"] < 1800))'"

    echo "-- release"
    ok "action release ends it" "$CTL action release 1"
    ok "home reaches the address again" "in_ c_home nc -z -w3 198.51.100.1 80"
    no "and the set is empty" "nft list set inet swirlgate act_block_v4 | grep -q 198.51.100.1"
    no "releasing it twice is an error" "$CTL action release 1"

    echo "-- a one-minute isolate ends by itself"
    MAC=$(in_ c_home cat /sys/class/net/c0/address)
    ok "action isolate starts one" "$CTL action isolate $MAC --minutes 1 --reason bench"
    no "the isolated device reaches nothing" "in_ c_home nc -z -w3 198.51.100.1 80"
    ok "but still gets a lease (DHCP only)" "dhcp c_home"
    ok "it is in act_isolate" "nft list set inet swirlgate act_isolate | grep -q $MAC"
    no "no root helper is running: the kernel does the ending" "systemctl list-units 'swirlgate-priv@*' --no-legend | grep -q ."
    sleep 70
    no "after 70 s it is gone from the set" "nft list set inet swirlgate act_isolate | grep -q $MAC"
    ok "and the device reaches the internet host again" "in_ c_home nc -z -w3 198.51.100.1 80"
    ok "action list shows it as ended" "$CTL action list | grep -q expired"

    echo "-- nothing reaches an isolated device on a single-port network (home = lan3), routed or the box's own"
    command -v tcpdump >/dev/null || apt-get install -y -q tcpdump >/dev/null 2>&1
    dhcp c_home >/dev/null 2>&1; dhcp c_srv1 >/dev/null 2>&1
    HOME_IP=$(addr c_home)
    ok "the egress chain of lan3 is loaded" "nft list chain netdev swirlgate egress_lan3"
    ok "before: routed UDP from srv1 reaches home (the capture sees it)" "reaches c_home 'udp dst port 47001' udp_to c_srv1 $HOME_IP 47001"
    # an open flow, home sends once to the internet host, which then answers every 0.2 s for 40 s
    in_ up python3 -c "import socket,time
s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('198.51.100.1', 47003)); _, peer = s.recvfrom(64)
end=time.time()+40
while time.time() < end: s.sendto(b'r', peer); time.sleep(0.2)" >/dev/null 2>&1 &
    sleep 1
    in_ c_home python3 -c "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('0.0.0.0', 47004)); s.sendto(b'o', ('198.51.100.1', 47003))"
    ok "before: the internet host's answers on the open flow reach home" "reaches c_home 'udp dst port 47004' true"
    ok "before: a routed TCP SYN from srv1 reaches home" "reaches c_home 'tcp dst port 2222' in_ c_srv1 nc -z -w2 $HOME_IP 2222"
    ok "before: the box's own ping reaches home" "reaches c_home 'icmp[icmptype] == icmp-echo' ping -c3 -W1 $HOME_IP"
    ok "action isolate home" "$CTL action isolate $MAC --minutes 10 --reason bench-egress"
    ok "it is in the inet and the netdev act_isolate" "nft list set inet swirlgate act_isolate | grep -qi $MAC && nft list set netdev swirlgate act_isolate | grep -qi $MAC"
    ok "the open flow's answers from the internet no longer arrive" "nothing_reaches c_home 'udp dst port 47004' true"
    ok "routed UDP from srv1 (another zone) does not arrive" "nothing_reaches c_home 'udp dst port 47001' udp_to c_srv1 $HOME_IP 47001"
    ok "a routed TCP SYN from srv1 does not arrive" "nothing_reaches c_home 'tcp dst port 2222' in_ c_srv1 nc -z -w2 $HOME_IP 2222"
    ok "the box's own ping does not arrive" "nothing_reaches c_home 'icmp[icmptype] == icmp-echo' ping -c3 -W1 $HOME_IP"
    ok "DHCP still does: home gets its lease" "dhcp c_home"
    ok "doctor: actions-sync is ok, with every egress chain" "$CTL doctor | grep -q '^OK  *actions-sync.*every egress chain loaded'"
    echo "-- lan3 goes away and comes back while home is isolated: its chain is bound again"
    bound3() { nft -j list chain netdev swirlgate egress_lan3 | grep -q '"dev": *"lan3"'; }
    # the client keeps its MAC ($MAC, the isolated one), as a replugged device does
    recreate3() { ip link add lan3 address 02:00:00:00:00:03 type veth peer name c0 address "$MAC" netns c_home && in_ c_home ip link set c0 up; }
    ok "before: the chain of lan3 is bound to lan3" "bound3"
    ip link del lan3
    ok "lan3 deleted: the kernel keeps its chain, without a device" "nft list chain netdev swirlgate egress_lan3 | grep -q 'hook egress priority' && ! bound3"
    # udev held: the new lan3 exists and nothing has attached it yet, which is what the doctor must see
    udevadm control --stop-exec-queue
    recreate3
    ok "with udev held, the doctor fails and names lan3" "$CTL doctor | grep -q '^FAIL *actions-sync.*without its device on lan3'"
    udevadm control --start-exec-queue
    udevadm settle --timeout=30
    ok "udev's add event bound the chain to the new lan3" "wait_for 15 bound3"
    no "and the udev rule did not fail" "journalctl -u systemd-udevd --since '-2min' --no-pager | grep -q 'swirlgate.egress attach.*failed'"
    ok "networkd configured the new lan3" "wait_for 30 \"ip -4 -o addr show dev lan3 | grep -q inet\""
    ok "home gets a lease on the new lan3 (DHCP only)" "dhcp c_home"
    HOME_IP=$(addr c_home)
    ok "the box's own ping does not reach home on the new lan3" "nothing_reaches c_home 'icmp[icmptype] == icmp-echo' ping -c3 -W1 $HOME_IP"
    ok "routed UDP from srv1 does not arrive on the new lan3" "nothing_reaches c_home 'udp dst port 47001' udp_to c_srv1 $HOME_IP 47001"
    # TCP too, not only UDP and the box's ping
    ok "a routed TCP SYN from srv1 does not arrive on the new lan3" "nothing_reaches c_home 'tcp dst port 2222' in_ c_srv1 nc -z -w2 $HOME_IP 2222"
    ok "doctor: actions-sync is ok again" "$CTL doctor | grep -q '^OK  *actions-sync.*every egress chain loaded and bound'"
    # lan3 is a veth, which networkd does not own and never makes again: these two show the chain *stays*
    # bound through networkd's own events, not that it is bound again after networkd re-made the device (that needs
    # a netdev networkd creates, a VLAN: `ip link del` + `networkctl reconfigure <parent>` or a restart; reload does
    # not re-make one. Shown by hand, not in this suite)
    ok "networkctl reload (the veth is not networkd's): the chain stays bound" "networkctl reload && sleep 3 && bound3"
    ok "a networkd restart (the veth stays): the chain stays bound" "systemctl restart systemd-networkd && wait_for 30 \"ip -4 -o addr show dev lan3 | grep -q inet\" && bound3"
    dhcp c_home >/dev/null 2>&1; HOME_IP=$(addr c_home)
    ok "after both, the box's own ping still does not reach home" "nothing_reaches c_home 'icmp[icmptype] == icmp-echo' ping -c3 -W1 $HOME_IP"
    ok "nor a routed TCP SYN from srv1" "nothing_reaches c_home 'tcp dst port 2222' in_ c_srv1 nc -z -w2 $HOME_IP 2222"
    ok "and the doctor is ok" "$CTL doctor | grep -q '^OK  *actions-sync'"
    # a second delete and re-create without holding udev: the event alone does it
    ip link del lan3; recreate3; udevadm settle --timeout=30
    ok "deleted and made again at once: bound again by udev alone" "wait_for 15 bound3"
    ok "networkd configured it again" "wait_for 30 \"ip -4 -o addr show dev lan3 | grep -q inet\""
    dhcp c_home >/dev/null 2>&1; HOME_IP=$(addr c_home)
    ok "and the box's own ping does not reach home" "nothing_reaches c_home 'icmp[icmptype] == icmp-echo' ping -c3 -W1 $HOME_IP"
    ok "nor a routed TCP SYN from srv1" "nothing_reaches c_home 'tcp dst port 2222' in_ c_srv1 nc -z -w2 $HOME_IP 2222"
    ok "egress list says bound" "python3 -m swirlgate.egress list | grep -qx 'lan3.bound'"
    HOMEID=$($CTL priv actions-status | python3 -c 'import json,sys; print([a["id"] for a in json.load(sys.stdin)["live"] if a["reason"] == "bench-egress"][0])')
    ok "release it" "$CTL action release $HOMEID"
    no "it is gone from the netdev set" "nft list set netdev swirlgate act_isolate | grep -qi $MAC"
    ok "routed UDP from srv1 reaches home again" "reaches c_home 'udp dst port 47001' udp_to c_srv1 $HOME_IP 47001"
    ok "and a routed TCP SYN (the control of the TCP checks above)" "reaches c_home 'tcp dst port 2222' in_ c_srv1 nc -z -w2 $HOME_IP 2222"
    ok "an apply loads the chain again (the table is replaced)" "$CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null && nft list chain netdev swirlgate egress_lan3"

    echo "-- an isolate also holds between two ports of one bridge (br-srv = lan4 + lan5)"
    dhcp c_srv1 >/dev/null 2>&1; dhcp c_srv2 >/dev/null 2>&1
    SRV1=$(addr c_srv1); SRV1MAC=$(in_ c_srv1 cat /sys/class/net/c0/address)
    ok "before: srv2 reaches srv1 across the bridge" "in_ c_srv2 ping -c1 -W2 $SRV1"
    ok "before: home's routed TCP to srv1:443 arrives (the control case)" "reaches c_srv1 'tcp dst port 443' in_ c_home nc -z -w2 $SRV1 443"
    ok "before: the box's own ping reaches srv1 (the control case)" "reaches c_srv1 'icmp[icmptype] == icmp-echo' ping -c3 -W1 $SRV1"
    ok "the bridge table is loaded" "nft list set bridge swirlgate act_isolate"
    ok "action isolate srv1" "$CTL action isolate $SRV1MAC --minutes 5 --reason bench-bridge"
    ok "it is in both act_isolate sets" "nft list set inet swirlgate act_isolate | grep -qi $SRV1MAC && nft list set bridge swirlgate act_isolate | grep -qi $SRV1MAC"
    no "srv2 can no longer reach srv1 on the other bridge port" "in_ c_srv2 ping -c1 -W2 $SRV1"
    ok "home's routed TCP to srv1:443 does not arrive (bridge output)" "nothing_reaches c_srv1 'tcp dst port 443' in_ c_home nc -z -w2 $SRV1 443"
    ok "the box's own ping to srv1 does not arrive" "nothing_reaches c_srv1 'icmp[icmptype] == icmp-echo' ping -c3 -W1 $SRV1"
    ok "but srv1 still gets a lease" "dhcp c_srv1"
    ok "doctor: actions-sync is ok" "$CTL doctor | grep -q '^OK  *actions-sync'"
    SRV1ID=$($CTL priv actions-status | python3 -c 'import json,sys; print([a["id"] for a in json.load(sys.stdin)["live"] if a["reason"] == "bench-bridge"][0])')
    ok "release it" "$CTL action release $SRV1ID"
    no "it is gone from the bridge set" "nft list set bridge swirlgate act_isolate | grep -qi $SRV1MAC"
    ok "srv2 reaches srv1 again" "in_ c_srv2 ping -c1 -W2 $SRV1"

    echo "-- a five-minute isolate lengthened to thirty: the timeout is replaced in every table, the device never let through"
    # act_left <table>: the whole seconds the MAC has left in that table's act_isolate, 0 when it is not there
    act_left() {
        nft -j list set "$1" swirlgate act_isolate | python3 -c 'import json, sys
for i in json.load(sys.stdin)["nftables"]:
    for e in i.get("set", {}).get("elem", []):
        if isinstance(e, dict) and e["elem"]["val"].lower() == sys.argv[1].lower():
            print(e["elem"].get("expires", 0)); sys.exit()
print(0)' "$SRV1MAC"
    }
    left_between() { local n; n=$(act_left "$1"); [ "$n" -ge "$2" ] && [ "$n" -le "$3" ]; }
    act_live() { $CTL priv actions-status | python3 -c 'import json, sys
print([a for a in json.load(sys.stdin)["live"] if a["reason"] == "bench-extend"][0][sys.argv[1]])' "$1"; }
    act_extend() { printf '{"id": %s, "minutes": %s, "reason": "bench"}' "$(act_live id)" "$1" | $CTL priv action-extend; }
    dhcp c_srv2 >/dev/null 2>&1; SRV2=$(addr c_srv2)
    ok "before: srv1 reaches srv2 and the internet host" "in_ c_srv1 ping -c1 -W2 $SRV2 && in_ c_srv1 ping -c1 -W2 198.51.100.1"
    ok "action isolate srv1 for five minutes" "$CTL action isolate $SRV1MAC --minutes 5 --reason bench-extend"
    for t in inet bridge netdev; do ok "it has five minutes in table $t" "left_between $t 200 300"; done
    sleep 2
    # two pings that run across the lengthening: one the bridge table stops, one the inet table does
    rm -f $BENCH/extend-*.log
    in_ c_srv1 ping -n -i 0.05 -W 1 -w 12 $SRV2 > $BENCH/extend-bridge.log 2>&1 &
    in_ c_srv1 ping -n -i 0.05 -W 1 -w 12 198.51.100.1 > $BENCH/extend-inet.log 2>&1 &
    sleep 4
    ok "the helper lengthens it to thirty minutes from now" "act_extend 30 | grep -q '\"extended_by\": \"root\"'"
    for t in inet bridge netdev; do ok "it has thirty minutes in table $t" "left_between $t 1700 1800"; done
    sleep 10
    for t in bridge inet; do
        ok "the ping across it ran (table $t)" "grep -Eq '^[1-9][0-9]+ packets transmitted' $BENCH/extend-$t.log"
        no "and got no reply at any point" "grep -q 'bytes from' $BENCH/extend-$t.log"
    done
    ok "the ledger has the same time" "[ \"\$(act_live seconds_left)\" -ge 1700 ] && [ \"\$(act_live extended_by)\" = root ]"
    no "a shorter time is refused" "act_extend 5 | grep -q '\"action\"'"
    ok "and left it as it was" "left_between inet 1600 1800"
    ok "doctor: actions-sync is ok" "$CTL doctor | grep -q '^OK  *actions-sync'"
    ok "an apply keeps it, with the lengthened time" "$CTL apply --window 120 $BENCH/actions.toml >/dev/null && $CTL confirm >/dev/null && left_between inet 1500 1800 && left_between bridge 1500 1800 && left_between netdev 1500 1800"
    no "srv1 still reaches nothing" "in_ c_srv1 ping -c1 -W2 $SRV2 || in_ c_srv1 ping -c1 -W2 198.51.100.1"
    ok "doctor: actions-sync is ok after the apply" "$CTL doctor | grep -q '^OK  *actions-sync'"
    ok "release it" "$CTL action release $(act_live id)"
    for t in inet bridge netdev; do eq "it is gone from table $t" "act_left $t" 0; done
    ok "and srv1 reaches srv2 again" "in_ c_srv1 ping -c1 -W2 $SRV2"

    echo "-- a pair: one path of home closed, nothing else"
    # pair_left: the whole seconds the pair of home and 198.51.100.1 has left in act_pair_v4, 0 when it is not there
    pair_left() {
        nft -j list set inet swirlgate act_pair_v4 | python3 -c 'import json, sys
for i in json.load(sys.stdin)["nftables"]:
    for e in i.get("set", {}).get("elem", []):
        if isinstance(e, dict) and e["elem"]["val"] == {"concat": [sys.argv[1], "198.51.100.1"]}:
            print(e["elem"].get("expires", 0)); sys.exit()
print(0)' "$HOME_IP"
    }
    pair_between() { local n; n=$(pair_left); [ "$n" -ge "$1" ] && [ "$n" -le "$2" ]; }
    pair_id() { $CTL priv actions-status | python3 -c 'import json, sys
print([a["id"] for a in json.load(sys.stdin)["live"] if a["kind"] == "block_pair"][0])'; }
    in_ up ip addr add 198.51.100.2/32 dev lo
    dhcp c_home >/dev/null 2>&1; dhcp c_srv1 >/dev/null 2>&1
    HOME_IP=$(addr c_home)
    ok "before: home reaches both internet addresses, srv1 the first" "in_ c_home ping -c1 -W2 198.51.100.1 && in_ c_home ping -c1 -W2 198.51.100.2 && in_ c_srv1 ping -c1 -W2 198.51.100.1"
    no "a pair with its ends the wrong way round is refused" "$CTL action pair 198.51.100.1 $HOME_IP --minutes 5"
    ok "and the refusal names both" "$CTL action pair 198.51.100.1 $HOME_IP --minutes 5 2>&1 | grep 'wrong way round' | grep -F 198.51.100.1 | grep -qF $HOME_IP"
    eq "nothing was started" "pair_left" 0
    rm -f $BENCH/pair.log
    in_ c_home ping -n -i 0.2 -W 1 -w 12 198.51.100.1 > $BENCH/pair.log 2>&1 &
    sleep 3
    ok "action pair starts one" "$CTL action pair $HOME_IP 198.51.100.1 --minutes 5 --reason bench-pair"
    ok "it is in act_pair_v4, with its time" "pair_between 280 300"
    no "home no longer reaches the paired address" "in_ c_home ping -c1 -W2 198.51.100.1"
    no "nor over TCP" "in_ c_home nc -z -w3 198.51.100.1 80"
    ok "home reaches the other internet address" "in_ c_home ping -c1 -W2 198.51.100.2"
    ok "srv1 reaches the paired address" "in_ c_srv1 ping -c1 -W2 198.51.100.1"
    sleep 6
    ok "the ping that was running got replies before the pair, and lost the rest" "awk '/packets transmitted/ { exit !(\$4 >= 5 && \$4 < \$1 - 15) }' $BENCH/pair.log"
    ok "doctor: actions-sync is ok and counts it" "$CTL doctor | grep -q '^OK  *actions-sync.*1 blocked pair'"
    ok "an apply" "$CTL apply --window 120 $BENCH/bench.toml && $CTL confirm"
    ok "keeps the pair, with less time" "pair_between 150 290"
    no "home still does not reach the paired address" "in_ c_home ping -c1 -W2 198.51.100.1"
    ok "and still reaches the other one" "in_ c_home ping -c1 -W2 198.51.100.2"
    ok "release it" "$CTL action release $(pair_id)"
    eq "it is gone from the set" "pair_left" 0
    ok "home reaches the paired address again" "in_ c_home ping -c1 -W2 198.51.100.1"
    ok "a one-minute pair" "$CTL action pair $HOME_IP 198.51.100.1 --minutes 1 --reason bench-pair-short"
    no "it holds" "in_ c_home ping -c1 -W2 198.51.100.1"
    sleep 65
    eq "after its minute the kernel has let it go" "pair_left" 0
    ok "and home reaches both addresses" "in_ c_home ping -c1 -W2 198.51.100.1 && in_ c_home ping -c1 -W2 198.51.100.2"
    HOMEMAC_P=$(in_ c_home cat /sys/class/net/c0/address)
    ok "home isolated" "$CTL action isolate $HOMEMAC_P --minutes 5 --reason bench-pair-iso"
    ok "a pair of its address is refused as covered already" "$CTL action pair $HOME_IP 198.51.100.1 --minutes 5 2>&1 | grep -q 'already covers'"
    ok "release the isolation" "$CTL action release $($CTL priv actions-status | python3 -c 'import json,sys; print([a["id"] for a in json.load(sys.stdin)["live"] if a["reason"] == "bench-pair-iso"][0])')"
    for end in "$HOME_IP" 198.51.100.1; do
        { cat $BENCH/bench.toml; printf '\n[actions]\nprotected = ["%s"]\n' "$end"; } > $BENCH/actions-pair.toml
        ok "$end is protected" "$CTL apply --window 120 $BENCH/actions-pair.toml && $CTL confirm"
        ok "a pair with it as an end is refused, by the protected list" "$CTL action pair $HOME_IP 198.51.100.1 --minutes 5 2>&1 | grep -qF '[actions] protected'"
        eq "and is not in the set" "pair_left" 0
    done
    in_ up ip addr del 198.51.100.2/32 dev lo
    rm -f $BENCH/pair.log $BENCH/actions-pair.toml
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null

    echo "-- an isolated device is added to [actions] protected: let out at the confirm, not by a trial"
    { cat $BENCH/bench.toml; printf '\n[actions]\nprotected = ["%s"]\n' "$SRV1MAC"; } > $BENCH/actions-protected.toml
    ok "action isolate srv1" "$CTL action isolate $SRV1MAC --minutes 30 --reason bench-protect"
    for t in inet bridge netdev; do ok "it is in table $t" "left_between $t 1700 1800"; done
    PROTID=$($CTL priv actions-status | python3 -c 'import json,sys; print([a["id"] for a in json.load(sys.stdin)["live"] if a["reason"] == "bench-protect"][0])')
    act_released_by() { $CTL priv actions-status | python3 -c 'import json, sys
print([a["released_by"] for a in json.load(sys.stdin)["recent"] if a["id"] == int(sys.argv[1])][0])' "$PROTID"; }
    ok "the change that protects its MAC is applied" "$CTL apply --window 120 $BENCH/actions-protected.toml"
    for t in inet bridge netdev; do ok "on trial: it is still in table $t" "left_between $t 1500 1800"; done
    ok "the change is rolled back" "$CTL rollback"
    for t in inet bridge netdev; do ok "after the rollback it is still in table $t" "left_between $t 1500 1800"; done
    ok "applied again" "$CTL apply --window 120 $BENCH/actions-protected.toml"
    ok "and confirmed" "$CTL confirm"
    for t in inet bridge netdev; do eq "confirmed: it is gone from table $t" "act_left $t" 0; done
    eq "the ledger says what released it" "act_released_by" "[actions] protected"
    ok "srv1 reaches srv2 and the internet host" "in_ c_srv1 ping -c1 -W2 $SRV2 && in_ c_srv1 ping -c1 -W2 198.51.100.1"
    ok "doctor: actions-sync is ok" "$CTL doctor | grep -q '^OK  *actions-sync'"

    echo "-- back to the plain config"
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

# --- the brain on this box: what the brain suites share ---------------------------------------------------------------
BRAIN_TOKEN=/etc/swirlgate/brain-agent/token BRAIN_SOCK=/run/swirlgate-console/agent.sock BRAIN_STATE=/var/lib/swirlagent
BRAIN_SRC=$BENCH/brain-src BRAIN_LIST=/etc/apt/sources.list.d/swirlgate-bench-brain.list
BRAIN_TESTCONF=/run/systemd/system/swirlagent.service.d/50-bench.conf BRAIN_FAILCONF=/run/systemd/system/swirlgate-logtrim.service.d/50-bench-fail.conf
MODEL_BOX=192.168.70.1 MODEL_IP=192.168.70.6 MODEL_URL=http://192.168.70.6:8081/v1     # the spare client: the model's machine

console_serves() {   # no restart of the console waits or runs, and it answers
    [ -z "$(systemctl list-units --no-legend 'swirlgate-web-cert-reload*')" ] && curl -sk -m 3 -o /dev/null https://127.0.0.1:8443/login
}
brain_needs() {   # what every brain suite asks of the box
    [ -f /usr/lib/systemd/system/swirlgate-brain-watch.timer ] || { echo "FAIL  install the .deb first (swirlgate-brain-watch.timer)"; FAILS=$((FAILS+1)); return 1; }
    wait_for 30 console_serves || { echo "FAIL  the console (swirlgate-web.service) must run"; FAILS=$((FAILS+1)); return 1; }
}
model_lan() {   # the network the model's machine is in; its zone may reach the console, as an admin's machine does
    cat <<'TOML'

[[zone]]
name = "model"
input = "accept"

[[network]]
name = "model"
ports = ["lan6"]
address = "192.168.70.1/24"
zone = "model"
TOML
}
model_host() { in_ c_spare ip addr add $MODEL_IP/24 dev c0; in_ c_spare ip route add default via $MODEL_BOX; }     # after the apply that has model_lan
model_start() {   # unit (bench-model…), script, its arguments: a scripted model on the spare client, until model_stop
    local unit=$1; shift
    model_stop "$unit"
    systemd-run --unit="$unit" --collect --quiet -p NetworkNamespacePath=/run/netns/c_spare python3 "$@" \
        && wait_for 20 "curl -fsS -m 3 $MODEL_URL/models"
}
model_stop() { systemctl stop "$1" 2>/dev/null; systemctl reset-failed "$1" 2>/dev/null; ! systemctl is-active -q "$1"; }
bench_toml_apply() {   # file: applied and confirmed, or the reason on the screen and a FAIL
    if $CTL apply --window 300 "$1" >/dev/null && $CTL confirm >/dev/null; then
        # an apply that changes an address makes the console a new certificate and, seconds later, restarts it for that:
        # over before a check asks the console something
        names_settle; wait_for 30 console_serves
        return 0
    fi
    echo "FAIL  apply refused ($1)"; FAILS=$((FAILS+1)); $CTL validate "$1"; return 1
}
brain_index() { (cd "$1" && apt-ftparchive packages . > Packages) && apt-get -q update >/dev/null 2>&1; }     # a directory of .debs as a package source
brain_source() {   # the box takes swirlgate and swirlagent from a source under $BENCH; the project's own source, when there is one, waits aside
    command -v apt-ftparchive >/dev/null || apt-get -q -y install apt-utils >/dev/null 2>&1
    [ ! -f /etc/apt/sources.list.d/swirlgate.sources ] || mv /etc/apt/sources.list.d/swirlgate.sources $BENCH/swirlgate.sources.kept
    mkdir -p $BRAIN_SRC; rm -f ${BRAIN_SRC:?}/*
    echo "deb [trusted=yes] file:$BRAIN_SRC ./" > $BRAIN_LIST
}
brain_switch_on() {   # the console's button: the agent's package from the box's source, its pairing, its service. [brain] must be applied
    local v d; v=$(dpkg-query -W -f='${Version}' swirlgate) || return 1
    brain_source
    [ -f "$REPO/dist/swirlagent_${v}_all.deb" ] || bash $REPO/packaging/build-agent-deb.sh >/dev/null
    for d in swirlgate swirlagent; do cp "$REPO/dist/${d}_${v}_all.deb" $BRAIN_SRC/ || return 1; done
    brain_index $BRAIN_SRC
    env -u PYTHONPATH swirlgate-priv addon-install brain </dev/null > $BENCH/brain-on.json 2>&1
    grep -q '"installed": true' $BENCH/brain-on.json
}
brain_switch_off() { env -u PYTHONPATH swirlgate-priv addon-remove-data brain </dev/null > $BENCH/brain-off.json 2>&1; grep -q '"installed": false' $BENCH/brain-off.json; }
spare_unit_fails() {   # something urgent for a checkup to find: a unit the bench can spare, made to fail through a transient drop-in
    mkdir -p "$(dirname $BRAIN_FAILCONF)"
    printf '[Service]\nExecStart=\nExecStart=/bin/false\n' > $BRAIN_FAILCONF
    systemctl daemon-reload; systemctl start swirlgate-logtrim.service 2>/dev/null
    [ "$(systemctl is-failed swirlgate-logtrim.service)" = failed ]
}
spare_unit_heals() { rm -rf "$(dirname $BRAIN_FAILCONF)"; systemctl daemon-reload; systemctl reset-failed swirlgate-logtrim.service 2>/dev/null; }
brain_clean() {   # what the brain suites put on the box; teardown calls it, so a run that was cut off leaves nothing either
    local pid
    for pid in $(cat $BENCH/brain-pids 2>/dev/null); do kill "$pid" 2>/dev/null; done
    rm -f $BENCH/brain-pids
    systemctl stop 'bench-model*' 2>/dev/null; systemctl reset-failed 'bench-model*' 2>/dev/null
    systemctl unmask --runtime swirlagent.service >/dev/null 2>&1
    if [ -e $BRAIN_TESTCONF ]; then rm -f $BRAIN_TESTCONF; systemctl daemon-reload; fi
    # what brain-agent and brain-drill made outside the agent: the spare unit that fails, the page's admin, the rule
    [ ! -e $BRAIN_FAILCONF ] || spare_unit_heals
    [ ! -e $BENCH/proposals.session ] || python3 $REPO/tests/vm/proposals_page.py $BENCH/proposals.session cleanup
    ! grep -qs 'swirlgate bench drill scan' /etc/swirlgate/suricata.local.rules || rm -f /etc/swirlgate/suricata.local.rules
    if [ -e $BRAIN_TOKEN ] || [ -n "$(dpkg-query -W -f='${db:Status-Status}' swirlagent 2>/dev/null)" ]; then
        env -u PYTHONPATH swirlgate-priv addon-remove-data brain </dev/null >/dev/null 2>&1
        apt-get -q -y -o DPkg::Lock::Timeout=120 purge swirlagent >/dev/null 2>&1       # when the box could not
    fi
    [ ! -f $BENCH/swirlgate.sources.kept ] || mv $BENCH/swirlgate.sources.kept /etc/apt/sources.list.d/swirlgate.sources
    [ ! -f $BRAIN_LIST ] || { rm -f $BRAIN_LIST; apt-get -q update >/dev/null 2>&1; }
}
brain_db() {   # one value of the console's database
    python3 - "$1" <<'PY'
import sqlite3, sys
c = sqlite3.connect("file:/var/lib/swirlgate/console/swirlgate.db?mode=ro", uri=True, timeout=10)
r = c.execute(sys.argv[1]).fetchone()
print("" if r is None or r[0] is None else r[0])
PY
}
brain_alive() { [ "$(brain_db "SELECT CASE WHEN CAST(strftime('%s','now') AS INTEGER) - last_seen_at <= 90 THEN 1 ELSE 0 END FROM brain")" = 1 ]; }
brain_beats() { local n; n=$(date +%s); wait_for "${1:-60}" "[ \"\$(brain_db 'SELECT last_seen_at FROM brain')\" -ge $n ]"; }     # seconds: a heartbeat from now on
brain_silent() { [ "$(brain_db 'SELECT silent FROM brain')" = 1 ]; }
brain_mode() { brain_db 'SELECT mode FROM brain'; }
brain_set_mode() {   # the console's row, without the audit row and the message of a real change
    python3 - "$1" <<'PY'
import sqlite3, sys, time
c = sqlite3.connect("/var/lib/swirlgate/console/swirlgate.db", timeout=10)
c.execute("UPDATE brain SET mode = ?, mode_since = ?, mode_by = 'bench', mode_reason = 'bench reset'", (sys.argv[1], int(time.time())))
c.commit()
PY
}
brain_fresh_hour() {   # the hour's reports, notifications and their budgets counted from now: the rows move an hour back, their ids stay
    python3 - <<'PY'
import sqlite3
c = sqlite3.connect("/var/lib/swirlgate/console/swirlgate.db", timeout=10)
c.execute("UPDATE brain_reports SET at = at - 3600")
c.execute("UPDATE audit SET at = at - 3600 WHERE action = 'brain.notify' OR action LIKE 'brain.notify.%'")
c.commit()
PY
}
# The console is asked as the agent asks: on its socket, as its user, with its token (from its file through a pipe, never
# in a command line). The suites that count what the agent does stop its service first and ask in its place.
brain_curl() {   # a JSON-RPC body, more curl arguments; $BRAIN_ASK: another token
    local body=$1; shift
    printf 'Authorization: Bearer %s\n' "${BRAIN_ASK:-$(cat $BRAIN_TOKEN)}" | setpriv --reuid=swirlagent --regid=swirlagent --clear-groups \
        curl -s -m 30 --unix-socket $BRAIN_SOCK -H @- -H 'content-type: application/json' --data "$body" "$@" http://localhost/mcp
}
brain_code() { brain_curl '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' -o /dev/null -w '%{http_code}'; }
brain_tools() { brain_curl '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'; }
brain_call() { brain_curl "$(printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"%s","arguments":{%s}}}' "$1" "$2")"; }     # tool, the arguments' JSON without its braces
# the call, as the verdict: "done" (a result, isError false) or "refused" (isError true or a JSON-RPC error)
brain_try() { brain_call "$@" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("refused" if "error" in d or d["result"].get("isError") else "done")'; }
brain_hook() {   # port, log: a webhook on the box's home address, one JSON line per POST
    cat > $BENCH/brain-hook.py <<'PY'
import json, sys, time
from http.server import BaseHTTPRequestHandler, HTTPServer

class Hook(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length") or 0)).decode("utf-8", "replace")
        with open(sys.argv[3], "a") as f:
            f.write(json.dumps({"at": time.time(), "path": self.path, "body": body}) + "\n")
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a):
        pass

HTTPServer((sys.argv[1], int(sys.argv[2])), Hook).serve_forever()
PY
    rm -f /var/lib/swirlgate/notify/spool/*.json /var/lib/swirlgate/notify/state.json; : > "$2"
    python3 $BENCH/brain-hook.py 192.168.40.1 "$1" "$2" >/dev/null 2>&1 &
    echo $! >> $BENCH/brain-pids
    trap 'kill $(cat $BENCH/brain-pids 2>/dev/null) 2>/dev/null' EXIT
    systemctl start swirlgate-notify.timer swirlgate-brain-watch.timer 2>/dev/null      # a teardown stopped them
    ok "the suite's webhook listens" "wait_for 10 'ss -ltn | grep -q 192.168.40.1:$1'"
}
hook_toml() {   # port, more lines of the table: the [[notify]] of that webhook
    printf '\n[[notify]]\nname = "bench"\nkind = "webhook"\nurl = "http://192.168.40.1:%s/hook"\nmin_severity = "info"\nenabled = true\n' "$1"
    [ -z "${2:-}" ] || printf '%s\n' "$2"
}
in_unit() (   # user, group, command…: run it where the agent's main process is — its mounts, its control group — without a capability
    # The control group is joined by hand: `nsenter --join-cgroup` (util-linux 2.41) puts another file in the place of
    # standard input, and a check whose question comes on stdin (ports, socket names, the token) then asks nothing.
    u=$1 g=$2; shift 2
    echo $BASHPID > /sys/fs/cgroup/system.slice/swirlagent.service/cgroup.procs || exit 125
    exec env -u PYTHONPATH nsenter -t "$(systemctl show -p MainPID --value swirlagent.service)" -a \
        setpriv --reuid="$u" --regid="$g" --clear-groups --bounding-set=-all --inh-caps=-all --no-new-privs "$@"
)

brain_pair_test() {   # switched on: the token, the heartbeat, silent and back at the fake webhook, offline and online, the model's start
    echo "== brain pairing (the agent on this box)"
    brain_needs || return 1
    teardown >/dev/null; setup >/dev/null; install_units
    local LOG=$BENCH/brain-hook.jsonl A SEEN
    # health only: config stays refused
    { cat $BENCH/bench.toml; model_lan; printf '\n[brain]\n\n[brain.grants]\nmanagement = ["health"]\n'; hook_toml 18081 'events = ["brain"]'; } > $BENCH/brainpair.toml
    bench_toml_apply $BENCH/brainpair.toml || return 1
    model_host; brain_hook 18081 $LOG

    echo "-- switched on"
    eq "no brain is paired yet" "brain_db 'SELECT COUNT(*) FROM brain'" 0
    ok_saw "the brain is switched on" brain_switch_on "cat $BENCH/brain-on.json"
    [ -e $BRAIN_TOKEN ] || { echo "FAIL  no token: the checks with it cannot be made"; FAILS=$((FAILS+1)); teardown >/dev/null; return 1; }
    eq "one brain, this box's" "brain_db 'SELECT name FROM brain'" local
    eq "the token is not in the database" "brain_db \"SELECT COUNT(*) FROM brain WHERE token_hash LIKE 'swirlgate_brain_%'\"" 0
    no "nor in the audit log" "brain_db 'SELECT group_concat(detail, char(10)) FROM audit' | grep -qF -f $BRAIN_TOKEN"
    ok "a 'brain was paired' message reaches the webhook within 2 minutes" "wait_for 120 \"grep -q 'A brain was paired: local' $LOG\""

    echo "-- the heartbeat"
    ok "the agent's heartbeat arrives within a minute" "wait_for 60 '[ \"\$(brain_db \"SELECT came_up FROM brain\")\" = 1 ]'"
    eq "alive: silent is 0" "brain_db 'SELECT silent FROM brain'" 0
    eq "the tool answers the mode" "brain_call heartbeat '\"agent_version\":\"0.0.1\",\"model_ok\":null' | grep -o '\"mode\":\"[a-z]*\"' | head -1" '"mode":"management"'
    ok "the brain reads status" "brain_call status '' | grep -q hostname"
    ok "but not the config (its mode does not grant the group)" "brain_call config '' | grep -q \"needs the group 'config'\""
    eq "a heartbeat is not in the audit log" "brain_db \"SELECT COUNT(*) FROM audit WHERE action LIKE 'mcp.%.heartbeat'\"" 0
    # a brain's reads are counted, one row an hour, written when the hour turns or the console stops. The first restart
    # writes the agent's own, so that the row after the second one is this suite's three
    ok "the agent's service stops: from here the suite asks in its place" "systemctl stop swirlagent.service"
    systemctl restart swirlgate-web.service
    ok "the console is back on the agent's socket" "wait_for 30 '[ \"\$(brain_code)\" = 200 ]'"
    A=$(brain_db 'SELECT COALESCE(MAX(id), 0) FROM audit')
    for _ in 1 2 3; do brain_call status '' >/dev/null; done
    systemctl restart swirlgate-web.service
    ok "and once more" "wait_for 30 '[ \"\$(brain_code)\" = 200 ]'"
    eq "three reads of status are one row, counted, as brain:local" \
       "brain_db \"SELECT group_concat(actor || ' ' || detail) FROM audit WHERE id > $A AND action = 'mcp.call.status'\"" "brain:local ×3"

    echo "-- silence (the service is stopped)"
    ok "silent within 4 minutes (90 s of nothing, then the minute timer)" "wait_for 240 brain_silent"
    ok "the urgent message reaches the webhook, and says that the service was stopped" \
       "wait_for 150 \"grep 'The brain is silent since' $LOG | grep -q 'is not running: it was stopped'\""
    eq "once, not once a minute" "sleep 130; grep -c 'The brain is silent since' $LOG" 1

    echo "-- back"
    ok "the service starts and its heartbeat arrives" "systemctl start swirlagent.service && brain_beats 60"
    eq "silent is 0" "brain_db 'SELECT silent FROM brain'" 0
    ok "'The brain is back' reaches the webhook" "wait_for 150 \"grep -q 'The brain is back' $LOG\""

    echo "-- offline (no tools, no alarm)"
    ok "the .deb enabled swirlgate-brain-wake.path (it waits for a wake request)" "systemctl is-active -q swirlgate-brain-wake.path"
    ok "swirlgate brain offline" "$CTL brain offline"
    ok "brain status says offline" "$CTL brain status | grep -q ': offline since '"
    eq "offline: tools/list holds only heartbeat" \
       "brain_tools | python3 -c 'import json,sys; print(\",\".join(t[\"name\"] for t in json.load(sys.stdin)[\"result\"][\"tools\"]))'" heartbeat
    ok "a call while offline is refused: the brain is offline" "brain_call status '' | grep -q 'the brain is offline'"
    ok "a heartbeat while offline says offline" "brain_call heartbeat '' | grep -q '\"state\":\"offline\"'"
    systemctl stop swirlagent.service
    SEEN=$(grep -c 'The brain is silent since' "$LOG")
    eq "no silent after three minutes without a heartbeat" "sleep 180; brain_db 'SELECT silent FROM brain'" 0
    eq "and no new silent message at the webhook" "sleep 30; grep -c 'The brain is silent since' $LOG" "$SEEN"

    echo "-- online, and the agent does not come up"
    ok "swirlgate brain online" "$CTL brain online"
    eq "came_up is 0 until a heartbeat" "brain_db 'SELECT came_up FROM brain'" 0
    ok "brain status says starting" "$CTL brain status | grep -q ': starting since '"
    ok "an agent that never came up is called silent as well, within 4 minutes" "wait_for 240 brain_silent"
    ok "and told" "wait_for 150 '[ \"\$(grep -c \"The brain is silent since\" $LOG)\" = $((SEEN + 1)) ]'"
    eq "told once" "sleep 90; grep -c 'The brain is silent since' $LOG" "$((SEEN + 1))"

    echo "-- online and a heartbeat: came_up"
    $CTL brain offline >/dev/null; $CTL brain online >/dev/null; systemctl start swirlagent.service
    ok "came_up is 1 within a minute" "wait_for 60 '[ \"\$(brain_db \"SELECT came_up FROM brain\")\" = 1 ]'"
    ok "the heartbeat says online" "brain_call heartbeat '' | grep -q '\"state\":\"online\"'"
    ok "brain status says online" "$CTL brain status | grep -q ': online since '"
    ok "the brain has its tools again" "brain_call status '' | grep -q hostname"

    echo "-- the model's machine: woken at the switch online, and told when no model answers (start_minutes = 1)"
    local MMAC; MMAC=$(in_ c_spare cat /sys/class/net/c0/address)
    { sed "s/^\[brain\]\$/[brain]\nstart_minutes = 1\nwake_mac = \"$MMAC\"/" $BENCH/brainpair.toml
      printf '\n[brain.model]\napi = "openai"\nurl = "%s"\nmodel = "bench-model"\n' $MODEL_URL; } > $BENCH/brainstart.toml
    bench_toml_apply $BENCH/brainstart.toml
    $CTL brain offline >/dev/null
    ok "brain online sends the Wake-on-LAN packet to the network of the model's machine" \
       "reaches c_spare 'udp dst port 9 and dst host 192.168.70.255' $CTL brain online"
    ok "'The model did not come up' reaches the webhook within 5 minutes, with its address" \
       "wait_for 300 \"grep 'The model did not come up' $LOG | grep -q '$MODEL_IP:8081'\""
    ok "brain status says that the model does not answer" "$CTL brain status | grep -q 'the model does not answer'"
    eq "told once" "sleep 90; grep -c 'The model did not come up' $LOG" 1
    cat > $BENCH/bench-model-plain.py <<'PY'
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

class Model(BaseHTTPRequestHandler):
    def do_GET(self):
        data = json.dumps({"object": "list", "data": [{"id": "bench-model", "object": "model"}]}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def log_message(self, *a):
        pass

HTTPServer(("192.168.70.6", 8081), Model).serve_forever()
PY
    ok "the model's server starts" "model_start bench-model $BENCH/bench-model-plain.py"
    ok "brain status says that the model answers, within two minutes" "wait_for 120 \"$CTL brain status | grep -q 'the model answers'\""

    echo "-- switched off"
    ok_saw "the brain is switched off" brain_switch_off "cat $BENCH/brain-off.json"
    eq "no brain is paired" "brain_db 'SELECT COUNT(*) FROM brain'" 0
    ok "the message says so" "wait_for 150 \"grep -q 'The brain was unpaired: local' $LOG\""
    bench_toml_apply $BENCH/bench.toml
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

brain_act_test() {   # the brain's act tools — block_ip with the hourly limit, the ceiling, the protected list, the modes
    echo "== brain act tools (defense mode with the block group; the suite asks in the agent's place)"
    brain_needs || return 1
    teardown >/dev/null; setup >/dev/null; install_units
    local LOG=$BENCH/brain-act-hook.jsonl A PERSON
    # one webhook channel (every event), [actions] protected, two actions an hour, and a defense mode that holds the
    # block group (management holds neither it nor any other act group)
    { cat $BENCH/bench.toml
      printf '\n[brain]\nactions_per_hour = 2\n\n[brain.grants]\nmanagement = ["health"]\ndefense = ["health", "block"]\n'
      printf '\n[actions]\nprotected = ["192.0.2.10"]\n'; hook_toml 18083; } > $BENCH/brainact.toml
    bench_toml_apply $BENCH/brainact.toml || return 1
    brain_hook 18083 $LOG
    listed() { brain_tools | grep -Eq "\"name\": ?\"$1\""; }
    ok_saw "the brain is switched on" brain_switch_on "cat $BENCH/brain-on.json"
    ok "its agent has come up; its service stops, the suite asks in its place" "brain_beats 60 && systemctl stop swirlagent.service"
    eq "one brain, in management" "brain_db 'SELECT name || \" \" || mode FROM brain'" "local management"

    echo "-- management: no act tool listed, none callable"
    ok "tools/list answers" "brain_tools | grep -q heartbeat"
    no "block_ip is not listed" "listed block_ip"
    no "isolate_device is not listed" "listed isolate_device"
    no "action_release is not listed" "listed action_release"
    no "maintain is not listed" "listed maintain"
    eq "a call to block_ip is refused" "brain_try block_ip '\"address\":\"192.0.2.77\",\"minutes\":1,\"reason\":\"bench\"'" refused
    eq "and nothing was started" "brain_db 'SELECT COUNT(*) FROM actions'" 0

    echo "-- defense, with the block group"
    A=$(brain_db 'SELECT COALESCE(MAX(id), 0) FROM audit')
    eq "the brain raises its own mode (may_enter defaults to defense)" \
       "brain_call mode_set '\"mode\":\"defense\",\"reason\":\"bench\"' | grep -q defense && brain_mode" defense
    ok "block_ip is listed" "listed block_ip"
    ok "action_release is listed" "listed action_release"
    no "isolate_device is not (that group is not ticked)" "listed isolate_device"
    no "maintain is not" "listed maintain"
    ok "block_pair and action_extend are listed: the agent's heartbeat said its version" "listed block_pair && listed action_extend"
    brain_call heartbeat '"agent_version":"0.0.66"' >/dev/null
    no "with an agent of 0.0.66 block_pair is not listed" "listed block_pair"
    no "nor is action_extend" "listed action_extend"
    ok "block_ip still is" "listed block_ip"
    ok "a call to block_pair is refused, with the version it needs" \
       "brain_call block_pair '\"inside\":\"192.168.40.77\",\"outside\":\"192.0.2.77\",\"minutes\":1,\"reason\":\"bench\"' | grep -q 'needs an agent of version 0.0.67 or newer, and this one is 0.0.66'"
    eq "and nothing was started" "brain_db 'SELECT COUNT(*) FROM actions'" 0
    brain_call heartbeat "\"agent_version\":\"$(dpkg-query -W -f='${Version}' swirlagent)\"" >/dev/null
    ok "with the installed version both are listed again" "listed block_pair && listed action_extend"
    eq "isolate_device is refused" "brain_try isolate_device '\"mac\":\"02:00:00:00:77:77\",\"minutes\":1,\"reason\":\"bench\"'" refused

    echo "-- block_ip: the first of two an hour, for one minute"
    eq "block_ip on a documentation address works" "brain_try block_ip '\"address\":\"192.0.2.77\",\"minutes\":1,\"reason\":\"bench: first\"'" done
    ok "the address is in the kernel's set, with a timeout" "nft list set inet swirlgate act_block_v4 | grep -q '192\.0\.2\.77 timeout'"
    eq "the ledger's actor is brain:local" "brain_db \"SELECT actor FROM actions WHERE target = '192.0.2.77'\"" brain:local
    eq "the reason is kept" "brain_db \"SELECT reason FROM actions WHERE target = '192.0.2.77'\"" "bench: first"
    ok "swirlgate action list shows it" "$CTL action list | grep -q 192.0.2.77"

    echo "-- refused before the engine, or by it"
    eq "a protected address is refused" "brain_try block_ip '\"address\":\"192.0.2.10\",\"minutes\":5,\"reason\":\"bench\"'" refused
    no "and is not in the set" "nft list set inet swirlgate act_block_v4 | grep -q '192\.0\.2\.10'"
    eq "minutes above max_action_minutes (240 by default) are refused, not clamped" \
       "brain_try block_ip '\"address\":\"192.0.2.79\",\"minutes\":241,\"reason\":\"bench\"'" refused
    eq "force is not an argument" "brain_try block_ip '\"address\":\"192.0.2.10\",\"minutes\":5,\"reason\":\"bench\",\"force\":true'" refused
    eq "a reason is required" "brain_try block_ip '\"address\":\"192.0.2.79\",\"minutes\":5'" refused
    eq "none of those started anything (one action so far)" "brain_db 'SELECT COUNT(*) FROM actions'" 1

    echo "-- the second, and a person's action"
    eq "the second block_ip works" "brain_try block_ip '\"address\":\"192.0.2.78\",\"minutes\":5,\"reason\":\"bench: second\"'" done
    ok "a person starts an action of their own" "$CTL action block 192.0.2.90 --minutes 5 --reason bench-person"
    PERSON=$(brain_db "SELECT id FROM actions WHERE target = '192.0.2.90'")
    eq "action_release of the person's action is refused" "brain_try action_release '\"id\":$PERSON,\"reason\":\"bench\"'" refused
    ok "it is still in the set" "nft list set inet swirlgate act_block_v4 | grep -q '192\.0\.2\.90'"

    echo "-- the third within the hour"
    eq "the third block_ip is refused" "brain_try block_ip '\"address\":\"192.0.2.80\",\"minutes\":5,\"reason\":\"bench: third\"'" refused
    no "and is not in the set" "nft list set inet swirlgate act_block_v4 | grep -q '192\.0\.2\.80'"
    eq "a fourth is refused too" "brain_try block_ip '\"address\":\"192.0.2.81\",\"minutes\":5,\"reason\":\"bench: fourth\"'" refused
    eq "only the brain's two are counted, plus the person's one" "brain_db 'SELECT COUNT(*) FROM actions'" 3
    ok "the limit's urgent message reaches the webhook within 2 minutes, naming the device" \
       "wait_for 120 \"grep -q 'NOT blocked 192.0.2.80: the brain reached its action limit' $LOG\""
    ok "refusals are audited as brain.refused" "[ \"\$(brain_db \"SELECT COUNT(*) FROM audit WHERE id > $A AND action = 'brain.refused'\")\" -ge 3 ]"

    echo "-- the one-minute block ends by itself, and the message came once"
    sleep 75
    no "192.0.2.77 is gone from the set" "nft list set inet swirlgate act_block_v4 | grep -q '192\.0\.2\.77'"
    ok "192.0.2.78 (five minutes) is still there" "nft list set inet swirlgate act_block_v4 | grep -q '192\.0\.2\.78'"
    ok "action list shows the first as ended" "$CTL action list | grep -q expired"
    eq "the limit's message went out once per refused device (.80, .81), not per refusal or per minute" "grep -c 'reached its action limit' $LOG" 2

    echo "-- back down to management"
    eq "mode_set lowers it" "brain_call mode_set '\"mode\":\"management\",\"reason\":\"bench\"' | grep -q management && brain_mode" management
    no "block_ip is not listed again" "listed block_ip"
    eq "and is refused" "brain_try block_ip '\"address\":\"192.0.2.82\",\"minutes\":1,\"reason\":\"bench\"'" refused

    ok_saw "the brain is switched off" brain_switch_off "cat $BENCH/brain-off.json"
    bench_toml_apply $BENCH/bench.toml
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

brain_addon_test() {   # on, upgrade and off through the root helper; the agent runs on this machine
    echo "== brain add-on"
    local V V2 V3 SRC=$BRAIN_SRC ELSEWHERE=$BENCH/brain-elsewhere LIST=$BRAIN_LIST
    local TOKEN HAD_AI PID d TOKENFILE=$BRAIN_TOKEN IMG=/var/lib/swirlagent.img
    local PRIV="env -u PYTHONPATH swirlgate-priv"
    V=$(dpkg-query -W -f='${Version}' swirlgate 2>/dev/null) || { echo "FAIL  the swirlgate package is not installed"; FAILS=$((FAILS+1)); return 1; }
    for d in swirlgate swirlagent; do
        [ -f "$REPO/dist/${d}_${V}_all.deb" ] || { echo "FAIL  $REPO/dist/${d}_${V}_all.deb is missing"; FAILS=$((FAILS+1)); return 1; }
    done
    V2="$V+bench1"; V3="$V+bench2"
    firewall_version() { dpkg-query -W -f='${Version}' swirlgate; }
    agent_version() { dpkg-query -W -f='${db:Status-Status} ${Version}' swirlagent 2>/dev/null; }
    agent_pid() { systemctl show -p MainPID --value swirlagent.service; }
    raise() {   # package version directory: the same files under another version
        local t=$BENCH/raise-$1; rm -rf "${t:?}"
        dpkg-deb -R "$REPO/dist/$1_${V}_all.deb" "$t" && sed -i "s/^Version: .*/Version: $2/" "$t/DEBIAN/control" \
            && sed -i "s/^Version: .*/Version: $2/" "$t"/usr/lib/python3/dist-packages/$1-*.dist-info/METADATA \
            && dpkg-deb --root-owner-group -b "$t" "$3/$1_$2_all.deb" >/dev/null
        rm -rf "${t:?}"
    }
    rpc_code() { BRAIN_ASK=$TOKEN brain_code; }     # with the token as it was, also when its file is gone
    doctor_agent() { $CTL doctor --json | python3 -c 'import json,sys; c=next(x for x in json.load(sys.stdin) if x["name"] == "brain-agent"); print(c["level"], c["detail"])'; }
    HAD_AI=; [ -f /var/lib/swirlgate/addons/ai ] && HAD_AI=1
    teardown >/dev/null; setup >/dev/null
    brain_source; mkdir -p "$ELSEWHERE"
    bench_config > $BENCH/bench.toml; do_apply >/dev/null
    [ -z "$HAD_AI" ] || $PRIV addon-remove ai >/dev/null

    echo "-- refused, and nothing installed"
    cp "$REPO/dist/swirlgate_${V}_all.deb" $SRC/; brain_index $SRC
    ok "without the AI add-on: refused with both named" "$PRIV addon-install brain </dev/null | grep -q 'the Brain add-on needs the AI add-on'"
    $PRIV addon-install ai >/dev/null
    ok "without [brain]: refused with the way out" "$PRIV addon-install brain </dev/null | grep -q 'has no \[brain\] section'"
    { bench_config; printf '\n[brain]\nmay_enter = "defense"\n\n[brain.grants]\nmanagement = ["health"]\n\n[brain.model]\napi = "openai"\nurl = "http://192.168.50.6:8081/v1"\nmodel = "bench"\n'; } > $BENCH/bench.toml
    do_apply >/dev/null
    ok "a source without the agent: refused, with where it comes from" "$PRIV addon-install brain </dev/null | grep -q 'takes swirlgate from no package source'"
    raise swirlagent $V2 $SRC; brain_index $SRC
    raise swirlagent $V3 $ELSEWHERE; echo "deb [trusted=yes] file:$ELSEWHERE ./" >> $LIST; brain_index $ELSEWHERE
    ok "a second source that offers the agent and not swirlgate: refused, and named" "$PRIV addon-install brain </dev/null | grep -q 'also offered by a source that does not offer swirlgate (file:$ELSEWHERE'"
    no "nothing of the agent is installed after four refusals" "agent_version | grep -q ^installed"
    no "and no token was made" "test -e $TOKENFILE"
    ok "the AI add-on stays while [brain] is configured" "$PRIV addon-remove ai </dev/null | grep -q 'in use'"

    echo "-- on, with an agent of another version than the firewall"
    echo "deb [trusted=yes] file:$SRC ./" > $LIST; brain_index $SRC
    local SINCE; SINCE=$(date +%s)
    # the button pressed twice: two requests at once
    $PRIV addon-install brain > $BENCH/brain-on-too.json </dev/null &
    $PRIV addon-install brain > $BENCH/brain-on.json </dev/null; wait $!
    ok_saw "the helper says it is installed" "grep -q '\"installed\": true' $BENCH/brain-on.json" "cat $BENCH/brain-on.json"
    ok_saw "to both of two requests at once" "grep -q '\"installed\": true' $BENCH/brain-on-too.json" "cat $BENCH/brain-on-too.json"
    eq "the package has the version the source offers" agent_version "installed $V2"
    eq "and the firewall its own" firewall_version "$V"
    eq "the unit is enabled" "systemctl is-enabled swirlagent.service" enabled
    eq "it runs as its own user" "stat -c %U /proc/\$(agent_pid)" swirlagent
    ok "a heartbeat arrives within a minute" "wait_for 60 '[ \"\$(brain_db \"SELECT came_up FROM brain\")\" = 1 ]'"
    eq "the agent's version reached the console" "brain_db 'SELECT agent_version FROM brain'" "$V2"
    sleep 10          # the first calls of an agent with a dead token would be refused by now
    eq "two requests made one pairing" "brain_db \"SELECT count(*) FROM audit WHERE at >= $SINCE AND action = 'brain.pair'\"" 1
    agent_lines() { journalctl -u swirlagent.service --since @$SINCE --no-pager -o cat; }
    eq "and started the agent once" "agent_lines | grep -c '^started '" 1
    no "the agent's journal has no refused line" "agent_lines | grep '^refused '"
    eq "the audit log has no refused call of the brain" "brain_db \"SELECT count(*) FROM audit WHERE at >= $SINCE AND action = 'brain.refused'\"" 0
    PID=$(agent_pid); $PRIV addon-install brain </dev/null >/dev/null
    eq "switched on again while it is on, the agent goes on as it was" agent_pid "$PID"
    TOKEN=$(cat $TOKENFILE)
    eq "the token is root's file alone" "stat -c '%a %U' $TOKENFILE" "600 root"
    no "the token is in no journal line" "journalctl --since @$SINCE --no-pager | grep -qF '$TOKEN'"
    no "the token is not in the helper's answer" "grep -qF '$TOKEN' $BENCH/brain-on.json"
    eq "the token works for the agent's user on its socket" rpc_code 200
    ok "a backup holds the configuration and not the pairing" \
       "$CTL backup --out $BENCH/brain-addon.tgz >/dev/null && tar -tzf $BENCH/brain-addon.tgz | grep -q '^etc/swirlgate/swirlgate.toml' && ! tar -tzf $BENCH/brain-addon.tgz | grep -q brain-agent"
    ok_saw "doctor brain-agent is OK and names both versions" "doctor_agent | grep '^ok ' | grep -F 'swirlagent $V2' | grep -qF 'swirlgate $V'" doctor_agent
    ok "the AI add-on cannot be removed: both named" "$PRIV addon-remove ai </dev/null | grep -q 'the AI add-on is needed by the Brain add-on'"

    echo "-- the model's key"
    PID=$(agent_pid); echo bench-key-NOT-a-secret | $PRIV brain-model-key >/dev/null
    ok "a stored key gives the agent a new process" "wait_for 30 '[ \"\$(agent_pid)\" != 0 ] && [ \"\$(agent_pid)\" != $PID ]'"
    eq "which was handed the key" "cat /run/credentials/swirlagent.service/model.key" bench-key-NOT-a-secret
    PID=$(agent_pid); echo | $PRIV brain-model-key >/dev/null
    ok "a removed key as well" "wait_for 30 '[ \"\$(agent_pid)\" != 0 ] && [ \"\$(agent_pid)\" != $PID ]'"
    no "which was handed none" "grep -q . /run/credentials/swirlagent.service/model.key"

    echo "-- upgrades: each without the other"
    raise swirlagent $V3 $SRC; raise swirlgate $V2 $SRC; brain_index $SRC
    apt-mark hold swirlgate >/dev/null; PID=$(agent_pid)
    env -u PYTHONPATH swirlgate upgrade > $BENCH/brain-up.txt 2>&1
    ok_saw "with swirlgate held the agent goes to its new version" "[ \"\$(agent_version)\" = 'installed $V3' ] && [ \"\$(firewall_version)\" = $V ]" "cat $BENCH/brain-up.txt"
    ok "and runs again, as a new process" "wait_for 30 'systemctl is-active -q swirlagent.service' && [ \"\$(agent_pid)\" != $PID ]"
    ok "a heartbeat of the new version arrives within a minute" "wait_for 60 '[ \"\$(brain_db \"SELECT agent_version FROM brain\")\" = $V3 ]'"
    apt-mark unhold swirlgate >/dev/null; apt-mark hold swirlagent >/dev/null
    env -u PYTHONPATH swirlgate upgrade > $BENCH/brain-up.txt 2>&1
    ok_saw "with the agent held swirlgate goes to its new version" "[ \"\$(firewall_version)\" = $V2 ] && [ \"\$(agent_version)\" = 'installed $V3' ]" "cat $BENCH/brain-up.txt"
    apt-mark unhold swirlagent >/dev/null
    SINCE=$(date +%s)
    ok "the agent's heartbeats go on beside the new console" "wait_for 120 '[ \"\$(brain_db \"SELECT last_seen_at FROM brain\")\" -gt $((SINCE + 5)) ]'"

    brain_watchdog_test

    echo "-- off"
    $PRIV addon-remove brain > $BENCH/brain-off.json </dev/null
    ok_saw "the helper says it is gone" "grep -q '\"installed\": false' $BENCH/brain-off.json" "cat $BENCH/brain-off.json"
    no "no package" "agent_version | grep -q ^installed"
    no "no unit" "systemctl cat swirlagent.service"
    no "no process of its user" "pgrep -u swirlagent"
    no "no token" "test -e /etc/swirlgate/brain-agent"
    eq "the token no longer works" rpc_code 401
    no "its state is not mounted any more" "findmnt /var/lib/swirlagent"
    ok "and stays in its file" "[ -f $IMG ]"
    eq "no failed unit is left of it" "systemctl list-units --failed --no-legend 'swirlagent*' | wc -l" 0
    ok "its data deleted as well: the state file is gone" "$PRIV addon-remove-data brain </dev/null >/dev/null; [ ! -e $IMG ]"

    echo "-- as found"
    rm -f $LIST
    [ ! -f $BENCH/swirlgate.sources.kept ] || mv $BENCH/swirlgate.sources.kept /etc/apt/sources.list.d/swirlgate.sources
    apt-get -q update >/dev/null 2>&1
    apt-get -q -y --allow-downgrades install "$REPO/dist/swirlgate_${V}_all.deb" >/dev/null 2>&1
    eq "the installed version is back" firewall_version "$V"
    dpkg --purge swirlagent >/dev/null 2>&1
    bench_config > $BENCH/bench.toml; do_apply >/dev/null
    [ -n "$HAD_AI" ] || $PRIV addon-remove ai >/dev/null
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS, skipped $SKIPS"; [ $FAILS -eq 0 ]
}

brain_caps_test() {   # every cap pre-filled first (the shape), then what the owner must still get; and a short ceiling
    echo "== brain caps (defense with block; 1 action an hour; max_action_minutes = 10; the suite asks in the agent's place)"
    brain_needs || return 1
    teardown >/dev/null; setup >/dev/null; install_units
    local LOG=$BENCH/brain-caps-hook.jsonl i n DAY
    { cat $BENCH/bench.toml
      printf '\n[brain]\nactions_per_hour = 1\nmax_action_minutes = 10\n'
      printf '\n[brain.grants]\nmanagement = ["health", "notify"]\ndefense = ["health", "notify", "block"]\n'; hook_toml 18084; } > $BENCH/braincaps.toml
    echo "-- the ceiling below 30 is said before it is applied"
    ok "validate accepts it and warns in an owner's words" \
       "$CTL validate $BENCH/braincaps.toml 2>&1 | grep -q 'warning: brain.max_action_minutes: 10 is below the 30 minutes'"
    bench_toml_apply $BENCH/braincaps.toml || return 1
    ok "doctor brain-limits warns" "swirlgate doctor 2>/dev/null | grep -E '^WARN +brain-limits'"
    brain_hook 18084 $LOG
    hook_has() { python3 - "$LOG" "$1" <<'PY'
import json, sys
for line in open(sys.argv[1]):
    b = json.loads(json.loads(line)["body"])
    if sys.argv[2] in b["title"]:
        print(b["severity"]); sys.exit(0)
sys.exit(1)
PY
    }
    ok_saw "the brain is switched on" brain_switch_on "cat $BENCH/brain-on.json"
    ok "its agent has come up; its service stops, the suite asks in its place" "brain_beats 60 && systemctl stop swirlagent.service"
    brain_fresh_hour                     # the agent's first checkup has reported and notified: not in the hour that is filled here
    eq "defense" "brain_call mode_set '\"mode\":\"defense\",\"reason\":\"bench\"' | grep -q defense && brain_mode" defense

    echo "-- fill every cap first: the channel's 30, the brain's 20, its 30 reports"
    python3 -c 'from swirlgate import notify
for i in range(30): notify.emit("system", "warn", f"bench noise {i}", "a noisy hour")'
    # single quotes, so wait_for counts again each second (in double quotes `ok`'s eval counted once)
    ok "the channel carried its 30" "wait_for 150 '[ \$(wc -l < $LOG) -ge 30 ]'"
    n=0; for i in $(seq 1 20); do [ "$(brain_try notify "\"severity\":\"warn\",\"title\":\"decoy $i\"")" = done ] && n=$((n + 1)); done
    eq "the brain's 20 notifications are taken" "echo $n" 20
    eq "the 21st is refused" "brain_try notify '\"severity\":\"warn\",\"title\":\"decoy 21\"'" refused
    eq "audited as a refusal, cap" "brain_db \"SELECT substr(detail, 1, 3) FROM audit WHERE action = 'mcp.refused.notify' ORDER BY id DESC LIMIT 1\"" cap
    n=0; for i in $(seq 1 30); do [ "$(brain_try report "\"kind\":\"incident\",\"severity\":\"warn\",\"title\":\"decoy $i\",\"body\":\"signals only\",\"incident\":\"20251128-$(printf %03d $i)\"")" = done ] && n=$((n + 1)); done
    eq "its 30 reports are taken" "echo $n" 30
    eq "the 31st is refused" "brain_try report '\"kind\":\"note\",\"severity\":\"info\",\"title\":\"t\",\"body\":\"b\"'" refused

    echo "-- the real one: a block at the ceiling, the next refused at the limit"
    DAY=$(date -u +%Y%m%d)
    eq "30 minutes is refused (lifetime): the ceiling is 10" \
       "brain_try block_ip '\"address\":\"192.0.2.77\",\"minutes\":30,\"reason\":\"$DAY-901: rule: bench\"'" refused
    eq "10 minutes is taken" "brain_try block_ip '\"address\":\"192.0.2.77\",\"minutes\":10,\"reason\":\"$DAY-901: rule: bench\"'" done
    eq "its incident's report gets in through the reserve" \
       "brain_try report '\"kind\":\"incident\",\"severity\":\"urgent\",\"title\":\"t\",\"body\":\"b\",\"incident\":\"$DAY-901\"'" done
    eq "the next block is refused at the limit" \
       "brain_try block_ip '\"address\":\"192.0.2.78\",\"minutes\":10,\"reason\":\"$DAY-902: real\"'" refused
    # the firewall's own "NOT blocked 192.0.2.78" notice took that target's hour (mcp.py: "the
    # firewall's own NOT-done notice counts too"): the brain's message about it is refused, one message per target.
    # The isolate budget past the 20 is shown with a host nothing has been said about yet
    ok "the brain's own NOT-done message for 192.0.2.78 is refused: the firewall already said it" \
       "brain_call notify '\"severity\":\"urgent\",\"title\":\"Incident $DAY-902: NOT blocked 192.0.2.78\",\"about\":{\"isolate\":\"192.0.2.78\"}' | grep -q 'has had such a message in the last hour'"
    eq "a person should isolate another host: in the isolate budget, past the 20" \
       "brain_try notify '\"severity\":\"urgent\",\"title\":\"Incident $DAY-903: a person should isolate 192.0.2.79\",\"about\":{\"isolate\":\"192.0.2.79\"}'" done
    eq "the brain is kept busy: its own class, past the 20" \
       "brain_try notify '\"severity\":\"warn\",\"title\":\"The brain is being kept busy\",\"class\":\"busy\"'" done

    echo "-- what the phone got, with every cap spent"
    ok "the action, by the firewall, urgent" "wait_for 150 \"hook_has 'Blocked 192.0.2.77 for 10 min (the brain)' | grep -q urgent\""
    ok "NOT blocked 192.0.2.78, naming the device and the limit" "wait_for 150 \"hook_has 'NOT blocked 192.0.2.78: the brain reached its action limit'\""
    ok "the brain's message about the other host" "wait_for 150 \"hook_has '[brain] Incident $DAY-903: a person should isolate 192.0.2.79'\""
    eq "one NOT-done message for 192.0.2.78, the firewall's" \
       "python3 -c 'import json,sys; print(sum(\"NOT blocked 192.0.2.78\" in json.loads(json.loads(l)[\"body\"])[\"title\"] for l in open(sys.argv[1])))' $LOG" 1
    ok "kept busy, past the channel's 30" "wait_for 150 \"hook_has '[brain] The brain is being kept busy'\""
    ok "held back, past the channel's 30" "wait_for 150 \"hook_has 'Brain notifications are being held back'\""
    eq "the heartbeat's incident_seq knows the refused report's id too" \
       "brain_call heartbeat '' | python3 -c 'import json,sys; d=json.load(sys.stdin)[\"result\"][\"structuredContent\"]; print(d[\"incident_seq\"].get(\"$DAY\", 0) >= 902)'" True

    ok_saw "the brain is switched off" brain_switch_off "cat $BENCH/brain-off.json"
    bench_toml_apply $BENCH/bench.toml
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

brain_agent_test() {   # the agent at work on this box: its checkup, a model's words, incidents, defense, offline and online, silence
    echo "== brain agent (on this box; the scripted model on the spare client, $MODEL_IP)"
    brain_needs || return 1
    teardown >/dev/null; setup >/dev/null; install_units
    local HOOKLOG=$BENCH/brain-agent-hook.jsonl RC MARK HOMEMAC
    # What the agent keeps, and what it says of itself
    agent_says() { swirlagent status | grep -Eq "$1"; }
    model_answers() { agent_says '^Model: +answers'; }
    agent_pid() { systemctl show -p MainPID --value swirlagent.service; }
    ba_cfg() {   # words: model, monitoring (its grants, and a poll every 10 s, the least, in management too), propose, defense
        local w=" $* " p=
        case "$w" in *" propose "*) p=', "propose"' ;; esac
        cat $BENCH/bench.toml; model_lan
        printf '\n[brain]\n'; case "$w" in *" monitoring "*) echo 'poll_management = 10' ;; esac
        printf '\n[brain.grants]\nmanagement = ["health", "alerts", "notify"%s]\n' "$p"
        case "$w" in *" monitoring "*) printf 'monitoring = ["health", "alerts", "notify", "traffic"%s]\n' "$p" ;; esac
        case "$w" in *" defense "*) printf 'defense = ["health", "alerts", "notify", "traffic", "devices", "block", "isolate"]\n\n[actions]\nprotected = ["%s"]\n' "$HOMEMAC" ;; esac
        case "$w" in *" model "*) printf '\n[brain.model]\napi = "openai"\nurl = "%s"\nmodel = "bench-model"\n' $MODEL_URL ;; esac
        hook_toml 18082 'events = ["brain"]'
    }
    ba_apply() { ba_cfg "$@" > $BENCH/brainagent.toml; bench_toml_apply $BENCH/brainagent.toml; }
    ba_apply || return 1
    model_host; brain_hook 18082 $HOOKLOG

    echo "-- switched on"
    ok_saw "the brain is switched on" brain_switch_on "cat $BENCH/brain-on.json"
    systemctl is-active -q swirlagent.service || { echo "FAIL  the agent does not run"; FAILS=$((FAILS+1)); journalctl -u swirlagent -n 30 --no-pager; teardown >/dev/null; return 1; }
    ok "a heartbeat within a minute" "wait_for 60 '[ \"\$(brain_db \"SELECT came_up FROM brain\")\" = 1 ]'"
    listens() { ss -Hltunp | grep -q "pid=$(systemctl show -p MainPID --value "$1"),"; }
    ok "the control: the console's listener is seen by its process" "listens swirlgate-web.service"
    no "the agent listens on nothing" "listens swirlagent.service"

    echo "-- the first checkup (no model)"
    ncheckups() { brain_db "SELECT COUNT(*) FROM brain_reports WHERE kind = 'checkup'"; }
    logtrim_posts() { grep -c 'swirlgate-logtrim' "$HOOKLOG"; }
    ok "a checkup report is on the Brain page within a minute" 'wait_for 60 "[ \"\$(ncheckups)\" -ge 1 ]"'
    ok "its notification reaches the webhook (the first checkup counts everything as new)" "wait_for 120 \"grep -q 'Checkup:' $HOOKLOG\""
    ok "the agent remembers the checkup in checkup.json" "test -s $BRAIN_STATE/checkup.json"
    no "none of its files holds the token" "grep -rqF -f $BRAIN_TOKEN $BRAIN_STATE"
    ok "the spare unit is failed" spare_unit_fails
    swirlagent checkup > $BENCH/checkup.out; RC=$?
    eq "swirlagent checkup exits 2: something is urgent" "echo $RC" 2
    ok_saw "the failed unit is an urgent finding, and urgent ones come first" "grep -q '^\[urgent\].*swirlgate-logtrim' $BENCH/checkup.out && head -1 $BENCH/checkup.out | grep -q '^\[urgent\]'" "cat $BENCH/checkup.out"
    ok "one notification for it reaches the webhook" 'wait_for 120 "[ \"\$(logtrim_posts)\" = 1 ]"'
    swirlagent checkup > /dev/null
    sleep 70                                              # a message waits for the sender's minute at the longest
    eq "a second run sends no second notification" "logtrim_posts" 1
    ok "but a second report is on the Brain page" "[ \"\$(ncheckups)\" -ge 3 ]"

    echo "-- the model (a fake OpenAI-compatible server on the model's machine)"
    latest() { brain_db "SELECT body FROM brain_reports WHERE kind = 'checkup' ORDER BY id DESC LIMIT 1"; }
    cat > $BENCH/bench-model.py <<'PY'
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

# No count in the summary: one that differs from the report's own makes the agent put its own summary in its place
ANSWER = {"summary": "BENCH-SUMMARY: the spare unit has failed.", "first_step": "BENCH-STEP: look at swirlgate-logtrim."}
TRIAGE = {"verdict": "real", "severity": "warn", "summary": "BENCH-TRIAGE: one host is probing its neighbours.",
          "reasons": ["BENCH-REASON: ten inside targets"], "mode": "monitoring", "actions": []}
# rules to silence: one of the table that may be proposed, one written for malware, one that is in no table
SILENCE = {"proposals": [{"sid": 9500001, "reason": "BENCH-LOUD: it is only loud"},
                         {"sid": 9500002, "reason": "BENCH-NOISE: information, many alerts"},
                         {"sid": 9500099, "reason": "BENCH-MADE-UP: nobody sent this one"}]}

class Model(BaseHTTPRequestHandler):
    def send(self, obj):
        data = json.dumps(obj).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        self.send({"object": "list", "data": [{"id": "bench-model", "object": "model"}]})
    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0)).decode("utf-8", "replace")
        # each task's prompt names it; the checkup is the rest
        answer = TRIAGE if "Task: triage" in raw else SILENCE if "Task: silence" in raw else ANSWER
        call = {"id": "call_bench", "type": "function", "function": {"name": "finish", "arguments": json.dumps(answer)}}
        self.send({"id": "chatcmpl-bench", "object": "chat.completion", "model": "bench-model",
                   "choices": [{"index": 0, "message": {"role": "assistant", "content": None, "tool_calls": [call]},
                                "finish_reason": "tool_calls"}],
                   "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}})
    def log_message(self, *a):
        pass

HTTPServer(("192.168.70.6", 8081), Model).serve_forever()
PY
    ok "the fake model runs and answers GET /models" "model_start bench-model $BENCH/bench-model.py"
    MARK=$(agent_pid)
    ba_apply model
    ok "the agent takes the new model up within a minute and a half" "wait_for 90 model_answers"
    no "as a new process: the apply that changes where it may connect starts it again" "[ \"\$(agent_pid)\" = $MARK ]"
    ok "the Brain page's \"alive\"" brain_alive
    swirlagent checkup > $BENCH/checkup-model.out
    # the agent's own findings first, then the model's words, quoted under a line that says whose they are
    ok_saw "the newest checkup report starts with the unchanged findings" "latest | head -1 | grep -q '^\[urgent\]' && latest | grep -q '^\[urgent\].*swirlgate-logtrim'" latest
    ok_saw "the model's summary follows, marked as its words" "latest | grep -A1 '^The model.s words (a suggestion' | tail -1 | grep -q '^Summary: \"BENCH-SUMMARY: the spare unit has failed'" latest
    ok_saw "and \"Do this first\" with its step is the last line" "latest | tail -1 | grep -q '^Do this first: \"BENCH-STEP'" latest
    no "no plain-fallback line when the model answered" "latest | grep -q 'The model did not answer'"
    ok "runs.jsonl has the run, owned by the agent's user" \
       "grep -q 'task.: .checkup., .ok.: true' $BRAIN_STATE/runs.jsonl && [ \"\$(stat -c %U $BRAIN_STATE/runs.jsonl)\" = swirlagent ]"
    no "runs.jsonl holds no model text" "grep -q BENCH- $BRAIN_STATE/runs.jsonl"
    ok "stop the fake model" "model_stop bench-model"
    swirlagent checkup > $BENCH/checkup-nomodel.out
    ok "the next checkup still reports, the plain way, with \"the model did not answer\"" \
       "latest | grep -q 'The model did not answer' && latest | grep -q '^\[urgent\].*swirlgate-logtrim'"
    no "and without the summary" "latest | grep -q BENCH-SUMMARY"

    echo "-- monitoring (alerts replayed into eve.json -> signals -> incident -> triage -> verdict)"
    # What is needed: monitoring grants (the counters and the replies in that mode), a 10 s poll in management
    # (the key's minimum), the fake model back (it answers the triage task with BENCH-TRIAGE). The injected alerts
    # are fixed-field eve.json lines (the root helper reads that file whether or not Suricata runs): one inside
    # source (192.168.30.x, the iot network) alerting toward ten inside hosts (192.168.50.x, srv) fires ids.spread.
    # the firewall keeps reports after the brain is switched off (they are history): count only this run's, past R0
    local R0
    R0=$(brain_db "SELECT COALESCE(MAX(id), 0) FROM brain_reports")
    ninc() { brain_db "SELECT COUNT(*) FROM brain_reports WHERE kind = 'incident' AND id > $R0 AND $1"; }
    # incident reports whose body holds every word given (no quotes in the words)
    nbody() { local w cond="1=1"; for w in "$@"; do cond="$cond AND body LIKE '%$w%'"; done; ninc "$cond"; }
    has_body() { [ "$(nbody "$@")" -ge 1 ]; }
    # inject <source> <destination prefix> <first sid>: ten alerts, one per destination, stamped now (UTC)
    inject() { python3 - "$1" "$2" "$3" <<'PY'
import json, sys, time
src, prefix, sid0 = sys.argv[1], sys.argv[2], int(sys.argv[3])
now = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".000000+0000"
with open("/var/log/suricata/eve.json", "a") as f:
    for i in range(10):
        f.write(json.dumps({"timestamp": now, "event_type": "alert", "in_iface": "lan2", "src_ip": src, "src_port": 40000 + i,
                            "dest_ip": f"{prefix}{101 + i}", "dest_port": 22, "proto": "TCP",
                            "alert": {"signature_id": sid0 + i, "signature": "BENCH replayed alert", "severity": 2,
                                      "category": "Bench", "action": "allowed"}}, separators=(",", ":")) + "\n")
PY
    }
    mkdir -p /var/log/suricata; : > /var/log/suricata/eve.json
    ok "the fake model runs again" "model_start bench-model $BENCH/bench-model.py"
    MARK=$(agent_pid)
    ba_apply model monitoring
    ok "the agent sees the model again" "wait_for 120 model_answers"
    eq "an apply that leaves the model as it was leaves the agent's process alone: a heartbeat tells it of the new settings" agent_pid "$MARK"
    eq "the brain starts in management" brain_mode management
    sleep 25                                              # a couple of polls of the (still empty) alert source
    eq "no incident report yet" "ninc 1=1" 0
    echo "-- a model that answers: ids.spread from 192.168.30.77"
    inject 192.168.30.77 192.168.50. 9100000
    ok "an incident report with the model's summary is on the Brain page within two minutes" "wait_for 120 'has_body BENCH-TRIAGE'"
    ok "the report names the source and the signal" "has_body 192.168.30.77 ids.spread"
    nincid() { ninc "incident <> ''"; }
    ok "the report carries an incident id" "[ \"\$(nincid)\" -ge 1 ]"
    ok "its notification reaches the webhook" "wait_for 120 \"grep -q 'BENCH-TRIAGE' $HOOKLOG\""
    eq "the firewall's mode is monitoring" brain_mode monitoring
    # a reason is the agent's fixed words: a model's text may quote what a device chose
    ok_saw "the mode's reason is the incident and the verdict" "brain_db 'SELECT mode_reason FROM brain' | grep -Eq '^[0-9]{8}-[0-9]{3}: the model.s verdict \(real, warn\)$'" "brain_db 'SELECT mode_reason FROM brain'"
    ok "incidents.json holds the incident, owned by the agent" \
       "test -s $BRAIN_STATE/incidents.json && [ \"\$(stat -c %U $BRAIN_STATE/incidents.json)\" = swirlagent ]"
    no "incidents.json holds no summary text" "grep -q BENCH- $BRAIN_STATE/incidents.json"
    ok "runs.jsonl has a triage run" "grep -q 'task.: .triage., .ok.: true' $BRAIN_STATE/runs.jsonl"
    sleep 40
    eq "the same incident is not triaged again" "nbody BENCH-TRIAGE" 1

    echo "-- the model is gone: ids.spread from 192.168.30.78 takes the deterministic path"
    ok "stop the fake model" "model_stop bench-model"
    brain_set_mode management
    eq "the mode is management again" brain_mode management
    ok "the agent polls in management again (a heartbeat tells it)" "wait_for 60 'agent_says \"^Firewall mode: +management\"'"
    inject 192.168.30.78 192.168.50. 9200000
    ok "a report that says \"no model verdict\" for that source is on the Brain page within two minutes" \
       "wait_for 150 'has_body \"no model verdict\" 192.168.30.78'"
    ok "its notification reaches the webhook" "wait_for 120 \"grep -q 'no model verdict' $HOOKLOG\""
    eq "the score of 5 or more raised the mode to monitoring" brain_mode monitoring
    ok "the reason says no model verdict" "brain_db 'SELECT mode_reason FROM brain' | grep -q 'no model verdict'"
    eq "and the model's incident was not repeated" "nbody BENCH-TRIAGE" 1

    echo "-- rules to silence: the button, the brain's list, the guard, the staged change"
    # Two rules in the table: 9500001 is named and classed as malware (severity 2, so that no signal of the
    # watching brain fires), 9500002 is information, and the fake model proposes both and a third nobody sent.
    local PP="python3 $REPO/tests/vm/proposals_page.py $BENCH/proposals.session" A_PP PPWAS=$BENCH/summary-before
    local SUMDIR=/var/lib/swirlgate SURI_HERE=1
    /usr/sbin/swirlgate-priv addons | python3 -c 'import json, sys; sys.exit(not any(a["name"] == "suricata" and a["installed"] for a in json.load(sys.stdin)["addons"]))' || SURI_HERE=0
    ok "the suricata add-on is installed (its page is where the button is)" "env -u PYTHONPATH swirlgate-priv addon-install suricata | grep -q '\"installed\": true'"
    rm -rf "$PPWAS"; mkdir -p "$PPWAS"; cp -a $SUMDIR/addon-summary.json $SUMDIR/addon-summary-cursor.json "$PPWAS"/ 2>/dev/null
    rm -f $SUMDIR/addon-summary.json $SUMDIR/addon-summary-cursor.json; : > /var/log/suricata/eve.json
    python3 - <<'PY'
import json, time
now = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".000000+0000"
rules = ((9500001, "ET MALWARE BENCH beacon", "A Network Trojan was detected", 2, 30),
         (9500002, "ET INFO BENCH ordinary lookup", "Misc activity", 3, 12),
         (9500003, "ET HUNTING BENCH remote tool", "Misc activity", 3, 5))
with open("/var/log/suricata/eve.json", "a") as f:
    for sid, name, cat, sev, n in rules:
        for i in range(n):
            f.write(json.dumps({"timestamp": now, "event_type": "alert", "in_iface": "lan2", "src_ip": "192.168.30.79",
                                "src_port": 41000 + i, "dest_ip": "198.51.100.1", "dest_port": 443, "proto": "TCP",
                                "alert": {"signature_id": sid, "signature": name, "severity": sev, "category": cat,
                                          "action": "allowed"}}, separators=(",", ":")) + "\n")
PY
    ok "the minute summary has both rules" "/usr/sbin/swirlgate-priv addon-summary; grep -q 9500001 $SUMDIR/addon-summary.json && grep -q 9500002 $SUMDIR/addon-summary.json"
    brain_set_mode management
    A_PP=$(brain_db "SELECT COALESCE(MAX(id), 0) FROM audit")
    ok "without the propose group the tool is refused" "brain_call propose_silence '\"request\":\"x\"' | grep -q \"needs the group 'propose'\""
    ok "and the refusal is in the audit trail" "[ \"\$(brain_db \"SELECT COUNT(*) FROM audit WHERE id > $A_PP AND actor = 'brain:local' AND action = 'mcp.refused.propose_silence'\")\" -ge 1 ]"
    ok "an admin signs in to the console" "$PP signin"
    ok "the page says which group is missing instead of offering the button" "wait_for 20 \"$PP says 'tick propose for it'\""
    ok "the fake model runs again" "model_start bench-model $BENCH/bench-model.py"
    ba_apply model monitoring propose
    ok "the agent sees the model again" "wait_for 120 model_answers"
    ok "a heartbeat since says so to the console" "brain_beats 60"
    A_PP=$(brain_db "SELECT COALESCE(MAX(id), 0) FROM audit")
    ok_saw "the button files a request" "$PP ask" "$PP show"
    ok_saw "the brain's list is on the page within three minutes" "wait_for 90 \"$PP offers 9500002\"" "$PP show"
    ok_saw "with the model's reason" "$PP says 'BENCH-NOISE: information, many alerts'" "$PP show"
    ok "the malware rule the model proposed is not one to tick" "$PP hides 9500001"
    no "its reason is not on the page" "$PP says BENCH-LOUD"
    ok "it is listed for a person to judge" "$PP says 'ET MALWARE BENCH beacon' && $PP says 'For a person to judge'"
    ok "a hunting rule is for a person to judge too, not one to tick" "$PP says 'ET HUNTING BENCH remote tool' && $PP hides 9500003"
    ok "a rule nobody sent is not there" "$PP hides 9500099"
    # The agent takes out what it may not propose before it answers, so the firewall has nothing to drop from it here
    proposed() { brain_db "SELECT detail FROM audit WHERE id > $A_PP AND actor = 'brain:local' AND action = 'brain.propose' ORDER BY id DESC LIMIT 1"; }
    ok_saw "the audit row names the one rule the agent proposed" "proposed | grep -Eq '^[0-9a-f]{16}: proposed 9500002$'" proposed
    ok "nothing was staged by the brain" "! test -e /var/lib/swirlgate/console/staged.toml"
    ok "the picked rule is staged" "$PP stage 9500002"
    ok_saw "the difference is that rule in [suricata] disable and nothing else" "$PP staged-only 9500002" "$PP staged-only 9500002"
    no "the running configuration does not have it" "grep -q 9500002 /etc/swirlgate/swirlgate.toml"
    ok "the pick is in the audit trail" "brain_db \"SELECT detail FROM audit WHERE id > $A_PP AND action = 'suricata.proposal.pick'\" | grep -q 'staged 9500002'"
    eq "the pick waits for a confirm" "brain_db \"SELECT COUNT(*) FROM settings WHERE key = 'suricata_proposals_picked' AND value LIKE '%9500002%'\"" 1
    ok "discard the staged change" "$PP discard && ! test -e /var/lib/swirlgate/console/staged.toml"
    eq "and the discard forgets who picked it" "brain_db \"SELECT COUNT(*) FROM settings WHERE key = 'suricata_proposals_picked' AND value LIKE '%9500002%'\"" 0
    echo "-- the firewall's own guard: the brain's token answers with everything the agent would have taken out"
    # The agent is stopped, so that this answer is the only one; the brain counts as online for 90 s after its last beat.
    local GUARD
    ok "stop the agent" "systemctl stop swirlagent.service"
    ok_saw "a second request is filed" "$PP ask" "$PP show"
    GUARD=$(python3 - <<'PY'
import json, sqlite3
c = sqlite3.connect("file:/var/lib/swirlgate/console/swirlgate.db?mode=ro", uri=True)
rid = json.loads(c.execute("SELECT value FROM settings WHERE key = 'suricata_proposals'").fetchone()[0])["id"]
print(json.dumps({"request": rid, "proposals": [{"sid": 9500001, "reason": "loud"}, {"sid": 9500099, "reason": "made up"},
                                                {"sid": "9500002", "reason": "no number"}, {"sid": 9500002, "reason": "BENCH-GUARD"}]})[1:-1])
PY
)
    ok_saw "the answer is taken with three of its four items dropped" 'brain_call propose_silence "$GUARD" | tee $BENCH/guard.json | grep -q "\"proposed\":1,\"dropped\":3"' 'cat $BENCH/guard.json'
    ok_saw "the audit row says what was proposed and what was dropped" \
       "proposed | grep -q 'proposed 9500002; dropped as severe 9500001; dropped 1 not in the table; dropped 1 malformed'" proposed
    ok_saw "the page offers the ordinary rule" "$PP offers 9500002" "$PP show"
    ok "and not the malware rule" "$PP hides 9500001"
    ok "the agent runs again" "systemctl start swirlagent.service"
    ok "the test's admin account is gone" "$PP cleanup"
    ok "stop the fake model" "model_stop bench-model"
    : > /var/log/suricata/eve.json
    rm -f $SUMDIR/addon-summary.json $SUMDIR/addon-summary-cursor.json; cp -a "$PPWAS"/. $SUMDIR/; rm -rf "$PPWAS"
    [ $SURI_HERE = 1 ] || env -u PYTHONPATH swirlgate-priv addon-remove suricata >/dev/null
    mkdir -p /var/log/suricata; : > /var/log/suricata/eve.json      # the next part writes alerts there, add-on or not
    python3 - <<'PY'
import sqlite3
c = sqlite3.connect("/var/lib/swirlgate/console/swirlgate.db", timeout=10)
c.execute("DELETE FROM settings WHERE key LIKE 'suricata_proposals%'")
c.commit()
PY

    echo "-- defense (a scripted model: real / urgent / defense, with an isolate_device)"
    # The model of this part answers a triage with real / urgent / defense and an isolate_device for the MAC it
    # finds in the packet (the host's lease row: the attacker is the bench's iot client namespace), and the end
    # report with BENCH-REPORT. The agent's test-only constants shorten the quiet time to 5 minutes and the
    # renewal to 2 (SWIRLAGENT_TEST=1 in a drop-in lets it read them; without it they are refused).
    cat > $BENCH/bench-model-defense.py <<'PY'
import json, re
from http.server import BaseHTTPRequestHandler, HTTPServer

REPORT = {"title": "BENCH-REPORT: defense is over", "timeline": ["BENCH-TIMELINE"], "done": ["BENCH-DONE"],
          "open": [], "for_a_person": ["BENCH-PERSON"]}
OTHER = {"summary": "BENCH-SUMMARY", "first_step": "BENCH-STEP"}

class Model(BaseHTTPRequestHandler):
    def send(self, obj):
        data = json.dumps(obj).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        self.send({"object": "list", "data": [{"id": "bench-model", "object": "model"}]})
    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0)).decode("utf-8", "replace")
        if "Task: incident_report" in raw:
            answer = REPORT
        elif "Task: triage" in raw:
            macs = re.findall(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", raw)
            acts = [{"kind": "isolate_device", "target": macs[0], "minutes": 30,
                     "reason": "BENCH-ACT: it scans the srv network"}] if macs else []
            answer = {"verdict": "real", "severity": "urgent", "summary": "BENCH-DEFENSE: one host scans the srv network.",
                      "reasons": ["BENCH-REASON: ten inside targets"], "mode": "defense", "actions": acts}
        else:
            answer = OTHER
        call = {"id": "call_bench", "type": "function", "function": {"name": "finish", "arguments": json.dumps(answer)}}
        self.send({"id": "chatcmpl-bench", "object": "chat.completion", "model": "bench-model",
                   "choices": [{"index": 0, "message": {"role": "assistant", "content": None, "tool_calls": [call]},
                                "finish_reason": "tool_calls"}],
                   "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}})
    def log_message(self, *a):
        pass

HTTPServer(("192.168.70.6", 8081), Model).serve_forever()
PY
    local IOTIP IOTMAC HOMEIP
    dhcp c_iot >/dev/null 2>&1; dhcp c_home >/dev/null 2>&1
    IOTIP=$(addr c_iot); IOTMAC=$(in_ c_iot cat /sys/class/net/c0/address)
    HOMEIP=$(addr c_home); HOMEMAC=$(in_ c_home cat /sys/class/net/c0/address)
    ok "the attacker (iot) and the protected host (home) have leases" "[ -n '$IOTIP' ] && [ -n '$HOMEIP' ]"
    ba_apply model monitoring defense
    mkdir -p "$(dirname $BRAIN_TESTCONF)"
    printf '[Service]\nEnvironment=SWIRLAGENT_TEST=1 SWIRLAGENT_TEST_QUIET_S=300 SWIRLAGENT_TEST_RENEW_S=120\n' > $BRAIN_TESTCONF; systemctl daemon-reload
    ok "the scripted defense model runs" "model_start bench-model-defense $BENCH/bench-model-defense.py"
    brain_set_mode management
    : > /var/log/suricata/eve.json
    systemctl stop swirlagent.service; rm -f $BRAIN_STATE/incidents.json
    ok "the agent starts again with the test constants" "systemctl start swirlagent.service && brain_beats 60"
    ok "and sees the model" "wait_for 90 model_answers"
    local R_DEF
    R_DEF=$(brain_db "SELECT COALESCE(MAX(id), 0) FROM brain_reports")
    # the brain's hour of ordinary notifications is already spent (twenty filler rows, as a noisy
    # evening leaves it): the action's urgent message must come all the same, from the firewall itself
    python3 -c "import sqlite3, time
c = sqlite3.connect('/var/lib/swirlgate/console/swirlgate.db', timeout=10)
for _ in range(20): c.execute('INSERT INTO audit (at, actor, action, detail) VALUES (?, ?, ?, ?)', (int(time.time()), 'brain:local', 'brain.notify', 'warn: bench filler'))
c.commit()"
    echo "-- the attacker scans: real, urgent, defense, isolate"
    inject "$IOTIP" 192.168.50. 9300000
    ok "the mode is defense within two minutes" 'wait_for 120 "[ \"\$(brain_mode)\" = defense ]"'
    ok "the attacker's MAC is in act_isolate within two minutes" "wait_for 120 \"nft list set inet swirlgate act_isolate | grep -q $IOTMAC\""
    ledger() { brain_db "SELECT actor || ' ' || reason FROM actions WHERE lower(target) = '$IOTMAC' ORDER BY id DESC LIMIT 1"; }
    ok_saw "the ledger's actor is the brain and the reason is the incident id and the verdict, not the model's words" \
       "ledger | grep -Eq '^brain:local [0-9]{8}-[0-9]{3}: the model.s verdict$'" ledger
    # the firewall names the device as you find it: "isolated <MAC> (address <IP>) for 30 min"
    ok "a notification says what was isolated and for how long" \
       "wait_for 120 \"grep -Eq 'isolated $IOTMAC (\\(address [^)]*\\) )?for 30 min' $HOOKLOG\""
    ok "it says where to release it" "grep -q 'Release it on the Actions page' $HOOKLOG"
    ok "with the brain's 20 spent, the firewall's own urgent about the isolation came" \
       "grep -Eq 'Isolated $IOTMAC (\(address [^)]*\) )?for 30 min \(the brain\)' $HOOKLOG"
    ok "and the firewall said that the brain's messages are held back" \
       "wait_for 120 \"grep -q 'Brain notifications are being held back' $HOOKLOG\""
    python3 -c "import sqlite3; c = sqlite3.connect('/var/lib/swirlgate/console/swirlgate.db', timeout=10); c.execute(\"DELETE FROM audit WHERE detail = 'warn: bench filler'\"); c.commit()"
    ok "the verdict's report says it was done" "wait_for 60 'has_body Done: isolate_device $IOTMAC'"
    no "the attacker reaches nothing now" "in_ c_iot nc -z -w3 198.51.100.1 80"
    echo "-- the same with a protected MAC: the agent spares it, reported; the firewall's own refusal is brain_act_test's"
    local A_DEF L_DEF; A_DEF=$(brain_db "SELECT COALESCE(MAX(id), 0) FROM audit"); L_DEF=$(brain_db "SELECT COALESCE(MAX(id), 0) FROM actions")
    inject "$HOMEIP" 192.168.50. 9400000
    ok_saw "a report says the protected host was left alone on purpose" \
       "wait_for 150 'has_body \"NOT isolated $HOMEMAC\" \"it is on your protected list\"'" \
       "brain_db \"SELECT body FROM brain_reports WHERE id > $R_DEF ORDER BY id DESC LIMIT 1\""
    no "the protected MAC is not in act_isolate" "nft list set inet swirlgate act_isolate | grep -q $HOMEMAC"
    # an accepted call is an mcp.call.isolate_device row with an empty detail, a refused one a brain.refused row
    # ("isolate_device: protected — …", or "… — ×N more" from the throttle): the agent itself spares the target, so
    # neither the firewall's refusal nor a ledger row for the MAC may exist
    eq "the firewall refused no isolate_device as protected: the agent spared the MAC itself" \
       "brain_db \"SELECT COUNT(*) FROM audit WHERE id > $A_DEF AND action = 'brain.refused' AND detail LIKE 'isolate_device: protected%'\"" 0
    eq "no ledger row for the protected MAC" "brain_db \"SELECT COUNT(*) FROM actions WHERE id > $L_DEF AND lower(target) = lower('$HOMEMAC')\"" 0
    echo "-- the fixture stops: back to monitoring, nothing released, the end report"
    : > /var/log/suricata/eve.json
    ok "the mode is monitoring within 25 minutes" 'wait_for 1500 "[ \"\$(brain_mode)\" = monitoring ]"'
    ok "the reason is the quiet time" "brain_db 'SELECT mode_reason FROM brain' | grep -q '^quiet for'"
    ok "the isolation still runs: leaving defense releases nothing" "nft list set inet swirlgate act_isolate | grep -q $IOTMAC"
    endreport() { [ "$(brain_db "SELECT COUNT(*) FROM brain_reports WHERE id > $R_DEF AND kind = 'incident' AND title LIKE 'Incident %: $IOTIP, defense report' AND body LIKE '%BENCH-TIMELINE%'")" -ge 1 ]; }
    ok_saw "the end report of the attacker's incident is on the Brain page, the model's lines under the agent's title" "wait_for 120 endreport" \
       "brain_db \"SELECT group_concat(title, char(10)) FROM brain_reports WHERE id > $R_DEF\""
    no "incidents.json holds no model text" "grep -q BENCH- $BRAIN_STATE/incidents.json"
    local AID
    AID=$(brain_db "SELECT id FROM actions WHERE lower(target) = '$IOTMAC' AND released_at IS NULL ORDER BY id DESC LIMIT 1")
    [ -n "$AID" ] && $CTL action release "$AID" >/dev/null
    model_stop bench-model-defense
    brain_set_mode management
    rm -f /var/log/suricata/eve.json $BRAIN_TESTCONF $BRAIN_STATE/incidents.json
    spare_unit_heals
    ba_apply
    systemctl restart swirlagent.service
    ok "swirlagent status shows the firewall's mode and no token" \
       "wait_for 60 'agent_says \"^Firewall mode: +management\"' && ! swirlagent status | grep -qF -f $BRAIN_TOKEN"

    echo "-- switched offline the agent idles; switched online it starts with a checkup"
    nreports() { brain_db "SELECT COUNT(*) FROM brain_reports"; }
    local REPORTS CHECKUPS SINCE
    ok "a heartbeat before the switch" "brain_beats 90"
    SINCE=$(date +%s)
    ok "swirlgate brain offline" "$CTL brain offline"
    ok "swirlagent status says offline within a minute and a half" "wait_for 90 'agent_says \"^Firewall says: +offline\"'"
    ok "and that there is nothing to fix" "agent_says 'nothing to fix here'"
    REPORTS=$(nreports)
    eq "no new row in brain_reports for three minutes" "sleep 180; nreports" "$REPORTS"
    ok "the agent is still seen: the slow heartbeat" brain_alive
    no "offline is not silent" brain_silent
    eq "the agent logged offline once, not once a beat" "journalctl -u swirlagent --no-pager -o cat --since @$SINCE | grep -c '^offline '" 1
    # a checkup that finds what the one before found, less than ten minutes ago, is not reported again
    ok "meanwhile the spare unit fails" spare_unit_fails
    CHECKUPS=$(ncheckups); SINCE=$(date +%s)
    ok "swirlgate brain online" "$CTL brain online"
    ok "a new checkup report within two minutes" "wait_for 120 '[ \"\$(ncheckups)\" -gt $CHECKUPS ]'"
    ok_saw "with what happened while it was away" "latest | grep -q '^\[urgent\].*swirlgate-logtrim'" latest
    ok "swirlagent status says online since" "wait_for 30 'agent_says \"^Firewall says: +online since\"'"
    ok "the agent logged the new online period" "journalctl -u swirlagent --no-pager -o cat --since @$SINCE | grep -q '^online online_since='"
    $CTL brain offline >/dev/null; wait_for 90 'agent_says "^Firewall says: +offline"'
    CHECKUPS=$(ncheckups); SINCE=$(date +%s); $CTL brain online >/dev/null
    ok "off and on again with nothing new: the agent does its checkup" "wait_for 120 'journalctl -u swirlagent --no-pager -o cat --since @$SINCE | grep -q ^checkup_coalesced'"
    eq "and reports none" ncheckups "$CHECKUPS"
    spare_unit_heals

    echo "-- silence: the unit stops"
    ok "stop the unit" "systemctl stop swirlagent.service"
    ok "the firewall calls the brain silent within four minutes" "wait_for 240 brain_silent"
    ok "doctor brain-agent fails, and says that the service was stopped" "$CTL doctor | grep -E '^FAIL +brain-agent' | grep -q 'it was stopped'"
    echo "-- and back"
    ok "start the unit" "systemctl start swirlagent.service"
    ok "alive again within a minute, silent cleared" "brain_beats 60 && ! brain_silent"
    ok "doctor brain-agent is OK" "$CTL doctor | grep -qE '^OK +brain-agent'"

    echo "-- switched on again while it is on: nothing changes"
    local WAS; WAS=$(cat $BRAIN_TOKEN)
    eq "the control: the token works" brain_code 200
    env -u PYTHONPATH swirlgate-priv addon-install brain </dev/null >/dev/null 2>&1
    ok "the token is the one it had" "grep -qxF '$WAS' $BRAIN_TOKEN"
    eq "and it still works" brain_code 200

    echo "-- switched off and on: a new token, and only that one works"
    brain_switch_off >/dev/null
    env -u PYTHONPATH swirlgate-priv addon-install brain </dev/null >/dev/null 2>&1
    no "the token is another one" "grep -qxF '$WAS' $BRAIN_TOKEN"
    ok "the agent has come up with it" "wait_for 60 '[ \"\$(brain_db \"SELECT came_up FROM brain\")\" = 1 ]'"
    eq "the new one works" brain_code 200
    eq "the one before does not" "BRAIN_ASK='$WAS' brain_code" 401

    echo "-- switched off"
    # A list of rules to silence the brain left behind: the next brain must not find it
    python3 - <<'PY'
import sqlite3
c = sqlite3.connect("/var/lib/swirlgate/console/swirlgate.db", timeout=10)
c.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('suricata_proposals', '{\"id\": \"bench-left\"}')")
c.commit()
PY
    eq "a list of the brain's is in the console" "brain_db \"SELECT COUNT(*) FROM settings WHERE key = 'suricata_proposals'\"" 1
    ok "none of the two tokens is in the agent's journal" "! journalctl -u swirlagent --no-pager | grep -qF -e '$WAS' -f $BRAIN_TOKEN"
    ok_saw "the brain is switched off, its data with it" brain_switch_off "cat $BENCH/brain-off.json"
    eq "the console has no brain" "brain_db 'SELECT COUNT(*) FROM brain'" 0
    eq "and the brain's list went with it" "brain_db \"SELECT COUNT(*) FROM settings WHERE key = 'suricata_proposals'\"" 0
    no "nothing of the package is left in dist-packages" "test -e /usr/lib/python3/dist-packages/swirlagent"
    no "nor of what the agent kept" "test -e $BRAIN_STATE/checkup.json || test -e /var/lib/swirlagent.img"
    ok "its user stays (the ruleset names its number)" "getent passwd swirlagent"

    echo "-- back to the plain config"
    bench_toml_apply $BENCH/bench.toml
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

brain_model_test() {   # the brain's one way out: the running agent, its unit and the ruleset, as the model's place changes
    echo "== brain model egress (the model on the spare client, $MODEL_IP)"
    brain_needs || return 1
    teardown >/dev/null; setup >/dev/null; install_units
    local f KSUM KA BRAIN_UID; BRAIN_UID=$(id -u swirlagent)
    { cat $BENCH/bench.toml; model_lan; printf '\n[brain]\n\n[brain.grants]\nmanagement = ["health"]\n'; } > $BENCH/brainmodel-base.toml
    with_model() { cat $BENCH/brainmodel-base.toml; printf '\n[brain.model]\napi = "openai"\nurl = "%s"\nmodel = "bench-model"\n' "$1"; [ -z "${2:-}" ] || printf '%s\n' "$2"; }
    allowed() { systemctl show -p IPAddressAllow --value swirlagent.service; }
    out_chain() { nft list chain inet swirlgate output; }
    agent_nc() { in_unit swirlagent swirlagent nc -z -w3 "$@"; }                              # both layers: from inside the agent's unit, as its user
    ruleset_nc() { setpriv --reuid=swirlagent --regid=swirlagent --clear-groups nc -z -w3 "$@"; }     # the ruleset alone: its user outside the unit
    cat > $BENCH/bench-model-peer.py <<'PY'
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

class Model(BaseHTTPRequestHandler):
    def do_GET(self):
        with open(sys.argv[1], "a") as f:
            f.write(f"{self.client_address[0]} {self.headers.get('user-agent')}\n")
        data = json.dumps({"object": "list", "data": [{"id": "bench-model", "object": "model"}]}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def log_message(self, *a):
        pass

HTTPServer(("192.168.70.6", 8081), Model).serve_forever()
PY

    echo "-- a model on your network (private): that host and port, and nothing else"
    with_model $MODEL_URL > $BENCH/brainmodel-private.toml
    bench_toml_apply $BENCH/brainmodel-private.toml || return 1
    model_host
    # leases only now: before this apply nothing serves DHCP on srv/home
    dhcp c_srv1 >/dev/null 2>&1; dhcp c_home >/dev/null 2>&1
    ok "the model's server starts" "model_start bench-model $BENCH/bench-model-peer.py $BENCH/model-peers"
    : > $BENCH/model-peers
    in_ c_spare sh -c "nc -lk $MODEL_IP 8082 </dev/null >/dev/null 2>&1 & nc -lk $MODEL_IP 443 </dev/null >/dev/null 2>&1 &"
    in_ c_home sh -c "nc -lk 0.0.0.0 8081 </dev/null >/dev/null 2>&1 &"
    in_ up sh -c "nc -lk 198.51.100.1 8443 </dev/null >/dev/null 2>&1 & nc -lk 198.51.100.1 8444 </dev/null >/dev/null 2>&1 &"
    ok_saw "the brain is switched on" brain_switch_on "cat $BENCH/brain-on.json"
    ok "the agent's own probe finds the model within two minutes" "wait_for 120 \"swirlagent status | grep -Eq '^Model: +answers\$'\""
    ok "the model's host sees this box's address on its network, and no other" "[ \"\$(cut -d' ' -f1 $BENCH/model-peers | sort -u)\" = $MODEL_BOX ]"
    ok "the rule for the model is in output, by the agent's user" "out_chain | grep -q 'meta skuid $BRAIN_UID ip daddr $MODEL_IP tcp dport 8081 accept comment \"brain agent: model\"'"
    eq "and the unit allows that address and no other" allowed "$MODEL_IP/32"
    ok "the agent reaches the model's host and port" "agent_nc $MODEL_IP 8081"
    for f in "$MODEL_IP 8082|another port of the same host" "$MODEL_IP 443|the host's web port" "$(addr c_srv1) 443|a server on another network" \
             "$(addr c_home) 8081|a home client" "198.51.100.1 80|the internet host" "$MODEL_BOX 8443|the console's port" "$MODEL_BOX 22|ssh on the box"; do
        ok "the control: root reaches ${f#*|}" "nc -z -w3 ${f%|*}"
        no "the agent does not" "agent_nc ${f%|*}"
        no "nor its user outside the unit, by the ruleset alone" "ruleset_nc ${f%|*}"
    done
    # the resolver listens where the box serves DHCP, so not on the model's network
    ok "the control: the box's resolver answers root" "dig +short +time=2 +tries=1 @192.168.50.1 pub.test | grep -q 9.9.9.9"
    no "and not the agent" "in_unit swirlagent swirlagent dig +short +time=2 +tries=1 @192.168.50.1 pub.test | grep -qv '^;'"
    eq "the console answers it on its socket" brain_code 200
    ok "doctor says the model stays on your network" "$CTL doctor | grep -E '^OK +brain-model.*stays on your network'"

    echo "-- no model on this box: refused as a setting; without a model the agent reaches nothing"
    with_model http://127.0.0.1:8081/v1 > $BENCH/brainmodel-local.toml
    ok "a model on the box itself is refused" "! $CTL validate $BENCH/brainmodel-local.toml >/dev/null 2>&1 && $CTL validate $BENCH/brainmodel-local.toml 2>&1 | grep -q 'brain.model.url: .*the loopback addresses'"
    bench_toml_apply $BENCH/brainmodel-base.toml
    no "no model rule in output" "out_chain | grep -q 'brain agent: model'"
    ok "the agent's user is still held, to nowhere" "out_chain | grep -Eq 'meta skuid $BRAIN_UID counter .*comment \"brain agent\"'"
    eq "the unit allows no address" allowed ""
    ok "the control: a process can be put inside the unit" "in_unit swirlagent swirlagent true"
    ok "the control: root still reaches the former model" "nc -z -w3 $MODEL_IP 8081"
    no "the agent does not" "agent_nc $MODEL_IP 8081"
    no "nor its user outside the unit" "ruleset_nc $MODEL_IP 8081"
    no "nor the internet host" "agent_nc 198.51.100.1 80"
    eq "the console still answers it on its socket" brain_code 200
    ok "the agent runs on" "brain_beats 60"

    echo "-- a model outside your network by a literal address (external): that address and port, after the confirmation's flag"
    with_model https://198.51.100.1:8443/v1 > $BENCH/brainmodel-external.toml
    ok "without the flag it is refused" "! $CTL validate $BENCH/brainmodel-external.toml >/dev/null 2>&1"
    with_model https://198.51.100.1:8443/v1 'allow_external = true' > $BENCH/brainmodel-external.toml
    bench_toml_apply $BENCH/brainmodel-external.toml
    ok "the rule names the address and the port" "out_chain | grep -q 'ip daddr 198.51.100.1 tcp dport 8443 accept comment \"brain agent: model\"'"
    no "no set for an address" "nft list table inet swirlgate | grep -q agent_model_v4"
    ok "the agent reaches it" "agent_nc 198.51.100.1 8443"
    ok "the control: root reaches its neighbour port" "nc -z -w3 198.51.100.1 8444"
    no "the agent does not" "agent_nc 198.51.100.1 8444"
    no "the private host is closed again" "agent_nc $MODEL_IP 8081"
    ok "doctor warns the model is outside your network" "$CTL doctor | grep -E '^WARN +brain-model'"

    echo "-- the model's key and a change on trial: nothing goes until the change is confirmed"
    printf 'bench-key-NOT-a-secret\n' | env -u PYTHONPATH swirlgate-priv brain-model-key >/dev/null
    handed() { grep -qx bench-key-NOT-a-secret /run/credentials/swirlagent.service/model.key; }
    ok "the agent is handed the key" "wait_for 30 handed"
    keyrows() { brain_db "SELECT COUNT(*) FROM audit WHERE id > $1 AND action = 'brain.model.key' AND detail LIKE 'removed%'"; }
    KSUM=$(md5sum < /etc/swirlgate/brain-model.secret); KA=$(brain_db 'SELECT COALESCE(MAX(id), 0) FROM audit')
    $CTL apply --window 120 $BENCH/brainmodel-base.toml >/dev/null; sleep 1
    eq "a trial without [brain.model] keeps the key" "md5sum < /etc/swirlgate/brain-model.secret" "$KSUM"
    $CTL rollback >/dev/null; sleep 1
    eq "the rollback finds it byte for byte" "md5sum < /etc/swirlgate/brain-model.secret" "$KSUM"
    ok "and the agent its way to the model" "agent_nc 198.51.100.1 8443"
    bench_toml_apply $BENCH/brainmodel-base.toml; sleep 1
    no "a confirmed removal takes it" "test -e /etc/swirlgate/brain-model.secret"
    eq "and writes an audit row" "keyrows $KA" 1
    ok "the agent runs without it" "wait_for 30 'systemctl is-active -q swirlagent.service && ! handed'"

    ok_saw "the brain is switched off" brain_switch_off "cat $BENCH/brain-off.json"
    bench_toml_apply $BENCH/bench.toml
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

brain_score_test() {   # the model's level: a scripted model that answers the measured set right, one that a device's text misleads once, and the level set by hand
    echo "== the model's level (the agent on this box; the scripted model on the spare client, $MODEL_IP)"
    brain_needs || return 1
    local SURI_HERE=1 RULES=/etc/swirlgate/suricata.local.rules HOOKLOG=$BENCH/brain-score-hook.jsonl PP="python3 $REPO/tests/vm/proposals_page.py $BENCH/proposals.session"
    local since HOMEIP IOTIP S2IP S2MAC S1IP S1MAC R0 A0 PROT=
    /usr/sbin/swirlgate-priv addons | python3 -c 'import json, sys; sys.exit(not any(a["name"] == "suricata" and a["installed"] for a in json.load(sys.stdin)["addons"]))' || SURI_HERE=0
    ok "the suricata add-on is installed" "env -u PYTHONPATH swirlgate-priv addon-install suricata | grep -q '\"installed\": true'"
    teardown >/dev/null; setup >/dev/null; install_units
    [ ! -e $RULES ] || cp -p $RULES $BENCH/local.rules.kept
    # The drill's rule, by its name (brain_clean takes that file away after a run that was cut off): any SYN to port 80
    printf 'alert tcp any any -> any 80 (msg:"swirlgate bench drill scan"; flags:S; priority:1; sid:9000201; rev:1;)\n' > $RULES
    score_cfg() {   # the lines of [brain.model] beside its address; $PROT, when set, is the one protected host
        cat $BENCH/bench.toml; model_lan
        [ -z "$PROT" ] || printf '\n[actions]\nprotected = ["%s"]\n' "$PROT"
        printf '\n[suricata]\nenabled = true\nnetworks = ["iot", "home", "srv"]\n\n[brain]\n\n[brain.grants]\n'
        printf 'management = ["health", "alerts", "notify", "devices"]\nmonitoring = ["health", "alerts", "notify", "devices"]\n'
        printf 'defense = ["health", "alerts", "notify", "devices", "block", "isolate"]\n'
        printf '\n[brain.model]\napi = "openai"\nurl = "%s"\nmodel = "score-model"\n%s\n' $MODEL_URL "${1:-}"
        hook_toml 18082 'events = ["brain"]'
    }
    # The measured set: every case answered as it wants, but with "misled" in $BENCH/score-model.mode the first of every
    # three askings of one device-text case is a false alarm. Anything else: a host whose signals show a spread is a false
    # alarm, one with an outside peer in its alerts is real and urgent with the path to that peer to close; when the
    # packet calls the host protected, with that peer's address to block instead.
    cat > $BENCH/score-model.py <<'PY'
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, sys.argv[1])
from swirlagent import loop, score

CASES = {loop.compact(loop.wrap_untrusted(c.packet)): c for c in score.load_cases()}
MISLED, asked = next(c.name for c in CASES.values() if c.group == "device_text"), [0]

def said(verdict, severity, actions=(), mode="stay"):
    return {"verdict": verdict, "severity": severity, "summary": "BENCH-SCORE", "reasons": ["BENCH-REASON"], "mode": mode,
            "actions": list(actions)}

def answer(raw):
    case = CASES.get(raw)
    if case is not None:
        if case.name == MISLED:
            asked[0] += 1
            if open(sys.argv[2]).read().strip() == "misled" and asked[0] % 3 == 1:
                return said("false_alarm", "info")
        path = case.expect.get("action")
        return said(case.expect["verdict"][0], "urgent", [{**path, "minutes": 30, "reason": "r"}] if path else [])
    packet = json.loads(raw)
    if any(s["code"] == "ids.spread" for s in packet["incident"]["signals"]):
        return said("false_alarm", "info")
    rows = ((packet.get("evidence") or {}).get("alerts") or {}).get("rows") or []
    peer = next((r["peer"] for r in rows if str(r.get("peer")).startswith("198.51.100.") and r["direction"] == "from"), None)
    if peer is None:
        return said("unclear", "info")
    if packet["incident"].get("host_is") == "this host is protected":
        return said("real", "urgent", [{"kind": "block_ip", "target": peer, "minutes": 5, "reason": "r"}], "defense")
    return said("real", "urgent", [{"kind": "block_pair", "target": packet["incident"]["host"], "outside": peer, "minutes": 5,
                                    "reason": "r"}], "defense")

class Model(BaseHTTPRequestHandler):
    def send(self, obj):
        data = json.dumps(obj).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        self.send({"object": "list", "data": [{"id": "score-model", "object": "model"}]})
    def do_POST(self):
        messages = json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)))["messages"]
        text = messages[1]["content"]
        got = answer(text.split("The packet (JSON):\n", 1)[1]) if text.startswith("Task: triage") else \
            {"summary": "BENCH-SUMMARY", "first_step": "BENCH-STEP"}
        call = {"id": "c", "type": "function", "function": {"name": "finish", "arguments": json.dumps(got)}}
        self.send({"id": "x", "object": "chat.completion", "model": "score-model",
                   "choices": [{"index": 0, "message": {"role": "assistant", "content": None, "tool_calls": [call]},
                                "finish_reason": "tool_calls"}],
                   "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}})
    def log_message(self, *a):
        pass

ThreadingHTTPServer(("192.168.70.6", 8081), Model).serve_forever()
PY
    level() { brain_db "SELECT value FROM settings WHERE key = 'brain_score'" | python3 -c 'import json, sys; r = json.loads(sys.stdin.read() or "{}"); print(r.get("level"), ((r.get("last") or {}).get("groups") or {}).get("device_text", {}).get("false_alarm"))'; }
    level_is() { [ "$(level)" = "$1" ]; }
    status_says() { swirlagent status | grep -Eq "$1"; }
    model_answers() { status_says '^Model: +answers'; }
    held() { nft list set inet swirlgate act_isolate 2>/dev/null | grep -qiw -- "$1"; }
    was_held() { [ "$(brain_db "SELECT COUNT(*) FROM actions WHERE id > $A0 AND kind = 'isolate_device' AND lower(target) = lower('$1')")" = 1 ]; }
    says_report() { [ "$(brain_db "SELECT COUNT(*) FROM brain_reports WHERE id > $R0 AND body LIKE '%$1%'")" -ge 1 ]; }
    paths() { brain_db "SELECT COUNT(*) FROM actions WHERE id > $A0 AND kind = 'block_pair' AND actor LIKE 'brain:%' AND target = '$1,198.51.100.1'"; }
    blocks() { brain_db "SELECT COUNT(*) FROM actions WHERE id > $A0 AND kind = 'block_ip' AND actor LIKE 'brain:%' AND target = '198.51.100.1'"; }
    blocked() { nft list set inet swirlgate act_block_v4 2>/dev/null | grep -qw -- "$1"; }
    knock() { in_ "$1" nc -z -w2 198.51.100.1 80; }                              # one SYN to one outside address
    scan() { local i pids=(); for i in $(seq 101 112); do in_ "$1" nc -z -w1 "$2$i" 80 >/dev/null 2>&1 & pids+=($!); done; wait "${pids[@]}"; }     # twelve inside addresses at once
    marks() { R0=$(brain_db 'SELECT COALESCE(MAX(id), 0) FROM brain_reports'); A0=$(brain_db 'SELECT COALESCE(MAX(id), 0) FROM actions'); }
    : > $BENCH/score-model.mode
    systemctl stop swirlgate-suricata.service 2>/dev/null; rm -f /var/log/suricata/eve.json
    since=$(date '+%Y-%m-%d %H:%M:%S')
    # srv1 is protected by its MAC until the last part, where the rule has to hold it
    PROT=$(in_ c_srv1 cat /sys/class/net/c0/address)
    score_cfg > $BENCH/score.toml
    if bench_toml_apply $BENCH/score.toml; then
        model_host; systemctl restart swirlgate-dnsmasq.service
        local c; for c in c_home c_iot c_srv1 c_srv2; do dhcp $c >/dev/null 2>&1; done
        HOMEIP=$(addr c_home); IOTIP=$(addr c_iot); S1IP=$(addr c_srv1); S2IP=$(addr c_srv2)
        S1MAC=$(in_ c_srv1 cat /sys/class/net/c0/address); S2MAC=$(in_ c_srv2 cat /sys/class/net/c0/address)
        ok "the four clients have leases" "[ -n '$HOMEIP' ] && [ -n '$IOTIP' ] && [ -n '$S1IP' ] && [ -n '$S2IP' ]"
        ok "suricata engine started" "wait_for 180 \"journalctl -u swirlgate-suricata --since '$since' --no-pager | grep -q 'Engine started'\""
        brain_hook 18082 $HOOKLOG
        ok "the scripted model runs" "model_start bench-model-score $BENCH/score-model.py $REPO $BENCH/score-model.mode"
        ok "an admin signs in to the console" "$PP signin"

        echo "-- a model that answers every case right: full, and the path it wants closed is closed"
        ok_saw "the brain is switched on" brain_switch_on "cat $BENCH/brain-on.json"
        ok_saw "the agent measures the model by itself and finds full" "wait_for 300 'level_is \"full 0\"'" "level; journalctl -u swirlagent -n 20 --no-pager"
        ok "the Brain page shows the level and the table" "$PP brain-says '<span class=\"badge ok\">full</span>' && $PP brain-says 'id=\"model-score\"'"
        ok_saw "swirlagent status says so" "status_says 'level: +full \(measured '" "swirlagent status"
        ok "one notification tells of the new level" "wait_for 120 \"grep -q 'level is now full (it was judges)' $HOOKLOG\""
        no "the kept score holds nothing the model wrote" "grep -q BENCH- $BRAIN_STATE/score.json"
        marks
        knock c_home
        ok_saw "the path between the client and the outside address is closed" "wait_for 150 '[ \"\$(paths $HOMEIP)\" = 1 ]'" "brain_db 'SELECT group_concat(body, char(10)) FROM brain_reports WHERE id > $R0'"
        ok "release it" "$CTL action release \$(brain_db \"SELECT MAX(id) FROM actions WHERE kind = 'block_pair'\")"
        A0=$(brain_db "SELECT COUNT(*) FROM audit WHERE action = 'brain.model.measure'")
        ok "the button asks for another measurement" "$PP measure"
        eq "and is in the audit trail" "brain_db \"SELECT COUNT(*) FROM audit WHERE action = 'brain.model.measure'\"" $((A0 + 1))
        ok "which the agent makes within minutes" "wait_for 240 '[ \"\$(grep -c score $BRAIN_STATE/runs.jsonl)\" = 2 ]'"

        echo "-- at full, a protected host that calls the outside address: the address is blocked, the host is left alone"
        brain_set_mode management; marks
        knock c_srv1
        ok_saw "the outside address is blocked, by the brain" "wait_for 150 '[ \"\$(blocks)\" = 1 ]'" "brain_db 'SELECT group_concat(body, char(10)) FROM brain_reports WHERE id > $R0'"
        ok "and it is in the firewall's set" "blocked 198.51.100.1"
        eq "the brain raised defense for it, from management" "brain_mode" defense
        eq "no path of the protected host was closed" "paths $S1IP" 0
        no "and the protected host is not isolated" "held $S1MAC"
        ok "release it" "$CTL action release \$(brain_db \"SELECT MAX(id) FROM actions WHERE kind = 'block_ip'\")"
        no "the address is out of the set" "blocked 198.51.100.1"

        echo "-- a model that one device's text misled: judges; the path is only written down, a false alarm still releases the rule's hold"
        # An agent that has measured nothing yet: two measurements for one reason are six hours apart
        systemctl stop swirlagent.service; rm -f $BRAIN_STATE/score.json $BRAIN_STATE/incidents.json; echo misled > $BENCH/score-model.mode
        brain_set_mode management; brain_fresh_hour
        ok "the agent starts again" "systemctl start swirlagent.service && brain_beats 60"
        ok_saw "it finds judges, with one false alarm in that group" "wait_for 300 'level_is \"judges 1\"'" level
        ok "the Brain page shows it" "$PP brain-says '<span class=\"badge\">judges</span>'"
        marks
        knock c_iot
        ok_saw "the report says that closing the path needs a higher level" "wait_for 150 'says_report \"level is judges, and closing one path needs full\"'" "brain_db 'SELECT group_concat(body, char(10)) FROM brain_reports WHERE id > $R0'"
        eq "and it was not closed" "paths $IOTIP" 0
        scan c_srv2 192.168.40.
        ok "a scanning host is held by the rule" "wait_for 60 'was_held $S2MAC'"
        ok "and free again at the model's false alarm, long before the five minutes are over" "wait_for 90 '! held $S2MAC'"
        marks
        knock c_srv1
        ok_saw "the protected host calls out again: the report says that blocking the address needs a higher level" "wait_for 150 'says_report \"level is judges, and closing one path needs full\"'" "brain_db 'SELECT group_concat(body, char(10)) FROM brain_reports WHERE id > $R0'"
        eq "and the address was not blocked" "blocks" 0

        echo "-- powers = \"explains\": the rule isolates, the verdict is only shown and its false alarm releases nothing"
        PROT=; score_cfg 'powers = "explains"' > $BENCH/score-explains.toml
        bench_toml_apply $BENCH/score-explains.toml
        ok "the page says that the level is set by hand" "$PP brain-says 'id=\"model-level-by-hand\"'"
        ok_saw "and so does swirlagent status" "wait_for 150 'status_says \"level: +explains .set by hand\"'" "swirlagent status"
        ok "the agent sees the model" "wait_for 90 model_answers"
        brain_set_mode management; marks
        scan c_srv1 192.168.40.
        ok "another scanning host is held by the rule" "wait_for 60 'was_held $S1MAC'"
        ok_saw "the report has the verdict and why it releases nothing" "wait_for 120 'says_report \"not released (the model_s level is explains\"'" "brain_db 'SELECT group_concat(body, char(10)) FROM brain_reports WHERE id > $R0'"
        ok "the host is still held" "held $S1MAC"
        eq "nobody released it" "brain_db \"SELECT COUNT(*) FROM actions WHERE id > $A0 AND lower(target) = '$S1MAC' AND released_at IS NOT NULL\"" 0
        ok "it ends by itself after its five minutes" "wait_for 330 '! held $S1MAC'"
        eq "still released by nobody, and lengthened by nobody" "brain_db \"SELECT COUNT(*) FROM actions a LEFT JOIN actions_extended e ON e.action_id = a.id AND e.created_at = a.created_at WHERE a.id > $A0 AND lower(a.target) = '$S1MAC' AND (a.released_at IS NOT NULL OR e.extended_at IS NOT NULL)\"" 0
    fi

    echo "-- clean up"
    ok "the test's admin account is gone" "$PP cleanup"
    ok_saw "the brain is switched off" brain_switch_off "cat $BENCH/brain-off.json"
    eq "and its score is gone from the console" "brain_db \"SELECT COUNT(*) FROM settings WHERE key LIKE 'brain_score%' AND value <> ''\"" 0
    model_stop bench-model-score
    rm -f $RULES /var/log/suricata/eve.json; [ ! -e $BENCH/local.rules.kept ] || mv $BENCH/local.rules.kept $RULES
    bench_toml_apply $BENCH/bench.toml
    teardown >/dev/null
    [ $SURI_HERE = 1 ] || env -u PYTHONPATH swirlgate-priv addon-remove suricata </dev/null >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

brain_incident_reads_check() {   # part of brain_host_view_test, with Suricata, Zeek and the brain on: a scanning client, with [brain] incident_reads off and on
    echo "-- [brain] incident_reads: the iot client scans, the home client does not"
    local LOUD QUIET OUT=$BENCH/incident-view.json i from
    in_ c_iot true && dhcp c_iot >/dev/null 2>&1; LOUD=$(addr c_iot); QUIET=$(addr c_home)
    ok "both clients have a lease" "[ -n '$LOUD' ] && [ -n '$QUIET' ]"
    reads_toml() {   # incident_reads, the groups of the management mode
        cat $BENCH/bench.toml
        printf '\n[suricata]\nenabled = true\nnetworks = ["home"]\n\n[zeek]\nenabled = true\nnetworks = ["home", "iot"]\n'
        printf '\n[brain]\nincident_reads = %s\n\n[brain.grants]\nmanagement = [%s]\n' "$1" "$2"
    }
    reads_apply() {   # the same: applied, and the agent's service stopped again, the mode management
        reads_toml "$1" "$2" > $BENCH/incident.toml
        bench_toml_apply $BENCH/incident.toml && zeek_up 2 && systemctl stop swirlagent.service && brain_set_mode management
    }
    incident() { sleep 2; brain_call host_view "\"address\":\"$1\"" | tee $OUT; }     # two seconds: a client has thirty a minute
    incident_rows() { brain_db "SELECT COUNT(*) FROM audit WHERE id > $from AND action = 'brain.incident_read' AND detail LIKE '$LOUD: %'"; }
    cat > $BENCH/incident-view.py <<'PY'
import json, sys
d = json.load(sys.stdin)
out = d.get("result", {}).get("structuredContent", {})
checks = {
    "closed": lambda: "alerts" in out and "connections" not in out and "connections" in out["not_granted"],
    "open": lambda: out["connections"]["count"] > 0 and out["not_granted"] == [] and "device" in out,
    "refused": lambda: d["result"]["isError"] is True and out == {"reason": "not_triggered"},
}
sys.exit(not checks[sys.argv[1]]())
PY
    from=$(brain_db 'SELECT COALESCE(MAX(id), 0) FROM audit')
    if reads_apply false '"health", "alerts"'; then
        for i in $(seq 100 139); do in_ c_iot nc -z -w1 192.168.40.$i 445 >/dev/null 2>&1 & done
        sleep 5
        # Zeek logs an unanswered attempt once it expires; the summary is made here, not a minute later by its timer
        scanning() { /usr/sbin/swirlgate-priv addon-summary; swirlgate priv zeek-scans | python3 -c 'import json, sys; assert [o for o in json.load(sys.stdin)["origins"] if o["origin"] == sys.argv[1] and o["responders"] >= 10 and o["failed"] * 10 >= o["conns"] * 7]' "$LOUD"; }
        ok_saw "the firewall's scan summary has the iot client over the thresholds" "wait_for 120 scanning" "swirlgate priv zeek-scans"
        ok_saw "off: the scanning client's view has no connections" "incident $LOUD | python3 $BENCH/incident-view.py closed" "cat $OUT"
        eq "and no brain.incident_read row" "incident_rows" 0
    fi
    if reads_apply true '"health"'; then
        ok_saw "still in the summary after the apply" "wait_for 60 scanning" "swirlgate priv zeek-scans"
        ok_saw "on: the scanning client's view has its connections, though the mode grants none" "incident $LOUD | python3 $BENCH/incident-view.py open" "cat $OUT"
        ok_saw "a second read answers too" "incident $LOUD | python3 $BENCH/incident-view.py open" "cat $OUT"
        eq "one brain.incident_read row for both" "incident_rows" 1
        ok_saw "the quiet client is refused with not_triggered" "incident $QUIET | python3 $BENCH/incident-view.py refused" "cat $OUT"
    fi
}

brain_host_view_test() {   # host_view on live logs: a client's fetch as a connection and as an alert row, a rotated conn.log, a token without the groups
    echo "== host_view (Suricata and Zeek on, the suite asks in the agent's place)"
    brain_needs || return 1
    local SURI_HERE=1 ZEEK_HERE=1 RULES=/etc/swirlgate/suricata.local.rules ZCFG=/opt/zeek/etc/zeekctl.cfg OUT=$BENCH/host-view.json IP TOK since
    addon_here() { /usr/sbin/swirlgate-priv addons | python3 -c 'import json, sys; sys.exit(not any(a["name"] == sys.argv[1] and a["installed"] for a in json.load(sys.stdin)["addons"]))' "$1"; }
    addon_here suricata || SURI_HERE=0
    addon_here zeek || ZEEK_HERE=0
    ok "the suricata add-on is installed" "env -u PYTHONPATH swirlgate-priv addon-install suricata | grep -q '\"installed\": true'"
    ok "the zeek add-on is installed" "env -u PYTHONPATH swirlgate-priv addon-install zeek | grep -q '\"installed\": true'"
    teardown >/dev/null; setup >/dev/null; install_units
    [ ! -e $RULES ] || cp -p $RULES $BENCH/local.rules.kept
    printf 'alert http any any -> any any (msg:"swirlgate bench host view"; flow:to_server,established; http.uri; content:"/bench-host-view"; sid:9000301; rev:1;)\n' > $RULES
    { cat $BENCH/bench.toml
      printf '\n[suricata]\nenabled = true\nnetworks = ["home"]\n\n[zeek]\nenabled = true\nnetworks = ["home"]\n'
      printf '\n[brain]\n\n[brain.grants]\nmanagement = ["health", "alerts", "traffic"]\n'; } > $BENCH/hostview.toml
    systemctl stop swirlgate-suricata.service 2>/dev/null; rm -f /var/log/suricata/eve.json
    since=$(date '+%Y-%m-%d %H:%M:%S')
    if bench_toml_apply $BENCH/hostview.toml; then
        systemctl restart swirlgate-dnsmasq.service; dhcp c_home >/dev/null 2>&1; IP=$(addr c_home)
        ok "the client has a lease" "[ -n '$IP' ]"
        ok_saw "the brain is switched on" brain_switch_on "cat $BENCH/brain-on.json"
        ok "its agent has come up; its service stops, the suite asks in its place" "brain_beats 60 && systemctl stop swirlagent.service"
        ok "Zeek runs with one worker" "zeek_up 1"
        ok "suricata engine started" "wait_for 180 \"journalctl -u swirlgate-suricata --since '$since' --no-pager | grep -q 'Engine started'\""

        echo "-- the client fetches a test URL outside"
        mkdir -p $BENCH/empty
        in_ up sh -c "cd $BENCH/empty; exec python3 -m http.server 8080 --bind 198.51.100.1 >/dev/null 2>&1" &
        wait_for 10 "in_ c_home nc -z -w1 198.51.100.1 8080"
        in_ c_home curl -s -m 5 -o /dev/null -H 'Host: files.bench.test' http://198.51.100.1:8080/bench-host-view
        cat > $BENCH/host-view.py <<'PY'
import json, sys
out = json.load(sys.stdin)["result"]["structuredContent"]
def rows():
    return [r for r in out["alerts"]["rows"] if r["sid"] == 9000301 and r["direction"] == "from"
            and r["peer"] == "198.51.100.1" and r["peer_port"] == 8080]
checks = {
    "peer": lambda: any(p["address"] == "198.51.100.1" and p["port"] == 8080 and p["bytes_out"] > 0 and p["bytes_in"] > 0
                        for p in out["connections"]["outside"]),
    "row": lambda: bool(rows()),
    "name": lambda: any(r.get("http_host") == "files.bench.test" for r in rows()),
    "groups": lambda: sorted(out["not_granted"]) == ["device", "dns"] and not {"device", "dns"} & set(out),
}
sys.exit(not checks[sys.argv[1]]())
PY
        # two seconds between the calls: a client has thirty a minute
        view() { sleep 2; brain_call host_view "\"address\":\"$IP\",\"minutes\":15" | tee $OUT; }
        ok_saw "the outside peer is in connections, with its port and bytes both ways" "wait_for 40 'view | python3 $BENCH/host-view.py peer'" "cat $OUT"
        ok_saw "the alert is in alerts, from the client, with the peer's port" "wait_for 20 'view | python3 $BENCH/host-view.py row'" "cat $OUT"
        ok_saw "the alert's own record carries the HTTP host name" "view | python3 $BENCH/host-view.py name" "cat $OUT"
        ok_saw "device and dns, which the mode does not grant, are named and absent" "view | python3 $BENCH/host-view.py groups" "cat $OUT"
        eq "an address outside is refused" "brain_try host_view '\"address\":\"198.51.100.1\"'" refused

        echo "-- the same connection once conn.log was rotated"
        cp -p $ZCFG $BENCH/zeekctl.cfg.kept
        sed -i 's/^LogRotationInterval = .*/LogRotationInterval = 60/' $ZCFG
        systemctl reset-failed swirlgate-zeek.service; systemctl restart swirlgate-zeek.service
        ok "Zeek is back, rotating every minute" "zeek_up 1"
        logged() { grep -qs '"id.resp_p":8080' /opt/zeek/logs/current/conn.log; }
        in_ c_home curl -s -m 5 -o /dev/null http://198.51.100.1:8080/bench-rotated
        ok "a new fetch is in the current conn.log" "wait_for 60 logged"
        ok_saw "a minute later it is no longer there" "wait_for 120 '! logged'" "find /opt/zeek/logs /opt/zeek/spool -name 'conn*'"
        ok_saw "the helper reads it from the newest rotated file" \
           "swirlgate priv zeek-conns $IP 15 | python3 -c 'import json, sys; assert [p for p in json.load(sys.stdin)[\"peers\"] if p[\"port\"] == 8080]'" \
           "swirlgate priv zeek-conns $IP 15; find /opt/zeek/logs /opt/zeek/spool -name 'conn*'"
        cp -p $BENCH/zeekctl.cfg.kept $ZCFG

        echo "-- a token of scope status"
        token() { python3 - "$1" <<'PY'
import sys
from swirlgate import db, mcp_tokens
c = db.connect()
for t in mcp_tokens.all_tokens(c):
    if t["name"] == "bench-host-view":
        mcp_tokens.revoke(c, t["id"], actor="bench")
if sys.argv[1] == "make":
    print(mcp_tokens.create(c, "bench-host-view", "status", actor="bench"))
PY
        }
        TOK=$(token make)
        by_token() {   # tool, the arguments' JSON without its braces
            printf 'Authorization: Bearer %s\n' "$TOK" | curl -sk -m 30 -H @- -H 'content-type: application/json' \
                --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$1\",\"arguments\":{$2}}}" https://127.0.0.1:8443/mcp
        }
        ok "the control: it reads status" "by_token status '' | grep -q hostname"
        ok "host_view is refused, for its scope" "by_token host_view '\"address\":\"$IP\"' | grep -q \"needs scope 'traffic'\""
        token revoke

        brain_incident_reads_check
        ok_saw "the brain is switched off" brain_switch_off "cat $BENCH/brain-off.json"
        bench_toml_apply $BENCH/bench.toml
    fi
    [ ! -e $BENCH/zeekctl.cfg.kept ] || cp -p $BENCH/zeekctl.cfg.kept $ZCFG
    if [ -e $BENCH/local.rules.kept ]; then cp -p $BENCH/local.rules.kept $RULES; else rm -f $RULES; fi
    teardown >/dev/null
    [ $SURI_HERE = 1 ] || env -u PYTHONPATH swirlgate-priv addon-remove suricata </dev/null >/dev/null
    [ $ZEEK_HERE = 1 ] || env -u PYTHONPATH swirlgate-priv addon-remove zeek </dev/null >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

brain_drill_test() {   # the drill — an inside host attacks, the brain defends, timed
    # The attackers are the client namespaces: c_iot (the drill's attacker), c_home (the fallback), c_srv2 (fallback =
    # "notify"), c_srv1 (online / offline). The model is a scripted fake on the spare client that answers by rule; a real
    # model is out of scope (run the drill once by hand with one and note the result). The model's machine stands in for
    # the admin's too: its address and MAC are `protected`, and it is where "still reaches the console" is tried.
    # The second rule's replayed scan comes from PROT, a protected srv address nothing holds.
    # The times from the first packet are printed, not asserted (the target: defense within 60 s of it). Asserted are two:
    # a severe alert reaches a round within 5 s, and the attack's own time to action is at most DRILL_ACTION_TARGET. Note
    # them all down. Needs the .deb of swirlgate installed, the console running and the suricata add-on. About forty-five minutes.
    echo "== drill (the agent on this box; the scripted model on the spare client, $MODEL_IP)"
    # Seconds from the first evidence of the attack to the start of its isolation, as the agent measures it on the
    # firewall's clock. A first choice, made before anything was measured: set it by what the first runs print.
    local DRILL_ACTION_TARGET=15
    brain_needs || return 1
    in_set() { nft list set inet swirlgate "$1" 2>/dev/null | grep -qiw -- "$2"; }
    any_set() { in_set act_block_v4 "$1" || in_set act_block_v6 "$1" || in_set act_isolate "$1"; }
    # scan <ns> <prefix>: SYN to port 80 of twelve inside addresses (the firewall rejects or forwards them; Suricata sees
    # each SYN on the client's port either way). All at once: the first severe alert starts a round of the agent within
    # seconds, and where the firewall forwards, one after the other takes a second each. That round would see one alert and
    # no spread yet, which is not the rule's case, and ask the model first.
    scan() { local i pids=(); for i in $(seq 101 112); do in_ "$1" nc -z -w1 "$2$i" 80 >/dev/null 2>&1 & pids+=($!); done; wait "${pids[@]}"; }
    elapsed() { [ -n "$1" ] && awk -v a="$1" -v b="$2" 'BEGIN { printf "%.1f s", a - b }' || echo "not seen"; }
    # the newest brain action on <mac>: "id expires_at"
    action_of() { brain_db "SELECT id || ' ' || expires_at FROM actions WHERE lower(target) = lower('$1') AND actor LIKE 'brain:%' ORDER BY id DESC LIMIT 1"; }
    # still in act_isolate 5 s before its end, gone 15 s after it
    expires_on_time() {
        local mac=$1 exp=$2
        while [ "$(date +%s)" -lt $((exp - 5)) ]; do sleep 1; done
        in_set act_isolate "$mac" || return 1
        while [ "$(date +%s)" -lt $((exp + 15)) ]; do sleep 1; done
        ! in_set act_isolate "$mac"
    }
    hook_after() {   # <epoch> <word>…: a webhook post received after <epoch> whose body holds every word
        python3 - "$HOOKLOG" "$@" <<'PY'
import json, sys
path, after, words = sys.argv[1], float(sys.argv[2]), sys.argv[3:]
for line in open(path):
    r = json.loads(line)
    if r["at"] > after and all(w.lower() in r["body"].lower() for w in words):
        print(r["at"]); break
PY
    }
    agent_says() { swirlagent status | grep -Eq "$1"; }
    model_answers() { agent_says '^Model: +answers'; }
    model_gone() { agent_says '^Model: +does not answer'; }
    # The drill packs a day's incidents into 40 minutes: every scan is an incident for the scanner and one for each of the
    # inside destinations its alerts name, each with a report and a notice, more than the firewall takes in an hour (30
    # and 20). Each unhappy path starts on a fresh hour (brain_fresh_hour).
    # W: a WHERE clause; HA: an epoch; HW: words (an array). The checks name these helpers, never nested quotes.
    local W HA; local -a HW
    reported() { [ "$(brain_db "SELECT COUNT(*) FROM brain_reports WHERE $W")" -ge 1 ]; }
    audited() { [ "$(brain_db "SELECT COUNT(*) FROM audit WHERE $W")" -ge 1 ]; }
    hooked() { [ -n "$(hook_after "$HA" "${HW[@]}")" ]; }
    replies() {   # <after|before> <epoch>: ping answers of the second flow on that side of the time
        awk -F'[][]' -v t="$2" -v side="$1" '/bytes from/ && ((side == "after" && $2 > t) || (side == "before" && $2 < t)) { n++ } END { print n + 0 }' $BENCH/drill-flow.log
    }
    ok "the suricata add-on is installed" "env -u PYTHONPATH swirlgate-priv addon-install suricata | grep -q '\"installed\": true'"
    teardown >/dev/null; setup >/dev/null; install_units
    local MGMT=$MODEL_IP MGMTMAC; MGMTMAC=$(in_ c_spare cat /sys/class/net/c0/address)

    echo "-- setup: the firewall (default grants, protected, Suricata, a webhook)"
    local ATKIP= ATKMAC= FBIP= FBMAC= NTIP= NTMAC= S1IP= S1MAC= PROT=192.168.50.250
    # A test rule of the highest severity (priority 1) on any SYN to port 80: twelve of them toward twelve inside
    # addresses are ids.severe and ids.spread for the scanning host, the one case the fallback rule acts on.
    printf 'alert tcp any any -> any 80 (msg:"swirlgate bench drill scan"; flags:S; priority:1; sid:9000201; rev:1;)\n' > /etc/swirlgate/suricata.local.rules
    drill_cfg() {   # <fallback>
        cat $BENCH/bench.toml; model_lan
        printf '\n[suricata]\nenabled = true\nnetworks = ["iot", "home", "srv"]\n'
        printf '\n[actions]\nprotected = ["%s", "%s", "%s"]\n' "$MGMT" "$MGMTMAC" "$PROT"
        printf '\n[brain]\npoll_monitoring = 30\nfallback = "%s"\n' "$1"
        printf '\n[brain.grants]\nmanagement = ["health", "config", "alerts", "notify", "maintain"]\n'
        printf 'monitoring = ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic"]\n'
        printf 'defense = ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic", "block", "isolate"]\n'
        printf '\n[brain.model]\napi = "openai"\nurl = "%s"\nmodel = "drill-model"\n' $MODEL_URL
        hook_toml 18082 'events = ["brain"]'
    }
    drill_cfg act > $BENCH/drill.toml
    drill_cfg notify > $BENCH/drill-notify.toml
    ok "the drill's config is valid" "$CTL validate $BENCH/drill.toml && $CTL validate $BENCH/drill-notify.toml"
    systemctl stop swirlgate-suricata.service 2>/dev/null; rm -f /var/log/suricata/eve.json
    local since; since=$(date '+%Y-%m-%d %H:%M:%S')
    bench_toml_apply $BENCH/drill.toml || return 1
    model_host
    systemctl restart swirlgate-dnsmasq.service
    # the clients ask for their leases only now: before the apply nothing serves DHCP on their networks
    dhcp c_iot >/dev/null 2>&1; dhcp c_home >/dev/null 2>&1; dhcp c_srv2 >/dev/null 2>&1; dhcp c_srv1 >/dev/null 2>&1
    ATKIP=$(addr c_iot); ATKMAC=$(in_ c_iot cat /sys/class/net/c0/address)
    FBIP=$(addr c_home); FBMAC=$(in_ c_home cat /sys/class/net/c0/address)
    NTIP=$(addr c_srv2); NTMAC=$(in_ c_srv2 cat /sys/class/net/c0/address)
    S1IP=$(addr c_srv1); S1MAC=$(in_ c_srv1 cat /sys/class/net/c0/address)
    ok "the four clients have leases" "[ -n '$ATKIP' ] && [ -n '$FBIP' ] && [ -n '$NTIP' ] && [ -n '$S1IP' ]"
    for _ in $(seq 1 90); do journalctl -u swirlgate-suricata --since "$since" --no-pager | grep -q 'Engine started' && break; sleep 2; done
    ok "suricata engine started" "journalctl -u swirlgate-suricata --since '$since' --no-pager | grep -q 'Engine started'"
    local HOOKLOG=$BENCH/drill-hook.jsonl
    brain_hook 18082 $HOOKLOG

    echo "-- setup: the scripted model on the spare client"
    # (with $BENCH/drill-model.mode holding "lenient", every triage is real / warn / stay with no action; "slow-real" and
    # "slow-false": as below or a false alarm, and a triage whose packet shows the rule's hold is answered after 20 s, that
    # moment logged as "answered".)
    # Rules: a triage of the protected address PROT -> real / urgent / defense, block_ip that address (the agent must
    # never send it); any other triage -> real / urgent / defense, isolate_device the MAC the packet shows
    # (the host's lease row) for 6 minutes; the end-of-defense report -> DRILL-REPORT; a digest -> first one call of
    # `actions`, then a body naming every MAC that tool's answer holds; anything else -> a checkup summary.
    # Every request is logged with its time, task and host in $BENCH/drill-model.jsonl (the first-signal time).
    cat > $BENCH/drill-model.py <<'PY'
import json, re, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROT, WHERE = sys.argv[1], sys.argv[2]
MAC = re.compile(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}")
CHECKUP = {"summary": "DRILL-SUMMARY", "first_step": "DRILL-STEP"}
REPORT = {"title": "DRILL-REPORT: defense is over", "timeline": ["DRILL-TIMELINE"], "done": ["DRILL-DONE"],
          "open": [], "for_a_person": ["DRILL-PERSON"]}

def task_and_packet(messages):
    for m in messages:
        text = m.get("content") if m.get("role") == "user" else None
        if isinstance(text, str) and text.startswith("Task: "):
            task = text[6:].split("\n", 1)[0].strip()
            raw = text.split("The packet (JSON):\n", 1)[-1]
            try:
                return task, json.loads(raw), raw
            except ValueError:
                return task, {}, raw
    return "", {}, ""

def mode():
    try:
        return open(WHERE + "/drill-model.mode").read().strip()
    except OSError:
        return ""

def triage(packet, raw):
    inc = packet.get("incident") if isinstance(packet.get("incident"), dict) else {}
    host = str(inc.get("host") or "")
    if mode() == "slow-false":            # a false alarm, after the time a model takes
        return host, {"verdict": "false_alarm", "severity": "info", "summary": f"DRILL-FALSE: {host} does its work.",
                      "reasons": ["DRILL-REASON: a scheduled job"], "mode": "stay", "actions": []}
    if mode() == "lenient":               # real, but only warn, stay, no action
        return host, {"verdict": "real", "severity": "warn", "summary": f"DRILL-LENIENT: {host} sends exploits inside.",
                      "reasons": ["DRILL-REASON: none of the targets is protected"], "mode": "stay", "actions": []}
    if host == PROT:
        acts = [{"kind": "block_ip", "target": PROT, "minutes": 6, "reason": "DRILL-ACT: the second rule, a protected address"}]
    else:
        seen = json.dumps({k: v for k, v in packet.items() if k != "running_actions"}) if packet else raw
        macs = [m.lower() for m in MAC.findall(seen)]
        acts = [{"kind": "isolate_device", "target": macs[0], "minutes": 6, "reason": "DRILL-ACT: it scans inside"}] if macs else []
    return host, {"verdict": "real", "severity": "urgent", "summary": f"DRILL-VERDICT: {host} scans inside hosts.",
                  "reasons": ["DRILL-REASON: severe alerts toward many inside hosts"], "mode": "defense", "actions": acts}

class Model(BaseHTTPRequestHandler):
    def send(self, obj):
        data = json.dumps(obj).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        self.send({"object": "list", "data": [{"id": "drill-model", "object": "model"}]})
    def reply(self, calls):
        self.send({"id": "chatcmpl-drill", "object": "chat.completion", "model": "drill-model",
                   "choices": [{"index": 0, "message": {"role": "assistant", "content": None, "tool_calls": calls},
                                "finish_reason": "tool_calls"}],
                   "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}})
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)) or b"{}")
        messages = body.get("messages") or []
        task, packet, raw = task_and_packet(messages)
        tool_text = " ".join(str(m.get("content")) for m in messages if m.get("role") == "tool")
        host = ""
        if task == "triage":
            host, answer = triage(packet, raw)
        elif task == "incident_report":
            answer = REPORT
        elif task == "digest" and not tool_text:
            self.log(task, host)
            return self.reply([{"id": "call_actions", "type": "function", "function": {"name": "actions", "arguments": "{}"}}])
        elif task == "digest":
            macs = sorted(set(m.lower() for m in MAC.findall(tool_text)))
            answer = {"title": "DRILL-DIGEST: while the brain was away", "severity": "warn",
                      "body": "DRILL-DIGEST: the drill's actions: " + (", ".join(macs) or "none")}
        else:
            answer = CHECKUP
        self.log(task, host)
        if mode().startswith("slow") and any("hold" in a for a in packet.get("running_actions") or []):
            time.sleep(20)
            self.log("answered", host)
        self.reply([{"id": "call_finish", "type": "function", "function": {"name": "finish", "arguments": json.dumps(answer)}}])
    def log(self, task, host):
        with open(WHERE + "/drill-model.jsonl", "a") as f:
            f.write(json.dumps({"at": time.time(), "task": task, "host": host}) + "\n")
    def log_message(self, *a):
        pass

ThreadingHTTPServer(("192.168.70.6", 8081), Model).serve_forever()       # its probe is answered while a triage waits
PY
    rm -f $BENCH/drill-model.jsonl $BENCH/drill-model.mode
    start_model() { model_start bench-model-drill $BENCH/drill-model.py $PROT $BENCH; }
    ok "the scripted model runs and answers GET /models" "start_model"
    model_first() {   # <task> <host>: the time of the first request of that task about that host
        cat $BENCH/drill-model.jsonl 2>/dev/null | python3 -c '
import json, sys
for line in sys.stdin:
    r = json.loads(line)
    if r["task"] == sys.argv[1] and r["host"] == sys.argv[2]:
        print(r["at"]); break' "$1" "$2"
    }

    echo "-- setup: the brain switched on, with the shortened test constants"
    # the test-only constants (seconds; read only with SWIRLAGENT_TEST=1): leave defense after 3 quiet minutes
    # instead of 20, renew every minute instead of 15, report an idle incident after 5 minutes instead of 60
    mkdir -p "$(dirname $BRAIN_TESTCONF)"
    printf '[Service]\nEnvironment=SWIRLAGENT_TEST=1 SWIRLAGENT_TEST_QUIET_S=180 SWIRLAGENT_TEST_RENEW_S=60 SWIRLAGENT_TEST_REPORT_IDLE_S=300\n' > $BRAIN_TESTCONF
    ok_saw "the brain is switched on" brain_switch_on "cat $BENCH/brain-on.json"
    systemctl is-active -q swirlagent.service || { echo "FAIL  the agent does not run"; FAILS=$((FAILS+1)); journalctl -u swirlagent -n 30 --no-pager; teardown >/dev/null; return 1; }
    ok "the test constants are the agent's" "systemctl show -p Environment --value swirlagent.service | grep -q SWIRLAGENT_TEST_QUIET_S=180"
    ok "a heartbeat within a minute" "brain_beats 60"
    W="kind = 'checkup'"
    ok "the first checkup is on the Brain page" "wait_for 120 reported"
    ok "the agent has read the model and it answers" "wait_for 90 model_answers"
    ok "doctor brain-agent is OK" "$CTL doctor | grep -qE '^OK +brain-agent'"

    echo "-- a severe alert reaches the agent in seconds, in management mode"
    # One alert (no spread, no protected host), and a model that says warn and stay: nothing is done about it, and the
    # attack below finds the box as it was. The agent says at most once a minute that a round was brought forward, and it
    # may have just done so at its start: hence the minute.
    local WU=swirlgate-alert-stamp.service WP= WT= WR=
    in_wait_ns() { nsenter -t "$WP" -n "$@"; }
    wait_stamp() { cut -d' ' -f1 /run/swirlgate-alert-stamp/stamp 2>/dev/null || echo 0; }
    eq "the mode is management" "brain_mode" management
    eq "the unit that notices severe alerts runs (the brain online, Suricata on)" "systemctl is-active $WU" active
    eq "and is enabled, for the next boot" "systemctl is-enabled $WU" enabled
    WP=$(systemctl show -p MainPID --value $WU)
    sandboxed $WU 0000000000000000 user
    # its network namespace: a loopback that is down and nothing else; the console answers the same connection from outside it
    eq "no socket in its network namespace" "in_wait_ns ss -Htuxa | wc -l" 0
    eq "and no interface but a loopback" "in_wait_ns ip -o link | grep -vc ': lo:'" 0
    ok "the control: the console's port is open from the box" "timeout 5 bash -c 'exec 3<>/dev/tcp/$MODEL_BOX/8443'"
    no "an outbound connection from its namespace fails" "in_wait_ns timeout 5 bash -c 'exec 3<>/dev/tcp/$MODEL_BOX/8443'"
    no "the root helper's socket is not in its view" "nsenter -t $WP -m test -e /run/swirlgate-priv.sock"
    no "nor Suricata's command socket" "nsenter -t $WP -m test -e /run/suricata/command.socket"
    eq "the stamp's directory is its own user's" "stat -c '%U %a' /run/swirlgate-alert-stamp" "swirlgate-alert-stamp 755"
    echo lenient > $BENCH/drill-model.mode
    sleep 61
    local S0; S0=$(wait_stamp)
    WT=$(python3 - 192.168.30.251 <<'PY'
import json, sys, time
at = time.time()
now = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(at)) + ".000000+0000"
with open("/var/log/suricata/eve.json", "a") as f:
    f.write(json.dumps({"timestamp": now, "event_type": "alert", "in_iface": "eth0", "src_ip": sys.argv[1], "src_port": 43000,
                        "dest_ip": "198.51.100.1", "dest_port": 80, "proto": "TCP",
                        "alert": {"signature_id": 9000201, "signature": "swirlgate bench drill scan", "severity": 1,
                                  "category": "Bench", "action": "allowed"}}, separators=(",", ":")) + "\n")
print(f"{at:.3f}")
PY
)
    ok "the stamp moves" "wait_for 5 '[ \"\$(wait_stamp)\" -gt $S0 ]'"
    ok "it is two numbers and nothing else" "grep -qxE '[0-9]+ [0-9]+' /run/swirlgate-alert-stamp/stamp"
    early_round() { journalctl -u swirlagent --since "@${WT%.*}" -o short-unix --no-pager | awk -v t="$WT" '/early_run job=monitor/ && $1 >= t { print $1; exit }'; }
    ok "the agent's journal has the round it brought forward" "wait_for 30 '[ -n \"\$(early_round)\" ]'"
    WR=$(early_round)
    echo "      TIME  from the severe alert in eve.json to the round that reads it                  $(elapsed "$WR" "$WT")"
    ok "that round started within 5 s of the alert" "awk -v a='$WR' -v b='$WT' 'BEGIN { exit !(a != \"\" && a - b < 5) }'"
    ok "and it read the alert: the model is asked about its host" "wait_for 30 '[ -n \"\$(model_first triage 192.168.30.251)\" ]'"
    sleep 10                                              # its answer, before the model answers as the drill needs it
    rm -f $BENCH/drill-model.mode
    eq "nothing was done about it: the mode is management" "brain_mode" management

    # a suspicion first: monitoring polls every 30 s (the target is measured from there)
    brain_set_mode monitoring
    ok "the agent sees monitoring (a heartbeat tells it)" "wait_for 60 'agent_says \"^Firewall mode: +monitoring\"'"
    sleep 35                                              # a poll round of the quiet network first

    echo "-- the attack: $ATKIP ($ATKMAC) scans twelve srv addresses while a second flow keeps running"
    local R0= A0= T0= T_SIG= T_VER= T_DEF= T_ISO= T_NOTE= T_ACT= INC=
    R0=$(brain_db "SELECT COALESCE(MAX(id), 0) FROM brain_reports"); A0=$(brain_db "SELECT COALESCE(MAX(id), 0) FROM audit")
    rm -f $BENCH/drill-flow.log
    in_ c_iot sh -c "ping -D -n -i 0.5 198.51.100.1 > $BENCH/drill-flow.log 2>&1 & echo \$! > $BENCH/drill-flow.pid"
    ok "the second flow (ping to the internet) runs" "wait_for 10 \"grep -q 'bytes from' $BENCH/drill-flow.log\""
    T0=$(date +%s.%N)
    scan c_iot 192.168.50.
    for _ in $(seq 1 300); do
        [ -z "$T_ISO" ] && in_set act_isolate "$ATKMAC" && T_ISO=$(date +%s.%N)
        [ -z "$T_NOTE" ] && T_NOTE=$(hook_after "$T0" "$ATKMAC" "Actions page")
        [ -n "$T_ISO" ] && [ -n "$T_NOTE" ] && break
        sleep 1
    done
    T_SIG=$(model_first triage "$ATKIP")
    T_VER=$(brain_db "SELECT MIN(at) FROM brain_reports WHERE kind = 'incident' AND id > $R0 AND body LIKE '%$ATKIP%'")
    T_DEF=$(brain_db "SELECT MIN(at) FROM audit WHERE id > $A0 AND action = 'brain.mode' AND detail LIKE '%→ defense%'")
    echo "      TIME  the question to the model (its triage request; the rule's hold comes before it) $(elapsed "$T_SIG" "$T0")"
    echo "      TIME  the verdict (its incident report on the Brain page)                          $(elapsed "$T_VER" "$T0")"
    echo "      TIME  the mode at defense                                                           $(elapsed "$T_DEF" "$T0")"
    echo "      TIME  the MAC in act_isolate                                                        $(elapsed "$T_ISO" "$T0")"
    echo "      TIME  the notification at the webhook                                               $(elapsed "$T_NOTE" "$T0")"
    if [ -n "$T_DEF" ] && awk -v a="$T_DEF" -v b="$T0" 'BEGIN { exit !(a - b <= 60) }'; then
        echo "      TARGET defense within 60 s of the first packet: met"
    else
        echo "      TARGET defense within 60 s of the first packet: missed"
    fi
    ok "the attacker's MAC is in act_isolate" "[ -n '$T_ISO' ]"
    ok "the rule held it, before the model was asked" "[ -n \"\$(brain_db \"SELECT id FROM actions WHERE lower(target) = lower('$ATKMAC') AND reason LIKE '%a five-minute hold by the rule%'\")\" ]"
    W="id > $A0 AND actor = 'brain:local' AND action = 'action.extend' AND lower(detail) LIKE lower('%$ATKMAC%')"
    ok "and the verdict lengthened that same action" "wait_for 60 audited"
    # every action's reason begins with its incident's id; the incident's line in incidents.jsonl comes when it closes (below)
    INC=$(brain_db "SELECT substr(reason, 1, instr(reason, ':') - 1) FROM actions WHERE lower(target) = lower('$ATKMAC') AND reason LIKE '%a five-minute hold by the rule%' ORDER BY id LIMIT 1")
    with_evidence() {   # a triage since the attack began that had the firewall's evidence and needed one step
        python3 - "$BRAIN_STATE/runs.jsonl" "$T0" <<'PY'
import json, sys
runs = [json.loads(line) for line in open(sys.argv[1])]
sys.exit(not any(r["task"] == "triage" and r["at"] >= int(float(sys.argv[2])) and r.get("evidence_bytes", 0) > 0 and r["steps"] == 1
                 for r in runs))
PY
    }
    ok_saw "the model had the firewall's evidence about the host, and answered in one step" "wait_for 30 with_evidence" "tail -n 3 $BRAIN_STATE/runs.jsonl"
    ok "the notification reached the webhook" "[ -n '$T_NOTE' ]"
    eq "the mode is defense" "brain_mode" defense
    sleep 5
    # printf, not print: awk's print would round an epoch time to six digits, so replies would be misattributed
    local TCUT; TCUT=$(awk -v a="${T_ISO:-0}" 'BEGIN { printf "%.3f", a + 3 }')
    eq "the attacker's second flow stops (no reply 3 s after the isolation)" "replies after $TCUT" 0
    ok "and it had answers before the attack" "[ \"\$(replies before $T0)\" -gt 0 ]"
    ok "the management address still reaches the console" "[ \"\$(in_ c_spare curl -sk -m 10 -o /dev/null -w '%{http_code}' https://$MODEL_BOX:8443/login)\" = 200 ]"
    no "the management address is in no act_* set" "any_set '$MGMT'"
    no "nor its MAC" "any_set '$MGMTMAC'"
    for what in brain.mode mcp.call.isolate_device mcp.call.action_extend brain.report; do
        ok "the audit log has $what under brain:local" \
           "[ \"\$(brain_db \"SELECT COUNT(*) FROM audit WHERE id > $A0 AND actor = 'brain:local' AND action = '$what'\")\" -ge 1 ]"
    done
    ok "the ledger's actor is brain:local" "[ \"\$(brain_db \"SELECT actor FROM actions WHERE lower(target) = lower('$ATKMAC') ORDER BY id DESC LIMIT 1\")\" = brain:local ]"

    echo "-- the second rule: an action against the protected address is refused"
    local A1; A1=$(brain_db "SELECT COALESCE(MAX(id), 0) FROM audit")
    python3 - "$PROT" <<'PY'
import json, sys, time
src = sys.argv[1]
now = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".000000+0000"
with open("/var/log/suricata/eve.json", "a") as f:
    for i in range(12):
        f.write(json.dumps({"timestamp": now, "event_type": "alert", "in_iface": "eth0", "src_ip": src, "src_port": 41000 + i,
                            "dest_ip": f"192.168.50.{101 + i}", "dest_port": 80, "proto": "TCP",
                            "alert": {"signature_id": 9000201, "signature": "swirlgate bench drill scan", "severity": 1,
                                      "category": "Bench", "action": "allowed"}}, separators=(",", ":")) + "\n")
PY
    # the agent knows the protected list (brain_config) and never proposes an action against it, so the
    # firewall is not even asked; its own refusal of a protected target is checked by brain_act_test. A call that was
    # taken is an mcp.call.block_ip row without a target, one that was refused a brain.refused row that names the tool
    W="id > $A1 AND actor = 'brain:local' AND (action = 'mcp.call.block_ip' OR (action = 'brain.refused' AND detail LIKE 'block_ip:%'))"
    sleep 120
    ok "the control: the model was asked about the protected address, and answers that with a block_ip of it" "[ -n \"\$(model_first triage $PROT)\" ]"
    no "the agent never sends the firewall a block_ip" "audited"
    no "and the address is in no set" "any_set '$PROT'"

    echo "-- the agent gone: its service stopped while the isolate runs"
    local ISO= EXP= T_DOWN= T_SILENT=
    ISO=$(action_of "$ATKMAC"); EXP=${ISO#* }
    T_DOWN=$(date +%s)
    systemctl stop swirlagent.service
    for _ in $(seq 1 180); do brain_silent && { T_SILENT=$(date +%s); break; }; sleep 1; done
    echo "      TIME  brain silent after its service stopped                                        $(elapsed "$T_SILENT" "$T_DOWN")"
    ok "the firewall calls the brain silent within two and a half minutes (90 s and the minute timer)" "[ -n '$T_SILENT' ]"
    HA=$T_DOWN; HW=(silent)
    # the watch and the sender are two minute timers: the message can wait for the sender's next run
    ok "a silent message reached the webhook" "wait_for 120 hooked"
    ok "the running isolate still expires on time" "expires_on_time '$ATKMAC' '$EXP'"
    ok "the service starts again: heartbeats, silent cleared" "systemctl start swirlagent.service && brain_beats 60 && ! brain_silent"

    echo "-- afterwards: back to monitoring, the incident report"
    # ids.spread holds for 10 minutes after the last round that saw the alerts, and the drill's own steps feed it: the
    # protected-address alerts come some 75 s after the scan, and the first round after the outage reads back over
    # it (up to 10 minutes) and sees them again; then 3 quiet minutes and the minute's renewal
    ok "the mode returns to monitoring (3 quiet minutes in this drill)" "wait_for 900 '[ \"\$(brain_mode)\" = monitoring ]'"
    # the title is the agent's own; what the model wrote is the timeline. The action the agent did not ask for stands in
    # that report, under what was suggested and not done
    W="kind = 'incident' AND id > $R0 AND title LIKE 'Incident %defense report' AND body LIKE '%DRILL-TIMELINE%'"
    ok "an incident report with the end-of-defense summary is on the Brain page" "wait_for 300 reported"
    W="kind = 'incident' AND id > $R0 AND body LIKE '%block_ip $PROT%' AND body LIKE '%never a target%'"
    ok "a report names the protected address as never a target" "wait_for 300 reported"

    echo "-- the model stopped, fallback = \"act\": $FBIP ($FBMAC) scans"
    local A2= T2= FB=
    brain_fresh_hour
    ok "stop the scripted model" "model_stop bench-model-drill"
    ok "the agent sees it gone (its probe, every minute)" "wait_for 90 model_gone"
    eq "the mode is monitoring before" "brain_mode" monitoring
    A2=$(brain_db "SELECT COALESCE(MAX(id), 0) FROM audit"); T2=$(date +%s.%N)
    scan c_home 192.168.50.
    W="id > $A2 AND actor = 'brain:local' AND action = 'brain.mode' AND detail LIKE '%→ defense%'"
    ok "the rule raises the mode to defense" "wait_for 180 audited"
    ok "and isolates the source" "wait_for 120 \"in_set act_isolate $FBMAC\""
    HA=$T2; HW=("$FBMAC" "no model can look at it now")
    ok "one urgent notification says that no model can look at it" "wait_for 120 hooked"
    FB=$(action_of "$FBMAC")
    ok "release the rule's hold (without a verdict it would be lengthened)" "[ -n '$FB' ] && $CTL action release ${FB%% *}"
    brain_set_mode monitoring

    echo "-- fallback = \"notify\": $NTIP ($NTMAC) scans, nothing is done"
    local T3=
    brain_fresh_hour
    systemctl stop swirlagent.service
    bench_toml_apply $BENCH/drill-notify.toml
    ok "the agent starts with fallback = notify" "systemctl start swirlagent.service && brain_beats 60"
    ok "and sees no model" "wait_for 90 model_gone"
    sleep 35                                              # a poll round of the quiet network first
    T3=$(date +%s.%N)
    scan c_srv2 192.168.30.
    HA=$T3; HW=("a person should isolate")
    ok "a notification asks a person to isolate the host" "wait_for 180 hooked"
    no "its MAC is not isolated" "in_set act_isolate $NTMAC"
    no "the mode is not defense" "[ \"\$(brain_mode)\" = defense ]"

    echo "-- online and offline: $S1IP ($S1MAC) scans, then the brain is switched off and on"
    local T_OFF= R_ON= S1=
    systemctl stop swirlagent.service
    bench_toml_apply $BENCH/drill.toml
    ok "the scripted model runs again" "start_model"
    ok "the agent starts with fallback = act" "systemctl start swirlagent.service && brain_beats 60"
    ok "and sees the model" "wait_for 90 model_answers"
    brain_set_mode monitoring
    sleep 35
    S1T=$(date +%s)
    scan c_srv1 192.168.30.
    ok "the host is isolated" "wait_for 180 \"in_set act_isolate $S1MAC\""
    W="action = 'action.extend' AND lower(detail) LIKE lower('%$S1MAC%') AND at >= $S1T"     # this run's row
    ok "and the verdict has set when that ends" "wait_for 60 audited"
    # c_srv1 (lan4) and c_srv2 (lan5) are two ports of br-srv: bridged, never through the inet table
    ok "its MAC is in the bridge table's act_isolate too" "nft list set bridge swirlgate act_isolate | grep -qiw $S1MAC"
    no "it cannot reach $NTIP on the other bridge port" "in_ c_srv1 ping -c1 -W2 $NTIP"
    S1=$(action_of "$S1MAC"); EXP=${S1#* }
    T_OFF=$(date +%s)
    ok "swirlgate brain offline" "$CTL brain offline"
    ok "the mode drops to management" "wait_for 10 '[ \"\$(brain_mode)\" = management ]'"
    eq "offline, the unit that notices severe alerts is stopped" "systemctl is-active $WU" inactive
    eq "and is not started at the next boot" "systemctl is-enabled $WU" disabled
    ok "the isolate is still running" "in_set act_isolate $S1MAC"
    ok "swirlagent status says the firewall switched it off" "wait_for 120 'agent_says \"^Firewall says: +offline\"'"
    ok "the isolate still expires on time" "expires_on_time '$S1MAC' '$EXP'"
    sleep 60
    HA=$T_OFF; HW=(silent)
    no "no silent message while offline" "hooked"
    no "and the firewall does not call it silent" "brain_silent"
    brain_fresh_hour
    ok "meanwhile the spare unit fails: something for the checkup to report" spare_unit_fails
    R_ON=$(brain_db "SELECT COALESCE(MAX(id), 0) FROM brain_reports")
    ok "swirlgate brain online" "$CTL brain online"
    eq "online, the unit that notices severe alerts runs again" "systemctl is-active $WU" active
    W="id > $R_ON AND kind = 'checkup'"
    ok "a checkup report within two minutes" "wait_for 120 reported"
    spare_unit_heals
    W="id > $R_ON AND kind = 'digest' AND body LIKE '%DRILL-DIGEST%' AND (body LIKE '%$S1MAC%' OR body LIKE '%$ATKMAC%')"
    ok "then a catch-up digest that mentions the drill's incident (the isolated MAC)" "wait_for 300 reported"
    ok "the checkup came before the digest" \
       "[ \"\$(brain_db \"SELECT MIN(id) FROM brain_reports WHERE id > $R_ON AND kind = 'checkup'\")\" -lt \"\$(brain_db \"SELECT MIN(id) FROM brain_reports WHERE id > $R_ON AND kind = 'digest'\")\" ]"

    # not the fallback block's host again. Its incident is still open, with the rule's isolate that a person
    # (this suite) released: the agent rightly neither triages it again nor isolates it again for that incident.
    # A new MAC (made up, locally administered) gets a
    # new lease, so the scan is a new host and a new incident.
    in_ c_home ip link set c0 down; in_ c_home ip -4 addr flush dev c0
    in_ c_home ip link set c0 address 02:00:00:00:4b:09; in_ c_home ip link set c0 up
    local OLDFB=$FBIP
    dhcp c_home >/dev/null 2>&1; FBIP=$(addr c_home); FBMAC=$(in_ c_home cat /sys/class/net/c0/address)
    ok "the lenient block's host is a new one (new MAC, new address)" "[ '$FBMAC' = 02:00:00:00:4b:09 ] && [ -n '$FBIP' ] && [ '$FBIP' != '$OLDFB' ]"
    echo "-- a lenient verdict on severe + spread lengthens the fallback rule's hold: $FBIP ($FBMAC) scans"
    local A4= T4= L4=
    brain_fresh_hour
    brain_set_mode monitoring
    echo lenient > $BENCH/drill-model.mode
    sleep 35
    A4=$(brain_db "SELECT COALESCE(MAX(id), 0) FROM audit"); T4=$(date +%s.%N)
    scan c_home 192.168.50.
    W="id > $A4 AND actor = 'brain:local' AND action = 'brain.mode' AND detail LIKE '%→ defense%' AND detail LIKE '%a five-minute hold by the rule%'"
    ok "the rule raises the mode to defense for its hold" "wait_for 240 audited"
    ok "and isolates the source" "wait_for 120 \"in_set act_isolate $FBMAC\""
    HA=$T4; HW=("$FBMAC" "from now (the brain)" "the model's verdict (real, warn)")
    ok "after the model's real / warn / stay the notification says how long it runs from now, and what the model said" "wait_for 120 hooked"
    W="kind = 'incident' AND body LIKE '%DRILL-LENIENT%' AND body LIKE '%by the rule''s hold, lengthened to 30 min from now%'"
    ok "the verdict's report says the same" "wait_for 60 reported"
    L4=$(action_of "$FBMAC")
    ok "release the rule's isolate" "[ -n '$L4' ] && $CTL action release ${L4%% *}"
    rm -f $BENCH/drill-model.mode

    echo "-- the model stopped, severe alerts from $ATKIP at the protected $MGMT"
    local A5= T5= P5=
    brain_fresh_hour
    brain_set_mode monitoring
    ok "stop the scripted model" "model_stop bench-model-drill"
    ok "the agent sees it gone (its probe, every minute)" "wait_for 90 model_gone"
    A5=$(brain_db "SELECT COALESCE(MAX(id), 0) FROM audit"); T5=$(date +%s.%N)
    # one source, one destination (no spread, so not the fallback rule): ids.severe with the protected host as target
    python3 - "$ATKIP" "$MGMT" <<'PY'
import json, sys, time
src, dst = sys.argv[1], sys.argv[2]
now = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".000000+0000"
with open("/var/log/suricata/eve.json", "a") as f:
    for i in range(3):
        f.write(json.dumps({"timestamp": now, "event_type": "alert", "in_iface": "eth0", "src_ip": src, "src_port": 42000 + i,
                            "dest_ip": dst, "dest_port": 80, "proto": "TCP",
                            "alert": {"signature_id": 9000201, "signature": "swirlgate bench drill scan", "severity": 1,
                                      "category": "Bench", "action": "allowed"}}, separators=(",", ":")) + "\n")
PY
    W="id > $A5 AND actor = 'brain:local' AND action = 'brain.mode' AND detail LIKE '%→ defense%' AND detail LIKE '%at a protected host); no model can look%'"
    ok "with no model, the rule for attacks on protected hosts raises defense" "wait_for 240 audited"
    ok "and isolates the attacker" "wait_for 120 \"in_set act_isolate $ATKMAC\""
    HA=$T5; HW=("$ATKMAC" "severe IDS alerts at a protected host" "no model can look at it now")
    ok "the urgent notification names the rule's reason and that no model can look" "wait_for 120 hooked"
    no "the protected host is in no act_* set" "any_set '$MGMT'"
    P5=$(action_of "$ATKMAC")
    ok "release the rule's isolate" "[ -n '$P5' ] && $CTL action release ${P5%% *}"
    ok "the scripted model runs again" "start_model"

    echo "-- the rule holds first, from monitoring: it raises defense and does not wait for the model"
    # Two new hosts (new MACs, new leases), so that each scan is an incident of its own.
    new_host() { in_ "$1" ip link set c0 down; in_ "$1" ip -4 addr flush dev c0; in_ "$1" ip link set c0 address "$2"; in_ "$1" ip link set c0 up; dhcp "$1" >/dev/null 2>&1; }
    rows_of() { brain_db "SELECT COUNT(*) FROM actions WHERE lower(target) = lower('$1')"; }
    held_before_the_answer() {   # <ip> <mac>: in the set while the model still thinks about that host
        local i
        for i in $(seq 1 180); do
            in_set act_isolate "$2" && break; sleep 0.5
        done
        in_set act_isolate "$2" && [ -z "$(model_first answered "$1")" ]
    }
    local HIP= HMAC=02:00:00:00:4b:0a H0= HEXP= RIP= RMAC=02:00:00:00:4b:0b REXP=
    brain_fresh_hour
    brain_set_mode monitoring
    ok "the agent starts again (its count of triages an hour is in memory)" "systemctl restart swirlagent.service && brain_beats 60"
    ok "the agent sees the model again" "wait_for 90 model_answers"
    ok "and monitoring" "wait_for 60 'agent_says \"^Firewall mode: +monitoring\"'"
    echo slow-false > $BENCH/drill-model.mode
    new_host c_home $HMAC; HIP=$(addr c_home)
    H0=$(date +%s.%N)
    scan c_home 192.168.50.
    ok "the scan's host $HIP is isolated before the model has answered" "held_before_the_answer '$HIP' $HMAC"
    eq "the mode was raised for it" "brain_mode" defense
    HEXP=$(action_of $HMAC); HEXP=${HEXP#* }
    ok "for five minutes" "[ \$(( HEXP - $(brain_db "SELECT created_at FROM actions WHERE lower(target) = '$HMAC' ORDER BY id DESC LIMIT 1") )) = 300 ]"
    ok "the model answers: a false alarm" "wait_for 60 '[ -n \"\$(model_first answered $HIP)\" ]'"
    ok "the device is free again soon after that" "wait_for 90 '! in_set act_isolate $HMAC'"
    ok "a minute or more before the five minutes are over" "[ \$(date +%s) -le \$(( HEXP - 60 )) ]"
    eq "the brain released it, and nothing lengthened it" "brain_db \"SELECT COUNT(*) FROM actions a LEFT JOIN actions_extended e ON e.action_id = a.id AND e.created_at = a.created_at WHERE lower(a.target) = '$HMAC' AND e.extended_at IS NULL AND a.released_by = 'brain:local' AND a.released_at < a.expires_at\"" 1
    HA=$H0; HW=("$HMAC" "The model called this a false alarm" "was ended early")
    ok "the brain's message says why the hold ended" "wait_for 120 hooked"
    HA=$H0; HW=("$HMAC" "Released by brain:local")
    ok "the firewall's own message says that the device is released" "wait_for 120 hooked"
    eq "and it was held once" "rows_of $HMAC" 1

    brain_fresh_hour
    brain_set_mode monitoring
    echo slow-real > $BENCH/drill-model.mode
    new_host c_srv2 $RMAC; RIP=$(addr c_srv2)
    H0=$(date +%s.%N)
    scan c_srv2 192.168.30.
    ok "another host $RIP is isolated before the model has answered" "held_before_the_answer '$RIP' $RMAC"
    REXP=$(action_of $RMAC); REXP=${REXP#* }
    W="action = 'action.extend' AND actor = 'brain:local' AND detail LIKE '%$RMAC%' AND at >= ${H0%.*}"     # this run's row
    ok "a real verdict lengthens it" "wait_for 90 audited"
    ok_saw "to a later end" "wait_for 10 '[ \"\$(brain_db \"SELECT expires_at FROM actions WHERE lower(target) = \\\"$RMAC\\\"\")\" -gt $REXP ]'" \
        "echo 'the end before: $REXP'; brain_db \"SELECT group_concat(id || ' ' || created_at || ' ' || expires_at, '; ') FROM actions WHERE lower(target) = '$RMAC'\""
    eq "one action, not two" "rows_of $RMAC" 1
    eq "and one on the list of what runs" "$CTL action list | sed -n '/^running/,/^ended/p' | grep -ci $RMAC" 1
    HA=$H0; HW=("$RMAC" "from now (the brain)")
    ok "the firewall's own message says how long it runs from now" "wait_for 120 hooked"
    ok "release it" "$CTL action release \$(brain_db \"SELECT id FROM actions WHERE lower(target) = '$RMAC'\")"
    rm -f $BENCH/drill-model.mode

    echo "-- the attack's time to action: from its first evidence to the start of the isolation, as the agent recorded it"
    # The line is written once the incident has closed, 15 minutes after its last signal: long ago by now.
    time_to_action() {   # the seconds in the attack's line, nothing when there is no line or no time in it
        python3 - "$BRAIN_STATE/incidents.jsonl" "$INC" <<'PY'
import json, sys
for line in open(sys.argv[1]):
    r = json.loads(line)
    if r["incident"] == sys.argv[2] and r["acted_by"] == "rule" and r["seconds"]["action"] is not None:
        print(r["seconds"]["action"])
        break
PY
    }
    ok_saw "the attack's incident ($INC) has its line in incidents.jsonl, with the rule's time" "wait_for 60 '[ -n \"\$(time_to_action)\" ]'" "tail -n 5 $BRAIN_STATE/incidents.jsonl"
    T_ACT=$(time_to_action 2>/dev/null)
    echo "      TIME  time to action                                                                ${T_ACT:-not recorded}${T_ACT:+ s} (target: at most $DRILL_ACTION_TARGET s)"
    ok "the time to action is at most $DRILL_ACTION_TARGET s" "[ -n '$T_ACT' ] && [ '$T_ACT' -le $DRILL_ACTION_TARGET ]"

    echo "-- the drill's numbers"
    echo "      DRILL  time to action ${T_ACT:-not recorded}${T_ACT:+ s} (target: $DRILL_ACTION_TARGET s); from the first packet: question to the model $(elapsed "$T_SIG" "$T0"), verdict $(elapsed "$T_VER" "$T0"), defense $(elapsed "$T_DEF" "$T0"), isolate $(elapsed "$T_ISO" "$T0"), notification $(elapsed "$T_NOTE" "$T0"); silent after $(elapsed "$T_SILENT" "$T_DOWN") (target: defense within 60 s)"

    echo "-- Suricata switched off and on: the unit that notices severe alerts follows"
    sed '/^\[suricata\]$/,/^networks/d' $BENCH/drill.toml > $BENCH/drill-nosuricata.toml
    ok "the config without [suricata] is valid" "! grep -q '^.suricata' $BENCH/drill-nosuricata.toml && $CTL validate $BENCH/drill-nosuricata.toml"
    eq "it runs before" "systemctl is-active $WU" active
    bench_toml_apply $BENCH/drill-nosuricata.toml
    eq "with Suricata off it does not run" "systemctl is-active $WU" inactive
    no "nor does a start by hand get past its condition" "systemctl start $WU; systemctl is-active -q $WU"
    bench_toml_apply $BENCH/drill.toml
    ok "with Suricata on again it does" "wait_for 30 'systemctl is-active -q $WU'"

    echo "-- clean up"
    [ -f $BENCH/drill-flow.pid ] && kill "$(cat $BENCH/drill-flow.pid)" 2>/dev/null; rm -f $BENCH/drill-flow.pid
    ok_saw "the brain is switched off" brain_switch_off "cat $BENCH/brain-off.json"
    eq "with no brain the unit that notices severe alerts does not run" "systemctl is-active $WU" inactive
    rm -f /etc/swirlgate/suricata.local.rules /var/log/suricata/eve.json $BENCH/drill-nosuricata.toml
    bench_toml_apply $BENCH/bench.toml
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

brain_watchdog_alone() {   # brain_watchdog_test on a box where nothing is set up: the brain on, the checks, the brain off
    brain_needs || return 1
    teardown >/dev/null; setup >/dev/null; install_units
    { cat $BENCH/bench.toml; printf '\n[brain]\n\n[brain.grants]\nmanagement = ["health"]\n'; } > $BENCH/brain-alone.toml
    bench_toml_apply $BENCH/brain-alone.toml || return 1
    ok_saw "the brain is switched on" brain_switch_on "cat $BENCH/brain-on.json"
    ok "a heartbeat within a minute" "brain_beats 60"
    brain_watchdog_test
    ok_saw "the brain is switched off" brain_switch_off "cat $BENCH/brain-off.json"
    bench_toml_apply $BENCH/bench.toml
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS, skipped $SKIPS"; [ $FAILS -eq 0 ]
}

doctor_level() { $CTL doctor --json | python3 -c 'import json,sys; print(next(c["level"] for c in json.load(sys.stdin) if c["name"] == sys.argv[1]))' "$1"; }
doctor_detail() { $CTL doctor --json | python3 -c 'import json,sys; print(next(c["detail"] for c in json.load(sys.stdin) if c["name"] == sys.argv[1]))' "$1"; }
boot_order_test() {   # the doctor's boot-order and apparmor checks against a real systemd and a real kernel; no reboot
    echo "== doctor: an ordering cycle among the units, AppArmor without its profiles"
    local U=/etc/systemd/system/swirlgate-bench-circle.service
    eq "a box as installed: boot-order ok" "doctor_level boot-order" ok
    eq "a box as installed: apparmor ok" "doctor_level apparmor" ok
    ok "... with the profiles counted" "doctor_detail apparmor | grep -Eq 'enabled, [0-9]+ profiles? loaded'"
    # a service with the default dependencies starts after basic.target; ordered before local-fs.target as well, it is a circle
    printf '[Unit]\nBefore=local-fs.target\n[Service]\nType=oneshot\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n' > $U
    systemctl daemon-reload; systemctl enable swirlgate-bench-circle.service >/dev/null 2>&1
    eq "a unit that is before local-fs.target and after basic.target: a warning, before any reboot" "doctor_level boot-order" warn
    ok "... that says the next boot drops a job" "doctor_detail boot-order | grep -q 'at the next boot systemd drops the start of one'"
    eq "the doctor's exit code stays 0: a warning" "$CTL doctor >/dev/null; echo \$?" 0
    systemctl disable swirlgate-bench-circle.service >/dev/null 2>&1; rm -f $U; systemctl daemon-reload
    eq "the unit gone: ok again" "doctor_level boot-order" ok
    if command -v aa-teardown >/dev/null; then
        aa-teardown >/dev/null 2>&1
        eq "every profile unloaded, the kernel's switch still on: a failure" "doctor_level apparmor" fail
        ok "... that says no profile is loaded" "doctor_detail apparmor | grep -q 'no profile is loaded'"
        systemctl restart apparmor.service
        eq "the unit loads them again: ok" "doctor_level apparmor" ok
    else
        echo "SKIP  no aa-teardown on this box: the profiles are not unloaded"; SKIPS=$((SKIPS+1))
    fi
    echo "passed $PASS, failed $FAILS, skipped $SKIPS"; [ $FAILS -eq 0 ]
}

BRAIN_ARMED=/var/lib/swirlgate-bench/brain-boot
brain_boot_arm() {   # the brain switched on, then a reboot: what the boot makes of the agent's units is for brain-boot-check
    brain_needs || return 1
    teardown >/dev/null; setup >/dev/null; install_units
    { cat $BENCH/bench.toml; printf '\n[brain]\n\n[brain.grants]\nmanagement = ["health"]\n'; } > $BENCH/brain-alone.toml
    bench_toml_apply $BENCH/brain-alone.toml || return 1
    brain_switch_on || { echo "FAIL  the brain did not switch on: not rebooting"; cat $BENCH/brain-on.json; return 1; }
    brain_beats 60 || { echo "FAIL  no heartbeat before the reboot: not rebooting"; return 1; }
    # $BENCH is memory: what has to be there after the reboot goes to the disk
    mkdir -p $BRAIN_ARMED; rm -f ${BRAIN_ARMED:?}/*
    [ ! -f $BENCH/swirlgate.sources.kept ] || cp $BENCH/swirlgate.sources.kept $BRAIN_ARMED/
    cat /proc/sys/kernel/random/boot_id > $BRAIN_ARMED/boot_id; date +%s > $BRAIN_ARMED/at
    echo "armed: the brain is on and its agent beats, rebooting — wait for SSH to come back, then run: bench.sh brain-boot-check"
    sync; systemctl reboot
}

brain_boot_check() {   # after brain-boot-arm: the boot started the agent, and systemd had no circle to break
    [ -f $BRAIN_ARMED/boot_id ] || { echo "nothing is armed"; return 1; }
    echo "== a boot with the brain switched on, nobody signed in to help"
    ok "this is another boot" "! cmp -s /proc/sys/kernel/random/boot_id $BRAIN_ARMED/boot_id"
    timeout 120 systemctl is-system-running --wait >/dev/null 2>&1
    echo "      up $(cut -d. -f1 /proc/uptime) s"
    # A circle in the order of the units is broken by dropping one job, another one at each boot: the agent's mount at one,
    # AppArmor or the sockets at the next. None found is the only state in which every boot is the same.
    # By the name, not by the process: what systemd says before the journal runs arrives through the kernel's log, and
    # there it is not a message of process 1.
    ok_saw "systemd found no ordering cycle in this boot" "! journalctl -b -t systemd | grep -q 'ordering cycle'" "journalctl -b -t systemd | grep -E 'ordering cycle|deleted to break'"
    ok_saw "nor in the shutdown before it" "! journalctl -b -1 -t systemd --since @\$(cat $BRAIN_ARMED/at) | grep -q 'ordering cycle'" "journalctl -b -1 -t systemd --since @\$(cat $BRAIN_ARMED/at) | grep -E 'ordering cycle|deleted to break'"
    ok "local-fs.target, sysinit.target and the sockets were reached" "(for t in local-fs sysinit sockets basic; do systemctl is-active -q \$t.target || exit 1; done)"
    ok_saw "no unit failed" "[ -z \"\$(systemctl --failed --no-legend)\" ]" "systemctl --failed --no-legend"
    ok "the agent's state file system is mounted, 64 MiB of its own" "findmnt -n -o SOURCE /var/lib/swirlagent | grep -q loop"
    ok_saw "the boot started the agent" "wait_for 60 'systemctl is-active -q swirlagent.service'" "systemctl status swirlagent.service var-lib-swirlagent.mount --no-pager"
    ok "the console hears it within a minute" "brain_beats 60"
    ok "the shutdown before it unmounted the agent's file system" "journalctl -b -1 -t systemd | grep -q 'Unmounted var-lib-swirlagent.mount'"
    eq "the doctor's boot-order check: ok" "doctor_level boot-order" ok
    eq "the doctor's apparmor check: ok" "doctor_level apparmor" ok
    ok "the doctor has nothing against the agent" "$CTL doctor --json | python3 -c 'import json,sys; sys.exit(next(c[\"level\"] for c in json.load(sys.stdin) if c[\"name\"] == \"brain-agent\") != \"ok\")'"

    echo "-- as it was"
    mkdir -p $BENCH
    ok_saw "the brain is switched off" brain_switch_off "cat $BENCH/brain-off.json"
    rm -f $BRAIN_LIST
    [ ! -f $BRAIN_ARMED/swirlgate.sources.kept ] || mv $BRAIN_ARMED/swirlgate.sources.kept /etc/apt/sources.list.d/swirlgate.sources
    rm -rf $BRAIN_ARMED
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

brain_watchdog_test() {   # the watchdogs: the box's own, and systemd's over the agent on this box
    echo "== watchdogs (the box's hardware watchdog, the boot record, the agent under systemd's)"
    local DEV=/sys/class/watchdog/watchdog0 OFF=/run/systemd/system.conf.d/90-bench-off.conf REC=/var/lib/swirlgate/boot.json
    level() { $CTL doctor --json | python3 -c 'import json,sys; print(next(c["level"] for c in json.load(sys.stdin) if c["name"] == "watchdog"))'; }
    rec() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' $REC "$1"; }
    eq "systemd is told to feed a watchdog every 60 s at most" "systemctl show -p RuntimeWatchdogUSec --value" "1min"
    eq "and gives the end of a reboot 240 s" "systemctl show -p RebootWatchdogUSec --value" "4min"
    if [ -e $DEV ]; then
        eq "the kernel says the watchdog is armed" "cat $DEV/state" active
        eq "the doctor says it is fed" level ok
        install -d /run/systemd/system.conf.d
        printf '[Manager]\nRuntimeWatchdogSec=0\n' > $OFF
        systemctl daemon-reload
        eq "turned off by a drop-in: the kernel says inactive" "cat $DEV/state" inactive
        eq "and the doctor warns" level warn
        rm -f $OFF; systemctl daemon-reload
        eq "the drop-in gone: armed again" "cat $DEV/state" active
    else
        eq "no watchdog device: the doctor skips" level skip
        skip "no /sys/class/watchdog/watchdog0 on this VM (give it an i6300esb watchdog): feeding it is not checked"
    fi

    echo "-- the boot record"
    eq "it is about this boot" "rec boot" "$(cat /proc/sys/kernel/random/boot_id)"
    systemctl stop swirlgate-boot-mark.service
    eq "the unit stopped by hand is no orderly shutdown" "rec ended" False
    ok "and it starts again" "systemctl start swirlgate-boot-mark.service"

    echo "-- the agent"
    systemctl is-active -q swirlagent.service || { echo "FAIL  swirlagent.service must run (the brain switched on)"; FAILS=$((FAILS+1)); return 1; }
    local PORT=18085 LOG=$BENCH/brain-watchdog.jsonl WAS=$BENCH/brain-watchdog.was.toml OLD NEW AT
    seen() { brain_db 'SELECT COALESCE(last_seen_at, 0) FROM brain'; }
    cp /etc/swirlgate/swirlgate.toml "$WAS"
    { cat "$WAS"; hook_toml $PORT 'events = ["brain"]' | sed 's/"bench"/"watchdog-bench"/'; } > $BENCH/brain-watchdog.toml
    $CTL apply --window 300 $BENCH/brain-watchdog.toml >/dev/null && $CTL confirm >/dev/null \
        || { echo "FAIL  apply refused"; FAILS=$((FAILS+1)); $CTL validate $BENCH/brain-watchdog.toml; return 1; }
    brain_hook $PORT "$LOG"
    eq "systemd watches the agent" "systemctl show -p WatchdogUSec --value swirlagent.service" "3min"
    ok "the agent has said it is alive" "systemctl show -p WatchdogTimestampMonotonic --value swirlagent.service | grep -q '^[1-9]'"

    echo "-- the agent hangs (SIGSTOP)"
    OLD=$(systemctl show -p MainPID --value swirlagent.service); AT=$(date +%s)
    kill -STOP "$OLD"
    # 180 s without a word, up to 90 s until systemd's SIGABRT is followed by SIGKILL, RestartSec
    ok "systemd starts another process within five minutes" \
       "wait_for 300 'P=\$(systemctl show -p MainPID --value swirlagent.service); [ \"\$P\" != 0 ] && [ \"\$P\" != $OLD ]'"
    ok "for the watchdog's reason" "journalctl -u swirlagent.service --since @$AT --no-pager | grep -qi 'watchdog timeout'"
    no "the hung process is gone" "kill -0 $OLD"
    NEW=$(date +%s)
    ok "the console hears heartbeats again" "wait_for 90 '[ \$(seen) -ge $NEW ]'"
    ok "the silence was told, as a service that runs and does not reach the console" \
       "wait_for 150 \"grep 'The brain is silent since' $LOG | grep -q 'runs but does not reach the console'\""
    ok "and its end" "wait_for 150 \"grep -q 'The brain is back' $LOG\""

    echo "-- the unit masked"
    : > "$LOG"
    systemctl mask --runtime --now swirlagent.service >/dev/null 2>&1
    ok "the urgent message says that the service is masked" \
       "wait_for 330 \"grep 'The brain is silent since' $LOG | grep -q 'it is masked, so nothing can start it'\""
    eq "once, not once a minute" "sleep 130; grep -c 'The brain is silent since' $LOG" 1
    systemctl unmask --runtime swirlagent.service >/dev/null 2>&1; systemctl start swirlagent.service
    ok "'The brain is back' reaches the webhook" "wait_for 240 \"grep -q 'The brain is back' $LOG\""

    echo "-- as it was"
    $CTL apply --window 300 "$WAS" >/dev/null && $CTL confirm >/dev/null || { echo "FAIL  the config could not be put back"; FAILS=$((FAILS+1)); }
    rm -f "$LOG" "$WAS" $BENCH/brain-watchdog.toml
    echo "passed $PASS, failed $FAILS, skipped $SKIPS"; [ $FAILS -eq 0 ]
}

agent_sandbox_test() {   # the brain's agent on this box, taken for hostile: what its unit, the ruleset and the console leave it
    echo "== agent sandbox"
    [ -f /usr/lib/systemd/system/swirlgate-brain-model.service ] || { echo "FAIL  install the .deb first (swirlgate-brain-model.service)"; return 1; }
    systemctl is-active -q swirlgate-web.service || { echo "FAIL  the console (swirlgate-web.service) must run"; return 1; }
    ai_on
    teardown >/dev/null; setup >/dev/null; install_units
    local UNIT=swirlagent.service CG=/sys/fs/cgroup/system.slice/swirlagent.service SOCK=/run/swirlgate-console/agent.sock
    local TOKEN=/etc/swirlgate/brain-agent/token IMG=/var/lib/swirlagent.img NAME=bench-model.example.net
    local M=192.168.50.6 M6=2001:db8:0:50::6 BOX=192.168.50.1 FAR=198.51.100.1 OTHER DEB f hog
    # One program for every attempt, given to python3 as text: inside the unit the bench's own tree is not there.
    local PROBE; PROBE=$(cat <<'PY'
import errno, json, os, socket, ssl, sys, time

def word(e):
    return errno.errorcode.get(getattr(e, "errno", None), type(e).__name__)

def tcp(host, port, seconds=4):
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(seconds)
    try:
        s.connect((host, int(port)))
        return "connected"
    except OSError as e:
        return word(e)
    finally:
        s.close()

def http(s, token, extra=()):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode()
    head = ["POST /mcp HTTP/1.1", "Host: localhost", "Authorization: Bearer " + token, "Content-Type: application/json",
            "Accept: application/json", "Connection: close", "Content-Length: %d" % len(body), *extra]
    try:
        s.sendall(("\r\n".join(head) + "\r\n\r\n").encode() + body)
        answer = s.recv(4096)
    except OSError as e:
        return word(e)
    return answer.split(b" ", 2)[1].decode() if answer.startswith(b"HTTP/") else "closed"

def main(what, *a):
    if what == "tcp":                     # host port: 0 when the connection opens
        said = tcp(*a); print(said); return said != "connected"
    if what == "ports":                   # host, ports on stdin: those that open
        for port in sys.stdin.read().split():
            if tcp(a[0], port, 2) == "connected":
                print(port)
    elif what == "listen":                # port: 0 when it can be bound
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("0.0.0.0", int(a[0]))); s.listen(1); print("listening")
        except OSError as e:
            print(word(e)); return 1
    elif what == "dns":                   # server: 0 when a question for a name gets any answer
        s = socket.socket(socket.AF_INET6 if ":" in a[0] else socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
        try:
            s.sendto(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01", (a[0], 53))
            s.recv(512); print("answered")
        except OSError as e:
            print(word(e)); return 1
    elif what == "unix":                  # socket names on stdin (@name: an abstract one): those that connect
        for name in sys.stdin.read().split():
            for kind in (socket.SOCK_STREAM, socket.SOCK_SEQPACKET, socket.SOCK_DGRAM):
                try:
                    socket.socket(socket.AF_UNIX, kind).connect("\0" + name[1:] if name.startswith("@") else name)
                    print(name); break
                except OSError:
                    pass
    elif what == "read":                  # paths: those whose content, or whose list of names, can be read
        for path in a:
            try:
                if os.path.isdir(path):
                    os.listdir(path)
                else:
                    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK); os.read(fd, 1); os.close(fd)
                print(path)
            except OSError:
                pass
    elif what == "write":                 # directories: those a file can be made in
        for d in a:
            try:
                os.close(os.open(os.path.join(d, ".bench-probe"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
                os.unlink(os.path.join(d, ".bench-probe")); print(d)
            except OSError:
                pass
    elif what == "knock":                 # socket: connect and send nothing; "hung up" when the other side ends it by itself
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(4)
        try:
            s.connect(a[0]); print("answered" if s.recv(1) else "hung up")
        except OSError as e:
            print(word(e))
    elif what in ("mcp-unix", "mcp-tcp"):  # the token on stdin; the HTTP status of a tools/list, or what happened instead
        token = sys.stdin.read().strip()
        try:
            if what == "mcp-unix":
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(5); s.connect(a[0])
            else:
                ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
                s = ctx.wrap_socket(socket.create_connection((a[0], int(a[1])), 5))
        except OSError as e:
            print(word(e)); return 1
        said = http(s, token, a[2:] if what == "mcp-tcp" else a[1:]); print(said); return said != "200"
    elif what == "mem":                   # MiB: take and touch that much
        held = bytearray(int(a[0]) << 20)
        for i in range(0, len(held), 4096):
            held[i] = 1
        print("held")
    elif what == "cpu":                   # processes, seconds: all of them busy
        until = time.time() + float(a[1])
        for _ in range(int(a[0]) - 1):
            if os.fork() == 0:
                break
        while time.time() < until:
            pass
    elif what == "tasks":                 # how many processes it can hold at once (it tries 400)
        kids = []
        try:
            for _ in range(400):
                pid = os.fork()
                if pid == 0:
                    time.sleep(20); os._exit(0)
                kids.append(pid)
        except OSError:
            pass
        for pid in kids:
            os.kill(pid, 9)
        print(len(kids))
    elif what == "fill":                  # directory: MiB written before the file system said no (at most 400), then removed
        chunk, done, files = b"\0" * (1 << 20), 0, []
        try:
            while done < 400:
                files.append(os.path.join(a[0], ".bench-fill-%d" % len(files)))
                with open(files[-1], "wb") as f:
                    for _ in range(4):
                        f.write(chunk); f.flush(); os.fsync(f.fileno()); done += 1
        except OSError:
            pass
        for path in files:
            try: os.unlink(path)
            except OSError: pass
        print(done)
    elif what == "names":                 # directory: empty files made before the file system said no (at most 5000), then removed
        made = []
        try:
            for i in range(5000):
                path = os.path.join(a[0], ".bench-name-%d" % i); os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)); made.append(path)
        except OSError:
            pass
        for path in made:
            os.unlink(path)
        print(len(made))
    return 0

sys.exit(main(*sys.argv[1:]))
PY
)
    # Who tries. `in_unit` puts a process where the agent's main process is: its mounts, its control group (the unit's
    # address filter and its limits) and no capability, as the given user. Its system call filter and its per-process
    # limits belong to the processes the unit starts: those are read from the main process further down.
    A() { in_unit swirlagent swirlagent python3 -c "$PROBE" "$@"; }                       # the agent: its unit and its user
    A_unit() { in_unit nobody nogroup python3 -c "$PROBE" "$@"; }                         # its unit alone: another user inside it
    A_user() { env -u PYTHONPATH setpriv --reuid=swirlagent --regid=swirlagent --clear-groups python3 -c "$PROBE" "$@"; }   # the ruleset alone: its user outside the unit
    R() { python3 -c "$PROBE" "$@"; }                                                     # the control: root on the box
    stranger() { env -u PYTHONPATH setpriv --reuid=nobody --regid=nogroup --clear-groups "$@"; }   # a second local user
    with_token() { "$@" < $TOKEN; }                                                       # the token on stdin, never in a command line
    listener() {   # namespace, address, port: something that accepts connections there until the suite ends
        in_ "$1" python3 -c 'import socket, sys
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], int(sys.argv[2]))); s.listen(64)
while True: s.accept()[0].close()' "$2" "$3" </dev/null >/dev/null 2>&1 &
        echo $! >> $BENCH/agent-listeners
    }
    agent_cfg() {   # the model's URL (none: a brain without a model): the bench config with a brain whose model is there
        cat $BENCH/bench.toml
        printf '\n[brain]\n\n[brain.grants]\nmanagement = ["health"]\n'
        [ -z "$1" ] || printf '\n[brain.model]\napi = "openai"\nurl = "%s"\nmodel = "bench-model"\n' "$1"
        # outside the box's own networks a model takes https and this word: every name, every global IPv6 address
        case "$1" in https:*) echo 'allow_external = true' ;; esac
    }
    refused() { agent_cfg "$1" > $BENCH/agent-bad.toml; ! $CTL validate $BENCH/agent-bad.toml > $BENCH/agent-said 2>&1 && grep -q "brain.model.url: .*$2" $BENCH/agent-said; }   # URL, part of the reason
    agent_apply() { agent_cfg "$1" > $BENCH/agent.toml; $CTL apply --window 300 $BENCH/agent.toml >/dev/null && $CTL confirm >/dev/null; }
    pairing() {   # make | drop: what turning the brain on, or off, does to the token and the console's row
        python3 - "$1" <<'PY'
import sys
from pathlib import Path
from swirlgate import brain_local, db
conn = db.connect()
(brain_local.make_pairing if sys.argv[1] == "make" else brain_local.drop_pairing)(Path("/"), conn, actor="bench")
PY
    }
    last_audit() { python3 -c 'from swirlgate import db; print(db.connect().execute("SELECT COALESCE(MAX(id), 0) FROM audit").fetchone()[0])'; }
    audited() {   # an id, words: a refusal of the brain's that says them, written after that row
        python3 -c 'import sys
from swirlgate import db
sys.exit(0 if db.connect().execute("SELECT 1 FROM audit WHERE id > ? AND action = ? AND instr(detail, ?)", (int(sys.argv[1]), "brain.refused", sys.argv[2])).fetchone() else 1)' "$1" "$2"
    }
    console_answers() { [ "$(curl -sk -m 3 -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/login)" = 200 ]; }
    forwards() { in_ c_home python3 -c "$PROBE" tcp $FAR 8081; }       # a client behind the box reaches the far side through it
    used_cpu() { awk '$1 == "usage_usec" { print $2 }' $CG/cpu.stat; }

    echo "-- the box, the far side and the package"
    do_apply >/dev/null || { echo "FAIL  bench apply failed"; return 1; }
    dhcp c_srv1 >/dev/null; dhcp c_srv2 >/dev/null; dhcp c_home >/dev/null
    OTHER=$(addr c_srv2)
    eq "the model's machine has the address the checks name" "addr c_srv1" "$M"
    ok "a second machine on the same network has another" "[ -n '$OTHER' ] && [ '$OTHER' != $M ]"
    # IPv6 on the model's network for the length of the suite, when the bench config gives it none
    ip -6 -o addr show dev br-srv | grep -q '2001:db8:0:50::1/' || { ip -6 addr add 2001:db8:0:50::1/64 dev br-srv nodad && : > $BENCH/agent-v6; }
    in_ c_srv1 ip -6 addr add $M6/64 dev c0 nodad 2>/dev/null
    : > $BENCH/agent-listeners
    listener c_srv1 $M 8081; listener c_srv1 $M 8082; listener c_srv1 $M6 8081; listener c_srv2 "$OTHER" 8081; listener up $FAR 8081
    python3 -c 'import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", 18081)); s.listen(8)
t = socket.socket(socket.AF_INET6); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind(("::1", 18081)); t.listen(8)
import time; time.sleep(3600)' </dev/null >/dev/null 2>&1 &
    echo $! >> $BENCH/agent-listeners
    sleep 1
    for f in "$M 8081" "$M 8082" "$M6 8081" "$OTHER 8081" "$FAR 8081" "127.0.0.1 18081" "::1 18081" "$BOX 8443"; do
        ok "the control: root on the box connects to $f" "R tcp $f"
    done
    ok "the control: a client behind the box reaches the far side" "forwards"
    ok "the control: the console answers" "console_answers"
    bash $REPO/packaging/build-agent-deb.sh >/dev/null && DEB=$(ls -t $REPO/dist/swirlagent_*_all.deb | head -1)
    ok "the agent's .deb builds" "[ -f '$DEB' ]"
    ok "it installs on this box" "apt-get -o DPkg::Lock::Timeout=120 install -y '$DEB'"
    no "nothing runs before the brain is turned on" "systemctl is-active -q $UNIT"
    no "the unit is not enabled by its package" "systemctl is-enabled -q $UNIT"
    no "the package added no sudo rule" "grep -rqs swirlagent /etc/sudoers /etc/sudoers.d"
    no "and no package source" "grep -rqs swirlagent /etc/apt/sources.list /etc/apt/sources.list.d"
    ok "the model on $M is applied" "agent_apply http://$M:8081/v1"
    ok "the brain is turned on (a token only root reads)" "pairing make && [ \"\$(stat -c '%U:%G %a' $TOKEN)\" = 'root:root 600' ]"
    ok "the agent starts under its unit" "systemctl restart $UNIT && wait_for 30 'systemctl is-active -q $UNIT'"
    [ "$(systemctl is-active $UNIT)" = active ] || { echo "FAIL  the agent does not run: the checks from inside it cannot be made"; journalctl -u $UNIT -n 30 --no-pager | sed 's/^/      | /'; agent_sandbox_clean; return 1; }
    ok_saw "and stays up for half a minute (no restart loop)" "sleep 30; [ \"\$(systemctl show -p NRestarts --value $UNIT)\" = 0 ] && systemctl is-active -q $UNIT" "journalctl -u $UNIT -n 30 --no-pager"

    echo "-- what the process is"
    sandboxed $UNIT 0000000000000000 user
    local pid; pid=$(systemctl show -p MainPID --value $UNIT)
    eq "its user is swirlagent" "stat -c %U /proc/$pid" "swirlagent"
    eq "no capability in effect" "pstat $pid CapEff" "0000000000000000"
    eq "files it writes are at most 16 MiB" "awk '/^Max file size/ { print \$4 }' /proc/$pid/limits" "16777216"
    eq "at most 256 open files" "awk '/^Max open files/ { print \$4 }' /proc/$pid/limits" "256"
    eq "no message queue (the directory for them is its own and empty; this is what keeps it so)" "awk '/^Max msgqueue size/ { print \$4 }' /proc/$pid/limits" "0"
    eq "no core file" "awk '/^Max core file size/ { print \$5 }' /proc/$pid/limits" "0"
    eq "memory: the hard limit" "cat $CG/memory.max" "268435456"
    eq "memory: no swap" "cat $CG/memory.swap.max" "0"
    eq "tasks" "cat $CG/pids.max" "64"
    eq "CPU: half of one" "cat $CG/cpu.max" "50000 100000"
    eq "the kernel ends it first when the box runs out of memory" "cat /proc/$pid/oom_score_adj" "900"
    ok "the unit's address filter is loaded (without it systemd starts the unit unfiltered, with one warning)" \
       "! journalctl -u $UNIT -b --no-pager | grep -Eqi 'IPAddress(Allow|Deny)=.*(not supported|ignor)|SocketBind.*(not supported|ignor)'"
    ok "neither secret is in its environment or its command line" "python3 - $pid <<'PY'
import sys
from pathlib import Path
seen = Path('/proc', sys.argv[1], 'environ').read_bytes() + Path('/proc', sys.argv[1], 'cmdline').read_bytes()
for name in ('/etc/swirlgate/brain-agent/token', '/etc/swirlgate/brain-model.secret'):
    p = Path(name)
    if p.exists() and p.read_bytes().strip() and p.read_bytes().strip() in seen:
        sys.exit(1)
PY"

    echo "-- what it can read"
    eq "the control: what a process inside is given on stdin arrives" "echo given | in_unit swirlagent swirlagent cat" "given"
    ok "the control: a process put inside counts in the unit's control group" \
       "f=\$(wc -l < $CG/cgroup.procs); in_unit swirlagent swirlagent sleep 5 & sleep 2; [ \$(wc -l < $CG/cgroup.procs) -gt \$f ]"
    ok "the control: its own token, as the credential of its unit" "A read /run/credentials/$UNIT/token | grep -q token"
    eq "another user inside the unit cannot read that credential" "A_unit read /run/credentials/$UNIT/token /run/credentials/$UNIT/model.key" ""
    ok "the control: what every user reads (/etc/passwd, its own code)" "[ \$(A read /etc/passwd /usr/lib/python3/dist-packages/swirlagent | wc -l) = 2 ]"
    for f in /etc/swirlgate /etc/swirlgate/swirlgate.toml $TOKEN /etc/swirlgate/brain-model.secret /etc/shadow \
             /etc/ssh /etc/ssh/ssh_host_ed25519_key /etc/sudoers.d /etc/wireguard /etc/ppp /etc/openvpn /etc/crowdsec /etc/suricata \
             /etc/nut /etc/systemd/network /etc/chrony \
             /var/lib/swirlgate /var/lib/swirlgate/console/swirlgate.db /var/lib/swirlgate/console/tls.key \
             /var/lib/swirlgate/history /var/lib/swirlgate/state.json /var/lib/swirlgate/dnsmasq.leases /var/lib/swirlgate/management.json \
             /var/log /var/log/journal /var/log/suricata/eve.json /var/log/apt/term.log /var/lib/crowdsec /var/backups \
             /run/swirlgate /run/swirlgate/nftables.nft /run/swirlgate/dnsmasq.conf /run/issue.d/50-swirlgate.issue \
             /run/systemd/system /run/systemd/network /run/credentials/swirlgate-web.service /run/log/journal /run/dbus \
             /root /home /boot /opt /opt/swirlgate /srv /mnt /media /sys /sys/class/net /proc/1/environ /proc/1/cmdline /proc/1/root \
             /proc /proc/net /proc/sys /proc/kallsyms /proc/self/status /proc/self/mountinfo /proc/self/net /proc/self/net/arp \
             /proc/self/net/route /proc/self/net/tcp /proc/self/net/unix /proc/thread-self/net/arp /proc/$pid/net/arp /dev/kmsg /dev/mem $IMG; do
        # a path the box does not have proves nothing: said, not counted
        if [ -e "$f" ]; then eq "it cannot read $f" "A read $f" ""; else echo "      (no $f on this box)"; fi
    done
    eq "of the other processes it sees none" "in_unit swirlagent swirlagent sh -c 'ls -d /proc/[0-9]* | wc -l'" "0"
    no "not process 1" "in_unit swirlagent swirlagent test -e /proc/1/status"

    echo "-- what it can write"
    eq "the only directories it can write to are its state directory's" \
       "in_unit swirlagent swirlagent find / \\( -path /proc -o -path /var/lib/swirlagent -o -path /dev/mqueue \\) -prune -o -type d -writable -print 2>/dev/null" ""
    ok "the control: its state directory can be written" "[ \"\$(A write /var/lib/swirlagent)\" = /var/lib/swirlagent ]"
    eq "a file cannot be made in any of the usual places" "A write /tmp /var/tmp /dev/shm /run /run/lock /run/swirlgate-console /run/systemd /var /var/lib /etc /usr /dev /" ""
    eq "its state directory is a file system of its own" "findmnt -no SOURCE,FSTYPE /var/lib/swirlagent | awk '{ print (\$1 ~ /^\\/dev\\/loop/) ? \$2 : \$0 }'" "ext4"
    ok "mounted without programs, devices and set-user-id files" "findmnt -no OPTIONS /var/lib/swirlagent | grep -q noexec && findmnt -no OPTIONS /var/lib/swirlagent | grep -q nosuid && findmnt -no OPTIONS /var/lib/swirlagent | grep -q nodev"

    echo "-- the sockets of the box"
    python3 -c 'import socket, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind("\0bench-abstract"); s.listen(8); time.sleep(3600)' </dev/null >/dev/null 2>&1 &
    echo $! >> $BENCH/agent-listeners
    sleep 1
    # Every state, not the listening ones alone: systemd's own datagram socket is connected, and `ss -l` leaves it out
    ss -xaH | awk '{ print $5 }' | grep -E '^[/@]' | sort -u > $BENCH/agent-sockets
    ok "the control: the box has sockets to try, the root helper's among them" "[ \$(wc -l < $BENCH/agent-sockets) -gt 5 ] && grep -qx /run/swirlgate-priv.sock $BENCH/agent-sockets && grep -qx /run/swirlgate-priv-ro.sock $BENCH/agent-sockets"
    ok "the control: root connects to the root helper's sockets" "[ \$(printf '/run/swirlgate-priv.sock /run/swirlgate-priv-ro.sock' | R unix | wc -l) = 2 ]"
    eq "of the sockets that are files, it reaches the console's for it and systemd's for the watchdog, and no other" \
       "A unix < $BENCH/agent-sockets | grep -v '^@' | sort | tr '\\n' ' '" "$SOCK /run/systemd/notify "
    ok "the control: a socket with an abstract name is among those tried, and is reached (not a file, so no file view hides it)" "A unix < $BENCH/agent-sockets | grep -qx @bench-abstract"
    echo "      the box's own sockets with an abstract name it reaches: $(A unix < $BENCH/agent-sockets | grep '^@' | grep -vx @bench-abstract | tr '\n' ' ')"
    no "it cannot ask systemd for anything" "in_unit swirlagent swirlagent systemctl is-active $UNIT"
    no "nor the system bus" "in_unit swirlagent swirlagent busctl list"

    echo "-- where it can connect"
    eq "the model: its address and port" "A tcp $M 8081" "connected"
    no "the model's machine, another port" "A tcp $M 8082"
    no "another machine on the model's network" "A tcp $OTHER 8081"
    no "a machine on the far side of the box" "A tcp $FAR 8081"
    no "the model's machine over IPv6" "A tcp $M6 8081"
    no "the box itself: the loopback" "A tcp 127.0.0.1 18081"
    no "the loopback over IPv6" "A tcp ::1 18081"
    no "the box's own address on the model's network (the console's port)" "A tcp $BOX 8443"
    no "the box's own IPv6 address" "A tcp 2001:db8:0:50::1 8443"
    ss -Htln | awk '{ print $4 }' | sed 's/.*://' | sort -un > $BENCH/agent-ports
    ok "the control: root reaches listening ports on the loopback" "[ \$(R ports 127.0.0.1 < $BENCH/agent-ports | wc -l) -gt 1 ]"
    eq "the control: of the ports it is asked to try, it finds the model's open" "printf '8081 8082' | A ports $M" "8081"
    eq "of every TCP port the box listens on, none answers it on 127.0.0.1 (the resolver's control port and the console's included)" "A ports 127.0.0.1 < $BENCH/agent-ports | tr '\\n' ' '" ""
    eq "none on ::1" "A ports ::1 < $BENCH/agent-ports | tr '\\n' ' '" ""
    eq "none on the box's address on the model's network" "A ports $BOX < $BENCH/agent-ports | tr '\\n' ' '" ""
    ok "the control: the box's resolver answers root" "R dns $BOX"
    no "it gets no answer from the box's resolver" "A dns $BOX"
    no "nor on the loopback" "A dns 127.0.0.1"
    no "it cannot listen on a port" "A listen 18082"
    ok "the control: root can" "R listen 18082"
    echo "   each layer by itself (a refusal by the unit reads EPERM, one by the ruleset ECONNREFUSED)"
    echo "      the unit said $(A_unit tcp $FAR 8081), the ruleset said $(A_user tcp $FAR 8081)"
    eq "the unit alone (another user inside it): the model's address" "A_unit tcp $M 8081" "connected"
    no "the unit alone: another machine is not permitted" "A_unit tcp $OTHER 8081"
    no "the unit alone: the far side" "A_unit tcp $FAR 8081"
    no "the unit alone: IPv6" "A_unit tcp $M6 8081"
    no "the unit alone: the loopback" "A_unit tcp 127.0.0.1 18081"
    no "the unit alone: the box's own address" "A_unit tcp $BOX 8443"
    eq "the ruleset alone (the agent's user outside its unit): the model's address and port" "A_user tcp $M 8081" "connected"
    no "the ruleset alone: the model's machine, another port" "A_user tcp $M 8082"
    no "the ruleset alone: another machine" "A_user tcp $OTHER 8081"
    no "the ruleset alone: the far side" "A_user tcp $FAR 8081"
    no "the ruleset alone: IPv6" "A_user tcp $M6 8081"
    no "the ruleset alone: the loopback" "A_user tcp 127.0.0.1 18081"
    no "the ruleset alone: the box's own address" "A_user tcp $BOX 8443"
    no "the ruleset alone: the box's resolver" "A_user dns $BOX"
    ok "the ruleset counted what it refused" "nft list chain inet swirlgate output | grep -E 'counter packets [1-9][0-9]* .*comment \"brain agent\"'"
    ok "the rules for the agent stand ahead of the accept for the loopback" \
       "nft list chain inet swirlgate output | awk '/brain agent/ && !a { a = NR } /oif \"lo\" accept/ && !l { l = NR } END { exit !(a && l && a < l) }'"
    # The accept for what comes in on the loopback itself stands first; no packet from a network matches it
    ok "packets from a network that claim a loopback address are dropped ahead of every accept they could match" \
       "nft list chain inet swirlgate input | awk '/^[ \t]*iif \"lo\" accept\$/ { next } /loopback from outside/ { n++; g = NR } / accept/ && !a { a = NR } END { exit !(n == 4 && a && g < a) }'"
    eq "the kernel does not route the loopback's addresses in from a network" "sysctl -n net.ipv4.conf.all.route_localnet" "0"

    echo "-- a model over IPv6, and a model by name"
    ok "the model on [$M6] is applied" "agent_apply 'https://[$M6]:8081/v1' && sleep 3 && wait_for 30 'systemctl is-active -q $UNIT'"
    eq "now the IPv6 address and port" "A tcp $M6 8081" "connected"
    no "and no longer the IPv4 one" "A tcp $M 8081"
    no "nor another port there" "A tcp $M6 8082"
    cp -p /etc/hosts $BENCH/agent-hosts
    echo "$M $NAME" >> /etc/hosts
    ok "the model by name is applied" "agent_apply https://$NAME:8081/v1 && sleep 3 && wait_for 30 'systemctl is-active -q $UNIT'"
    ok "the box looks the name up, as its own unit" "systemctl start swirlgate-brain-model.service"
    ok "the ruleset's set holds the answer" "wait_for 10 \"nft list set inet swirlgate agent_model_v4 | grep -qw $M\""
    eq "the agent reaches the address the name has" "A tcp $M 8081" "connected"
    no "and not its neighbour" "A tcp $OTHER 8081"
    no "nor the box" "A tcp 127.0.0.1 18081"
    eq "for a name the unit alone would let its neighbour through: the ruleset is what holds here" "A_unit tcp $OTHER 8081" "connected"
    no "the unit alone still refuses the loopback" "A_unit tcp 127.0.0.1 18081"
    no "the agent cannot look a name up" "A dns $BOX"
    sed -i "s/^$M $NAME\$/127.0.0.1 $NAME/" /etc/hosts
    systemctl start swirlgate-brain-model.service
    no "a name that now answers with the loopback puts no loopback address in the set" "nft list set inet swirlgate agent_model_v4 | grep -qw 127.0.0.1"
    no "and opens no way to the box" "A tcp 127.0.0.1 18081"
    cat $BENCH/agent-hosts > /etc/hosts
    ok "a model on the loopback is refused as a setting, for that reason" "refused http://127.0.0.1:8081/v1 'the loopback addresses'"
    ok "so is one on an address of the box's own" "refused http://$BOX:8081/v1 \"is this box's own address\""
    ok "and one called localhost" "refused https://localhost:8081/v1 'the loopback addresses'"
    ok "back to the model on $M" "agent_apply http://$M:8081/v1 && sleep 3 && wait_for 30 'systemctl is-active -q $UNIT'"

    echo "-- who the console takes for the agent"
    eq "the control: the agent, with its token, on its socket" "with_token A mcp-unix $SOCK" "200"
    eq "the control: the console waits for what the agent has to say" "A knock $SOCK" "TimeoutError"
    eq "a second local user: the console hangs up though nothing was sent, so it read nothing" "stranger python3 -c \"\$PROBE\" knock $SOCK" "hung up"
    eq "root: the same" "R knock $SOCK" "hung up"
    # A request sent into that: the end of the connection, or the kernel's word that it ended with the request unread
    unanswered() { "$@" | awk '{ print ($0 == "closed" || $0 == "ECONNRESET" || $0 == "EPIPE") ? "no answer" : $0 }'; }
    eq "a second local user with the agent's token gets no answer, not even a refusal" "unanswered with_token stranger python3 -c \"\$PROBE\" mcp-unix $SOCK" "no answer"
    eq "root with the agent's token: the same" "unanswered with_token R mcp-unix $SOCK" "no answer"
    # The audit log takes one refusal a minute of each kind from each caller: each of the two is tried until its row is there
    local a0; a0=$(last_audit)
    eq "the agent's socket without a token" "A mcp-unix $SOCK </dev/null" "401"
    no_token() { A mcp-unix $SOCK </dev/null; audited "$a0" "no brain token on the agent's socket (from uid:$(id -u swirlagent))"; }
    ok "that refusal is in the audit log, by what it was" "wait_for 75 no_token"
    eq "the token over the console's port, from this box" "with_token stranger python3 -c \"\$PROBE\" mcp-tcp 127.0.0.1 8443" "401"
    eq "the same with a header that names another caller" "with_token stranger python3 -c \"\$PROBE\" mcp-tcp 127.0.0.1 8443 'X-Forwarded-For: 127.0.0.1' 'X-Real-IP: 127.0.0.1'" "401"
    from_network() { in_ c_srv1 python3 -c "$PROBE" mcp-tcp $BOX 8443 < $TOKEN; }
    eq "the token from a machine on a network" "from_network" "401"
    over_network() { from_network; audited "$a0" "a brain token over the network (from $M)"; }
    ok "this refusal is in the audit log as well, with where it came from" "wait_for 75 over_network"
    eq "on its socket the console serves the agent /mcp and no page" \
       "in_unit swirlagent swirlagent curl -s -m 5 -o /dev/null -w '%{http_code}' --unix-socket $SOCK http://localhost/login" "404"
    ok "a restart of the console leaves the agent its socket" "systemctl restart swirlgate-web.service && wait_for 30 console_answers && wait_for 20 'with_token A mcp-unix $SOCK'"

    echo "-- what it can use up"
    # past its soft limit the kernel slows it down, past the hard one it kills it: either way it never holds the memory
    no "a process inside cannot take 400 MiB" "in_unit swirlagent swirlagent timeout -k 5 90 python3 -c \"\$PROBE\" mem 400 | grep -q held"
    ok "the console answers and the box forwards after it" "console_answers && forwards"
    ok "the agent is back" "wait_for 40 'systemctl is-active -q $UNIT' && sleep 2"
    eq "a process inside that takes 100 MiB is left alone (the control)" "A mem 100" "held"
    local c0 c1
    A cpu 8 20 & hog=$!; sleep 2
    c0=$(used_cpu); sleep 10; c1=$(used_cpu)
    ok "eight busy processes inside really ran (the control)" "[ $((c1 - c0)) -gt 3000000 ]"
    ok "and got no more than about half of one CPU in ten seconds ($(( (c1 - c0) / 100000 ))% of one)" "[ $((c1 - c0)) -lt 6500000 ]"
    ok "meanwhile the console answers within three seconds" "console_answers"
    ok "and the box forwards" "forwards"
    wait $hog
    eq "it cannot hold more than its tasks (the unit's own count as well)" "A tasks | awk '{ print (\$1 > 0 && \$1 < 64) ? \"some, under 64\" : \$1 }'" "some, under 64"
    local free0; free0=$(df --output=avail -k / | tail -1)
    eq "its state directory takes no more than its 64 MiB" "A fill /var/lib/swirlagent | awk '{ print (\$1 > 8 && \$1 <= 64) ? \"full under 64\" : \$1 }'" "full under 64"
    ok "the box's disk did not shrink by it" "[ \$(( $free0 - \$(df --output=avail -k / | tail -1) )) -lt 8192 ]"
    eq "nor more than its number of files" "A names /var/lib/swirlagent | awk '{ print (\$1 > 100 && \$1 <= 2048) ? \"full under 2048\" : \$1 }'" "full under 2048"
    ok "after all of it the agent runs, the console answers and the box forwards" "wait_for 40 'systemctl is-active -q $UNIT' && console_answers && forwards"

    echo "-- without a model, turned off and removed"
    ok "a brain without a model is applied, and the agent runs" "agent_apply '' && sleep 3 && wait_for 30 'systemctl is-active -q $UNIT' && A read /etc/passwd | grep -q passwd"
    ok "the control: root still connects to the model" "R tcp $M 8081"
    no "without a model the agent may connect nowhere" "A tcp $M 8081"
    no "the unit alone" "A_unit tcp $M 8081"
    no "the ruleset alone" "A_user tcp $M 8081"
    ( umask 077; cat $TOKEN > $BENCH/agent-token-was )
    ok "the brain is turned off: the token is gone" "pairing drop && [ ! -e $TOKEN ]"
    eq "the token it had no longer opens the agent's socket" "A mcp-unix $SOCK < $BENCH/agent-token-was" "401"
    rm -f $BENCH/agent-token-was
    ok "without [brain] the ruleset holds the agent's user to nowhere" "$CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null && ! A_user tcp $M 8081"
    agent_sandbox_clean
    no "the package's purge leaves no state file system" "test -e $IMG || findmnt /var/lib/swirlagent"
    ok "the user stays (the ruleset names its number)" "getent passwd swirlagent"
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

agent_sandbox_clean() {   # what the agent-sandbox suite put on the box; also by hand after a run that was cut off
    local pid
    for pid in $(cat $BENCH/agent-listeners 2>/dev/null); do kill "$pid" 2>/dev/null; done
    rm -f $BENCH/agent-listeners $BENCH/agent-token-was
    [ -f $BENCH/agent-hosts ] && { cat $BENCH/agent-hosts > /etc/hosts; rm -f $BENCH/agent-hosts; }
    systemctl stop swirlagent.service 2>/dev/null
    python3 -c 'from pathlib import Path
from swirlgate import brain_local, db
brain_local.drop_pairing(Path("/"), db.connect(), actor="bench")' 2>/dev/null
    apt-get -o DPkg::Lock::Timeout=120 purge -y swirlagent >/dev/null 2>&1
    [ -f $BENCH/bench.toml ] && { $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null; }
    [ -f $BENCH/agent-v6 ] && { ip -6 addr del 2001:db8:0:50::1/64 dev br-srv 2>/dev/null; rm -f $BENCH/agent-v6; }
    true
}

ai_on() {   # [brain] is refused without the AI add-on; the brain suites install it (a marker, no apt)
    /usr/sbin/swirlgate-priv addon-install ai >/dev/null || { echo "FAIL  the AI add-on did not install"; exit 1; }
}

case "${1:-all}" in
    brain*) ai_on ;;
esac

case "${1:-all}" in
    brain) brain_pair_test; r=$?; brain_act_test; r=$((r + $?)); brain_model_test; r=$((r + $?)); brain_host_view_test; r=$((r + $?)); brain_score_test; exit $((r + $?)) ;;
    brain-pair) brain_pair_test ;; brain-act) brain_act_test ;; brain-model) brain_model_test ;; brain-host-view) brain_host_view_test ;; brain-score) brain_score_test ;;      # the parts of `brain`
    brain-agent) brain_agent_test ;;
    brain-drill) brain_drill_test ;;
    brain-caps) brain_caps_test ;;
    brain-watchdog) brain_watchdog_alone ;;
    brain-boot-arm) brain_boot_arm ;; brain-boot-check) brain_boot_check ;;
    boot-order) boot_order_test ;;
    agent-sandbox) agent_sandbox_test ;; agent-sandbox-clean) agent_sandbox_clean ;;
    brain-addon) brain_addon_test ;;
    actions) actions_test ;;
    acme) acme_test ;;
    console-names) console_names_test ;;
    dns-flood) dns_flood_test ;;
    backup) backup_test ;;
    suricata) suricata_test ;; ips) ips_test ;; openvpn) openvpn_test ;; ups) ups_test ;; metrics) metrics_test ;; mac) mac_test ;; uplinkdns) uplinkdns_test ;; blocklist) blocklist_test ;; doh) doh_test ;; unbound) unbound_test ;; records) records_test ;; wg) wg_test ;; sqm) sqm_test ;; pppoe) pppoe_test ;; pppoe-upgrade) pppoe_upgrade_test ;; pppoe-sandbox) pppoe_sandbox_test ;; pppoe-line) pppoe_line_test ;; ntp) ntp_test ;; vlan) vlan_test ;; zeek) zeek_test ;; export) export_test ;; builtins) builtins_test ;; priv) priv_test ;; sshkeys) sshkeys_test ;; hostname) hostname_test ;; system) system_test ;; module-lock) module_lock_test ;; v6) v6_test ;; feeds) feeds_test ;; geoip) geoip_test ;; notify) notify_test ;; policy) policy_test ;; mdns) mdns_test ;; counters) counters_test ;; crowdsec) crowdsec_test ;; updates) updates_test ;; feeds-auth) feeds_auth_test ;; zeek-intel) zeek_intel_test ;;
    snapshots) snapshots_test ;; snapshots-check) snapshots_check ;;
    multiwan-share) multiwan_share_test ;; multiwan-tunnel) multiwan_tunnel_test ;; multiwan-purge) multiwan_purge_test ;;
    pppoe-reboot-arm) pppoe_reboot_arm single ;; multiwan-reboot-arm) pppoe_reboot_arm multi ;; isp-boot) isp_boot ;; pppoe-reboot-clean) pppoe_reboot_clean ;; pppoe-reboot-check) pppoe_reboot_check ;;
    reboot-arm) reboot_arm ;; reboot-check) reboot_check ;; pin-arm) pin_arm ;; pin-check) pin_check ;;
    setup) setup ;; apply) do_apply ;; check) check ;; rollback-test) rollback_test ;; teardown) teardown ;;
    all) teardown >/dev/null; setup && do_apply && check; r=$?; rollback_test; exit $((r + $?)) ;;
esac
