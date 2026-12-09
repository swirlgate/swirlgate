#!/bin/bash
# swirlgate test-machine bench — run as root on the test machine (Debian 13) from the repo copy in /opt/swirlgate.
#
#   up       netns playing the upstream router: 100.64.0.1/30, "internet" 198.51.100.1, a road-warrior
#            VPN source 10.9.0.2, and an upstream DNS that answers private addresses
#   c_iot    client on lan2      c_home   client on lan3
#   c_srv1   client on lan4 (MAC = the example's static host "web" → 192.168.50.6)
#   c_srv2   client on lan5 (same bridge as c_srv1)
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
#   bench.sh pppoe        PPPoE against pppoe-server in the upstream netns: dial, route, MSS, redial, back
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
#   bench.sh builtins     DNS forcing, quarantine, port forwarding, WireGuard
#   bench.sh zeek         add-on: Zeek (OBS repository) installed through swirlgate-priv; an inside sweep
#                         from the iot client is listed by the brain's scans tool (zeek-scans, 0640)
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
#   bench.sh sshkeys      a key from [[ssh_key]] logs in as a real user, doctor agrees, removing it locks it out
#   bench.sh v6           IPv6 + radvd + kea-dhcp6 in the up netns as the ISP (an address + a /56), delegated
#                /64s + ULA + a static inside /64, SLAAC and RDNSS on the clients, ND under input = reject, no
#                NAT66, inbound blocked unless a v6 rule allows it, DNS forcing over v6, anti-spoofing both
#                families (and DHCP still works through it), everything gone with ipv6 off
#   bench.sh feeds        [[block_feed]] ip + mac from an http server on srv: blocked, quarantined (DHCP still
#                works), own networks never loaded, refilled after an apply, last good list kept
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
#   bench.sh actions      timed actions — `swirlgate action block` cuts home off from an address, an apply
#                that changes something else keeps the block with less time left, release, the refusals,
#                and a one-minute isolate (DHCP still works) gone from `nft list set` after 70 s with no
#                root helper running: the kernel ends it; an isolated srv1 (lan4) is cut off from srv2 (lan5)
#                on the same bridge, in both act_isolate sets, doctor actions-sync ok, released from both;
#                nothing reaches an isolated device, by capture in its namespace: on lan3 (one port, the netdev
#                egress chain) the answers of a UDP flow it had open to the internet host, routed UDP and TCP from
#                srv, the box's own ping; on br-srv (the bridge output chain) home's routed TCP and the box's ping;
#                DHCP still works, positive controls before, the chain back after an apply
#                lan3 deleted while home is isolated leaves its chain without a device; with udev held
#                the doctor fails naming lan3; udev's add binds it again, nothing reaches home on the new lan3,
#                the doctor is ok; the same after networkctl reload, a networkd restart and a second re-create
#   bench.sh brainlink    [brain] link = "direct" on the spare port (a /30 of its own, c_spare standing in for the
#                brain): from the brain's address the console's port and ping answer, from another address on
#                the same wire nothing does, the brain cannot reach the console through the box's other addresses,
#                the brain reaches nothing else of the box and nothing through it,
#                no other network reaches the brain, no other zone (srv's input accepts) reaches the link's
#                address, doctor says OK; NTP from the link address only with
#                [ntp] serve = ["brain"] and only for the brain's address; link = "lan" adds no rule and doctor warns
#                `swirlgate brain proxy-install` (squid.service masked), updates = true: from the brain's
#                address through <link>:3128 a Debian InRelease is 200, example.org (http, https) 403, CONNECT to :22
#                403, by default no CONNECT at all (deb.debian.org:443 403); with update_https_hosts = ["ftp.debian.org"]
#                CONNECT to it on 443 200, on :22 403, plain http to it 403; an IP-literal URL 403, a Host: header unlike the URL 409 or the URL's host's
#                answer; a listed name on a LAN address 403 (and the kernel resets uid 13 there), opted
#                in 200, another name on that address 403; from .5 on the wire and from home
#                nothing answers on 3128; ss shows :3128 on the link address only; doctor brain-updates OK; with
#                updates = false the unit is down and the port closed (needs the VM to reach deb.debian.org)
#   bench.sh brain        brainlink, then pairing with c_spare as the brain and the real console on the link:
#                `swirlgate brain pair-code`, a wrong code (403), the exchange with curl (code and token never in
#                argv), a heartbeat and a status call (only the status call is audited, as brain:bench), then
#                no heartbeat: `silent` and the urgent message at the suite's fake webhook (python3 on
#                192.168.40.1:18081) within about four minutes, once; a heartbeat again: "back". Needs the
#                .deb (the brain-watch timer) and the console running. About eight minutes.
#                `swirlgate brain offline` -> tools/list from the brain's address has
#                only heartbeat, a call is refused, no "silent" after three minutes without a heartbeat; with
#                [brain] start_minutes = 1, `brain online` and no heartbeat -> "The brain did not come up" at the
#                webhook, once; online again and a heartbeat -> came_up = 1 and the tools are back.
#                then the brain_act_test (about three minutes): the brain paired again (the pairing records
#                c_spare's MAC, and `swirlgate action isolate` of it and `action block` of its address are refused,
#                --force too; doctor brain-host OK), defense mode with `block` granted
#                and [brain] actions_per_hour = 2, [actions] protected = ["192.0.2.10"], a webhook on 192.168.40.1:18083.
#                In management tools/list has no block_ip (and a call is refused); after mode_set defense it has
#                block_ip and action_release, not isolate_device or maintain. block_ip on 192.0.2.77 for one minute
#                is in act_block_v4 with the ledger actor brain:bench and gone after 75 s; a protected address, 241
#                minutes, a `force` argument and a missing reason are refused and start nothing; a second block_ip
#                works; action_release of a person's action is refused; the third and fourth block_ip are refused,
#                brain.refused rows exist and the urgent "action limit" message reaches the webhook once; back in
#                management block_ip is not listed.
#                then the brain_model_test: with a private model endpoint (c_srv1) the brain reaches that host and
#                port and nothing else (masqueraded behind the box), with a model on the brain it reaches nothing, and an
#                external address is one rule for that address and port (doctor says OK, OK, WARN)
#   bench.sh brain-agent  the second test machine, named by $SWIRLGATE_BENCH_BRAIN (an ssh target the test machine's root
#                reaches without a password, as the other VM is named by $SWIRLGATE_BENCH; sudo works there):
#                builds swirlagent_<version>_all.deb on the test machine, installs it on the brain VM (nothing
#                listens, nothing enabled before pairing), sets [brain] link = "lan" with the brain VM's own
#                address, pairs with a code from `swirlgate brain pair-code` through `swirlagent pair
#                --fingerprint --code-file` (a wrong fingerprint is refused first), sees the Brain page's
#                "alive" in the database within a minute, the status output without the token, then stops the
#                unit: silent within four minutes; starts it: alive again; unpair on both sides, purge.
#                the first checkup — a checkup report on the Brain page within a minute of pairing, its
#                notification at the suite's fake webhook (python3 on 192.168.40.1:18082); a spare unit
#                (swirlgate-logtrim, failed through a /run drop-in) makes `swirlagent checkup` exit 2 with an
#                urgent finding and exactly one new notification; a second run sends none.
#                a fake OpenAI-compatible model on the brain VM (python3 under systemd-run, 127.0.0.1:8081) makes the
#                checkup's summary the model's, and "the model did not answer" the plain fallback once it is stopped.
#                monitoring grants + poll_management = 10, the model back; ten alerts from one inside source
#                (192.168.30.77) toward ten inside hosts are appended to /var/log/suricata/eve.json (the root helper
#                reads that file whether or not Suricata runs): ids.spread fires, an incident report with the fake
#                model's BENCH-TRIAGE summary is on the Brain page within two minutes, its notification at the webhook,
#                the firewall's mode is monitoring, incidents.json on the brain holds no summary text. Then the fake
#                model is stopped, the mode put back to management in the database, a second source (192.168.30.78)
#                alerts the same way: a "no model verdict" report and notification, and the mode raised to monitoring
#                by the deterministic path (score 5 or more). Both injected sources and the mode are cleaned up.
#                defense grants (devices, block, isolate), the home client's MAC in [actions] protected, a
#                drop-in with SWIRLAGENT_TEST=1 and the shortened quiet/renew constants, a scripted model that answers
#                real / urgent / defense with an isolate_device for the MAC in the packet's lease row: alerts from the
#                iot client (the attacker) put the mode in defense, its MAC in act_isolate (ledger actor brain:…,
#                reason starting with the incident id) and an "isolated … for 30 min" notification at the webhook;
#                the same from the home client is refused (protected) and reported; once the alerts stop the mode
#                is monitoring within 25 minutes, the isolation still runs, and the end report (BENCH-REPORT) is on
#                the Brain page. The isolation, the model and the drop-in are cleaned up.
#                `swirlgate brain offline` -> `swirlagent status` says offline, no new row in brain_reports
#                for three minutes, the box still seen (slow heartbeat), not silent, one `offline` log line;
#                `swirlgate brain online` -> a new checkup report within two minutes, status says online.
#                Needs the .deb of swirlgate installed and the console running. About thirty minutes.
#   bench.sh brain-drill  the drill, on the same two VMs as brain-agent ($SWIRLGATE_BENCH_BRAIN): Suricata with a
#                severity-1 test rule, the default grants, `protected` = the brain VM's management address and MAC, a
#                scripted model on the brain (real / urgent / defense / isolate the source MAC; block_ip the protected
#                address as its second rule). The iot client scans twelve srv addresses while it pings out: the times
#                from the first packet to the first signal, the verdict, defense, the MAC in act_isolate and the
#                webhook's notification are printed (target, not asserted: defense within 60 s, poll_monitoring = 30);
#                checked: the ping stops, the management address still reaches the console and is in no set, the audit
#                chain under brain:drill-brain, the protected block_ip refused; then the brain's link pulled (silent,
#                the isolate still ends on time), back to monitoring and the end-of-defense report (the test
#                constants shortened), the model stopped with fallback = "act" (defense and an isolate by rule) and
#                "notify" (a message only), and `swirlgate brain offline` / `online` (management, the isolate ends on
#                time, no silent; the isolated srv1 cannot reach srv2 on the other port of br-srv; a checkup, then a catch-up digest naming the drill's isolate);
#                a lenient verdict (real / warn / stay) on severe + spread still gets the fallback rule's isolate,
#                and with the model stopped severe alerts at the protected address get the protected-host rule's. About 50 minutes.
#   bench.sh brain-caps   one VM, c_spare plays the brain on lan6 (no agent): `validate` and doctor `brain-limits`
#                warn about max_action_minutes = 10; then the webhook channel's 30, the brain's 20 notifications and
#                its 30 reports are filled first, and still: a 30-minute block refused (lifetime), the 10-minute one
#                taken and announced urgent by the firewall, its incident's report stored (reserve), the next block
#                refused at the limit with "NOT blocked <address>: …" at the webhook, the brain's NOT-done (isolate
#                budget) and kept-busy (class busy) messages and the held-back notice delivered past the 30, and
#                the heartbeat's incident_seq covering the refused report's id. About five minutes.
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
#   bench.sh uplinkdns    no [dns] upstream → the DHCP lease's / PPPoE IPCP servers, a renewed lease
#                followed without a dnsmasq restart, then back to no-resolv
#   bench.sh acme         [console] tls = "acme" against Let's Encrypt STAGING and a test zone you own. NEEDS
#                SWIRLGATE_BENCH_ACME_ZONE (a zone at the DNS provider, e.g. bench.example.net) and
#                SWIRLGATE_BENCH_ACME_TOKEN_FILE (a file holding a Cloudflare token that may edit that zone's DNS);
#                SKIPS with one line when either is unset. Apt-installs certbot + the Cloudflare plugin. Checks: the
#                token file 600 root and never in the journal or the running config; cert-renew issues (STAGING
#                issuer, the name in the certificate), the console serves it on :8443 (after its delayed restart)
#                a second run changes nothing and does not restart
#                the console; a wrong token fails and the served certificate stays; doctor console-cert; back to
#                self-signed restores the install-time certificate. A stub: written and syntax-checked, not run against a real zone.
#   bench.sh pin-arm      needs six NICs besides eth0 on the VM (no address, link down); makes them ports p1..p6 by MAC, starts a 30-minute isolate of a
#                made-up MAC, then reboot (pin-check after: the isolate is back in its sets and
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
BENCH=/run/swirlgate-bench
PASS=0; FAILS=0; SKIPS=0

ok()  { if eval "$2" >/dev/null 2>&1; then echo "PASS  $1"; PASS=$((PASS+1)); else echo "FAIL  $1"; FAILS=$((FAILS+1)); fi; }
no()  { if eval "$2" >/dev/null 2>&1; then echo "FAIL  $1 (allowed, expected blocked)"; FAILS=$((FAILS+1)); else echo "PASS  $1"; PASS=$((PASS+1)); fi; }
eq()  { local got; got=$(eval "$2" 2>/dev/null); if [ "$got" = "$3" ]; then echo "PASS  $1"; PASS=$((PASS+1)); else echo "FAIL  $1 (got '$got', want '$3')"; FAILS=$((FAILS+1)); fi; }
skip() { echo "SKIP  $1"; SKIPS=$((SKIPS+1)); }
in_() { ip netns exec "$@"; }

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

teardown() {
    for ns in up c_iot c_home c_srv1 c_srv2 c_spare; do ip netns pids $ns 2>/dev/null | xargs -r kill; ip netns del $ns 2>/dev/null; done
    for l in lan1 lan2 lan3 lan4 lan5 lan6; do ip link del $l 2>/dev/null; done
    # policy instances (records' nx, policy's strict) hold the network addresses: one left running made
    # the next suite's instance fail with "Address already in use"
    systemctl stop 'swirlgate-dnsmasq-policy@*.service' 2>/dev/null; systemctl reset-failed 'swirlgate-dnsmasq-policy@*.service' 2>/dev/null
    systemctl stop swirlgate-openvpn.service swirlgate-dnsmasq.service swirlgate-rollback.timer swirlgate-suricata.service swirlgate-zeek.service swirlgate-pppoe.service swirlgate-sqm.service 2>/dev/null; systemctl reset-failed swirlgate-suricata.service swirlgate-zeek.service 2>/dev/null
    systemctl stop swirlgate-journal-remote.service swirlgate-netflow.service systemd-journal-upload.service 2>/dev/null; systemctl reset-failed swirlgate-netflow.service systemd-journal-upload.service 2>/dev/null
    systemctl stop swirlgate-notify.service swirlgate-notify.path swirlgate-notify.timer 2>/dev/null; systemctl reset-failed swirlgate-notify.service 2>/dev/null
    pkill -f "[n]otify-hook.py" 2>/dev/null      # a notify run interrupted before its trap left it
    [ -f $BENCH/nfrecv.pid ] && kill "$(cat $BENCH/nfrecv.pid)" 2>/dev/null
    # brainlink_test's two LAN names in /etc/hosts, should the suite stop before it puts the file back
    [ -f $BENCH/hosts.before ] && cp $BENCH/hosts.before /etc/hosts && rm -f $BENCH/hosts.before
    pkill -f "[n]frecv.py" 2>/dev/null
    # the alerts a killed brain-agent or drill replayed into eve.json, read by the next pairing as a
    # live incident, and the brain VM's scripted models (transient units) an interrupted run left holding port 8081
    [ -f /var/log/suricata/eve.json ] && : > /var/log/suricata/eve.json
    if [ -n "${SWIRLGATE_BENCH_BRAIN:-}" ]; then
        ssh -o BatchMode=yes -o ConnectTimeout=10 "$SWIRLGATE_BENCH_BRAIN" \
            "sudo -n systemctl stop 'bench-model*' 2>/dev/null; sudo -n systemctl reset-failed 'bench-model*' 2>/dev/null; true" \
            </dev/null >/dev/null 2>&1 || echo "teardown: the brain VM did not answer (its bench-model units may still run)"
    fi
    # a runner that died leaves its cores and plugins. Match on comm rather than -x: a copy of the
    # binary keeps its own name (pmacctd-cap) and would be missed.
    pkill pmacct 2>/dev/null
    rm -rf /var/tmp/jr /run/systemd/journal-upload.conf.d /run/systemd/system/systemd-journal-upload.service.d
    nft delete table inet swirlgate 2>/dev/null; nft delete table bridge swirlgate 2>/dev/null; nft delete table netdev swirlgate 2>/dev/null
    # The console's database outlives a suite, so the next suite would start with these rows:
    #  - the timed-action ledger (`actions`): a block left running is put back by the next apply, and the
    #    suites count ledger rows from zero (`actions` releases id 1);
    #  - the brain's once-an-hour notice and maintain-cooldown stamps in settings;
    #  - the brain's reports (the firewall takes 30 an hour);
    #  - the brain's notifications (20 an hour, counted from the audit trail's brain.notify rows) and the
    #    budgets beside them (brain.notify.routine/.act/.busy/.held/.notdone…): a suite's "held back" notice
    #    would silence the next suite's for an hour.
    [ -f /var/lib/swirlgate/console/swirlgate.db ] && python3 -c 'import sqlite3; c = sqlite3.connect("/var/lib/swirlgate/console/swirlgate.db", timeout=10); c.execute("DELETE FROM actions"); c.execute("DELETE FROM settings WHERE key IN (?, ?) OR key LIKE ?", ("brain_limit_notified_at", "brain_refusals_notified_at", "brain_maintain_%")); c.commit(); c.execute("DELETE FROM brain_reports"); c.execute("DELETE FROM audit WHERE action = ? OR action LIKE ?", ("brain.notify", "brain.notify.%")); c.commit()' 2>/dev/null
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
    mono() { systemctl show -p "$2" --value "$1"; }
    ok "swirlgate-actions finished before systemd-networkd started" \
       "[ \"\$(mono swirlgate-actions.service ActiveEnterTimestampMonotonic)\" -gt 0 ] && [ \"\$(mono swirlgate-actions.service ActiveEnterTimestampMonotonic)\" -le \"\$(mono systemd-networkd.service ExecMainStartTimestampMonotonic)\" ]"
    ok "and the egress chain of eth0 (mgmt, one port) was loaded with the ruleset" "nft list chain netdev swirlgate egress_eth0"
    ok "swirlgate-actions is wanted by sysinit.target" "systemctl show -p WantedBy --value swirlgate-actions.service | grep -q sysinit.target"
    $CTL priv actions-status | python3 -c 'import json,sys; [print(a["id"]) for a in json.load(sys.stdin)["live"] if a["reason"] == "bench-boot"]' \
        | xargs -r -n1 $CTL action release >/dev/null 2>&1
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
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

pppoe_test() {
    echo "== PPPoE (swirlgate dials the fake upstream's pppoe-server on lan1)"
    teardown >/dev/null; setup >/dev/null; install_units
    sed -i '/# swirlgate-bench$/d' /etc/ppp/chap-secrets
    echo '"benchuser" * "benchpass" * # swirlgate-bench' >> /etc/ppp/chap-secrets
    printf 'require-chap\nnodefaultroute\nlcp-echo-interval 10\nlcp-echo-failure 2\nmtu 1492\nmru 1492\n' > $BENCH/srv.options
    in_ up /usr/sbin/pppoe-server -I u0 -L 10.64.0.1 -R 10.64.0.10 -N 2 -O $BENCH/srv.options
    python3 - <<PY
import sys; sys.path.insert(0, "$REPO")
from pathlib import Path
from swirlgate import config
cfg, _ = config.load(Path("$BENCH/bench.toml"))
w = cfg.network("wan"); w.proto, w.address, w.gateway, w.username = "pppoe", None, None, "benchuser"
cfg.routes = []                       # nothing is reached "via" a neighbour on a PPP link
cfg.zone("wan").masquerade = True
cfg.sqm = config.Sqm(network="wan", download=20, upload=10)     # shaped below the ppp device
Path("$BENCH/pppoe.toml").write_text(config.dumps(cfg))
PY
    printf 'benchpass\n' | /usr/sbin/swirlgate-priv pppoe-password >/dev/null
    eq "password stored root-only" "stat -c '%a %U' /etc/swirlgate/pppoe.secret" "600 root"
    $CTL apply --window 300 $BENCH/pppoe.toml >/dev/null && $CTL confirm >/dev/null
    systemctl restart swirlgate-dnsmasq.service
    for i in $(seq 1 30); do ip -4 addr show ppp-wan 2>/dev/null | grep -q 'inet ' && break; sleep 1; done
    ok "ppp-wan is up with the ISP's address" "ip -4 addr show ppp-wan | grep -q 'inet 10.64.0.10 peer 10.64.0.1'"
    ok "the default route goes out by ppp-wan" "ip route show default | grep -q 'dev ppp-wan'"
    eq "forwarding is on for ppp-wan" "cat /proc/sys/net/ipv4/conf/ppp-wan/forwarding" "1"
    no "the password is not in the rendered options" "grep -q benchpass /run/swirlgate/pppoe.options"
    ok "MSS clamping in the ruleset" "nft list chain inet swirlgate mangle_forward | grep -q 'oifname \"ppp-wan\".*maxseg size set rt mtu'"
    dhcp c_home >/dev/null
    ok "home reaches the internet through PPPoE (masqueraded)" "in_ c_home nc -z -w3 198.51.100.1 80"
    UPPP=$(in_ up ip -o link show type ppp | awk -F': ' '{print $2}' | head -1)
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
    echo "-- back to the static wan"
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null; sleep 3
    no "swirlgate-pppoe is stopped" "systemctl is-active swirlgate-pppoe.service"
    no "ppp-wan is gone" "ip link show ppp-wan"
    ok "the old default route is back on eth0" "ip route show default | grep -q 'dev eth0'"
    no "no MSS chain without PPPoE" "nft list chain inet swirlgate mangle_forward"
    sed -i '/# swirlgate-bench$/d' /etc/ppp/chap-secrets; rm -f /etc/swirlgate/pppoe.secret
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
    P53=$(sniffer "src host $ETH0 and (udp port 53 or tcp port 53)")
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
    P53=$(sniffer "src host $ETH0 and (udp port 53 or tcp port 53)")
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
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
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
    eq "three workers" "/opt/zeek/bin/zeekctl status 2>/dev/null | grep -c '^worker-.*running'" "3"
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
    ok "conn.log has the sweep" "wait_for 90 sweep_logged"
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
    echo "-- Zeek off: the tool says so"
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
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
        files=( /run/swirlgate/netflow/*.pid )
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
    for n in "$@"; do kill -TERM "$(cat /run/swirlgate/netflow/$n.pid)" 2>/dev/null; done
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
    $CTL apply --window 300 $BENCH/nf1.toml >/dev/null && $CTL confirm >/dev/null; sleep 3
    ok "swirlgate-netflow is active" "systemctl is-active -q swirlgate-netflow.service"
    eq "nothing else on the box exports: one core and one plugin" "pgrep -c pmacct" "2"
    ok "exactly one pmacctd core, and it is pmacctd" "nf_running 1"
    eq "with one nfprobe plugin behind it" "pgrep -cf '[p]macctd: Netflow Probe Plugin'" "1"
    ok "that config watches iot's device" "grep -q '^pcap_interface: lan2$' /run/swirlgate/netflow/iot.conf"
    ok "and sends version 9 to this VM" "grep -q '^nfprobe_receiver: $MGMT:2055$' /run/swirlgate/netflow/iot.conf &&
        grep -q '^nfprobe_version: 9$' /run/swirlgate/netflow/iot.conf"
    ok "the core is the one the config names, by pidfile" "grep -q '^pidfile: /run/swirlgate/netflow/iot.pid$' /run/swirlgate/netflow/iot.conf &&
        [ \"$(cat /run/swirlgate/netflow/iot.pid)\" = \"$(pgrep -f '[p]macctd: Core Process')\" ]"
    dhcp c_iot >/dev/null
    local IOT; IOT=$(addr c_iot)
    in_ c_iot nc -z -w2 198.51.100.1 80 >/dev/null
    nf_flush iot
    ok "a v9 datagram carries that flow" "python3 $REPO/tests/vm/nffind.py $BENCH/nfrecv.jsonl --version 9 --src $IOT --dst 198.51.100.1"
    ok "the unit brought the set back" "nf_running 1"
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
    kill -9 "$(cat /run/swirlgate/netflow/srv.pid)"                  # the runner cannot notice a clean exit
    sleep 15
    eq "the unit restarted the set" "systemctl show -p NRestarts --value swirlgate-netflow.service" "$((BEFORE + 1))"
    ok "both watchers are back" "nf_running 2"
    echo "-- section removed"
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null; sleep 3
    no "swirlgate-netflow is not running" "systemctl is-active -q swirlgate-netflow.service"
    eq "no pmacctd left, plugin children included" "pgrep -c pmacct || true" "0"
    # the runner makes /run/swirlgate/netflow for the pidfiles and leaves the empty directory behind;
    # what must not survive is the JSON, the rendered configs and the pidfiles
    no "the JSON and the rendered configs are gone" "test -e /run/swirlgate/netflow.json ||
        ls /run/swirlgate/netflow/*.conf /run/swirlgate/netflow/*.pid"
    echo "-- the web verb"
    $CTL apply --window 300 $BENCH/nf2.toml >/dev/null && $CTL confirm >/dev/null
    ok "and it is running" "nf_running 2"
    ok "netflow-status says the unit is active" "/usr/sbin/swirlgate-priv netflow-status | grep -q '\"active\": true'"
    eq "one entry per instance" "/usr/sbin/swirlgate-priv netflow-status | python3 -c 'import json,sys;print(len(json.load(sys.stdin)[\"instances\"]))'" "2"
    ok "with pmacctd's own counters in it" "nf_counters"
    echo "-- an Apply that changes nothing about flows"
    # install() sweeps /run/swirlgate for rendered files nobody wants any more, and pmacctd writes its
    # pidfiles in that same tree. Applying the same config again changes nothing and restarts nothing:
    # it is exactly the apply that would take the pidfiles away, and the status verb would then have
    # no core to ask until the next netflow change.
    local PIDS; PIDS=$(cat /run/swirlgate/netflow/*.pid | sort | tr '\n' ' ')
    $CTL apply --window 300 $BENCH/nf2.toml >/dev/null && $CTL confirm >/dev/null; sleep 3
    eq "the same pmacctd cores are still running" "cat /run/swirlgate/netflow/*.pid | sort | tr '\n' ' '" "$PIDS"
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
    cp $BENCH/resolv.conf.before /etc/resolv.conf     # Debian's 0000usepeerdns rewrote it (known, accepted)
    kill "$(cat $BENCH/up-dns2.pid)" 2>/dev/null
    sed -i '/# swirlgate-bench$/d' /etc/ppp/chap-secrets; rm -f /etc/swirlgate/pppoe.secret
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
    ok "every read-only verb answers as it does unsandboxed" "cd $REPO && python3 tests/vm/priv_ro_compare.py"
    cd $REPO && python3 tests/vm/priv_ro_compare.py | sed 's/^/      /'
    ok "and left nothing behind" "! systemctl list-units --all --no-legend 'swirlgate-priv-ro@*' | grep -q ."
    echo "-- no sudo"
    no "the old sudoers file is gone" "test -e /etc/sudoers.d/swirlgate"
    no "the console user cannot sudo" "sudo -u swirlgate sudo -n true"
    echo "-- the console's sandbox"
    systemctl restart swirlgate-web.service; sleep 3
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
    in_ up kill "$(cat $BENCH/up-dns.pid)" 2>/dev/null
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
    ok "the RA names swirlgate's link-local as the DNS server (RDNSS)" "in_ c_home rdisc6 -1 c0 | grep -A1 -i 'recursive DNS' | grep -q fe80::"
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
    ip netns pids c_srv1 | xargs -r kill; sleep 1
    systemctl start swirlgate-blockfeed.service; sleep 1
    ok "with the server gone the last good list stays" "nft list set inet swirlgate block_v4 | grep -q 198.51.100.1"
    ok "and the status says why" "swirlgate priv blockfeed-status | grep -q error"
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    no "without feeds the sets are gone" "nft list set inet swirlgate block_v4"
    ok "and home reaches the address again" "in_ c_home nc -z -w3 198.51.100.1 80"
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

policy_test() {   # [[dns.policy]] — iot gets a stricter list from its own dnsmasq, home does not
    echo "== DNS policy"
    teardown >/dev/null; setup >/dev/null; install_units
    install -d /var/lib/swirlgate/dns-block/cache
    printf 'pub.test\n' > /var/lib/swirlgate/dns-block/cache/strictlist.names     # the feed's last good list
    { cat $BENCH/bench.toml; printf '\n[[dns.feed]]\nname = "strictlist"\nurl = "https://feeds.invalid/list"\nenabled = false\n\n[[dns.policy]]\nname = "strict"\nnetworks = ["iot"]\nfeeds = ["strictlist"]\n'; } > $BENCH/policy.toml
    $CTL apply --window 120 $BENCH/policy.toml >/dev/null && $CTL confirm >/dev/null; sleep 2
    dhcp c_iot >/dev/null 2>&1; dhcp c_home >/dev/null 2>&1
    ok "the policy instance runs" "systemctl is-active swirlgate-dnsmasq-policy@strict.service"
    ok "it listens on its own port, iot's address only" "ss -lnu | grep -q '192.168.30.1:5301'"
    eq "iot asks swirlgate: the policy list blocks pub.test" "in_ c_iot dig +short +time=2 +tries=1 @192.168.30.1 pub.test" ""
    eq "and says NXDOMAIN" "in_ c_iot dig +time=2 +tries=1 @192.168.30.1 pub.test | grep -o 'status: [A-Z]*'" "status: NXDOMAIN"
    eq "home asks swirlgate: the default (no list) answers" "in_ c_home dig +short +time=2 +tries=1 @192.168.40.1 pub.test" "9.9.9.9"
    eq "iot still resolves other names through its instance" "in_ c_iot dig +short +time=2 +tries=1 @192.168.30.1 nas.example.org" "192.168.50.6"
    ok "iot still gets DHCP from the main instance" "dhcp c_iot"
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
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    dhcp c_iot >/dev/null 2>&1; dhcp c_home >/dev/null 2>&1; dhcp c_srv1 >/dev/null 2>&1
    { cat $BENCH/bench.toml; printf '\n[mdns]\nnetworks = ["iot", "home"]\n'; } > $BENCH/mdns.toml
    $CTL apply --window 120 $BENCH/mdns.toml >/dev/null && $CTL confirm >/dev/null; sleep 3
    ok "the reflector runs" "systemctl is-active swirlgate-mdns.service"
    eq "Debian's avahi is masked while the section is on" "systemctl is-enabled avahi-daemon.service" "masked-runtime"
    ok "only iot and home are its interfaces" "grep -qx 'allow-interfaces=lan2,lan3' /run/swirlgate/avahi-daemon.conf"
    local iot; iot=$(addr c_iot)
    in_ c_home sh -c "timeout 8 tcpdump -nli c0 -c1 'udp port 5353' > $BENCH/mdns-home 2>/dev/null &"
    in_ c_srv1 sh -c "timeout 8 tcpdump -nli c0 -c1 'udp port 5353 and not src 192.168.50.6' > $BENCH/mdns-srv 2>/dev/null &"
    sleep 1; in_ c_iot python3 $REPO/tests/vm/mdns_send.py "$iot"; sleep 8
    ok "an announcement from iot reaches home (reflected)" "grep -q '_swirlgate-bench' $BENCH/mdns-home"
    no "and does not reach srv (not listed)" "grep -q '_swirlgate-bench' $BENCH/mdns-srv"
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null; sleep 2
    no "without the section the reflector stops" "systemctl is-active swirlgate-mdns.service"
    no "and Debian's avahi is not masked any more" "systemctl is-enabled avahi-daemon.service | grep -q masked"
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
    local NAME="bench-$(date +%s).$SWIRLGATE_BENCH_ACME_ZONE" C=/var/lib/swirlgate/console
    teardown >/dev/null; setup >/dev/null; install_units
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq certbot python3-certbot-dns-cloudflare >/dev/null 2>&1 \
        || { echo "FAIL  apt could not install certbot and its Cloudflare plugin"; return 1; }
    fp() { openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2; }
    served() { echo | openssl s_client -connect 127.0.0.1:8443 2>/dev/null | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2; }
    local ORIG; ORIG=$(fp $C/tls.crt)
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
    ok "the install-time pair was kept aside" "[ \"\$(fp $C/selfsigned.crt)\" = \"$ORIG\" ]"
    ok "the certificate is for the console's own key (a paired brain pins the key, not the certificate)" \
       "[ \"\$(openssl x509 -in $C/tls.crt -noout -pubkey)\" = \"\$(openssl x509 -in $C/selfsigned.crt -noout -pubkey)\" ]"
    eq "the key file is the one installed" "cmp $C/tls.key $C/selfsigned.key && echo same" "same"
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
    ok "swirlgate updates says so in words too" "$CTL updates 2>/dev/null | grep -q 'ended without a record'"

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
    ok "the three sets are declared, empty" "nft list set inet swirlgate act_block_v4 && nft list set inet swirlgate act_block_v6 && nft list set inet swirlgate act_isolate"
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

    echo "-- back to the plain config"
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

brainlink_test() {   # the brain's direct link — c_spare on lan6 plays the brain
    echo "== brain link"
    teardown >/dev/null; setup >/dev/null; install_units
    # 203.0.113.0/30 (not the internet's 198.51.100.0/24): .1 the box, .2 the brain, .3 another host on the wire
    { cat $BENCH/bench.toml; cat <<'TOML'

[[zone]]
name = "brain"

[[network]]
name = "brain"
ports = ["lan6"]
address = "203.0.113.1/30"
zone = "brain"

[brain]
link = "direct"
network = "brain"
address = "203.0.113.2"
updates = false                  # the proxy has its own section in brainlink_test
TOML
    } > $BENCH/brainlink.toml
    $CTL apply --window 120 $BENCH/brainlink.toml >/dev/null && $CTL confirm >/dev/null
    dhcp c_home >/dev/null 2>&1
    dhcp c_srv1 >/dev/null 2>&1          # srv's input accepts, the zone that proves the link address closed
    in_ c_spare ip addr add 203.0.113.2/30 dev c0
    # the other host on the wire: not .3, the /30's broadcast (a socket bound to it leaves from .2), but an
    # address outside the link with a route back on the box, so a wrongly accepted packet would get its answer
    in_ c_spare ip addr add 203.0.113.5/32 dev c0
    ip route replace 203.0.113.5/32 dev lan6
    in_ c_spare ip route add default via 203.0.113.1
    # something to answer on the console's port: the real console when it runs, else a stand-in
    ss -ltn | grep -q ":8443 " || { nc -lk 0.0.0.0 8443 </dev/null >/dev/null 2>&1 & echo $! > $BENCH/brain-nc.pid; }
    in_ c_spare sh -c "nc -lk 203.0.113.2 22 </dev/null >/dev/null 2>&1 &"
    sleep 1

    echo "-- the brain's address: the console's port and ping, nothing else"
    ok "the rules are in input" "nft list chain inet swirlgate input | grep -q 'comment \"brain link\"'"
    ok "the brain reaches the console's port" "in_ c_spare nc -z -w3 -s 203.0.113.2 203.0.113.1 8443"
    ok "and can ping the box" "in_ c_spare ping -c1 -W2 -I 203.0.113.2 203.0.113.1"
    no "but not ssh" "in_ c_spare nc -z -w2 -s 203.0.113.2 203.0.113.1 22"
    no "not DNS" "in_ c_spare dig +short +time=2 +tries=1 -b 203.0.113.2 @203.0.113.1 pub.test | grep -qv '^;'"

    echo "-- another address on the same wire gets nothing"
    ok "the box would answer .5 on the link (so the checks below can fail)" "ip route get 203.0.113.5 | grep -q 'dev lan6'"
    no "the console's port from .5" "in_ c_spare nc -z -w2 -s 203.0.113.5 203.0.113.1 8443"
    no "ping from .5" "in_ c_spare ping -c1 -W2 -I 203.0.113.5 203.0.113.1"
    no "DNS from .5" "in_ c_spare dig +short +time=2 +tries=1 -b 203.0.113.5 @203.0.113.1 pub.test | grep -qv '^;'"

    echo "-- the brain cannot reach the console through another address of the box"
    no "the console's port on the box's srv address" "in_ c_spare nc -z -w2 -s 203.0.113.2 192.168.50.1 8443"
    no "the console's port on the box's home address" "in_ c_spare nc -z -w2 -s 203.0.113.2 192.168.40.1 8443"
    no "ping to the box's srv address" "in_ c_spare ping -c1 -W2 -I 203.0.113.2 192.168.50.1"

    echo "-- the brain reaches nothing through the box"
    no "the internet host" "in_ c_spare nc -z -w2 -s 203.0.113.2 198.51.100.1 80"
    no "a home client" "in_ c_spare ping -c1 -W2 -I 203.0.113.2 $(addr c_home)"
    no "web on srv" "in_ c_spare nc -z -w2 -s 203.0.113.2 192.168.50.6 443"

    echo "-- nobody else reaches the brain"
    no "home -> the brain's ssh" "in_ c_home nc -z -w2 203.0.113.2 22"
    no "srv -> the brain's ssh" "in_ c_srv1 nc -z -w2 203.0.113.2 22"
    no "the internet host -> the brain" "in_ up nc -z -w2 -s 198.51.100.1 203.0.113.2 22"

    echo "-- the link's address answers only on the link (srv's input accepts)"
    ok "the drop is in input" "nft list chain inet swirlgate input | grep -q 'ip daddr 203.0.113.1 drop comment \"brain link address\"'"
    ok "srv reaches the console's port on the box's srv address" "in_ c_srv1 nc -z -w3 192.168.50.1 8443"
    no "but not on the link's address" "in_ c_srv1 nc -z -w2 203.0.113.1 8443"
    no "nor pings the link's address" "in_ c_srv1 ping -c1 -W2 203.0.113.1"

    echo "-- doctor"
    ok "brain-link is OK on a direct link" "$CTL doctor | grep -E '^OK +brain-link'"
    ok "and says the link's address answers only there" "$CTL doctor | grep -E '^OK +brain-link .*answers only there'"

    echo "-- NTP on the link only when [ntp] serve names it"
    no "without serve the brain gets no time from the box" "in_ c_spare python3 $REPO/tests/vm/sntp.py 203.0.113.1 203.0.113.2"
    { cat $BENCH/brainlink.toml; printf '\n[ntp]\nserve = ["brain"]\n'; } > $BENCH/brainntp.toml
    $CTL apply --window 120 $BENCH/brainntp.toml >/dev/null && $CTL confirm >/dev/null; sleep 2
    ok "the rule is in input" "nft list chain inet swirlgate input | grep -q 'udp dport 123 accept comment \"brain ntp\"'"
    ok "the brain gets an NTP answer from the link address" "in_ c_spare python3 $REPO/tests/vm/sntp.py 203.0.113.1 203.0.113.2"
    # chrony's own allow is the /30, so .5 and the no-serve case would get nothing from chrony anyway; the srv-address
    # check and the rule's grep above are the ones that pin the firewall's address match
    no "another address on the wire gets none" "in_ c_spare python3 $REPO/tests/vm/sntp.py 203.0.113.1 203.0.113.5"
    no "nor from the box's srv address" "in_ c_spare python3 $REPO/tests/vm/sntp.py 192.168.50.1 203.0.113.2"
    no "and still not ssh" "in_ c_spare nc -z -w2 -s 203.0.113.2 203.0.113.1 22"
    no "nor the internet host" "in_ c_spare nc -z -w2 -s 203.0.113.2 198.51.100.1 80"
    $CTL apply --window 120 $BENCH/brainlink.toml >/dev/null && $CTL confirm >/dev/null

    echo "-- the update proxy (updates = true, squid installed by the verb)"
    proxy_code() {   # the HTTP code the proxy answers the brain (from source address $1), the rest are curl's arguments
        local src=$1; shift
        in_ c_spare curl -s -o /dev/null -w '%{http_code}' -m 25 --interface "$src" -x http://203.0.113.1:3128 "$@"
    }
    connect_code() { in_ c_spare curl -s -o /dev/null -w '%{http_connect}' -m 25 --interface 203.0.113.2 \
        -x http://203.0.113.1:3128 -p "$@"; }
    ok "squid is installed by swirlgate brain proxy-install" "$CTL brain proxy-install && [ -x /usr/sbin/squid ]"
    ok "Debian's squid.service is masked" "systemctl is-enabled squid.service 2>&1 | grep -qx masked"
    no "and not running" "systemctl is-active -q squid.service"
    sed -e '/^updates = false /d' $BENCH/brainlink.toml > $BENCH/brainproxy.toml
    ok "a direct link with updates = true applies" \
       "$CTL apply --window 120 $BENCH/brainproxy.toml && $CTL confirm"
    ok "the proxy's unit runs" "wait_for 20 'systemctl is-active -q swirlgate-brain-proxy.service'"
    ok "the rule is in input" "nft list chain inet swirlgate input | grep -q 'tcp dport 3128 accept comment \"brain updates\"'"
    ok "ss shows :3128 on the link address only" \
       "[ \"\$(ss -Hltn 'sport = :3128' | awk '{print \$4}' | sort -u)\" = 203.0.113.1:3128 ]"
    ok "it runs as proxy, on our file" "ps -o user=,args= -C squid -C squid-gnutls | grep -q '^proxy .*-f /run/swirlgate/brain-proxy.conf'"
    ok "a Debian InRelease through the proxy: 200" \
       "[ \"\$(proxy_code 203.0.113.2 http://deb.debian.org/debian/dists/trixie/InRelease)\" = 200 ]"
    ok "http://example.org/: 403" "[ \"\$(proxy_code 203.0.113.2 http://example.org/)\" = 403 ]"
    ok "CONNECT example.org:443: 403" "[ \"\$(connect_code https://example.org/)\" = 403 ]"
    ok "CONNECT deb.debian.org:22: 403" "[ \"\$(connect_code https://deb.debian.org:22/)\" = 403 ]"
    ok "default: no tunnel, CONNECT deb.debian.org:443 (an update_hosts name): 403" \
       "[ \"\$(connect_code https://deb.debian.org/debian/dists/trixie/InRelease)\" = 403 ]"
    ok "default: the rendered file has no CONNECT allow" "! grep -q 'allow CONNECT' /run/swirlgate/brain-proxy.conf"
    ok "an IP-literal URL: 403" "[ \"\$(proxy_code 203.0.113.2 http://198.51.100.1/)\" = 403 ]"
    ok "a decimal IP-literal URL: 403" "[ \"\$(proxy_code 203.0.113.2 http://3325256705/)\" = 403 ]"
    ok "POST to an allowed name: 403" "[ \"\$(proxy_code 203.0.113.2 -X POST -d x http://deb.debian.org/debian/)\" = 403 ]"
    # squid answers 200 here rather than 409; what must hold is that the answer is the URL's host's
    ok "a Host: header unlike the URL: refused (409) or answered for the URL's host, never for the header's" \
       "code=\$(in_ c_spare curl -s -o $BENCH/hosthdr.out -w '%{http_code}' -m 25 --interface 203.0.113.2 \
            -x http://203.0.113.1:3128 -H 'Host: example.org' http://deb.debian.org/debian/dists/trixie/InRelease); \
        [ \"\$code\" = 409 ] || { [ \"\$code\" = 200 ] && grep -q '^Origin: Debian' $BENCH/hosthdr.out; }"
    ok "squid's log names what the brain asked for" \
       "journalctl -q -u swirlgate-brain-proxy.service --since '-5min' | grep -q 'example.org'"
    no "from .5 on the wire nothing answers on 3128" "in_ c_spare nc -z -w2 -s 203.0.113.5 203.0.113.1 3128"
    no "from home, the link address's 3128" "in_ c_home nc -z -w2 203.0.113.1 3128"
    no "from srv (input accept), the link address's 3128" "in_ c_srv1 nc -z -w2 203.0.113.1 3128"
    no "from home, the box's home address's 3128" "in_ c_home nc -z -w2 192.168.40.1 3128"
    no "the brain, through the box's srv address" "in_ c_spare nc -z -w2 -s 203.0.113.2 192.168.50.1 3128"
    no "and still nothing is forwarded for the brain" "in_ c_spare nc -z -w2 -s 203.0.113.2 198.51.100.1 80"
    ok "doctor: brain-updates OK" "$CTL doctor | grep -E '^OK +brain-updates'"
    echo "-- a tunnel only to [brain] update_https_hosts (here ftp.debian.org, not in update_hosts)"
    sed -e 's/^address = "203.0.113.2"$/address = "203.0.113.2"\nupdate_https_hosts = ["ftp.debian.org"]/' \
        $BENCH/brainproxy.toml > $BENCH/brainhttps.toml
    pid_before=$(systemctl show -p MainPID --value swirlgate-brain-proxy.service)
    ok "a listed https host applies" "$CTL apply --window 120 $BENCH/brainhttps.toml && $CTL confirm"
    ok "the proxy came back" "wait_for 20 'systemctl is-active -q swirlgate-brain-proxy.service'"
    ok "a list change reloads squid, not restarts it: the same main process" \
       "[ \"\$(systemctl show -p MainPID --value swirlgate-brain-proxy.service)\" = '$pid_before' ]"
    ok "and the reloaded proxy has the new list" "wait_for 10 '[ \"\$(connect_code https://ftp.debian.org/debian/dists/trixie/InRelease)\" = 200 ]'"
    ok "listed: CONNECT ftp.debian.org:443: 200" \
       "[ \"\$(connect_code https://ftp.debian.org/debian/dists/trixie/InRelease)\" = 200 ]"
    ok "listed: CONNECT ftp.debian.org:22: 403" "[ \"\$(connect_code https://ftp.debian.org:22/)\" = 403 ]"
    ok "listed for https only: plain http to it: 403" \
       "[ \"\$(proxy_code 203.0.113.2 http://ftp.debian.org/debian/dists/trixie/InRelease)\" = 403 ]"
    ok "update_hosts names still get no tunnel: CONNECT deb.debian.org:443: 403" \
       "[ \"\$(connect_code https://deb.debian.org/debian/dists/trixie/InRelease)\" = 403 ]"
    ok "and plain http still works: 200" \
       "[ \"\$(proxy_code 203.0.113.2 http://deb.debian.org/debian/dists/trixie/InRelease)\" = 200 ]"
    ok "doctor: brain-updates OK with one by HTTPS" "$CTL doctor | grep -E '^OK +brain-updates .*1 by HTTPS'"
    echo "-- inside destinations only for a name in update_inside_hosts"
    [ -n "$(addr c_srv1)" ] || dhcp c_srv1 >/dev/null 2>&1
    lan=$(addr c_srv1)
    mkdir -p $BENCH/www && echo registry > $BENCH/www/index.html
    in_ c_srv1 sh -c "cd $BENCH/www && python3 -m http.server 80 --bind $lan </dev/null >/dev/null 2>&1 & echo \$! > $BENCH/brain-http.pid"
    # two listed names on that LAN host, by the box's /etc/hosts (squid reads it at start and reload); restored below
    cp /etc/hosts $BENCH/hosts.before
    printf '%s registry.example.org mirror2.example.org\n' "$lan" >> /etc/hosts
    sed -e 's/^address = "203.0.113.2"$/address = "203.0.113.2"\nupdate_hosts = ["deb.debian.org", "registry.example.org", "mirror2.example.org"]/' \
        $BENCH/brainproxy.toml > $BENCH/braininside.toml
    ok "two LAN names listed, none opted in, applies" "$CTL apply --window 120 $BENCH/braininside.toml && $CTL confirm"
    ok "the proxy runs" "wait_for 20 'systemctl is-active -q swirlgate-brain-proxy.service'"
    ok "the LAN host answers on 80 (so the checks below can fail)" "curl -s -o /dev/null -m 5 http://$lan/"
    ok "a listed name pointed at a LAN address: 403" "[ \"\$(proxy_code 203.0.113.2 http://registry.example.org/)\" = 403 ]"
    ok "and the public mirror still answers: 200" \
       "[ \"\$(proxy_code 203.0.113.2 http://deb.debian.org/debian/dists/trixie/InRelease)\" = 200 ]"
    # both resets come first, the local one before the inside one. Bench the
    # first two *rules*: the chain's header (`type filter hook output priority filter; policy accept;`) is not one
    eq "the kernel backstop is first in output (local, then inside)" \
       "nft list chain inet swirlgate output | grep -vE '^[[:space:]]*(table |chain |type |\\}|\$)' | head -2 | grep -oE 'brain updates (local|inside)' | tr '\\n' ','" \
       "brain updates local,brain updates inside,"
    ok "and resets the proxy user's own connection to the LAN host" \
       "! setpriv --reuid=13 --regid=13 --clear-groups curl -s -o /dev/null -m 5 http://$lan/"
    ok "doctor: brain-updates WARN names the refused host" \
       "$CTL doctor | grep -E '^WARN +brain-updates .*registry.example.org resolves inside'"
    sed -e 's/^address = "203.0.113.2"$/address = "203.0.113.2"\nupdate_inside_hosts = ["registry.example.org"]/' \
        $BENCH/braininside.toml > $BENCH/braininside2.toml
    ok "registry.example.org opted in, applies" "$CTL apply --window 120 $BENCH/braininside2.toml && $CTL confirm"
    ok "the proxy runs" "wait_for 20 'systemctl is-active -q swirlgate-brain-proxy.service'"
    ok "opted in: the LAN registry by its name: 200" "wait_for 10 '[ \"\$(proxy_code 203.0.113.2 http://registry.example.org/)\" = 200 ]'"
    ok "a different name on the same address: 403" "[ \"\$(proxy_code 203.0.113.2 http://mirror2.example.org/)\" = 403 ]"
    ok "the address itself: 403" "[ \"\$(proxy_code 203.0.113.2 http://$lan/)\" = 403 ]"
    no "with an opt-in the kernel backstop is gone" "nft list chain inet swirlgate output | grep -q 'brain updates inside'"
    ok "the local one stays: the proxy user's own connection to the box's srv address is reset" \
       "nft list chain inet swirlgate output | grep -q 'brain updates local' && ! setpriv --reuid=13 --regid=13 --clear-groups curl -s -o /dev/null -m 5 http://192.168.50.1:443/"
    # the second listed LAN name is not opted in, so the doctor rightly stays WARN, about it alone
    ok "doctor: brain-updates WARN names the name that is not opted in" \
       "$CTL doctor | grep -E '^WARN +brain-updates .*mirror2.example.org resolves inside'"
    no "and not the opted-in one" "$CTL doctor | grep -E '^WARN +brain-updates .*registry.example.org resolves inside'"
    cp $BENCH/hosts.before /etc/hosts && rm -f $BENCH/hosts.before
    kill "$(cat $BENCH/brain-http.pid 2>/dev/null)" 2>/dev/null; rm -f $BENCH/brain-http.pid
    $CTL apply --window 120 $BENCH/brainlink.toml >/dev/null && $CTL confirm >/dev/null; sleep 2
    no "updates = false: the unit is down" "systemctl is-active -q swirlgate-brain-proxy.service"
    no "and the port is closed" "in_ c_spare nc -z -w2 -s 203.0.113.2 203.0.113.1 3128"
    no "and its rule is gone" "nft list chain inet swirlgate input | grep -q 'brain updates'"
    ok "doctor: brain-updates WARN, no updates through this box" "$CTL doctor | grep -E '^WARN +brain-updates .*no OS security updates'"

    echo "-- link = lan adds no rule"
    sed -e 's/^link = "direct"/link = "lan"/' -e 's/^network = "brain"/network = "home"/' -e 's/^address = "203.0.113.2"/address = "192.168.40.9"/' \
        $BENCH/brainlink.toml > $BENCH/brainlan.toml
    $CTL apply --window 120 $BENCH/brainlan.toml >/dev/null && $CTL confirm >/dev/null
    # the zone and network keep the name "brain" (its input_brain chain), so look for the rules' comments
    no "no brain rule in input" "nft list chain inet swirlgate input | grep -q 'comment \"brain'"
    no "none in forward" "nft list chain inet swirlgate forward | grep -q 'comment \"brain'"
    ok "doctor says the brain shares the network (a warning, or a failure when home cannot reach the console)" \
       "$CTL doctor | grep -E '^(WARN|FAIL) +brain-link'"

    echo "-- back to the plain config"
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    [ -f $BENCH/brain-nc.pid ] && kill "$(cat $BENCH/brain-nc.pid)" 2>/dev/null
    ip route del 203.0.113.5/32 2>/dev/null
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

brain_pair_test() {   # pairing, the brain's token, the heartbeat, silent and back at the fake webhook
    echo "== brain pairing (c_spare plays the brain; the real console answers on the link)"
    [ -f /usr/lib/systemd/system/swirlgate-brain-watch.timer ] || { echo "FAIL  install the .deb first (swirlgate-brain-watch.timer)"; return 1; }
    systemctl is-active -q swirlgate-web.service || { echo "FAIL  the console (swirlgate-web.service) must run"; return 1; }
    teardown >/dev/null; setup >/dev/null; install_units
    rm -f /var/lib/swirlgate/notify/spool/*.json /var/lib/swirlgate/notify/state.json
    local PORT=18081 LOG=$BENCH/brain-hook.jsonl API=https://203.0.113.1:8443
    # the link of brainlink_test, plus one webhook channel that wants the brain's messages
    { cat $BENCH/bench.toml; cat <<'TOML'

[[zone]]
name = "brain"

[[network]]
name = "brain"
ports = ["lan6"]
address = "203.0.113.1/30"
zone = "brain"

[brain]
link = "direct"
network = "brain"
address = "203.0.113.2"
updates = false                  # the proxy has its own section in brainlink_test

# no [brain.grants] grants the brain nothing beyond its own group; health only, so config stays refused
[brain.grants]
management = ["health"]

[[notify]]
name = "bench"
kind = "webhook"
url = "http://192.168.40.1:18081/hook"
min_severity = "info"
events = ["brain"]
enabled = true
TOML
    } > $BENCH/brainpair.toml
    $CTL apply --window 300 $BENCH/brainpair.toml >/dev/null && $CTL confirm >/dev/null \
        || { echo "FAIL  apply refused"; $CTL validate $BENCH/brainpair.toml; return 1; }
    in_ c_spare ip addr add 203.0.113.2/30 dev c0
    in_ c_spare ip route add default via 203.0.113.1
    # the fake webhook: one JSON line per POST (the notify suite's listener)
    cat > $BENCH/brain-hook.py <<'PY'
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

class Hook(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace")
        with open(self.server.out, "a") as f:
            f.write(json.dumps({"path": self.path, "body": body}) + "\n")
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a):
        pass

httpd = HTTPServer((sys.argv[1], int(sys.argv[2])), Hook)
httpd.out = sys.argv[3]
httpd.serve_forever()
PY
    rm -f "$LOG"; python3 $BENCH/brain-hook.py 192.168.40.1 $PORT "$LOG" >/dev/null 2>&1 &
    echo $! > $BENCH/brain-hook.pid
    trap '[ -f $BENCH/brain-hook.pid ] && kill "$(cat $BENCH/brain-hook.pid)" 2>/dev/null' EXIT
    wait_for 10 "ss -ltn | grep -q 192.168.40.1:$PORT"
    systemctl start swirlgate-notify.timer swirlgate-brain-watch.timer 2>/dev/null
    # curl as the brain, from its address; the code and the token travel on stdin / in a header file, never in argv
    brain_curl() { in_ c_spare curl -sk -m 10 --interface 203.0.113.2 "$@"; }
    local HDR=$BENCH/brain.hdr
    rpc() { printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"%s","arguments":{%s}}}' "$1" "$2" \
            | brain_curl -H @$HDR -H 'content-type: application/json' --data-binary @- $API/mcp; }
    dbq() { python3 - "$1" <<'PY'
import sqlite3, sys
c = sqlite3.connect("file:/var/lib/swirlgate/console/swirlgate.db?mode=ro", uri=True)
print(c.execute(sys.argv[1]).fetchone()[0])
PY
    }
    brain_silent() { [ "$(dbq 'SELECT silent FROM brain')" = 1 ]; }
    ok "the console answers the brain on the link" "wait_for 30 'brain_curl -o /dev/null $API/login'"

    echo "-- the code"
    ok "no brain is paired yet" "[ \"\$(dbq 'SELECT COUNT(*) FROM brain')\" = 0 ]"
    local CODE; CODE=$($CTL brain pair-code 2>/dev/null)
    ok "swirlgate brain pair-code prints a code" "echo '$CODE' | grep -Eq '^[A-Z0-9]{4}(-[A-Z0-9]{4}){2}$'"
    no "the code is not in the audit log" "dbq 'SELECT group_concat(detail, char(10)) FROM audit' | grep -qF -f <(printf '%s\\n' \"\$CODE\")"
    eq "a wrong code is a bare 403" \
       "printf '{\"code\":\"AAAA-AAAA-AAAA\",\"name\":\"bench\",\"agent_version\":\"0.0.1\"}' | brain_curl -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' --data-binary @- $API/brain/pair" 403

    echo "-- pairing"
    printf '{"code":"%s","name":"bench","agent_version":"0.0.1"}' "$CODE" \
        | brain_curl -X POST -H 'content-type: application/json' --data-binary @- $API/brain/pair > $BENCH/brain-pair.json
    ok "the answer holds a token, the hostname and the version" \
       "python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(not (d[\"token\"].startswith(\"swirlgate_brain_\") and d[\"hostname\"] and d[\"version\"]))' $BENCH/brain-pair.json"
    python3 -c 'import json,sys; print("Authorization: Bearer " + json.load(open(sys.argv[1]))["token"])' $BENCH/brain-pair.json > $HDR
    chmod 600 $HDR; rm -f $BENCH/brain-pair.json
    no "the same code does not work twice" \
       "printf '{\"code\":\"%s\",\"name\":\"two\",\"agent_version\":\"0\"}' '$CODE' | brain_curl -f -X POST -H 'content-type: application/json' --data-binary @- $API/brain/pair"
    eq "one brain, named bench" "dbq 'SELECT name FROM brain'" bench
    no "the token is not in the database" "[ \"\$(dbq \"SELECT COUNT(*) FROM brain WHERE token_hash LIKE 'swirlgate_brain_%'\")\" != 0 ]"
    ok "a 'brain was paired' message reaches the webhook within 2 minutes" "wait_for 120 \"grep -q 'A brain was paired: bench' $LOG\""

    echo "-- the heartbeat"
    ok "heartbeat answers the mode" "rpc heartbeat '\"agent_version\":\"0.0.1\",\"model_ok\":null' | grep -q management"
    ok "the brain reads status" "rpc status '' | grep -q hostname"
    ok "but not the config (its mode does not grant the group)" "rpc config '' | grep -q \"needs the group 'config'\""
    eq "heartbeat is not in the audit log" "dbq \"SELECT COUNT(*) FROM audit WHERE action = 'mcp.call.heartbeat'\"" 0
    # a brain's reads are counted, one row an hour, written when the hour turns or the console stops
    systemctl restart swirlgate-web.service
    ok "the console is back on the link" "wait_for 30 'brain_curl -o /dev/null $API/login'"
    ok "status is, as brain:bench, counted (×N) once the console stopped" "[ \"\$(dbq \"SELECT COUNT(*) FROM audit WHERE actor = 'brain:bench' AND action = 'mcp.call.status' AND detail LIKE '×%'\")\" != 0 ]"
    eq "alive: silent is 0" "dbq 'SELECT silent FROM brain'" 0

    echo "-- silence (no heartbeat from here on)"
    ok "silent within 4 minutes (90 s of nothing, then the minute timer)" "wait_for 240 brain_silent"
    ok "the urgent message reaches the webhook" "wait_for 150 \"grep -q 'The brain is silent since' $LOG\""
    eq "once, not once a minute" "sleep 130; grep -c 'The brain is silent since' $LOG" 1

    echo "-- back"
    ok "a heartbeat answers again" "rpc heartbeat '' | grep -q management"
    ok "silent is 0" "[ \"\$(dbq 'SELECT silent FROM brain')\" = 0 ]"
    ok "'The brain is back' reaches the webhook" "wait_for 150 \"grep -q 'The brain is back' $LOG\""

    echo "-- offline (the brain box may be off: no tools, no alarm)"
    ok "the .deb enabled swirlgate-brain-wake.path (it waits for a wake request)" "systemctl is-active -q swirlgate-brain-wake.path"
    ok "swirlgate brain offline" "$CTL brain offline"
    ok "brain status says offline" "$CTL brain status | grep -q ': offline since '"
    eq "offline: tools/list from the brain's address holds only heartbeat" \
       "printf '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}' | brain_curl -H @$HDR -H 'content-type: application/json' --data-binary @- $API/mcp | python3 -c 'import json,sys; print(\",\".join(t[\"name\"] for t in json.load(sys.stdin)[\"result\"][\"tools\"]))'" \
       heartbeat
    ok "a call while offline is refused: the brain is offline" "rpc status '' | grep -q 'the brain is offline'"
    ok "a heartbeat while offline says offline" "rpc heartbeat '' | grep -q '\"state\":\"offline\"'"
    local SILENT_SEEN; SILENT_SEEN=$(grep -c 'The brain is silent since' "$LOG")
    sleep 180
    eq "no silent after three minutes without a heartbeat" "dbq 'SELECT silent FROM brain'" 0
    eq "and no new silent message at the webhook" "sleep 30; grep -c 'The brain is silent since' $LOG" "$SILENT_SEEN"

    echo "-- online with start_minutes = 1 and no heartbeat: did not come up"
    sed 's/^address = "203.0.113.2"$/address = "203.0.113.2"\nstart_minutes = 1/' $BENCH/brainpair.toml > $BENCH/brainstart.toml
    $CTL apply --window 300 $BENCH/brainstart.toml >/dev/null && $CTL confirm >/dev/null \
        || { echo "FAIL  apply refused (start_minutes)"; FAILS=$((FAILS+1)); $CTL validate $BENCH/brainstart.toml; }
    ok "swirlgate brain online" "$CTL brain online"
    eq "came_up is 0 until a heartbeat" "dbq 'SELECT came_up FROM brain'" 0
    ok "brain status says starting" "$CTL brain status | grep -q ': starting since '"
    ok "'The brain did not come up' reaches the webhook within 4 minutes" \
       "wait_for 240 \"grep -q 'The brain did not come up' $LOG\""
    eq "told once" "sleep 90; grep -c 'The brain did not come up' $LOG" 1

    echo "-- online and a heartbeat: came_up"
    $CTL brain offline >/dev/null; $CTL brain online >/dev/null
    ok "the heartbeat says online" "rpc heartbeat '' | grep -q '\"state\":\"online\"'"
    eq "came_up is 1" "dbq 'SELECT came_up FROM brain'" 1
    ok "brain status says online" "$CTL brain status | grep -q ': online since '"
    ok "the brain has its tools again" "rpc status '' | grep -q hostname"

    echo "-- back to the plain config (the bench leaves no brain paired)"
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    python3 - <<'PY'
import sqlite3
c = sqlite3.connect("/var/lib/swirlgate/console/swirlgate.db")
c.execute("DELETE FROM brain")
c.commit()
PY
    [ -f $BENCH/brain-hook.pid ] && kill "$(cat $BENCH/brain-hook.pid)" 2>/dev/null; rm -f $BENCH/brain-hook.pid $HDR
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

brain_act_test() {   # the brain's act tools — block_ip with the hourly limit, the ceiling, the protected list, the modes
    echo "== brain act tools (c_spare plays the brain; defense mode with the block group)"
    [ -f /usr/lib/systemd/system/swirlgate-notify.timer ] || { echo "FAIL  install the .deb first (swirlgate-notify.timer)"; return 1; }
    systemctl is-active -q swirlgate-web.service || { echo "FAIL  the console (swirlgate-web.service) must run"; return 1; }
    teardown >/dev/null; setup >/dev/null; install_units
    rm -f /var/lib/swirlgate/notify/spool/*.json /var/lib/swirlgate/notify/state.json
    local PORT=18083 LOG=$BENCH/brain-act-hook.jsonl API=https://203.0.113.1:8443
    # the brain's link, one webhook channel (every event), [actions] protected, two actions an hour, and a
    # defense mode that holds the block group (management holds neither it nor any other act group)
    { cat $BENCH/bench.toml; cat <<'TOML'

[[zone]]
name = "brain"

[[network]]
name = "brain"
ports = ["lan6"]
address = "203.0.113.1/30"
zone = "brain"

[brain]
link = "direct"
network = "brain"
address = "203.0.113.2"
updates = false                  # the proxy has its own section in brainlink_test
actions_per_hour = 2

[brain.grants]
management = ["health"]
defense = ["health", "block"]

[actions]
protected = ["192.0.2.10"]

[[notify]]
name = "bench"
kind = "webhook"
url = "http://192.168.40.1:18083/hook"
min_severity = "info"
enabled = true
TOML
    } > $BENCH/brainact.toml
    $CTL apply --window 300 $BENCH/brainact.toml >/dev/null && $CTL confirm >/dev/null \
        || { echo "FAIL  apply refused"; $CTL validate $BENCH/brainact.toml; return 1; }
    in_ c_spare ip addr add 203.0.113.2/30 dev c0
    in_ c_spare ip route add default via 203.0.113.1
    # the fake webhook of the pairing test: one JSON line per POST
    cat > $BENCH/brain-act-hook.py <<'PY'
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

class Hook(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace")
        with open(self.server.out, "a") as f:
            f.write(json.dumps({"path": self.path, "body": body}) + "\n")
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a):
        pass

httpd = HTTPServer((sys.argv[1], int(sys.argv[2])), Hook)
httpd.out = sys.argv[3]
httpd.serve_forever()
PY
    rm -f "$LOG"; python3 $BENCH/brain-act-hook.py 192.168.40.1 $PORT "$LOG" >/dev/null 2>&1 &
    echo $! > $BENCH/brain-act-hook.pid
    trap '[ -f $BENCH/brain-act-hook.pid ] && kill "$(cat $BENCH/brain-act-hook.pid)" 2>/dev/null' EXIT
    wait_for 10 "ss -ltn | grep -q 192.168.40.1:$PORT"
    systemctl start swirlgate-notify.timer 2>/dev/null
    brain_curl() { in_ c_spare curl -sk -m 10 --interface 203.0.113.2 "$@"; }
    local HDR=$BENCH/brain-act.hdr
    rpc() { printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"%s","arguments":{%s}}}' "$1" "$2" \
            | brain_curl -H @$HDR -H 'content-type: application/json' --data-binary @- $API/mcp; }
    tools() { printf '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
            | brain_curl -H @$HDR -H 'content-type: application/json' --data-binary @- $API/mcp; }
    # the verdict on a tools/call answer: "done" (a result, isError false) or "refused" (isError true or a JSON-RPC error)
    verdict() { python3 -c 'import json,sys; d=json.load(sys.stdin); print("refused" if "error" in d or d["result"].get("isError") else "done")'; }
    # the call, as the verdict
    try() { rpc "$@" | verdict; }
    listed() { tools | grep -Eq "\"name\": ?\"$1\""; }
    dbq() { python3 - "$1" <<'PY'
import sqlite3, sys
c = sqlite3.connect("file:/var/lib/swirlgate/console/swirlgate.db?mode=ro", uri=True)
print(c.execute(sys.argv[1]).fetchone()[0])
PY
    }
    ok "the console answers the brain on the link" "wait_for 30 'brain_curl -o /dev/null $API/login'"

    echo "-- pair, as the bench brain"
    local CODE; CODE=$($CTL brain pair-code 2>/dev/null)
    printf '{"code":"%s","name":"bench","agent_version":"0.0.1"}' "$CODE" \
        | brain_curl -X POST -H 'content-type: application/json' --data-binary @- $API/brain/pair > $BENCH/brain-act-pair.json
    python3 -c 'import json,sys; print("Authorization: Bearer " + json.load(open(sys.argv[1]))["token"])' $BENCH/brain-act-pair.json > $HDR
    chmod 600 $HDR; rm -f $BENCH/brain-act-pair.json
    eq "one brain, named bench, in management" "dbq 'SELECT name || \" \" || mode FROM brain'" "bench management"

    echo "-- the brain's own host is never isolated or blocked, whoever asks"
    local BMAC; BMAC=$(in_ c_spare cat /sys/class/net/c0/address)
    eq "the pairing recorded the MAC the brain paired from" "dbq 'SELECT mac FROM brain'" "$BMAC"
    # this pairing's row, the newest (dbq prints the first row: an earlier suite's pairing came first)
    ok "the pairing's MAC is audited (brain.mac)" "[ \"\$(dbq \"SELECT detail FROM audit WHERE action = 'brain.mac' ORDER BY id DESC LIMIT 1\")\" = '$BMAC' ]"
    no "swirlgate action isolate of it is refused, with --force too" "$CTL action isolate $BMAC --minutes 1 --reason bench --force"
    ok "the refusal says to switch the brain offline or unpair it" \
       "$CTL action isolate $BMAC --minutes 1 --reason bench 2>&1 | grep -q 'switch it offline or unpair it'"
    no "swirlgate action block of its address is refused, with --force too" \
       "$CTL action block 203.0.113.2 --minutes 1 --reason bench --force"
    no "its MAC is in no act_isolate set" "nft list set inet swirlgate act_isolate | grep -qi '$BMAC'"
    ok "doctor brain-host is OK" "$CTL doctor --json | tr -d ' \n' | grep -q '\"name\":\"brain-host\",\"level\":\"ok\"'"
    eq "nothing was started" "dbq 'SELECT COUNT(*) FROM actions'" 0

    echo "-- management: no act tool listed, none callable"
    ok "tools/list answers" "tools | grep -q heartbeat"
    no "block_ip is not listed" "listed block_ip"
    no "isolate_device is not listed" "listed isolate_device"
    no "action_release is not listed" "listed action_release"
    no "maintain is not listed" "listed maintain"
    eq "a call to block_ip is refused" "try block_ip '\"address\":\"192.0.2.77\",\"minutes\":1,\"reason\":\"bench\"'" refused
    eq "and nothing was started" "dbq 'SELECT COUNT(*) FROM actions'" 0

    echo "-- defense, with the block group"
    eq "the brain raises its own mode (may_enter defaults to defense)" \
       "rpc mode_set '\"mode\":\"defense\",\"reason\":\"bench\"' | grep -q defense && dbq 'SELECT mode FROM brain'" defense
    ok "block_ip is listed" "listed block_ip"
    ok "action_release is listed" "listed action_release"
    no "isolate_device is not (that group is not ticked)" "listed isolate_device"
    no "maintain is not" "listed maintain"
    eq "isolate_device is refused" "try isolate_device '\"mac\":\"02:00:00:00:77:77\",\"minutes\":1,\"reason\":\"bench\"'" refused

    echo "-- block_ip: the first of two an hour, for one minute"
    eq "block_ip on a documentation address works" "try block_ip '\"address\":\"192.0.2.77\",\"minutes\":1,\"reason\":\"bench: first\"'" done
    ok "the address is in the kernel's set, with a timeout" "nft list set inet swirlgate act_block_v4 | grep -q '192\.0\.2\.77 timeout'"
    eq "the ledger's actor is brain:bench" "dbq \"SELECT actor FROM actions WHERE target = '192.0.2.77'\"" brain:bench
    eq "the reason is kept" "dbq \"SELECT reason FROM actions WHERE target = '192.0.2.77'\"" "bench: first"
    ok "swirlgate action list shows it" "$CTL action list | grep -q 192.0.2.77"

    echo "-- refused before the engine, or by it"
    eq "a protected address is refused" "try block_ip '\"address\":\"192.0.2.10\",\"minutes\":5,\"reason\":\"bench\"'" refused
    no "and is not in the set" "nft list set inet swirlgate act_block_v4 | grep -q '192\.0\.2\.10'"
    eq "minutes above max_action_minutes (240 by default) are refused, not clamped" \
       "try block_ip '\"address\":\"192.0.2.79\",\"minutes\":241,\"reason\":\"bench\"'" refused
    eq "force is not an argument" "try block_ip '\"address\":\"192.0.2.10\",\"minutes\":5,\"reason\":\"bench\",\"force\":true'" refused
    eq "a reason is required" "try block_ip '\"address\":\"192.0.2.79\",\"minutes\":5'" refused
    eq "none of those started anything (one action so far)" "dbq 'SELECT COUNT(*) FROM actions'" 1

    echo "-- the second, and a person's action"
    eq "the second block_ip works" "try block_ip '\"address\":\"192.0.2.78\",\"minutes\":5,\"reason\":\"bench: second\"'" done
    ok "a person starts an action of their own" "$CTL action block 192.0.2.90 --minutes 5 --reason bench-person"
    local PERSON; PERSON=$(dbq "SELECT id FROM actions WHERE target = '192.0.2.90'")
    eq "action_release of the person's action is refused" "try action_release '\"id\":$PERSON,\"reason\":\"bench\"'" refused
    ok "it is still in the set" "nft list set inet swirlgate act_block_v4 | grep -q '192\.0\.2\.90'"

    echo "-- the third within the hour"
    eq "the third block_ip is refused" "try block_ip '\"address\":\"192.0.2.80\",\"minutes\":5,\"reason\":\"bench: third\"'" refused
    no "and is not in the set" "nft list set inet swirlgate act_block_v4 | grep -q '192\.0\.2\.80'"
    eq "a fourth is refused too" "try block_ip '\"address\":\"192.0.2.81\",\"minutes\":5,\"reason\":\"bench: fourth\"'" refused
    eq "only the brain's two are counted, plus the person's one" "dbq \"SELECT COUNT(*) FROM actions\"" 3
    ok "the limit's urgent message reaches the webhook within 2 minutes, naming the device" \
       "wait_for 120 \"grep -q 'NOT blocked 192.0.2.80: the brain reached its action limit' $LOG\""
    ok "refusals are audited as brain.refused" "[ \"\$(dbq \"SELECT COUNT(*) FROM audit WHERE action = 'brain.refused'\")\" -ge 3 ]"

    echo "-- the one-minute block ends by itself, and the message came once"
    sleep 75
    no "192.0.2.77 is gone from the set" "nft list set inet swirlgate act_block_v4 | grep -q '192\.0\.2\.77'"
    ok "192.0.2.78 (five minutes) is still there" "nft list set inet swirlgate act_block_v4 | grep -q '192\.0\.2\.78'"
    ok "action list shows the first as ended" "$CTL action list | grep -q expired"
    eq "the limit's message went out once per refused device (.80, .81), not per refusal or per minute" "grep -c 'reached its action limit' $LOG" 2

    echo "-- back down to management"
    eq "mode_set lowers it" "rpc mode_set '\"mode\":\"management\",\"reason\":\"bench\"' | grep -q management && dbq 'SELECT mode FROM brain'" management
    no "block_ip is not listed again" "listed block_ip"
    eq "and is refused" "try block_ip '\"address\":\"192.0.2.82\",\"minutes\":1,\"reason\":\"bench\"'" refused

    echo "-- back to the plain config (the bench leaves no brain paired)"
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    python3 - <<'PY'
import sqlite3
c = sqlite3.connect("/var/lib/swirlgate/console/swirlgate.db")
c.execute("DELETE FROM brain")
c.commit()
PY
    [ -f $BENCH/brain-act-hook.pid ] && kill "$(cat $BENCH/brain-act-hook.pid)" 2>/dev/null; rm -f $BENCH/brain-act-hook.pid $HDR
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

brain_caps_test() {   # every cap pre-filled first (the shape), then what the owner must still get; and a short ceiling
    echo "== brain caps (c_spare plays the brain; defense with block; 1 action an hour; max_action_minutes = 10)"
    [ -f /usr/lib/systemd/system/swirlgate-notify.timer ] || { echo "FAIL  install the .deb first (swirlgate-notify.timer)"; return 1; }
    systemctl is-active -q swirlgate-web.service || { echo "FAIL  the console (swirlgate-web.service) must run"; return 1; }
    teardown >/dev/null; setup >/dev/null; install_units
    rm -f /var/lib/swirlgate/notify/spool/*.json /var/lib/swirlgate/notify/state.json
    # no pairing left from earlier: a row would make the pair POST answer no token
    python3 -c 'import sqlite3; c = sqlite3.connect("/var/lib/swirlgate/console/swirlgate.db", timeout=10); c.execute("DELETE FROM brain"); c.commit()'
    local PORT=18084 LOG=$BENCH/brain-caps-hook.jsonl API=https://203.0.113.1:8443
    { cat $BENCH/bench.toml; cat <<'TOML'

[[zone]]
name = "brain"

[[network]]
name = "brain"
ports = ["lan6"]
address = "203.0.113.1/30"
zone = "brain"

[brain]
link = "direct"
network = "brain"
address = "203.0.113.2"
updates = false
actions_per_hour = 1
max_action_minutes = 10

[brain.grants]
management = ["health", "notify"]
defense = ["health", "notify", "block"]

[[notify]]
name = "bench"
kind = "webhook"
url = "http://192.168.40.1:18084/hook"
min_severity = "info"
enabled = true
TOML
    } > $BENCH/braincaps.toml
    echo "-- the ceiling below 30 is said before it is applied"
    ok "validate accepts it and warns in an owner's words" \
       "$CTL validate $BENCH/braincaps.toml 2>&1 | grep -q 'warning: brain.max_action_minutes: 10 is below the 30 minutes'"
    $CTL apply --window 300 $BENCH/braincaps.toml >/dev/null && $CTL confirm >/dev/null \
        || { echo "FAIL  apply refused"; $CTL validate $BENCH/braincaps.toml; return 1; }
    ok "doctor brain-limits warns" "swirlgate doctor 2>/dev/null | grep -E '^WARN +brain-limits'"
    in_ c_spare ip addr add 203.0.113.2/30 dev c0
    in_ c_spare ip route add default via 203.0.113.1
    cat > $BENCH/brain-caps-hook.py <<'PY'
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

class Hook(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace")
        with open(self.server.out, "a") as f:
            f.write(json.dumps({"path": self.path, "body": body}) + "\n")
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a):
        pass

httpd = HTTPServer((sys.argv[1], int(sys.argv[2])), Hook)
httpd.out = sys.argv[3]
httpd.serve_forever()
PY
    rm -f "$LOG"; python3 $BENCH/brain-caps-hook.py 192.168.40.1 $PORT "$LOG" >/dev/null 2>&1 &
    echo $! > $BENCH/brain-caps-hook.pid
    trap '[ -f $BENCH/brain-caps-hook.pid ] && kill "$(cat $BENCH/brain-caps-hook.pid)" 2>/dev/null' EXIT
    wait_for 10 "ss -ltn | grep -q 192.168.40.1:$PORT"
    systemctl start swirlgate-notify.timer 2>/dev/null
    brain_curl() { in_ c_spare curl -sk -m 10 --interface 203.0.113.2 "$@"; }
    local HDR=$BENCH/brain-caps.hdr
    rpc() { printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"%s","arguments":{%s}}}' "$1" "$2" \
            | brain_curl -H @$HDR -H 'content-type: application/json' --data-binary @- $API/mcp; }
    verdict() { python3 -c 'import json,sys; d=json.load(sys.stdin); print("refused" if "error" in d or d["result"].get("isError") else "done")'; }
    try() { rpc "$@" | verdict; }
    dbq() { python3 - "$1" <<'PY'
import sqlite3, sys
c = sqlite3.connect("file:/var/lib/swirlgate/console/swirlgate.db?mode=ro", uri=True)
print(c.execute(sys.argv[1]).fetchone()[0])
PY
    }
    hook_has() { python3 - "$LOG" "$1" <<'PY'
import json, sys
for line in open(sys.argv[1]):
    b = json.loads(json.loads(line)["body"])
    if sys.argv[2] in b["title"]:
        print(b["severity"]); sys.exit(0)
sys.exit(1)
PY
    }
    ok "the console answers the brain on the link" "wait_for 30 'brain_curl -o /dev/null $API/login'"
    local CODE; CODE=$($CTL brain pair-code 2>/dev/null)
    printf '{"code":"%s","name":"bench","agent_version":"0.0.1"}' "$CODE" \
        | brain_curl -X POST -H 'content-type: application/json' --data-binary @- $API/brain/pair > $BENCH/brain-caps-pair.json
    python3 -c 'import json,sys; print("Authorization: Bearer " + json.load(open(sys.argv[1]))["token"])' $BENCH/brain-caps-pair.json > $HDR
    chmod 600 $HDR; rm -f $BENCH/brain-caps-pair.json
    eq "defense" "rpc mode_set '\"mode\":\"defense\",\"reason\":\"bench\"' | grep -q defense && dbq 'SELECT mode FROM brain'" defense

    echo "-- fill every cap first: the channel's 30, the brain's 20, its 30 reports"
    python3 -c 'from swirlgate import notify
for i in range(30): notify.emit("system", "warn", f"bench noise {i}", "a noisy hour")'
    # single quotes, so wait_for counts again each second (in double quotes `ok`'s eval counted once)
    ok "the channel carried its 30" "wait_for 150 '[ \$(wc -l < $LOG) -ge 30 ]'"
    local i
    for i in $(seq 1 20); do rpc notify "\"severity\":\"warn\",\"title\":\"decoy $i\"" >/dev/null; done
    eq "the brain's 21st notification is refused" "try notify '\"severity\":\"warn\",\"title\":\"decoy 21\"'" refused
    eq "audited as a refusal, cap" "dbq \"SELECT substr(detail, 1, 3) FROM audit WHERE action = 'mcp.refused.notify' ORDER BY id DESC LIMIT 1\"" cap
    for i in $(seq 1 30); do rpc report "\"kind\":\"incident\",\"severity\":\"warn\",\"title\":\"decoy $i\",\"body\":\"signals only\",\"incident\":\"20251128-$(printf %03d $i)\"" >/dev/null; done
    eq "the 31st report is refused" "try report '\"kind\":\"note\",\"severity\":\"info\",\"title\":\"t\",\"body\":\"b\"'" refused

    echo "-- the real one: a block at the ceiling, the next refused at the limit"
    local DAY; DAY=$(date -u +%Y%m%d)
    eq "30 minutes is refused (lifetime): the ceiling is 10" \
       "try block_ip '\"address\":\"192.0.2.77\",\"minutes\":30,\"reason\":\"$DAY-901: rule: bench\"'" refused
    eq "10 minutes is taken" "try block_ip '\"address\":\"192.0.2.77\",\"minutes\":10,\"reason\":\"$DAY-901: rule: bench\"'" done
    eq "its incident's report gets in through the reserve" \
       "try report '\"kind\":\"incident\",\"severity\":\"urgent\",\"title\":\"t\",\"body\":\"b\",\"incident\":\"$DAY-901\"'" done
    eq "the next block is refused at the limit" \
       "try block_ip '\"address\":\"192.0.2.78\",\"minutes\":10,\"reason\":\"$DAY-902: real\"'" refused
    # the firewall's own "NOT blocked 192.0.2.78" notice took that target's hour (mcp.py: "the
    # firewall's own NOT-done notice counts too"): the brain's message about it is refused, one message per target.
    # The isolate budget past the 20 is shown with a host nothing has been said about yet
    ok "the brain's own NOT-done message for 192.0.2.78 is refused: the firewall already said it" \
       "rpc notify '\"severity\":\"urgent\",\"title\":\"Incident $DAY-902: NOT blocked 192.0.2.78\",\"about\":{\"isolate\":\"192.0.2.78\"}' | grep -q 'has had such a message in the last hour'"
    eq "a person should isolate another host: in the isolate budget, past the 20" \
       "try notify '\"severity\":\"urgent\",\"title\":\"Incident $DAY-903: a person should isolate 192.0.2.79\",\"about\":{\"isolate\":\"192.0.2.79\"}'" done
    eq "the brain is kept busy: its own class, past the 20" \
       "try notify '\"severity\":\"warn\",\"title\":\"The brain is being kept busy\",\"class\":\"busy\"'" done

    echo "-- what the phone got, with every cap spent"
    ok "the action, by the firewall, urgent" "wait_for 150 \"hook_has 'Blocked 192.0.2.77 for 10 min (the brain)' | grep -q urgent\""
    ok "NOT blocked 192.0.2.78, naming the device and the limit" "wait_for 150 \"hook_has 'NOT blocked 192.0.2.78: the brain reached its action limit'\""
    ok "the brain's message about the other host" "wait_for 150 \"hook_has '[brain] Incident $DAY-903: a person should isolate 192.0.2.79'\""
    eq "one NOT-done message for 192.0.2.78, the firewall's" \
       "python3 -c 'import json,sys; print(sum(\"NOT blocked 192.0.2.78\" in json.loads(json.loads(l)[\"body\"])[\"title\"] for l in open(sys.argv[1])))' $LOG" 1
    ok "kept busy, past the channel's 30" "wait_for 150 \"hook_has '[brain] The brain is being kept busy'\""
    ok "held back, past the channel's 30" "wait_for 150 \"hook_has 'Brain notifications are being held back'\""
    eq "the heartbeat's incident_seq knows the refused report's id too" \
       "rpc heartbeat '' | python3 -c 'import json,sys; d=json.load(sys.stdin)[\"result\"][\"structuredContent\"]; print(d[\"incident_seq\"].get(\"$DAY\", 0) >= 902)'" True

    echo "-- back to the plain config (the bench leaves no brain paired)"
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    python3 - <<'PY'
import sqlite3
c = sqlite3.connect("/var/lib/swirlgate/console/swirlgate.db")
c.execute("DELETE FROM brain")
c.commit()
PY
    [ -f $BENCH/brain-caps-hook.pid ] && kill "$(cat $BENCH/brain-caps-hook.pid)" 2>/dev/null; rm -f $BENCH/brain-caps-hook.pid $HDR
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

brain_agent_test() {   # the agent on the second VM pairs, beats, goes silent and comes back
    echo "== brain agent (the brain VM: \$SWIRLGATE_BENCH_BRAIN)"
    local BRAIN=${SWIRLGATE_BENCH_BRAIN:-}
    [ -n "$BRAIN" ] || { echo "FAIL  SWIRLGATE_BENCH_BRAIN is not set (an ssh target for the brain VM)"; return 1; }
    [ -f /usr/lib/systemd/system/swirlgate-brain-watch.timer ] || { echo "FAIL  install the .deb first (swirlgate-brain-watch.timer)"; return 1; }
    systemctl is-active -q swirlgate-web.service || { echo "FAIL  the console (swirlgate-web.service) must run"; return 1; }
    bssh() { ssh -o BatchMode=yes -o ConnectTimeout=10 "$BRAIN" "$@"; }
    ok "the brain VM answers over ssh and has sudo" "bssh sudo -n true"
    [ $FAILS -eq 0 ] || return 1
    local FW BR FP DEB CODE
    FW=$(ip -4 -o addr show dev eth0 | awk '{print $4}' | cut -d/ -f1 | head -1)
    BR=$(bssh "ip -4 route get $FW" | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)
    ok "the brain VM sees the firewall VM and knows its own address on that wire" "[ -n '$FW' ] && [ -n '$BR' ]"
    teardown >/dev/null; setup >/dev/null; install_units
    dbval() { python3 - "$1" <<'PY'
import sqlite3, sys
c = sqlite3.connect("file:/var/lib/swirlgate/console/swirlgate.db?mode=ro", uri=True)
r = c.execute(sys.argv[1]).fetchone()
print("" if r is None else r[0])
PY
    }
    alive() { [ "$(dbval "SELECT CASE WHEN CAST(strftime('%s','now') AS INTEGER) - last_seen_at <= 90 THEN 1 ELSE 0 END FROM brain")" = 1 ]; }
    silent() { [ "$(dbval 'SELECT silent FROM brain')" = 1 ]; }

    echo "-- the package"
    bash $REPO/packaging/build-agent-deb.sh >/dev/null && DEB=$(ls -t $REPO/dist/swirlagent_*_all.deb | head -1)
    ok "the agent's .deb builds" "[ -f '$DEB' ]"
    ok "it is copied to the brain VM" "scp -q -o BatchMode=yes '$DEB' $BRAIN:/tmp/swirlagent-bench.deb"
    ok "it installs on the brain VM" "bssh sudo -n apt-get install -y /tmp/swirlagent-bench.deb"
    ok "the user and the directories exist" "bssh 'getent passwd swirlagent && test -d /etc/swirlagent && test -d /var/lib/swirlagent'"
    no "nothing runs before pairing" "bssh systemctl is-active -q swirlagent"
    no "the unit is not enabled" "bssh systemctl is-enabled -q swirlagent"
    no "swirlagent has no listener" "bssh 'ss -ltnup | grep -q swirlagent'"

    echo "-- the link and the code"
    # [brain] needs a static network that holds the brain's address: mgmt (eth0) is proto "none" in bench.toml
    # (cloud-init keeps the address), so for this suite it gets eth0's own address, no gateway (not an uplink).
    # the checkup needs health + alerts (actions) and says its news through notify; one webhook channel
    # (the fake listener below, on the firewall's own home address) wants the brain's messages
    local FWCIDR
    FWCIDR=$(ip -4 -o addr show dev eth0 | awk '{print $4}' | head -1)
    { sed '/^name = "mgmt"$/,/^zone = "mgmt"$/ s|^proto = "none"$|address = "'"$FWCIDR"'"|' $BENCH/bench.toml
      printf '\n[brain]\nlink = "lan"\nnetwork = "mgmt"\naddress = "%s"\n' "$BR"
      printf '\n[brain.grants]\nmanagement = ["health", "alerts", "notify"]\n'
      printf '\n[[notify]]\nname = "bench"\nkind = "webhook"\nurl = "http://192.168.40.1:18082/hook"\nmin_severity = "info"\nevents = ["brain"]\nenabled = true\n'
    } > $BENCH/brainagent.toml
    $CTL apply --window 300 $BENCH/brainagent.toml >/dev/null && $CTL confirm >/dev/null \
        || { echo "FAIL  apply refused"; $CTL validate $BENCH/brainagent.toml; return 1; }
    local HOOKLOG=$BENCH/brain-agent-hook.jsonl
    cat > $BENCH/brain-agent-hook.py <<'PY'
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

class Hook(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("content-length") or 0)
        with open(self.server.out, "a") as f:
            f.write(json.dumps({"path": self.path, "body": self.rfile.read(n).decode("utf-8", "replace")}) + "\n")
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a):
        pass

httpd = HTTPServer((sys.argv[1], int(sys.argv[2])), Hook)
httpd.out = sys.argv[3]
httpd.serve_forever()
PY
    rm -f "$HOOKLOG" /var/lib/swirlgate/notify/spool/*.json /var/lib/swirlgate/notify/state.json
    python3 $BENCH/brain-agent-hook.py 192.168.40.1 18082 "$HOOKLOG" >/dev/null 2>&1 &
    echo $! > $BENCH/brain-agent-hook.pid
    trap '[ -f $BENCH/brain-agent-hook.pid ] && kill "$(cat $BENCH/brain-agent-hook.pid)" 2>/dev/null' EXIT
    wait_for 10 "ss -ltn | grep -q 192.168.40.1:18082"
    systemctl start swirlgate-notify.timer 2>/dev/null
    # the agent pins the console's public key (SHA-256 of its SubjectPublicKeyInfo), not the certificate
    FP=$(openssl x509 -in /var/lib/swirlgate/console/tls.crt -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 | sed 's/^.*= *//')
    CODE=$($CTL brain pair-code 2>/dev/null)
    ok "swirlgate brain pair-code prints a code" "echo '$CODE' | grep -Eq '^[A-Z0-9]{4}(-[A-Z0-9]{4}){2}$'"
    # the code travels on stdin into a 0600 file, never in argv
    printf '%s\n' "$CODE" | bssh 'umask 077; cat > /tmp/swirlagent-bench.code'
    no "a wrong fingerprint is refused, and nothing is paired" \
       "bssh sudo -n swirlagent pair https://$FW:8443 --fingerprint $(printf '00%.0s' $(seq 32)) --code-file /tmp/swirlagent-bench.code --name bench-brain"
    eq "no brain on the firewall yet" "dbval 'SELECT COUNT(*) FROM brain'" 0

    echo "-- pairing"
    ok "swirlagent pair --fingerprint --code-file succeeds" \
       "bssh sudo -n swirlagent pair https://$FW:8443 --fingerprint '$FP' --code-file /tmp/swirlagent-bench.code --name bench-brain"
    bssh rm -f /tmp/swirlagent-bench.code
    eq "the firewall has one brain, bench-brain" "dbval 'SELECT name FROM brain'" bench-brain
    # /etc/swirlagent is 0750 root:swirlagent: the ssh user is not in the group, so these look as root / as the group
    eq "pairing.json is root:swirlagent 0640" "bssh sudo -n stat -c '%U:%G:%a' /etc/swirlagent/pairing.json" root:swirlagent:640
    eq "the token is in its own file, swirlagent:swirlagent 0400" "bssh sudo -n stat -c '%U:%G:%a' /etc/swirlagent/token" swirlagent:swirlagent:400
    no "pairing.json holds no token" "bssh sudo -n grep -q swirlgate_brain_ /etc/swirlagent/pairing.json"
    ok "the unit's allow-list names the firewall" "bssh grep -q 'IPAddressAllow=$FW' /etc/systemd/system/swirlagent.service.d/10-addresses.conf"
    ok "the unit is enabled and active" "bssh 'systemctl is-enabled -q swirlagent && systemctl is-active -q swirlagent'"
    ok "the Brain page's \"alive\" (a heartbeat in the last 90 s) within a minute" "wait_for 60 alive"
    echo "-- the first checkup (no model)"
    ncheckups() { dbval "SELECT COUNT(*) FROM brain_reports WHERE kind = 'checkup'"; }
    logtrim_posts() { grep -c 'swirlgate-logtrim' "$HOOKLOG"; }
    ok "a checkup report is on the Brain page within a minute of pairing" 'wait_for 60 "[ \"\$(ncheckups)\" -ge 1 ]"'
    ok "its notification reaches the webhook (the first checkup counts everything as new)" "wait_for 120 \"grep -q 'Checkup:' $HOOKLOG\""
    ok "the agent remembers the checkup in checkup.json" "bssh sudo -n test -s /var/lib/swirlagent/checkup.json"
    no "checkup.json holds no token" "bssh sudo -n grep -q swirlgate_brain_ /var/lib/swirlagent/checkup.json"
    # a unit the bench can spare: swirlgate-logtrim, made to fail through a transient drop-in
    mkdir -p /run/systemd/system/swirlgate-logtrim.service.d
    printf '[Service]\nExecStart=\nExecStart=/bin/false\n' > /run/systemd/system/swirlgate-logtrim.service.d/50-bench-fail.conf
    systemctl daemon-reload; systemctl start swirlgate-logtrim.service 2>/dev/null
    eq "the spare unit is failed" "systemctl is-failed swirlgate-logtrim.service" failed
    bssh sudo -n swirlagent checkup > $BENCH/checkup.out; local RC=$?
    eq "swirlagent checkup exits 2: something is urgent" "echo $RC" 2
    ok "the failed unit is an urgent finding, and urgent ones come first" "grep -q '^\[urgent\].*swirlgate-logtrim' $BENCH/checkup.out && head -1 $BENCH/checkup.out | grep -q '^\[urgent\]'"
    ok "one notification for it reaches the webhook" 'wait_for 120 "[ \"\$(logtrim_posts)\" = 1 ]"'
    bssh sudo -n swirlagent checkup > /dev/null
    sleep 20
    eq "a second run sends no second notification" "logtrim_posts" 1
    ok "but a second report is on the Brain page" "[ \"\$(ncheckups)\" -ge 3 ]"

    echo "-- the model (a fake OpenAI-compatible server on the brain itself)"
    latest() { dbval "SELECT body FROM brain_reports WHERE kind = 'checkup' ORDER BY id DESC LIMIT 1"; }
    bssh 'cat > /tmp/bench-model.py' <<'PY'
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

ANSWER = {"summary": "BENCH-SUMMARY: the box has one urgent finding.", "first_step": "BENCH-STEP: look at swirlgate-logtrim."}
TRIAGE = {"verdict": "real", "severity": "warn", "summary": "BENCH-TRIAGE: one host is probing its neighbours.",
          "reasons": ["BENCH-REASON: ten inside targets"], "mode": "monitoring", "actions": []}

class Model(BaseHTTPRequestHandler):
    def send(self, obj):
        data = json.dumps(obj).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        self.send({"object": "list", "data": [{"id": "bench-model", "object": "model"}]})
    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("content-length") or 0)).decode("utf-8", "replace")
        answer = TRIAGE if "Task: triage" in raw else ANSWER     # the triage task's prompt says so; the checkup's does not
        call = {"id": "call_bench", "type": "function", "function": {"name": "finish", "arguments": json.dumps(answer)}}
        self.send({"id": "chatcmpl-bench", "object": "chat.completion", "model": "bench-model",
                   "choices": [{"index": 0, "message": {"role": "assistant", "content": None, "tool_calls": [call]},
                                "finish_reason": "tool_calls"}],
                   "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}})
    def log_message(self, *a):
        pass

HTTPServer(("127.0.0.1", 8081), Model).serve_forever()
PY
    ok "the fake model runs on the brain's loopback" "bssh sudo -n systemd-run --unit=bench-model --quiet python3 /tmp/bench-model.py"
    ok "it answers GET /models" "wait_for 20 \"bssh curl -fsS http://127.0.0.1:8081/v1/models\""
    { cat $BENCH/brainagent.toml
      printf '\n[brain.model]\napi = "openai"\nurl = "http://127.0.0.1:8081/v1"\nmodel = "bench-model"\n'
    } > $BENCH/brainmodel.toml
    $CTL apply --window 300 $BENCH/brainmodel.toml >/dev/null && $CTL confirm >/dev/null \
        || { echo "FAIL  apply refused"; $CTL validate $BENCH/brainmodel.toml; }
    # the agent reads brain_config at start and every ten minutes: restart it so it reads the model now
    ok "restart the agent so it reads the new model" "bssh sudo -n systemctl restart swirlagent"
    ok "the unit's allow-list names the model's address (the root helper rewrote the drop-in)" \
       "wait_for 150 \"bssh grep -q 'IPAddressAllow=127.0.0.1' /etc/systemd/system/swirlagent.service.d/10-addresses.conf\""
    ok "and still names the firewall" "bssh grep -q 'IPAddressAllow=$FW' /etc/systemd/system/swirlagent.service.d/10-addresses.conf"
    ok "the agent runs again after the helper's restart" "wait_for 60 \"bssh systemctl is-active -q swirlagent\""
    ok "the agent's request file holds one word and nothing else" "[ \"\$(bssh sudo -n cat /var/lib/swirlagent/allow-request)\" = 127.0.0.1 ]"
    ok "the Brain page's \"alive\" after the restarts" "wait_for 60 alive"
    bssh sudo -n swirlagent checkup > $BENCH/checkup-model.out
    ok "the newest checkup report starts with the model's summary" "latest | head -1 | grep -q '^Summary: BENCH-SUMMARY: the box has one urgent finding'"
    ok "and \"Do this first\" with its step" "latest | sed -n 2p | grep -q '^Do this first: BENCH-STEP'"
    ok "the unchanged findings follow it" "latest | grep -q '^\[urgent\].*swirlgate-logtrim'"
    no "no plain-fallback line when the model answered" "latest | grep -q 'The model did not answer'"
    ok "runs.jsonl on the brain has the run, owned by the agent's user" \
       "bssh \"sudo -n grep -q 'task.: .checkup., .ok.: true' /var/lib/swirlagent/runs.jsonl\" && [ \"\$(bssh sudo -n stat -c %U /var/lib/swirlagent/runs.jsonl)\" = swirlagent ]"
    no "runs.jsonl holds no model text" "bssh sudo -n grep -q BENCH- /var/lib/swirlagent/runs.jsonl"
    ok "stop the fake model" "bssh sudo -n systemctl stop bench-model"
    bssh sudo -n swirlagent checkup > $BENCH/checkup-nomodel.out
    ok "the next checkup still reports, the plain way, with \"the model did not answer\"" \
       "latest | grep -q 'The model did not answer' && latest | grep -q '^\[urgent\].*swirlgate-logtrim'"
    no "and without the summary" "latest | grep -q BENCH-SUMMARY"

    echo "-- monitoring (alerts replayed into eve.json -> signals -> incident -> triage -> verdict)"
    # What is needed: monitoring grants (the counters and the replies in that mode), a 10 s poll in management
    # (the key's minimum), the fake model back (it answers the triage task with BENCH-TRIAGE). The injected alerts
    # are fixed-field eve.json lines (the root helper reads that file whether or not Suricata runs): one inside
    # source (192.168.30.x, the iot network) alerting toward ten inside hosts (192.168.50.x, srv) fires ids.spread.
    # the firewall keeps reports after an unpair (they are history): count only this run's, past R0
    local R0
    R0=$(dbval "SELECT COALESCE(MAX(id), 0) FROM brain_reports")
    ninc() { dbval "SELECT COUNT(*) FROM brain_reports WHERE kind = 'incident' AND id > $R0 AND $1"; }
    # incident reports whose body holds every word given (no quotes in the words)
    nbody() { local w cond="1=1"; for w in "$@"; do cond="$cond AND body LIKE '%$w%'"; done; ninc "$cond"; }
    has_body() { [ "$(nbody "$@")" -ge 1 ]; }
    brainmode() { dbval 'SELECT mode FROM brain'; }
    set_mode_db() { python3 - "$1" <<'PY'
import sqlite3, sys, time
c = sqlite3.connect("/var/lib/swirlgate/console/swirlgate.db")
c.execute("UPDATE brain SET mode = ?, mode_since = ?, mode_by = 'bench', mode_reason = 'bench reset'", (sys.argv[1], int(time.time())))
c.commit()
PY
    }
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
    ok "the fake model runs on the brain again" "bssh sudo -n systemd-run --unit=bench-model --quiet python3 /tmp/bench-model.py"
    ok "it answers GET /models" "wait_for 20 \"bssh curl -fsS http://127.0.0.1:8081/v1/models\""
    sed -e "/^address = \"$BR\"\$/a poll_management = 10" \
        -e '/^management = \[/a monitoring = ["health", "alerts", "notify", "traffic"]' $BENCH/brainmodel.toml > $BENCH/brainmon.toml
    ok "the monitoring config is valid" "$CTL validate $BENCH/brainmon.toml"
    $CTL apply --window 300 $BENCH/brainmon.toml >/dev/null && $CTL confirm >/dev/null \
        || { echo "FAIL  apply refused"; $CTL validate $BENCH/brainmon.toml; }
    ok "restart the agent so it reads the poll interval and the model" "bssh sudo -n systemctl restart swirlagent"
    ok "alive again" "wait_for 90 alive"
    eq "the brain starts in management" "brainmode" management
    sleep 25                                              # a couple of polls of the (still empty) alert source
    eq "no incident report yet" "ninc 1=1" 0
    echo "-- a model that answers: ids.spread from 192.168.30.77"
    inject 192.168.30.77 192.168.50. 9100000
    ok "an incident report with the model's summary is on the Brain page within two minutes" "wait_for 120 'has_body BENCH-TRIAGE'"
    ok "the report names the source and the signal" "has_body 192.168.30.77 ids.spread"
    nincid() { ninc "incident <> ''"; }
    ok "the report carries an incident id" "[ \"\$(nincid)\" -ge 1 ]"
    ok "its notification reaches the webhook" "wait_for 120 \"grep -q 'BENCH-TRIAGE' $HOOKLOG\""
    eq "the firewall's mode is monitoring" "brainmode" monitoring
    ok "the mode's reason is the incident and the model's summary" "dbval 'SELECT mode_reason FROM brain' | grep -q BENCH-TRIAGE"
    ok "incidents.json on the brain holds the incident, owned by the agent" \
       "bssh sudo -n test -s /var/lib/swirlagent/incidents.json && [ \"\$(bssh sudo -n stat -c %U /var/lib/swirlagent/incidents.json)\" = swirlagent ]"
    no "incidents.json holds no summary text" "bssh sudo -n grep -q BENCH- /var/lib/swirlagent/incidents.json"
    ok "runs.jsonl has a triage run" "bssh \"sudo -n grep -q 'task.: .triage., .ok.: true' /var/lib/swirlagent/runs.jsonl\""
    sleep 40
    eq "the same incident is not triaged again" "nbody BENCH-TRIAGE" 1

    echo "-- the model is gone: ids.spread from 192.168.30.78 takes the deterministic path"
    ok "stop the fake model" "bssh sudo -n systemctl stop bench-model"
    set_mode_db management
    eq "the mode is management again" "brainmode" management
    ok "the agent polls in management again (a heartbeat tells it)" "wait_for 60 \"bssh sudo -n -u swirlagent swirlagent status | grep -q management\""
    inject 192.168.30.78 192.168.50. 9200000
    ok "a report that says \"no model verdict\" for that source is on the Brain page within two minutes" \
       "wait_for 150 'has_body \"no model verdict\" 192.168.30.78'"
    ok "its notification reaches the webhook" "wait_for 120 \"grep -q 'no model verdict' $HOOKLOG\""
    eq "the score of 5 or more raised the mode to monitoring" "brainmode" monitoring
    ok "the reason says no model verdict" "dbval 'SELECT mode_reason FROM brain' | grep -q 'no model verdict'"
    eq "and the model's incident was not repeated" "nbody BENCH-TRIAGE" 1

    echo "-- defense (a scripted model: real / urgent / defense, with an isolate_device)"
    # The model of this part answers a triage with real / urgent / defense and an isolate_device for the MAC it
    # finds in the packet (the host's lease row: the attacker is the bench's iot client namespace), and the end
    # report with BENCH-REPORT. The agent's test-only constants shorten the quiet time to 5 minutes and the
    # renewal to 2 (SWIRLAGENT_TEST=1 in a drop-in lets it read them; without it they are refused).
    bssh 'cat > /tmp/bench-model-defense.py' <<'PY'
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

HTTPServer(("127.0.0.1", 8081), Model).serve_forever()
PY
    local IOTIP IOTMAC HOMEIP HOMEMAC
    dhcp c_iot >/dev/null 2>&1; dhcp c_home >/dev/null 2>&1
    IOTIP=$(addr c_iot); IOTMAC=$(in_ c_iot cat /sys/class/net/c0/address)
    HOMEIP=$(addr c_home); HOMEMAC=$(in_ c_home cat /sys/class/net/c0/address)
    ok "the attacker (iot) and the protected host (home) have leases" "[ -n '$IOTIP' ] && [ -n '$HOMEIP' ]"
    { sed -e '/^monitoring = \[/a defense = ["health", "alerts", "notify", "traffic", "devices", "block", "isolate"]' $BENCH/brainmon.toml
      printf '\n[actions]\nprotected = ["%s"]\n' "$HOMEMAC"
    } > $BENCH/braindef.toml
    ok "the defense config is valid" "$CTL validate $BENCH/braindef.toml"
    $CTL apply --window 300 $BENCH/braindef.toml >/dev/null && $CTL confirm >/dev/null \
        || { echo "FAIL  apply refused"; $CTL validate $BENCH/braindef.toml; }
    ok "the test-only constants go into a drop-in on the brain" \
       "bssh \"printf '[Service]\\nEnvironment=SWIRLAGENT_TEST=1 SWIRLAGENT_TEST_QUIET_S=300 SWIRLAGENT_TEST_RENEW_S=120\\n' | sudo -n tee /etc/systemd/system/swirlagent.service.d/50-bench-test.conf >/dev/null && sudo -n systemctl daemon-reload\""
    ok "stop the earlier scripted model if it still runs" "bssh 'sudo -n systemctl stop bench-model 2>/dev/null; true'"
    ok "the scripted defense model runs on the brain" "bssh sudo -n systemd-run --unit=bench-model-defense --quiet python3 /tmp/bench-model-defense.py"
    ok "it answers GET /models" "wait_for 20 \"bssh curl -fsS http://127.0.0.1:8081/v1/models\""
    set_mode_db management
    : > /var/log/suricata/eve.json
    bssh sudo -n rm -f /var/lib/swirlagent/incidents.json
    ok "restart the agent so it reads the grants, the model and the constants" "bssh sudo -n systemctl restart swirlagent"
    ok "alive again" "wait_for 90 alive"
    local R_DEF
    R_DEF=$(dbval "SELECT COALESCE(MAX(id), 0) FROM brain_reports")
    # the brain's hour of ordinary notifications is already spent (twenty filler rows, as a noisy
    # evening leaves it): the action's urgent message must come all the same, from the firewall itself
    python3 -c "import sqlite3, time
c = sqlite3.connect('/var/lib/swirlgate/console/swirlgate.db')
for _ in range(20): c.execute('INSERT INTO audit (at, actor, action, detail) VALUES (?, ?, ?, ?)', (int(time.time()), 'brain:bench-brain', 'brain.notify', 'warn: bench filler'))
c.commit()"
    echo "-- the attacker scans: real, urgent, defense, isolate"
    inject "$IOTIP" 192.168.50. 9300000
    ok "the mode is defense within two minutes" 'wait_for 120 "[ \"\$(brainmode)\" = defense ]"'
    ok "the attacker's MAC is in act_isolate within two minutes" "wait_for 120 \"nft list set inet swirlgate act_isolate | grep -q $IOTMAC\""
    ok "the ledger's actor is the brain and the reason starts with the incident id" \
       "dbval \"SELECT actor || ' ' || reason FROM actions WHERE lower(target) = '$IOTMAC' ORDER BY id DESC LIMIT 1\" | grep -Eq '^brain:bench-brain [0-9]{8}-[0-9]{3}: BENCH-ACT'"
    # the firewall names the device as you find it: "isolated <MAC> (address <IP>) for 30 min"
    ok "a notification says what was isolated and for how long" \
       "wait_for 120 \"grep -Eq 'isolated $IOTMAC (\\(address [^)]*\\) )?for 30 min' $HOOKLOG\""
    ok "it says where to release it" "grep -q 'Release it on the Actions page' $HOOKLOG"
    ok "with the brain's 20 spent, the firewall's own urgent about the isolation came" \
       "grep -Eq 'Isolated $IOTMAC (\(address [^)]*\) )?for 30 min \(the brain\)' $HOOKLOG"
    ok "and the firewall said that the brain's messages are held back" \
       "wait_for 120 \"grep -q 'Brain notifications are being held back' $HOOKLOG\""
    python3 -c "import sqlite3; c = sqlite3.connect('/var/lib/swirlgate/console/swirlgate.db'); c.execute(\"DELETE FROM audit WHERE detail = 'warn: bench filler'\"); c.commit()"
    ok "the verdict's report says it was done" "wait_for 60 'has_body Done: isolate_device $IOTMAC'"
    no "the attacker reaches nothing now" "in_ c_iot nc -z -w3 198.51.100.1 80"
    echo "-- the same with a protected MAC: the agent spares it, reported; the firewall's own refusal is brain_act_test's"
    local A_DEF L_DEF; A_DEF=$(dbval "SELECT COALESCE(MAX(id), 0) FROM audit"); L_DEF=$(dbval "SELECT COALESCE(MAX(id), 0) FROM actions")
    inject "$HOMEIP" 192.168.50. 9400000
    ok "a report says the protected host is never a target" \
       "wait_for 150 'has_body $HOMEMAC \"never a target\"'"
    no "the protected MAC is not in act_isolate" "nft list set inet swirlgate act_isolate | grep -q $HOMEMAC"
    # an accepted call is an mcp.call.isolate_device row with an empty detail, a refused one a brain.refused row
    # ("isolate_device: protected — …", or "… — ×N more" from the throttle): the agent itself spares the target, so
    # neither the firewall's refusal nor a ledger row for the MAC may exist
    ok "the firewall refused no isolate_device as protected: the agent spared the MAC itself" \
       "[ \"\$(dbval \"SELECT COUNT(*) FROM audit WHERE id > $A_DEF AND action = 'brain.refused' AND detail LIKE 'isolate_device: protected%'\")\" = 0 ]"
    ok "no ledger row for the protected MAC" \
       "[ \"\$(dbval \"SELECT COUNT(*) FROM actions WHERE id > $L_DEF AND lower(target) = lower('$HOMEMAC')\")\" = 0 ]"
    echo "-- the fixture stops: back to monitoring, nothing released, the end report"
    : > /var/log/suricata/eve.json
    ok "the mode is monitoring within 25 minutes" 'wait_for 1500 "[ \"\$(brainmode)\" = monitoring ]"'
    ok "the reason is the quiet time" "dbval 'SELECT mode_reason FROM brain' | grep -q '^quiet for'"
    ok "the isolation still runs: leaving defense releases nothing" "nft list set inet swirlgate act_isolate | grep -q $IOTMAC"
    endreport() { [ "$(dbval "SELECT COUNT(*) FROM brain_reports WHERE id > $R_DEF AND kind = 'incident' AND title LIKE 'BENCH-REPORT%' AND body LIKE '%$IOTIP%'")" -ge 1 ]; }
    ok "the end report of the attacker's incident is on the Brain page" "wait_for 120 endreport"
    no "incidents.json holds no model text" "bssh sudo -n grep -q BENCH- /var/lib/swirlagent/incidents.json"

    echo "-- clean up"
    local AID
    AID=$(dbval "SELECT id FROM actions WHERE lower(target) = '$IOTMAC' AND released_at IS NULL ORDER BY id DESC LIMIT 1")
    [ -n "$AID" ] && $CTL action release "$AID" >/dev/null
    bssh sudo -n systemctl stop bench-model-defense 2>/dev/null
    bssh sudo -n rm -f /tmp/bench-model-defense.py /etc/systemd/system/swirlagent.service.d/50-bench-test.conf
    bssh sudo -n systemctl daemon-reload

    echo "-- clean up"
    set_mode_db management
    rm -f /var/log/suricata/eve.json
    bssh sudo -n rm -f /var/lib/swirlagent/incidents.json
    bssh sudo -n rm -f /tmp/bench-model.py
    $CTL apply --window 300 $BENCH/brainagent.toml >/dev/null && $CTL confirm >/dev/null
    bssh sudo -n systemctl restart swirlagent
    rm -rf /run/systemd/system/swirlgate-logtrim.service.d; systemctl daemon-reload; systemctl reset-failed swirlgate-logtrim.service 2>/dev/null
    ok "swirlagent status shows the firewall's mode and no token" \
       "bssh sudo -n -u swirlagent swirlagent status | grep -q management && ! bssh sudo -n -u swirlagent swirlagent status | grep -q swirlgate_brain_"
    no "the code is not in the brain's journal" "bssh sudo -n journalctl -u swirlagent --no-pager | grep -qF '$CODE'"
    no "the agent listens on nothing" "bssh 'ss -ltnup | grep -q swirlagent'"
    no "a second pair is refused while paired" "bssh sudo -n swirlagent pair https://$FW:8443 --fingerprint '$FP' --code-file /dev/null"

    echo "-- switched offline the agent idles; switched online it starts with a checkup"
    nreports() { dbval "SELECT COUNT(*) FROM brain_reports"; }
    agentsays() { bssh sudo -n -u swirlagent swirlagent status | grep -q "Firewall says:   $1"; }
    ok "alive before the switch" "wait_for 90 alive"
    ok "swirlgate brain offline" "$CTL brain offline"
    ok "swirlagent status says offline within a minute and a half" "wait_for 90 'agentsays offline'"
    ok "and that there is nothing to fix" "bssh sudo -n -u swirlagent swirlagent status | grep -q 'nothing to fix here'"
    local REPORTS; REPORTS=$(nreports)
    eq "no new row in brain_reports for three minutes" "sleep 180; nreports" "$REPORTS"
    ok "the box is still seen: the slow heartbeat" "alive"
    no "offline is not silent" "silent"
    eq "the agent logged offline once, not once a beat" \
       "bssh sudo -n journalctl -u swirlagent --no-pager -o cat --since '-5min' | grep -c '^offline '" 1
    local CHECKUPS; CHECKUPS=$(ncheckups)
    ok "swirlgate brain online" "$CTL brain online"
    ok "a new checkup report within two minutes" "wait_for 120 '[ \"\$(ncheckups)\" -gt $CHECKUPS ]'"
    ok "swirlagent status says online since" "wait_for 30 'agentsays \"online since\"'"
    ok "the agent logged the new online period" \
       "bssh sudo -n journalctl -u swirlagent --no-pager -o cat --since '-3min' | grep -q '^online online_since='"

    echo "-- silence: the unit stops"
    ok "stop the unit" "bssh sudo -n systemctl stop swirlagent"
    ok "the firewall calls the brain silent within four minutes" "wait_for 240 silent"
    echo "-- and back"
    ok "start the unit" "bssh sudo -n systemctl start swirlagent"
    ok "alive again within a minute, silent cleared" "wait_for 60 alive && ! silent"

    echo "-- unpair, both sides"
    ok "swirlagent unpair on the brain" "bssh sudo -n swirlagent unpair"
    no "the pairing file is gone" "bssh test -e /etc/swirlagent/pairing.json"
    no "the token file is gone" "bssh sudo -n test -e /etc/swirlagent/token"
    no "checkup.json is gone" "bssh sudo -n test -e /var/lib/swirlagent/checkup.json"
    no "the allow-list is gone" "bssh test -e /etc/systemd/system/swirlagent.service.d/10-addresses.conf"
    no "the unit is stopped" "bssh systemctl is-active -q swirlagent"
    python3 - <<'PY'
import sqlite3
c = sqlite3.connect("/var/lib/swirlgate/console/swirlgate.db")
c.execute("DELETE FROM brain")
c.commit()
PY
    eq "the console's side is unpaired" "dbval 'SELECT COUNT(*) FROM brain'" 0
    # Debian's daily apt units may hold the dpkg lock on a freshly booted brain VM: wait for it, and show apt's words on a failure
    ok "the package purges" "bssh sudo -n apt-get -o DPkg::Lock::Timeout=120 purge -y swirlagent > $BENCH/purge.out 2>&1 || { tail -5 $BENCH/purge.out; false; }"
    no "nothing of the package is left in dist-packages" "bssh test -e /usr/lib/python3/dist-packages/swirlagent"
    no "the user is gone after purge" "bssh getent passwd swirlagent"
    bssh rm -f /tmp/swirlagent-bench.deb
    [ -f $BENCH/brain-agent-hook.pid ] && kill "$(cat $BENCH/brain-agent-hook.pid)" 2>/dev/null; rm -f $BENCH/brain-agent-hook.pid

    echo "-- back to the plain config"
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

brain_model_test() {   # the brain's one way out — c_spare on lan6 is the brain, c_srv1 (192.168.50.6) the model's host
    echo "== brain model egress"
    teardown >/dev/null; setup >/dev/null; install_units
    local BRAIN=203.0.113.2 BOX=203.0.113.1 MODEL=192.168.50.6
    { cat $BENCH/bench.toml; cat <<'TOML'

[[zone]]
name = "brain"

[[network]]
name = "brain"
ports = ["lan6"]
address = "203.0.113.1/30"
zone = "brain"

[brain]
link = "direct"
network = "brain"
address = "203.0.113.2"
updates = false                  # the proxy has its own section in brainlink_test
TOML
    } > $BENCH/brainmodel-base.toml
    brain_up() {
        in_ c_spare ip addr add $BRAIN/30 dev c0
        in_ c_spare ip addr add 203.0.113.5/32 dev c0       # the other host on the wire (see brainlink_test)
        ip route replace 203.0.113.5/32 dev lan6
        in_ c_spare ip route add default via $BOX
    }
    ss -ltn | grep -q ":8443 " || { nc -lk 0.0.0.0 8443 </dev/null >/dev/null 2>&1 & echo $! > $BENCH/brain-nc.pid; }

    echo "-- a model on your network (private): that host and port, and nothing else"
    { cat $BENCH/brainmodel-base.toml; printf '\n[brain.model]\napi = "openai"\nurl = "http://%s:8080/v1"\nmodel = "bench"\n' $MODEL; } > $BENCH/brainmodel-private.toml
    $CTL apply --window 120 $BENCH/brainmodel-private.toml >/dev/null && $CTL confirm >/dev/null \
        || { echo "FAIL  apply refused"; $CTL validate $BENCH/brainmodel-private.toml; return 1; }
    # leases only now: before this apply nothing serves DHCP on srv/home, and the model host had no address
    dhcp c_srv1 >/dev/null 2>&1; dhcp c_home >/dev/null 2>&1
    # a stand-in model on srv (8080) and something else on the same host (8082) that must stay out of reach
    in_ c_srv1 sh -c "nc -lk $MODEL 8080 </dev/null >/dev/null 2>&1 &"
    in_ c_srv1 sh -c "nc -lk $MODEL 8082 </dev/null >/dev/null 2>&1 &"
    ok "the model host has its lease" "[ \"\$(addr c_srv1)\" = $MODEL ]"
    brain_up
    ok "the box would answer .5 on the link" "ip route get 203.0.113.5 | grep -q 'dev lan6'"
    sleep 1
    ok "the rule is in forward" "nft list chain inet swirlgate forward | grep -q 'ip daddr $MODEL tcp dport 8080 accept comment \"brain model\"'"
    ok "and the masquerade for that flow in srcnat" "nft list chain inet swirlgate srcnat | grep -q 'ip saddr $BRAIN ip daddr $MODEL tcp dport 8080 masquerade'"
    ok "the brain reaches the model's host and port" "in_ c_spare nc -z -w3 -s $BRAIN $MODEL 8080"
    ok "the model's host sees this box, not the brain's address" \
       "in_ c_spare sh -c 'sleep 4 | nc -s $BRAIN $MODEL 8080 >/dev/null 2>&1 &' ; sleep 1; in_ c_srv1 ss -tn | grep ':8080' | grep -q 192.168.50.1"
    no "another port of the same host" "in_ c_spare nc -z -w2 -s $BRAIN $MODEL 8082"
    no "the host's web port" "in_ c_spare nc -z -w2 -s $BRAIN $MODEL 443"
    no "another srv host" "in_ c_spare ping -c1 -W2 -I $BRAIN 192.168.50.1"
    no "a home client" "in_ c_spare ping -c1 -W2 -I $BRAIN $(addr c_home)"
    no "the internet host" "in_ c_spare nc -z -w2 -s $BRAIN 198.51.100.1 80"
    no "DNS from the box (a private model needs none)" "in_ c_spare dig +short +time=2 +tries=1 -b $BRAIN @$BOX pub.test | grep -qv '^;'"
    no "the model from another address on the wire" "in_ c_spare nc -z -w2 -s 203.0.113.5 $MODEL 8080"
    ok "the console's port still answers the brain" "in_ c_spare nc -z -w3 -s $BRAIN $BOX 8443"
    no "ssh to the box is still closed" "in_ c_spare nc -z -w2 -s $BRAIN $BOX 22"
    no "nobody reaches the brain from srv" "in_ c_srv1 nc -z -w2 $BRAIN 22"
    ok "doctor says the model stays on your network" "$CTL doctor | grep -E '^OK +brain-model'"

    echo "-- a model on the brain itself (on-brain): the brain reaches nothing"
    { cat $BENCH/brainmodel-base.toml; printf '\n[brain.model]\napi = "openai"\nurl = "http://127.0.0.1:8081/v1"\nmodel = "bench"\n'; } > $BENCH/brainmodel-local.toml
    $CTL apply --window 120 $BENCH/brainmodel-local.toml >/dev/null && $CTL confirm >/dev/null \
        || { echo "FAIL  apply refused"; $CTL validate $BENCH/brainmodel-local.toml; return 1; }
    sleep 1
    no "no model rule in forward" "nft list chain inet swirlgate forward | grep -q 'brain model'"
    no "no masquerade for the brain" "nft list chain inet swirlgate srcnat 2>/dev/null | grep -q 'brain'"
    no "the former model host and port" "in_ c_spare nc -z -w2 -s $BRAIN $MODEL 8080"
    no "any other host of srv" "in_ c_spare ping -c1 -W2 -I $BRAIN 192.168.50.1"
    no "the internet host" "in_ c_spare nc -z -w2 -s $BRAIN 198.51.100.1 80"
    no "DNS" "in_ c_spare dig +short +time=2 +tries=1 -b $BRAIN @$BOX pub.test | grep -qv '^;'"
    ok "the console's port is all that answers" "in_ c_spare nc -z -w3 -s $BRAIN $BOX 8443"
    ok "doctor says the model stays on your network" "$CTL doctor | grep -E '^OK +brain-model'"

    echo "-- a model outside your network by a literal address (external): that address and port, after the confirmation's flag"
    { cat $BENCH/brainmodel-base.toml; printf '\n[brain.model]\napi = "openai"\nurl = "https://198.51.100.1:8443/v1"\nmodel = "bench"\nallow_external = true\n'; } > $BENCH/brainmodel-external.toml
    $CTL apply --window 120 $BENCH/brainmodel-external.toml >/dev/null && $CTL confirm >/dev/null \
        || { echo "FAIL  apply refused"; $CTL validate $BENCH/brainmodel-external.toml; return 1; }
    sleep 1
    ok "the rule names the address and the port" "nft list chain inet swirlgate forward | grep -q 'ip daddr 198.51.100.1 tcp dport 8443 accept comment \"brain model\"'"
    no "no set and no DNS for an address" "nft list table inet swirlgate | grep -q 'brain_model_v4'"
    no "the private host is closed again" "in_ c_spare nc -z -w2 -s $BRAIN $MODEL 8080"
    ok "doctor warns the model is outside your network" "$CTL doctor | grep -E '^WARN +brain-model'"

    echo "-- the model's key and a change on trial: nothing goes until the change is confirmed"
    printf 'bench-key-NOT-a-secret\n' | /usr/sbin/swirlgate-priv brain-model-key >/dev/null
    keyrows() { python3 - "$1" <<'PY'
import sqlite3, sys
c = sqlite3.connect("file:/var/lib/swirlgate/console/swirlgate.db?mode=ro", uri=True)
print(c.execute("SELECT COUNT(*) FROM audit WHERE id > ? AND action = 'brain.model.key' AND detail LIKE 'removed%'",
                (int(sys.argv[1]),)).fetchone()[0])
PY
    }
    local KSUM KA; KSUM=$(md5sum < /etc/swirlgate/brain-model.secret)
    KA=$(python3 -c 'import sqlite3; print(sqlite3.connect("file:/var/lib/swirlgate/console/swirlgate.db?mode=ro", uri=True).execute("SELECT COALESCE(MAX(id), 0) FROM audit").fetchone()[0])')
    $CTL apply --window 120 $BENCH/brainmodel-base.toml >/dev/null; sleep 1
    eq "a trial without [brain.model] keeps the key" "md5sum < /etc/swirlgate/brain-model.secret" "$KSUM"
    $CTL rollback >/dev/null; sleep 1
    eq "the rollback finds it byte for byte" "md5sum < /etc/swirlgate/brain-model.secret" "$KSUM"
    $CTL apply --window 120 $BENCH/brainmodel-base.toml >/dev/null && $CTL confirm >/dev/null; sleep 1
    no "a confirmed removal takes it" "test -e /etc/swirlgate/brain-model.secret"
    eq "and writes an audit row" "keyrows $KA" "1"

    echo "-- back to the plain config"
    $CTL apply --window 120 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    [ -f $BENCH/brain-nc.pid ] && kill "$(cat $BENCH/brain-nc.pid)" 2>/dev/null
    ip route del 203.0.113.5/32 2>/dev/null
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

brain_drill_test() {   # the drill — an inside host attacks, the brain defends, timed
    # Two VMs: this one is the firewall, $SWIRLGATE_BENCH_BRAIN the brain (as in brain-agent). The attackers are
    # the client namespaces: c_iot (the drill's attacker), c_home (the fallback), c_srv2 (fallback = "notify"),
    # c_srv1 (online / offline). The model is a scripted fake on the brain's loopback that answers by rule; a real
    # model is out of scope (run the drill once by hand with one and note the result).
    # The link is `lan`, like brain-agent: the two machines share only the management network, and a direct
    # link needs a wire of their own. The brain VM stands in for the admin's machine: it is on the management
    # network, so its address and MAC are `protected` and it is where "still reaches the console" is tried. Alerts with the brain's own address as source are "impersonated or framed?" (no model, no action), so
    # the second rule's replayed scan comes from PROT, a protected srv address nothing holds, not from the brain.
    # Times are printed, not asserted (the target: defense within 60 s of the first packet with poll_monitoring = 30);
    # note them down. The first-signal time is read on the brain VM's clock: keep both VMs
    # on NTP. Needs the .deb of swirlgate installed, the console running and the suricata add-on. About 50 minutes.
    echo "== drill (the brain VM: \$SWIRLGATE_BENCH_BRAIN)"
    local BRAIN=${SWIRLGATE_BENCH_BRAIN:-}
    [ -n "$BRAIN" ] || { echo "FAIL  SWIRLGATE_BENCH_BRAIN is not set (an ssh target for the brain VM)"; return 1; }
    [ -f /usr/lib/systemd/system/swirlgate-brain-watch.timer ] || { echo "FAIL  install the .deb first (swirlgate-brain-watch.timer)"; return 1; }
    systemctl is-active -q swirlgate-web.service || { echo "FAIL  the console (swirlgate-web.service) must run"; return 1; }
    bssh() { ssh -o BatchMode=yes -o ConnectTimeout=10 "$BRAIN" "$@"; }
    dbval() { python3 - "$1" <<'PY'
import sqlite3, sys
c = sqlite3.connect("file:/var/lib/swirlgate/console/swirlgate.db?mode=ro", uri=True)
r = c.execute(sys.argv[1]).fetchone()
print("" if r is None or r[0] is None else r[0])
PY
    }
    set_mode_db() { python3 - "$1" <<'PY'
import sqlite3, sys, time
c = sqlite3.connect("/var/lib/swirlgate/console/swirlgate.db")
c.execute("UPDATE brain SET mode = ?, mode_since = ?, mode_by = 'bench', mode_reason = 'drill reset'", (sys.argv[1], int(time.time())))
c.commit()
PY
    }
    # The firewall takes 30 reports and 20 notifications an hour from the brain, counted by time (brain_reports.at, the
    # audit's brain.notify rows). The drill packs a day's incidents into 40 minutes: every scan is an incident for the
    # scanner and one for each of the three inside destinations its alerts name, each with a report and a notice, so
    # a run went over both before its online step.
    # Each unhappy path starts on a fresh hour: the earlier rows move an hour back (ids stay, the checks count by id).
    fresh_hour() { python3 - <<'PY'
import sqlite3
c = sqlite3.connect("/var/lib/swirlgate/console/swirlgate.db", timeout=10)
c.execute("UPDATE brain_reports SET at = at - 3600")
c.execute("UPDATE audit SET at = at - 3600 WHERE action = 'brain.notify' OR action LIKE 'brain.notify.%'")   # and the notice budgets
c.commit()
PY
    }
    alive() { [ "$(dbval "SELECT CASE WHEN CAST(strftime('%s','now') AS INTEGER) - last_seen_at <= 90 THEN 1 ELSE 0 END FROM brain")" = 1 ]; }
    silent() { [ "$(dbval 'SELECT silent FROM brain')" = 1 ]; }
    brainmode() { dbval 'SELECT mode FROM brain'; }
    in_set() { nft list set inet swirlgate "$1" 2>/dev/null | grep -qiw -- "$2"; }
    any_set() { in_set act_block_v4 "$1" || in_set act_block_v6 "$1" || in_set act_isolate "$1"; }
    # scan <ns> <prefix>: SYN to port 80 of twelve inside addresses, one after the other (the firewall rejects
    # or forwards them; Suricata sees each SYN on the client's port either way)
    scan() { local i; for i in $(seq 101 112); do in_ "$1" nc -z -w1 "$2$i" 80 >/dev/null 2>&1; done; }
    elapsed() { [ -n "$1" ] && awk -v a="$1" -v b="$2" 'BEGIN { printf "%.1f s", a - b }' || echo "not seen"; }
    # the newest brain action on <mac>: "id expires_at"
    action_of() { dbval "SELECT id || ' ' || expires_at FROM actions WHERE lower(target) = lower('$1') AND actor LIKE 'brain:%' ORDER BY id DESC LIMIT 1"; }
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
    # W: a WHERE clause; HA: an epoch; HW: words (an array). The checks name these helpers, never nested quotes.
    local W HA; local -a HW
    reported() { [ "$(dbval "SELECT COUNT(*) FROM brain_reports WHERE $W")" -ge 1 ]; }
    audited() { [ "$(dbval "SELECT COUNT(*) FROM audit WHERE $W")" -ge 1 ]; }
    hooked() { [ -n "$(hook_after "$HA" "${HW[@]}")" ]; }
    replies() {   # <after|before> <epoch>: ping answers of the second flow on that side of the time
        awk -F'[][]' -v t="$2" -v side="$1" '/bytes from/ && ((side == "after" && $2 > t) || (side == "before" && $2 < t)) { n++ } END { print n + 0 }' $BENCH/drill-flow.log
    }
    # [brain], /mcp and the CLI's brain verbs need the AI add-on: ai_on (above the dispatcher) installs it for brain*
    ok "the brain VM answers over ssh and has sudo" "bssh sudo -n true"
    [ $FAILS -eq 0 ] || return 1
    ok "the suricata add-on is installed" "/usr/sbin/swirlgate-priv addon-install suricata | grep -q '\"installed\": true'"
    local FW FWCIDR BR BDEV MGMT MGMTMAC FP DEB CODE
    FW=$(ip -4 -o addr show dev eth0 | awk '{print $4}' | cut -d/ -f1 | head -1)
    FWCIDR=$(ip -4 -o addr show dev eth0 | awk '{print $4}' | head -1)
    BR=$(bssh "ip -4 route get $FW" | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)
    BDEV=$(bssh "ip -4 route get $FW" | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)
    MGMT=$BR
    MGMTMAC=$(bssh cat "/sys/class/net/$BDEV/address")
    ok "the brain VM's address, device and MAC on the management network" "[ -n '$BR' ] && [ -n '$BDEV' ] && [ -n '$MGMTMAC' ]"
    teardown >/dev/null; setup >/dev/null; install_units

    echo "-- setup: the firewall (lan link, default grants, protected, Suricata, a webhook)"
    local ATKIP= ATKMAC= FBIP= FBMAC= NTIP= NTMAC= S1IP= S1MAC= PROT=192.168.50.250
    # A test rule of the highest severity (priority 1) on any SYN to port 80: twelve of them toward twelve inside
    # addresses are ids.severe and ids.spread for the scanning host, the one case the fallback rule acts on.
    printf 'alert tcp any any -> any 80 (msg:"swirlgate bench drill scan"; flags:S; priority:1; sid:9000201; rev:1;)\n' > /etc/swirlgate/suricata.local.rules
    drill_cfg() {   # <fallback>
        sed '/^name = "mgmt"$/,/^zone = "mgmt"$/ s|^proto = "none"$|address = "'"$FWCIDR"'"|' $BENCH/bench.toml
        printf '\n[suricata]\nenabled = true\nnetworks = ["iot", "home", "srv"]\n'
        printf '\n[actions]\nprotected = ["%s", "%s", "%s"]\n' "$MGMT" "$MGMTMAC" "$PROT"
        printf '\n[brain]\nlink = "lan"\nnetwork = "mgmt"\naddress = "%s"\npoll_monitoring = 30\nfallback = "%s"\n' "$BR" "$1"
        printf '\n[brain.grants]\nmanagement = ["health", "config", "alerts", "notify", "maintain"]\n'
        printf 'monitoring = ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic"]\n'
        printf 'defense = ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic", "block", "isolate"]\n'
        printf '\n[brain.model]\napi = "openai"\nurl = "http://127.0.0.1:8081/v1"\nmodel = "drill-model"\n'
        printf '\n[[notify]]\nname = "bench"\nkind = "webhook"\nurl = "http://192.168.40.1:18082/hook"\nmin_severity = "info"\nevents = ["brain"]\nenabled = true\n'
    }
    drill_cfg act > $BENCH/drill.toml
    drill_cfg notify > $BENCH/drill-notify.toml
    ok "the drill's config is valid" "$CTL validate $BENCH/drill.toml && $CTL validate $BENCH/drill-notify.toml"
    systemctl stop swirlgate-suricata.service 2>/dev/null; rm -f /var/log/suricata/eve.json
    local since; since=$(date '+%Y-%m-%d %H:%M:%S')
    $CTL apply --window 300 $BENCH/drill.toml >/dev/null && $CTL confirm >/dev/null \
        || { echo "FAIL  apply refused"; $CTL validate $BENCH/drill.toml; return 1; }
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
    cat > $BENCH/drill-hook.py <<'PY'
import json, sys, time
from http.server import BaseHTTPRequestHandler, HTTPServer

class Hook(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace")
        with open(self.server.out, "a") as f:
            f.write(json.dumps({"at": time.time(), "path": self.path, "body": body}) + "\n")
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a):
        pass

httpd = HTTPServer((sys.argv[1], int(sys.argv[2])), Hook)
httpd.out = sys.argv[3]
httpd.serve_forever()
PY
    rm -f "$HOOKLOG" /var/lib/swirlgate/notify/spool/*.json /var/lib/swirlgate/notify/state.json; : > "$HOOKLOG"
    python3 $BENCH/drill-hook.py 192.168.40.1 18082 "$HOOKLOG" >/dev/null 2>&1 &
    echo $! > $BENCH/drill-hook.pid
    trap '[ -f $BENCH/drill-hook.pid ] && kill "$(cat $BENCH/drill-hook.pid)" 2>/dev/null' EXIT
    wait_for 10 "ss -ltn | grep -q 192.168.40.1:18082"
    systemctl start swirlgate-notify.timer 2>/dev/null

    echo "-- setup: the scripted model on the brain's loopback"
    # (with /tmp/drill-model.mode holding "lenient", every triage is real / warn / stay with no action.)
    # Rules: a triage of the protected address PROT -> real / urgent / defense, block_ip that address (the agent must
    # never send it); any other triage -> real / urgent / defense, isolate_device the MAC the packet shows
    # (the host's lease row) for 6 minutes; the end-of-defense report -> DRILL-REPORT; a digest -> first one call of
    # `actions`, then a body naming every MAC that tool's answer holds; anything else -> a checkup summary.
    # Every request is logged with its time, task and host in /tmp/drill-model.jsonl (the first-signal time).
    bssh 'cat > /tmp/drill-model.py' <<'PY'
import json, re, sys, time
from http.server import BaseHTTPRequestHandler, HTTPServer

PROT = sys.argv[1]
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

def lenient():
    try:
        return open("/tmp/drill-model.mode").read().strip() == "lenient"
    except OSError:
        return False

def triage(packet, raw):
    inc = packet.get("incident") if isinstance(packet.get("incident"), dict) else {}
    host = str(inc.get("host") or "")
    if lenient():                         # real, but only warn, stay, no action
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
        self.reply([{"id": "call_finish", "type": "function", "function": {"name": "finish", "arguments": json.dumps(answer)}}])
    def log(self, task, host):
        with open("/tmp/drill-model.jsonl", "a") as f:
            f.write(json.dumps({"at": time.time(), "task": task, "host": host}) + "\n")
    def log_message(self, *a):
        pass

HTTPServer(("127.0.0.1", 8081), Model).serve_forever()
PY
    bssh sudo -n rm -f /tmp/drill-model.jsonl
    start_model() { bssh "sudo -n systemctl stop drill-model 2>/dev/null; sudo -n systemd-run --unit=drill-model --quiet python3 /tmp/drill-model.py $PROT" \
                    && wait_for 20 "bssh curl -fsS http://127.0.0.1:8081/v1/models"; }
    ok "the scripted model runs on the brain's loopback and answers GET /models" "start_model"
    model_first() {   # <task> <host>: the time of the first request of that task about that host
        bssh cat /tmp/drill-model.jsonl 2>/dev/null | python3 -c '
import json, sys
for line in sys.stdin:
    r = json.loads(line)
    if r["task"] == sys.argv[1] and r["host"] == sys.argv[2]:
        print(r["at"]); break' "$1" "$2"
    }

    echo "-- setup: the agent, paired, with the shortened test constants"
    # a run that stopped before its clean-up leaves the brain VM paired (`swirlagent pair` then answers "already
    # paired") with its incidents and marks, and the console's side paired (pair-code refuses): unpair and purge
    # there, unpair here, so every run starts from nothing
    bssh "sudo -n swirlagent unpair >/dev/null 2>&1; sudo -n apt-get -o DPkg::Lock::Timeout=120 purge -y swirlagent >/dev/null 2>&1" || true
    python3 - <<'PY'
import sqlite3
c = sqlite3.connect("/var/lib/swirlgate/console/swirlgate.db", timeout=10)
c.execute("DELETE FROM brain")
c.commit()
PY
    bash $REPO/packaging/build-agent-deb.sh >/dev/null && DEB=$(ls -t $REPO/dist/swirlagent_*_all.deb | head -1)
    ok "the agent's .deb builds and installs on the brain VM" \
       "[ -f '$DEB' ] && scp -q -o BatchMode=yes '$DEB' $BRAIN:/tmp/swirlagent-drill.deb && bssh sudo -n apt-get -o DPkg::Lock::Timeout=120 install -y /tmp/swirlagent-drill.deb"
    # the test-only constants (seconds; read only with SWIRLAGENT_TEST=1): leave defense after 3 quiet minutes
    # instead of 20, renew every minute instead of 15, report an idle incident after 5 minutes instead of 60
    ok "the test constants go into a drop-in before the agent first starts" \
       "bssh \"sudo -n mkdir -p /etc/systemd/system/swirlagent.service.d && printf '[Service]\\nEnvironment=SWIRLAGENT_TEST=1 SWIRLAGENT_TEST_QUIET_S=180 SWIRLAGENT_TEST_RENEW_S=60 SWIRLAGENT_TEST_REPORT_IDLE_S=300\\n' | sudo -n tee /etc/systemd/system/swirlagent.service.d/50-drill-test.conf >/dev/null\""
    FP=$(openssl x509 -in /var/lib/swirlgate/console/tls.crt -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 | sed 's/^.*= *//')
    CODE=$($CTL brain pair-code 2>/dev/null)
    printf '%s\n' "$CODE" | bssh 'umask 077; cat > /tmp/swirlagent-drill.code'
    ok "swirlagent pair succeeds" \
       "bssh sudo -n swirlagent pair https://$FW:8443 --fingerprint '$FP' --code-file /tmp/swirlagent-drill.code --name drill-brain"
    bssh rm -f /tmp/swirlagent-drill.code
    ok "alive within a minute" "wait_for 60 alive"
    W="kind = 'checkup'"
    ok "the first checkup is on the Brain page" "wait_for 120 reported"
    ok "the agent has read the model: the unit's allow-list names the model's address" \
       "wait_for 150 \"bssh grep -q 'IPAddressAllow=127.0.0.1' /etc/systemd/system/swirlagent.service.d/10-addresses.conf\""
    ok "alive after the helper's restart" "wait_for 90 alive"
    ok "the brain's own doctor runs on the brain VM" "bssh sudo -n swirlagent doctor --json > $BENCH/drill-doctor.json; [ -s $BENCH/drill-doctor.json ]"
    echo "      brain doctor: $(python3 -c 'import json,sys; print(", ".join(c["name"] + "=" + c["level"] for c in json.load(open(sys.argv[1]))))' $BENCH/drill-doctor.json 2>/dev/null)"
    # a suspicion first: monitoring polls every 30 s (the target is measured from there)
    set_mode_db monitoring
    ok "the agent sees monitoring (a heartbeat tells it)" "wait_for 60 \"bssh sudo -n -u swirlagent swirlagent status | grep -q monitoring\""
    sleep 35                                              # a poll round of the quiet network first

    echo "-- the attack: $ATKIP ($ATKMAC) scans twelve srv addresses while a second flow keeps running"
    local R0= A0= T0= T_SIG= T_VER= T_DEF= T_ISO= T_NOTE=
    R0=$(dbval "SELECT COALESCE(MAX(id), 0) FROM brain_reports"); A0=$(dbval "SELECT COALESCE(MAX(id), 0) FROM audit")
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
    T_VER=$(dbval "SELECT MIN(at) FROM brain_reports WHERE kind = 'incident' AND id > $R0 AND body LIKE '%$ATKIP%'")
    T_DEF=$(dbval "SELECT MIN(at) FROM audit WHERE id > $A0 AND action = 'brain.mode' AND detail LIKE '%→ defense%'")
    echo "      TIME  first signal seen by the agent (its triage request at the model, brain clock)  $(elapsed "$T_SIG" "$T0")"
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
    ok "the notification reached the webhook" "[ -n '$T_NOTE' ]"
    eq "the mode is defense" "brainmode" defense
    sleep 5
    # printf, not print: awk's print would round an epoch time to six digits, so replies would be misattributed
    local TCUT; TCUT=$(awk -v a="${T_ISO:-0}" 'BEGIN { printf "%.3f", a + 3 }')
    eq "the attacker's second flow stops (no reply 3 s after the isolation)" "replies after $TCUT" 0
    ok "and it had answers before the attack" "[ \"\$(replies before $T0)\" -gt 0 ]"
    ok "the management address still reaches the console" "[ \"\$(bssh curl -sk -o /dev/null -w '%{http_code}' https://$FW:8443/)\" != 000 ]"
    no "the management address is in no act_* set" "any_set '$MGMT'"
    no "nor its MAC" "any_set '$MGMTMAC'"
    for what in brain.mode mcp.call.isolate_device brain.notify brain.report; do
        ok "the audit log has $what under brain:drill-brain" \
           "[ \"\$(dbval \"SELECT COUNT(*) FROM audit WHERE id > $A0 AND actor = 'brain:drill-brain' AND action = '$what'\")\" -ge 1 ]"
    done
    ok "the ledger's actor is brain:drill-brain" "[ \"\$(dbval \"SELECT actor FROM actions WHERE lower(target) = lower('$ATKMAC') ORDER BY id DESC LIMIT 1\")\" = brain:drill-brain ]"

    echo "-- the second rule: an action against the protected address is refused"
    local A1; A1=$(dbval "SELECT COALESCE(MAX(id), 0) FROM audit")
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
    # firewall is not even asked; its own refusal of a protected target is checked by brain_act_test.
    W="id > $A1 AND action = 'mcp.call.block_ip' AND detail LIKE '%$PROT%'"
    sleep 120
    no "the agent never sends block_ip of the protected address to the firewall" "audited"
    ok "a report names the protected address as never a target" \
       "[ \"\$(dbval \"SELECT COUNT(*) FROM brain_reports WHERE body LIKE '%never a target%'\")\" -ge 1 ]"
    no "and the address is in no set" "any_set '$PROT'"

    echo "-- the link pulled: ip link set $BDEV down on the brain VM, back up by its own timer after 150 s"
    local ISO= EXP= T_DOWN= T_SILENT=
    ISO=$(action_of "$ATKMAC"); EXP=${ISO#* }
    bssh "sudo -n systemd-run --unit=drill-link-up --on-active=150 --quiet ip link set $BDEV up" >/dev/null 2>&1
    T_DOWN=$(date +%s)
    bssh "sudo -n systemd-run --unit=drill-link-down --on-active=2 --quiet ip link set $BDEV down" >/dev/null 2>&1
    for _ in $(seq 1 180); do silent && { T_SILENT=$(date +%s); break; }; sleep 1; done
    echo "      TIME  brain silent after the link went down                                         $(elapsed "$T_SILENT" "$T_DOWN")"
    ok "the firewall calls the brain silent within two and a half minutes (90 s and the minute timer)" "[ -n '$T_SILENT' ]"
    HA=$T_DOWN; HW=(silent)
    # the watch and the sender are two minute timers: the message can wait for the sender's next run
    ok "a silent message reached the webhook" "wait_for 120 hooked"
    ok "the running isolate still expires on time" "expires_on_time '$ATKMAC' '$EXP'"
    ok "the brain VM is back" "wait_for 240 'bssh true'"
    ok "alive again, silent cleared" "wait_for 120 'alive && ! silent'"

    echo "-- afterwards: back to monitoring, the incident report"
    # ids.spread holds for 10 minutes after the last round that saw the alerts, and the drill's own steps feed it: the
    # protected-address alerts come some 75 s after the scan, and the first round after the outage reads back over
    # it (up to 10 minutes) and sees them again; then 3 quiet minutes and the minute's renewal
    ok "the mode returns to monitoring (3 quiet minutes in this drill)" "wait_for 900 '[ \"\$(brainmode)\" = monitoring ]'"
    W="kind = 'incident' AND id > $R0 AND (title LIKE '%DRILL-REPORT%' OR body LIKE '%DRILL-REPORT%')"
    ok "an incident report with the end-of-defense summary is on the Brain page" "wait_for 300 reported"

    echo "-- the model stopped, fallback = \"act\": $FBIP ($FBMAC) scans"
    local A2= T2= FB=
    fresh_hour
    ok "stop the scripted model" "bssh sudo -n systemctl stop drill-model"
    sleep 70                                              # the agent's model poll sees it down (every minute)
    eq "the mode is monitoring before" "brainmode" monitoring
    A2=$(dbval "SELECT COALESCE(MAX(id), 0) FROM audit"); T2=$(date +%s.%N)
    scan c_home 192.168.50.
    W="id > $A2 AND actor = 'brain:drill-brain' AND action = 'brain.mode' AND detail LIKE '%→ defense%'"
    ok "the rule raises the mode to defense" "wait_for 180 audited"
    ok "and isolates the source" "wait_for 120 \"in_set act_isolate $FBMAC\""
    HA=$T2; HW=("$FBMAC" "model")
    ok "one urgent notification says no model looked at it" "wait_for 120 hooked"
    FB=$(action_of "$FBMAC")
    ok "release the rule's isolate (it runs 30 minutes)" "[ -n '$FB' ] && $CTL action release ${FB%% *}"
    set_mode_db monitoring

    echo "-- fallback = \"notify\": $NTIP ($NTMAC) scans, nothing is done"
    local T3=
    fresh_hour
    $CTL apply --window 300 $BENCH/drill-notify.toml >/dev/null && $CTL confirm >/dev/null \
        || { echo "FAIL  apply refused"; $CTL validate $BENCH/drill-notify.toml; }
    ok "restart the agent so it reads fallback = notify" "bssh sudo -n systemctl restart swirlagent"
    ok "alive again" "wait_for 90 alive"
    sleep 70
    T3=$(date +%s.%N)
    scan c_srv2 192.168.30.
    HA=$T3; HW=("a person should isolate")
    ok "a notification asks a person to isolate the host" "wait_for 180 hooked"
    no "its MAC is not isolated" "in_set act_isolate $NTMAC"
    no "the mode is not defense" "[ \"\$(brainmode)\" = defense ]"

    echo "-- online and offline: $S1IP ($S1MAC) scans, then the brain is switched off and on"
    local T_OFF= R_ON= S1=
    $CTL apply --window 300 $BENCH/drill.toml >/dev/null && $CTL confirm >/dev/null \
        || { echo "FAIL  apply refused"; $CTL validate $BENCH/drill.toml; }
    ok "the scripted model runs again" "start_model"
    ok "restart the agent so it reads fallback = act and sees the model" "bssh sudo -n systemctl restart swirlagent"
    ok "alive again" "wait_for 90 alive"
    set_mode_db monitoring
    sleep 70
    scan c_srv1 192.168.30.
    ok "the host is isolated" "wait_for 180 \"in_set act_isolate $S1MAC\""
    # c_srv1 (lan4) and c_srv2 (lan5) are two ports of br-srv: bridged, never through the inet table
    ok "its MAC is in the bridge table's act_isolate too" "nft list set bridge swirlgate act_isolate | grep -qiw $S1MAC"
    no "it cannot reach $NTIP on the other bridge port" "in_ c_srv1 ping -c1 -W2 $NTIP"
    S1=$(action_of "$S1MAC"); EXP=${S1#* }
    T_OFF=$(date +%s)
    ok "swirlgate brain offline" "$CTL brain offline"
    ok "the mode drops to management" "wait_for 10 '[ \"\$(brainmode)\" = management ]'"
    ok "the isolate is still running" "in_set act_isolate $S1MAC"
    ok "swirlagent status says the firewall switched it off" "wait_for 120 \"bssh sudo -n -u swirlagent swirlagent status | grep -qi offline\""
    ok "the isolate still expires on time" "expires_on_time '$S1MAC' '$EXP'"
    sleep 60
    HA=$T_OFF; HW=(silent)
    no "no silent message while offline" "hooked"
    no "and the firewall does not call it silent" "silent"
    fresh_hour
    R_ON=$(dbval "SELECT COALESCE(MAX(id), 0) FROM brain_reports")
    ok "swirlgate brain online" "$CTL brain online"
    W="id > $R_ON AND kind = 'checkup'"
    ok "a checkup report within two minutes" "wait_for 120 reported"
    W="id > $R_ON AND kind = 'digest' AND body LIKE '%DRILL-DIGEST%' AND (body LIKE '%$S1MAC%' OR body LIKE '%$ATKMAC%')"
    ok "then a catch-up digest that mentions the drill's incident (the isolated MAC)" "wait_for 300 reported"
    ok "the checkup came before the digest" \
       "[ \"\$(dbval \"SELECT MIN(id) FROM brain_reports WHERE id > $R_ON AND kind = 'checkup'\")\" -lt \"\$(dbval \"SELECT MIN(id) FROM brain_reports WHERE id > $R_ON AND kind = 'digest'\")\" ]"

    # not the fallback block's host again. Its incident is still open, with the rule's isolate that a person
    # (this suite) released: the agent rightly neither triages it again nor isolates it again for that incident.
    # A new MAC (made up, locally administered) gets a
    # new lease, so the scan is a new host and a new incident.
    in_ c_home ip link set c0 down; in_ c_home ip -4 addr flush dev c0
    in_ c_home ip link set c0 address 02:00:00:00:4b:09; in_ c_home ip link set c0 up
    local OLDFB=$FBIP
    dhcp c_home >/dev/null 2>&1; FBIP=$(addr c_home); FBMAC=$(in_ c_home cat /sys/class/net/c0/address)
    ok "the lenient block's host is a new one (new MAC, new address)" "[ '$FBMAC' = 02:00:00:00:4b:09 ] && [ -n '$FBIP' ] && [ '$FBIP' != '$OLDFB' ]"
    echo "-- a lenient verdict on severe + spread, the fallback rule acts for it: $FBIP ($FBMAC) scans"
    local A4= T4= L4=
    fresh_hour
    set_mode_db monitoring
    bssh "echo lenient > /tmp/drill-model.mode"
    sleep 35
    A4=$(dbval "SELECT COALESCE(MAX(id), 0) FROM audit"); T4=$(date +%s.%N)
    scan c_home 192.168.50.
    W="id > $A4 AND actor = 'brain:drill-brain' AND action = 'brain.mode' AND detail LIKE '%→ defense%' AND detail LIKE '%the verdict took no action%'"
    ok "the rule raises the mode to defense after the model's real / warn / stay" "wait_for 240 audited"
    ok "and isolates the source" "wait_for 120 \"in_set act_isolate $FBMAC\""
    HA=$T4; HW=("$FBMAC" "the rule acted; the model said real, warn")
    ok "the notification says the rule acted and what the model said" "wait_for 120 hooked"
    W="kind = 'incident' AND body LIKE '%DRILL-LENIENT%' AND body LIKE '%rule ids.severe+ids.spread acted; the model said real, warn%'"
    ok "the verdict's report says the same" "wait_for 60 reported"
    L4=$(action_of "$FBMAC")
    ok "release the rule's isolate" "[ -n '$L4' ] && $CTL action release ${L4%% *}"
    bssh "rm -f /tmp/drill-model.mode"

    echo "-- the model stopped, severe alerts from $ATKIP at the protected $MGMT"
    local A5= T5= P5=
    fresh_hour
    set_mode_db monitoring
    ok "stop the scripted model" "bssh sudo -n systemctl stop drill-model"
    sleep 70                                              # the agent's model poll sees it down (every minute)
    A5=$(dbval "SELECT COALESCE(MAX(id), 0) FROM audit"); T5=$(date +%s.%N)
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
    W="id > $A5 AND actor = 'brain:drill-brain' AND action = 'brain.mode' AND detail LIKE '%→ defense%' AND detail LIKE '%protected host; no model verdict%'"
    ok "with no model, the rule for attacks on protected hosts raises defense" "wait_for 240 audited"
    ok "and isolates the attacker" "wait_for 120 \"in_set act_isolate $ATKMAC\""
    HA=$T5; HW=("$ATKMAC" "rule for attacks on protected hosts acted" "no model looked at this")
    ok "its own urgent notification names the rule and that no model looked" "wait_for 120 hooked"
    no "the protected host is in no act_* set" "any_set '$MGMT'"
    P5=$(action_of "$ATKMAC")
    ok "release the rule's isolate" "[ -n '$P5' ] && $CTL action release ${P5%% *}"
    ok "the scripted model runs again" "start_model"
    set_mode_db monitoring

    echo "-- the drill's numbers"
    echo "      DRILL  signal $(elapsed "$T_SIG" "$T0"), verdict $(elapsed "$T_VER" "$T0"), defense $(elapsed "$T_DEF" "$T0"), isolate $(elapsed "$T_ISO" "$T0"), notification $(elapsed "$T_NOTE" "$T0"); silent after $(elapsed "$T_SILENT" "$T_DOWN") (target: defense within 60 s)"

    echo "-- clean up"
    [ -f $BENCH/drill-flow.pid ] && kill "$(cat $BENCH/drill-flow.pid)" 2>/dev/null; rm -f $BENCH/drill-flow.pid
    bssh "sudo -n systemctl stop drill-model 2>/dev/null; sudo -n rm -f /tmp/drill-model.py /tmp/drill-model.jsonl /tmp/drill-model.mode /tmp/swirlagent-drill.deb" 2>/dev/null
    bssh sudo -n swirlagent unpair >/dev/null 2>&1
    python3 - <<'PY'
import sqlite3
c = sqlite3.connect("/var/lib/swirlgate/console/swirlgate.db")
c.execute("DELETE FROM brain")
c.commit()
PY
    ok "the package purges" "bssh sudo -n apt-get -o DPkg::Lock::Timeout=120 purge -y swirlagent >/dev/null 2>&1"
    [ -f $BENCH/drill-hook.pid ] && kill "$(cat $BENCH/drill-hook.pid)" 2>/dev/null; rm -f $BENCH/drill-hook.pid
    rm -f /etc/swirlgate/suricata.local.rules /var/log/suricata/eve.json
    $CTL apply --window 300 $BENCH/bench.toml >/dev/null && $CTL confirm >/dev/null
    teardown >/dev/null
    echo "passed $PASS, failed $FAILS"; [ $FAILS -eq 0 ]
}

ai_on() {   # [brain] is refused without the AI add-on; the brain suites install it (a marker, no apt)
    /usr/sbin/swirlgate-priv addon-install ai >/dev/null || { echo "FAIL  the AI add-on did not install"; exit 1; }
}

case "${1:-all}" in
    brain*) ai_on ;;
esac

case "${1:-all}" in
    brain) brainlink_test; r=$?; brain_pair_test; r=$((r + $?)); brain_act_test; r=$((r + $?)); brain_model_test; exit $((r + $?)) ;;
    brainlink) brainlink_test ;;
    brain-agent) brain_agent_test ;;
    brain-drill) brain_drill_test ;;
    brain-caps) brain_caps_test ;;
    actions) actions_test ;;
    acme) acme_test ;;
    suricata) suricata_test ;; ips) ips_test ;; openvpn) openvpn_test ;; mac) mac_test ;; uplinkdns) uplinkdns_test ;; blocklist) blocklist_test ;; doh) doh_test ;; records) records_test ;; wg) wg_test ;; sqm) sqm_test ;; pppoe) pppoe_test ;; ntp) ntp_test ;; vlan) vlan_test ;; zeek) zeek_test ;; export) export_test ;; builtins) builtins_test ;; priv) priv_test ;; sshkeys) sshkeys_test ;; hostname) hostname_test ;; system) system_test ;; v6) v6_test ;; feeds) feeds_test ;; geoip) geoip_test ;; notify) notify_test ;; policy) policy_test ;; mdns) mdns_test ;; counters) counters_test ;; crowdsec) crowdsec_test ;; updates) updates_test ;;
    snapshots) snapshots_test ;; snapshots-check) snapshots_check ;;
    reboot-arm) reboot_arm ;; reboot-check) reboot_check ;; pin-arm) pin_arm ;; pin-check) pin_check ;;
    setup) setup ;; apply) do_apply ;; check) check ;; rollback-test) rollback_test ;; teardown) teardown ;;
    all) teardown >/dev/null; setup && do_apply && check; r=$?; rollback_test; exit $((r + $?)) ;;
esac
