#!/usr/bin/env bash
# End-to-end lab: three QEMU VMs joined by UDP socket links (no root needed).
#
#   [client]  ──LAN 10004<->10003──  [leatos]  ──WAN 10005<->10006──  [ISP]
#   Alpine, DHCP client              192.168.1.1 / DHCP from ISP        203.0.113.1
#   runs all checks                  DHCP srv, DNS, NAT, firewall       udhcpd, httpd, dnsd
#
# The client (lab/client/init) checks LAN services (DHCP, DNS zone,
# upstream DNS via the ISP, cache prefetch, serve-stale) and forwarding (TCP/ICMP through NAT, NATed
# source, traceroute = TTL + ICMP-error NAT, 20 connections, firewall probe
# from the ISP side, a forged LAN source dropped as "spoofed": negative
# control LAB_ROUTER_ARGS=lan_antispoof=0; NAT source ports kept: negative
# control LAB_ROUTER_ARGS=nat_keep_ports=0; martians dropped: negative
# control LAB_ROUTER_ARGS=fw_martians=0), printing "LAB PASS/FAIL" lines.
# Exit code 0 = all checks passed.
#
#   LAB_VERBOSE=1        print all three consoles
#   LAB_PCAP_DIR=dir     capture router WAN/LAN traffic to pcap
#   LAB_KEEP_LOGS=1      keep console logs (path printed)
#   LAB_TIMEOUT=210      seconds before giving up
#   LAB_EXPECT_UP_CORE=N the core dp_up must run on (default 2 with
#                        QEMU_SMP >= 4, 1 with 3, else 0)
#   LAB_EXPECT_DOWN_CORE=N the core dp_down must run on (default 1 with
#                        QEMU_SMP >= 4, else 0)
#   LAB_SWARM_UP_KBIT=20000 the upload rate during a LAB_SWARM run
#   Set by the script itself (internal): LAB_LAN_PORT, LAB_LAN_PEER,
#                        LAB_WAN_PORT and LAB_LAN_PORTS (UDP link ports handed to
#                        scripts/qemu-run.sh; LAB_LAN1_PORT = the first), LAB_INITRD_KEA (the ISP initrd
#                        gets Kea, for LAB_IPV6)
#   QEMU_ACCEL=tcg       run without hardware acceleration
#   LEATOS_ARCH=x86_64  run the x86_64 router kernel (QEMU q35, TCG); the
#                        client and ISP VMs stay aarch64
#   LEATOS_BOOT=uefi    x86_64 router booted from an build-image.sh --uefi image under
#                        OVMF (leatos-efi, docs/uefi-and-pie.md), ROUTER_ARGS in its
#                        \boot\cmdline; the modes that seed a store (LAB_GUEST,
#                        LAB_DOT, LAB_WG, ...) are refused: the image's own store
#                        would be used instead
#   LAB_SHAPE_KBIT=10000 router shapes both directions at this rate and the
#                        client checks throughput + latency under load
#                        (0 = unshaped router, shaping checks skipped)
#   LAB_ACK=1            asymmetric line for CAKE's ACK filter: upload shaped
#                        at LAB_ACK_UP_KBIT (150) with ack_filter=1, download
#                        at LAB_SHAPE_KBIT; the client runs only the download
#                        (its ACKs, ~230 kbit/s, queue on the upload), the
#                        router must drop redundant ACKs and the download
#                        must arrive whole. With LAB_IPV6=1 also for an IPv6
#                        download. Negative control LAB_ACK_FILTER=0
#   LAB_SWARM=N          a torrent-like download (apu4, 2026-11-21): the
#                        download shaped at LAB_SWARM_KBIT (98000, the home
#                        line), the client opens N parallel HTTP downloads
#                        (256 when N=1; HVF: TCG cannot reach the rate) with MTU LAB_SWARM_MTU (680: small
#                        packets) for LAB_SWARM_SECS (15) and checks that the
#                        ingress queue's drops come from the AQM, overflow
#                        drops at most LAB_SWARM_OVF (10) percent; the usual
#                        shaping phase is skipped. Negative control
#                        LAB_ROUTER_ARGS=queue_pkts=384 (the old limit: the
#                        queue fills by packet count, overflow decides)
#   LAB_TRAFFIC=1        traffic per device (docs/traffic.md): the router with
#                        traffic=1; what the client loads and uploads must be
#                        in /api/traffic, up to 6 % more (headers), under the
#                        client's name. The router has a data partition from
#                        before there was a traffic area: added there, and after
#                        a reboot the amounts must still be there; deleted,
#                        the host finds the area all zeros.
#                        Negative controls LAB_ROUTER_ARGS=traffic=0 (nothing)
#                        and LAB_TRAFFIC_DATA=0 (no data partition: gone after
#                        the reboot)
#   LAB_FLOOD=1          a UDP download that ignores drops (iperf3 -u -R from
#                        the ISP) at LAB_FLOOD_LOAD (130) percent of the shaped
#                        download (LAB_SHAPE_KBIT) for LAB_FLOOD_SECS (15),
#                        pings alongside: >= 60 % of the rate must arrive and
#                        the pings pass (<= 10 % lost, <= 100 ms); the usual
#                        shaping phase is skipped. Negative control
#                        LAB_ROUTER_ARGS=ingress_failsafe=0 (the ingress
#                        shaper before 2026-12-05: delivery collapses)
#   LAB_UPLOAD=N         N parallel TCP uploads for LAB_UPLOAD_SECS (30) through
#                        the upload shaped at LAB_UPLOAD_KBIT (18000, the home
#                        line; download 98000), as macOS networkQuality on the
#                        apu4 (2026-11-23); info only: prints the router's
#                        qdisc wan0 lines (max sojourn, drops); the usual
#                        shaping phase is skipped
#   LAB_UPLOAD_WG=1      with LAB_WG=1: those uploads go through the WireGuard
#                        tunnel to the peer's sink (10.99.0.2), for comparing
#                        the WAN queue with tunnel packets against plain ones
#   LAB_BIDIR=N          N downloads + N uploads at once for LAB_BIDIR_SECS
#                        (20), unshaped: both datapath cores on the same
#                        NICs; info only (rates, packets, nic_lock_waits,
#                        CPU per task), INVALID if a direction did not move;
#                        the usual shaping phase is skipped
#   LAB_NEIGH=1          neighbors (apu4, 2026-11-22: wired hosts lost
#                        packets every 5 min, DNS answers got lost):
#                        unshaped unless LAB_SHAPE_KBIT is set, router
#                        neigh_secs=10 (LAB_NEIGH_LIFETIME). The client pins
#                        the router's MAC, pings the router from
#                        LAB_NEIGH_HOSTS (40) addresses of its own, 3 rounds,
#                        without loss (round 1 = first contact: the
#                        answers wait in the datapath's neighbor table while
#                        it ARPs; rounds 2-3 find them resolved), then
#                        downloads for LAB_NEIGH_SECS (35) with no `neighbor`
#                        drops and some probes. Negative controls:
#                        LAB_ROUTER_ARGS=neigh_pending=0 (nothing waits:
#                        round 1 fails), LAB_ROUTER_ARGS=neigh_probe=0
#                        (forwarded fails). With LAB_GUEST(_LIVE)=1 and
#                        LAB_IPV6=1 also a readdress: the LAN's ULA prefix
#                        moved and back live, a fourth round loses nothing
#                        (its control was the old smoltcp path, removed).
#                        Conflicts: an ARP probe / claim for 192.168.1.1
#                        counted (lan_nd.conflicts), the router still
#                        answers; one for another address or from the
#                        router's own MAC not counted
#   LAB_EXPECT_KBIT=N    what the client expects (default: LAB_SHAPE_KBIT);
#                        set it with LAB_SHAPE_KBIT=0 as a negative control
#                        The web interface's origin checks run in every mode
#                        (docs/security-audit.md §5; the router always gets
#                        mgmt_pass=lab-pass): a rebound Host gets 421, a
#                        cross-site POST with Basic credentials 403, while
#                        the address, router.home.arpa and same-origin POSTs pass.
#                        Negative control LAB_ROUTER_ARGS=mgmt_origin=0
#                        (both refusal checks fail). Lockouts (§5 item 6):
#                        a second client address guesses wrong passwords
#                        while the client's own logs in (always answered),
#                        then holds 8 idle connections (the client's
#                        request is still answered, mgmt.throttle.evicted
#                        rises). Negative controls LAB_MGMT_SAME_SOURCE=1
#                        (the guesses come from the client's own address:
#                        its logins get 429) and LAB_ROUTER_ARGS=mgmt_evict=0
#                        (no free slot: the request is refused).
#                        DNS over TCP slots (§5 item 14): 8 idle
#                        connections to :53 from that address, the client's
#                        TCP query is still answered, dns.tcp.evicted rises;
#                        control LAB_ROUTER_ARGS=dns_tcp_evict=0. Security
#                        headers (§5 item 13): the page's CSP names its
#                        script's SHA-256, no framing, API answers
#                        default-src 'none' + nosniff; control
#                        LAB_ROUTER_ARGS=mgmt_csp=0
#                        Client ports (§5 item 7), from the WAN capture
#                        (always taken but in swarm mode): the ISP's UDP
#                        probes to unbound client ports and 68 get no ICMP
#                        unreachable (any code), upstream DNS queries use
#                        many ports. Negative controls LAB_ROUTER_ARGS=
#                        "fw_client_ports=0 udp_unbound_drop=0" and
#                        LAB_ROUTER_ARGS=dns_port_random=0
#                        (fw_client_ports=0 alone: the client's "wan client
#                        ports" check fails). Unbound UDP from the LAN, from
#                        the LAN capture: the client's probes to unbound
#                        router ports get no ICMP unreachable. Negative
#                        control LAB_ROUTER_ARGS=udp_unbound_drop=0
#                        Special-use names (proto_dns::special): the
#                        client's localhost, .onion, single-label and
#                        private reverse queries are answered by the router
#                        and none is in the WAN capture. Negative control
#                        LAB_ROUTER_ARGS=dns_special=0 (both checks fail)
#   LAB_ROUTER_ARGS="…"  extra router boot arguments, e.g. qdisc=codel (single
#                        CoDel queue: the negative control for the flow-
#                        isolation latency check), or dns_prefetch=0 (the
#                        negative control for the DNS prefetch check: a
#                        second forwarded query, no renewal), or dns_stale=0
#                        (the negative control for the serve-stale check:
#                        SERVFAIL with the ISP's DNS stopped), or
#                        dns_fail_cache=0 (the failure-cache check: the
#                        failed name is asked upstream again)
#   LAB_EXPECT_QUEUE_MS=N the WAN queue's worst delay the check allows, minus
#                        20 ms slack (default 100 = shaping.queue_ms's default;
#                        negative control LAB_ROUTER_ARGS=queue_ms=0)
#   LAB_EXPECT_ECN=U:D   ECN the check expects per direction (1 = marks, 0 =
#                        drops; default: derived from the router arguments,
#                        i.e. 0:1). Set it against the router's real setting
#                        as a negative control, e.g. LAB_ROUTER_ARGS=ecn=1
#                        with the default expectation.
#
#   LAB_VLAN=N           the ISP serves on 802.1Q VLAN N only and the router
#                        gets wan_vlan=N (after LAB_ROUTER_ARGS, so those win).
#                        Negative controls: LAB_ROUTER_ARGS=wan_vlan=0
#                        (untagged) or another VLAN must fail (no WAN lease).
#   LAB_BIG_PING=1472    ICMP data size of the client's full-size ping
#                        (1473 = fragmented: passes since fragments are
#                        forwarded; with LAB_ROUTER_ARGS=fw_frag=0 it is the
#                        negative control). The fragmented ping (-s 3000,
#                        fwd::frag) has fw_frag=0 as its negative control;
#                        over PPPoE the router splits its 1500 B fragments
#                        (fw_split=0: the negative control).
#                        With PPPoE the default is 1464 (MTU 1492; 1465 =
#                        too big for the session: the client's ping has DF,
#                        gets "fragmentation needed" and passes as fragments
#                        it cuts itself; LAB_ROUTER_ARGS=fw_frag=0 is then
#                        its negative control).
#   LAB_PPPOE=pap|chap|none  the ISP is a PPPoE access concentrator only (no
#                        DHCP; pppoe-server from the pinned packages, needs
#                        modloop) requiring PAP or CHAP; the router gets
#                        wan_mode=pppoe pppoe_user=leatos pppoe_pass=lab-secret
#                        (LAB_ROUTER_ARGS win). Checks: session up (router
#                        log), all client checks through it, and a reconnect
#                        after the ISP ends the session. Negative controls:
#                        LAB_ROUTER_ARGS=pppoe_pass=wrong or wan_mode=dhcp
#                        (no session, everything fails), LAB_PPPOE_KICK=stop
#                        (the ISP's server is stopped too: no reconnect).
#                        LAB_PPPOE_KICK=silent: the ISP's access concentrator
#                        crashes and restarts instead, losing the session
#                        without PADT or LCP Terminate: the router must
#                        notice by its LCP echoes (10 s x 5) and reconnect.
#                        Negative control: LAB_ROUTER_ARGS=pppoe_echo=0.
#                        Combines with LAB_VLAN=N (PPPoE on the VLAN).
#                        none: the ISP asks for no authentication and the
#                        router has no user name (wan_mode=pppoe only);
#                        negative control: LAB_PPPOE=pap
#                        LAB_PPPOE_ANON=1 (no user name against an ISP
#                        requiring PAP: no session).
#                        The ISP offers IPv6CP: the router negotiates it
#                        (IPv6 is on by default; with LAB_IPV6=1 it also
#                        runs IPv6 over the session, docs/ipv6.md step 4);
#                        with LAB_ROUTER_ARGS=ipv6=0 it logs the offer and
#                        rejects it. Negative control LAB_PPPOE_IPV6=0 (no
#                        offer: the IPv6CP check, or with ipv6=0 the offer
#                        check, fails).
#   LAB_WAN_LEASE=N      the ISP's DHCP leases last N s (e.g. 60): the router's
#                        own DHCP client (docs/local-stack.md step 2b) must
#                        renew during the run (client "wan_dhcp": a third
#                        reply taken) and never lose the lease. Negative
#                        control LAB_WAN_LEASE_STOP=1 (the ISP's DHCP server
#                        is stopped first: no renewal, the lease is lost).
#   LAB_WAN_LEASE_STOP=1 with LAB_WAN_LEASE: stop the ISP's DHCP server
#                        before the renewal (the negative control above).
#   LAB_WAN_MTU=N        the ISP's DHCP lease names the MTU N (option 26,
#                        1280-1500) and its link has it: the router must
#                        take N bytes and refuse N + 1 (DF).
#                        Negative control LAB_ROUTER_ARGS=wan_mtu=1500.
#   LAB_WAN_LEASE32=1    the ISP's DHCP leases are a /32, the gateway outside
#                        the subnet; every check runs over it. Negative
#                        control: a kernel before 2026-12-21 (the gateway's
#                        ARP replies ignored: nothing gets out).
#   LAB_WAN_STATIC=1     the ISP runs no DHCP server; the router gets
#                        wan_mode=static wan_ip=203.0.113.60/24
#                        wan_gw=203.0.113.1 wan_dns=203.0.113.1 (LAB_ROUTER_ARGS
#                        win). Checks: the router's static line and the ISP
#                        seeing 203.0.113.60 as the NATed source; all other
#                        checks run through it. The ISP's ARP for
#                        203.0.113.60 must be answered by the datapath
#                        (client "wan arp": medium ip, wan_nd.arp_replies
#                        rising; docs/local-stack.md step 2). Negative
#                        control: LAB_ROUTER_ARGS=wan_mode=dhcp (no address,
#                        everything fails).
#   LAB_GUEST=1          the router boots from a store (tools/leatstore) with a
#                        second network: VLAN 20 on lan0, 10.20.0.1/24, zone
#                        "guest" (input: DHCP, DNS, ping; forwards to the
#                        WAN only). The client adds eth0.20 (8021q from
#                        modloop) and checks: guest lease, guest -> ISP,
#                        DNS + ping to the router allowed, the router's web
#                        interface blocked, new connections to the main LAN
#                        refused (router firewall drop counter). Negative
#                        control: LAB_GUEST_ZONE=lan puts the network in the
#                        main zone, so the last two checks must fail.
#                        Rules (step 4): guest-ping-nas (accept ICMP from
#                        the guest to 192.168.1.10, which the zones refuse)
#                        and guest-no-isp-web (reject guest TCP 80 to the
#                        WAN); the client checks both through the rules'
#                        hit counters and the traffic. Negative control:
#                        LAB_GUEST_RULES=0 (config without them: both fail).
#                        Reject: the refused HTTP fails at once ("Connection
#                        refused": the router's RST) and the router's
#                        "rejected" counter rises; negative control
#                        LAB_GUEST_REJECT=drop (the rule drops: it times out).
#                        Recheck: a guest ping to the ISP stops when a live
#                        config takes the guest zone's internet away
#                        (tracked connections removed, "revoked" counter);
#                        negative control LAB_ROUTER_ARGS=fw_recheck=0.
#                        Port forward (step 5): lab-web, the WAN address
#                        :8080 -> the client's httpd (reserved at .100),
#                        with hairpin; the ISP fetches through it and the
#                        client through the WAN address. Negative control:
#                        LAB_FORWARD=0 (no forward: both fail).
#                        Forward target out: forward lab-src (WAN :8090 ->
#                        client :8090); a connection from the client's
#                        :8090 leaves from the WAN's :8090 (ISP
#                        cgi-bin/srcport reports the port); LAB_FORWARD=0
#                        fails it (a NAPT port). Such a connection survives
#                        a live config change elsewhere (a rule added while
#                        cgi-bin/slow idles 12 s); negative control
#                        LAB_FWD_CUT=1 (the rule rejects the ISP: it ends).
#                        Connection timeouts: [firewall.timeouts] udp =
#                        udp_stream = 5 s set live, 40 idle UDP flows to
#                        the ISP leave the conntrack count within 12 s;
#                        negative control LAB_CT_TIMEOUT=0 (not set: they
#                        stay).
#                        Anti-spoofing: the ISP opens a connection to the
#                        forward from the forged source 192.168.1.77
#                        (cgi-bin/spoof): dropped as "spoofed", forward
#                        hits unchanged; negative control
#                        LAB_ROUTER_ARGS=wan_antispoof=0.
#                        Redirect: lab-ntp sends NTP (UDP 123) to any outside
#                        server to 192.168.1.101 (a second address on the
#                        client, busybox ntpd -l); the client asks
#                        203.0.113.99 (no such host) from the main LAN and
#                        from the guest, both must be answered, and the
#                        redirect's hit counter must rise. Negative control:
#                        LAB_REDIRECT=0 (no redirect: both fail).
#                        LAB_REDIRECT=router: lab-ntp goes to the router
#                        itself (to = "router"): both queries answered from
#                        203.0.113.99 (nc's connected socket takes nothing
#                        else) with the router's stratum 2, hits and
#                        time.served rising. Negative control:
#                        LAB_ROUTER_ARGS=ntp_serve=0 (hits rise, no answer).
#                        With it lab-dns (tcp+udp 53, to = "router"): a
#                        query for router.home.arpa to 203.0.113.99 over UDP
#                        from both networks and over TCP from the main LAN,
#                        answered by the router as that server, lab-dns hits
#                        rising. Negative control: LAB_REDIRECT_DNS=0 (no
#                        lab-dns: no answers). With LAB_IPV6=1 NTP and DNS
#                        (UDP, TCP) over IPv6 too, to 2001:db8:53::99.
#                        DNS domain: the guest network has its own,
#                        guest.home.arpa (nested in the LAN's home.arpa); checks: the
#                        guest lease's domain, labguest.guest.home.arpa and
#                        router.guest.home.arpa resolve, labclient.guest.home.arpa is
#                        NXDOMAIN. Negative control: LAB_GUEST_DOMAIN=0
#                        (no domain line: the first three fail).
#   LAB_GUEST_IPV6=0     (with LAB_IPV6) the guest network with
#                        `ipv6 = false`: the router reports no IPv6 there,
#                        the client gets no SLAAC address on VLAN 20, and
#                        IPv6 it sends anyway (pings to ff02::2) is dropped
#                        as `unsupported`; the main
#                        LAN's IPv6 checks still pass. Negative control:
#                        LAB_GUEST_IPV6_CONTROL=1 (the store keeps IPv6 on:
#                        all three fail).
#   LAB_UNIFI=1          (implies LAB_GUEST=1) UniFi devices
#                        (docs/unifi-devices.md): [unifi] on, the guest zone
#                        without "unifi". The client reports as a USC-8 in
#                        factory state (TCP 8080: answered 404, listed) and
#                        announces another (UDP 10001, broadcast: listed);
#                        "unifi" is the router in the LAN's DNS, not in the
#                        guest's; a report from the guest is not answered.
#                        Negative control: LAB_UNIFI=0 ([unifi] off: name,
#                        report and announcement fail).
#   LAB_MDNS=1           (implies LAB_GUEST=1) mDNS across networks
#                        (docs/mdns.md): the guest zone allows "mdns" and
#                        the rule guest-printers reflects _ipp._tcp from
#                        guest to lan. The client announces a printer
#                        (_ipp._tcp + _ssh._tcp) on VLAN 20; checks: the
#                        router's counters (guest received, lan sent) and,
#                        on the LAN capture, the copy from 192.168.1.1 to
#                        224.0.0.251 with TTL 255 holding _ipp but not
#                        _ssh, plus the router's IGMP joins on both
#                        networks. With LAB_IPV6=1 the same over ff02::fb
#                        (the copy from the router's link-local address,
#                        hop limit 255). The discovery proxy (rule
#                        guest-printers-dns): from the LAN, the browse
#                        domain, the printer over unicast DNS in
#                        guest.home.arpa, nothing for _ssh, and a SRV it
#                        asks on the guest VLAN (the question on the wire).
#                        Negative answers: labbot.local announced with an A
#                        and only a link-local AAAA; its LAN copy holds the
#                        A and an NSEC, no AAAA; announced with only the
#                        link-local AAAA (no A), its copy is an NSEC that
#                        still lists A. A host outlives its SRV's TTL:
#                        labold.local announced with TTL 2 s, its A asked
#                        from the LAN 4 s later; the question must appear
#                        on the guest VLAN from 10.20.0.1.
#                        Negative control: LAB_MDNS_RULES=0 (both rules
#                        disabled: every mDNS check fails but the _ssh one).
#   LAB_DNS_VIEWS=1      (implies LAB_GUEST=1) split-horizon local DNS
#                        (docs/dns-views.md): dns.views = "firewall", a
#                        name with one address per network (split.home.arpa:
#                        .50 on each) and an override of a public name for
#                        the LAN only (files.isp.example -> the client).
#                        Checks: from the guest, labclient.home.arpa and its PTR
#                        are NXDOMAIN (the guest zone cannot reach the LAN)
#                        and the router's "hidden" counter rises, nas.home.arpa
#                        still resolves (rule guest-ping-nas reaches it);
#                        split.home.arpa answers per network (and its entries'
#                        hits in /api/status dns.hosts rise); files.isp.example
#                        is the client on the LAN and the ISP's answer on
#                        the guest network. Negative controls:
#                        LAB_DNS_VIEWS=0 (views "all": the hiding checks
#                        fail), LAB_DNS_HOSTS=0 (no [[dns.host]]: split,
#                        its hits and override fail), LAB_GUEST_RULES=0 (nas.home.arpa hidden).
#   LAB_BLOCK=1          (implies LAB_GUEST=1) DNS blocking
#                        (docs/dns-blocklists.md, M21 step 1): [dns.block]
#                        deny ads.lab.example (and below) and
#                        ntp.isp.example, allow ok.ads.lab.example.
#                        Checks: from the LAN ads.lab.example -> 0.0.0.0,
#                        x.ads.lab.example AAAA -> ::, from the guest
#                        x.y.ads.lab.example -> 0.0.0.0, ntp.isp.example ->
#                        0.0.0.0 while the router's own SNTP still syncs
#                        from it (the ntp check: router lookups are exempt),
#                        ok.ads.lab.example forwarded (allowed), the
#                        router's dns.block.blocked counter rises. Negative
#                        control: LAB_BLOCK=0 (no [dns.block]: the blocked
#                        checks fail).
#                        Blocklists (M21 step 3): the ISP serves
#                        https://lists.isp.example/blocklist-hosts.txt (for
#                        everyone; lists its own host) and
#                        blocklist-adblock.txt (networks = guest), the lab CA
#                        in dns.tls_ca. Checks: both lists load, from the
#                        LAN tracker.isp.example -> 0.0.0.0 / ::,
#                        x.tracker.isp.example not blocked (hosts entries are
#                        exact), adhost.isp.example resolves; from the guest
#                        x.adhost.isp.example -> 0.0.0.0, and so is
#                        metrics.isp.example, a CNAME to adhost.isp.example
#                        (the LAN gets its address); the list changed +
#                        POST /api/dns/block/update: later.isp.example
#                        blocked, tracker.isp.example resolves; the list
#                        gone (404): failed, its entries kept. Negative
#                        controls: LAB_BLOCK_LISTS=0 (no [[dns.blocklist]]),
#                        LAB_BLOCK_CA=0 (lab CA not trusted: the lists fail
#                        with a TLS error).
#                        Saved set (M22 step 5): the router's store has a
#                        data partition; once both lists load, the set is
#                        saved there (status "stored": "saved ... (slot A
#                        seq 1)"), and after the run the host decodes the
#                        record (leatstore data blocklist): both lists with
#                        their entries. Negative control: LAB_BLOCK_DATA=0
#                        (no data partition: both checks fail).
#   LAB_DNS_SERVERS=fail|slow|outage  two upstream DNS servers, 203.0.113.2 first,
#                        then 203.0.113.1 (docs/dns-upstreams.md; also with
#                        LAB_DOT=1, not with LAB_PORTS or LAB_IPV6). fail:
#                        the first vanishes; 12 new names must each resolve
#                        within 1 s, at most 5 queries may still go to it.
#                        Negative control LAB_ROUTER_ARGS=dns_order=fixed.
#                        slow: the first answers 60 ms late (a relay on the
#                        WAN link, scripts/lab/delay.py): the router must
#                        come to prefer the second within 170 s. Negative
#                        control LAB_ROUTER_ARGS=dns_measure=0. outage: the
#                        router loses its WAN address for a while; no name
#                        may fail at once (negative control: 16b141c785).
#   LAB_DOT=1            DNS over TLS, strict (docs/dns-over-tls.md): the
#                        router boots from a store with dns.tls, upstream
#                        203.0.113.1#dns.isp.example and a CA made for this
#                        run in dns.tls_ca; the ISP serves DoT (stunnel +
#                        dnsmasq) with that CA's certificate. Checks: the
#                        client resolves dot.isp.example (only the DoT
#                        server has it) but not plain.isp.example (only the
#                        plain dnsd has it), the router's connection came
#                        up (log), the ISP's DoT server saw the queries.
#                        With LAB_IPV6=1 the router's only upstream is
#                        [2001:db8:ffff::1]:853 (DoT over IPv6; negative
#                        control LAB_DOT_V6=0: the ISP's stunnel on IPv4
#                        only).
#                        Negative controls: LAB_DOT_NAME=wrong.example (name
#                        mismatch), LAB_DOT_CA=0 (lab CA not trusted: only
#                        Mozilla's roots) and LAB_ROUTER_ARGS=dns_tls=0
#                        (plain DNS to the same server): the checks fail,
#                        the first two without any plain DNS either.
#                        Key exchange: X25519MLKEM768 (post-quantum).
#                        Negative control LAB_DOT_KX=P-384 (what the ISP's
#                        stunnel accepts, as OpenSSL names it; also X25519,
#                        P-256): DNS works, only this check fails.
#                        Certificate dates before SNTP: checked against the
#                        battery-backed RTC on x86_64 (CMOS), at the
#                        certificate's issue time on aarch64 (no RTC); the
#                        check reads which from the router's log
#                        (LAB_EXPECT_DATES=rtc|issue|expired overrides).
#   LAB_WG=1             WireGuard (docs/wireguard.md §9): the router boots
#                        from a store with [wireguard] (wg0 10.99.0.1/24,
#                        keys made per run) and the ISP as its one peer
#                        (10.99.0.2, the kernel's wireguard on the ISP VM, a
#                        phone outside). Checks (client, through the ISP's
#                        cgi-bin/wg): the router answers ping on 10.99.0.1
#                        through the tunnel (handshake, its own stack), the
#                        ISP reaches the client through it (ping, TCP), and
#                        /api/status wg has the session with traffic. DNS
#                        for the peer: over UDP (IPv4 10.99.0.1 and IPv6
#                        fd00:99::1) and over TCP (big.isp.example, too big
#                        for UDP). Controls for those: the build before
#                        the tunnel's TCP listener and IPv6 replies (no
#                        answer); LAB_ROUTER_ARGS=dns_tcp=0 (TCP only).
#                        Negative controls, each failing those checks:
#   LAB_WG_KEY=wrong     the router expects another public key for the peer
#                        (no handshake)
#   LAB_WG_ALLOWED=0     the peer's allowed_ips exclude its address (the
#                        router drops it: wg.src counts)
#   LAB_WG_MTU=N         wireguard.mtu = N in the router's config. With
#                        LAB_WAN_MTU the client checks that the tunnel's MTU
#                        is the WAN's - 60; LAB_WG_MTU=1420 is its negative
#                        control.
#   LAB_WG_ZONE=closed   wg0 in a zone without forward_to (the router
#                        answers, the client does not)
#   LAB_WG_ZONE=peer-closed  wg0 in lan, the peer alone in that closed zone
#                        ([[wireguard.peer]] zone; fails like closed)
#                        Per-peer zone: LAB_WG_ZONE=peer puts wg0 in the
#                        closed zone and the peer in lan: every check must
#                        pass (with the peer's zone ignored it fails like
#                        closed).
#   LAB_WG_SECTION=0     no [wireguard] section (the WAN stays silent)
#                        Live peer change: with the session up, the client
#                        posts the config with a second peer added, then
#                        without it; the ISP's session must survive both
#                        (ping through the tunnel at once, no new
#                        handshake). LAB_WG_LIVE=psk, the control: the posts
#                        also give the ISP's peer a pre-shared key, which
#                        restarts its session (the ping fails); =0 skips.
#                        Then an old initiation: the ISP's peer gets a
#                        pre-shared key live, and its last initiation is sent
#                        again from another port; the router must not take
#                        it (routers before 2026-12-29 did: the peer's
#                        endpoint was the attacker's).
#   LAB_WG_UPLINK=on     the uplink (docs/wireguard-uplink.md), live: the
#                        ISP's peer becomes it; the client's fetch from the
#                        ISP's web server must come from 10.99.0.1, and from
#                        the WAN address again once it is off (default on;
#                        =control posts it without `uplink = true`: fails;
#                        =0 skips). While it is on, the ISP pings the router
#                        from 10.99.0.77, a tunnel address no peer has: no
#                        answer (it counts as the WAN's side); =wide gives the
#                        peer 10.99.0.64/26, so it is answered: that check
#                        fails.
#   LAB_WG_SITE=on       site-to-site (docs/wireguard-site.md), live: the
#                        ISP's peer gets 10.77.0.0/24 in its allowed IPs; the
#                        client's fetch from 10.77.0.1 must come with its own
#                        LAN address, and from the WAN address once it is
#                        gone (default on; =control posts without the
#                        subnet: fails; =0 skips).
#   LAB_WG_NAME=on       an endpoint by name (docs/wireguard-site.md §6),
#                        live: a peer for the ISP's second interface (wg1,
#                        no endpoint of its own) with endpoint
#                        wg2.isp.example:51821; the router must resolve it
#                        and start the session (wg1 records a handshake;
#                        default on; =control names a host that does not
#                        exist: fails; =0 skips).
#   LAB_WG_CLIENT=on     the router as one client of a VPN server
#                        (docs/wireguard-client.md), live: a peer for wg1 with
#                        address = 172.16.0.10, the only address wg1 takes;
#                        the session must start by itself, the client's fetch
#                        from 172.16.0.1 come from 172.16.0.10, the internet
#                        stay on the WAN (default on; =control posts it
#                        without the address: fails; =0 skips).
#                        Replay: when the client says, three of the ISP's
#                        data messages from the WAN capture are sent again
#                        (scripts/lab/wg-replay.py); the router must count
#                        them in wg.replay and decrypt none. Control:
#   LAB_WG_REPLAY_OFF=1  a router built with wg-replay-off (no replay window:
#                        the copies are decrypted again)
#                        Control: LEATOS_ARCH=x86_64
#                        QEMU_EXTRA="-rtc base=2040-01-01" with
#                        LAB_EXPECT_DATES=expired: an RTC far ahead must not
#                        break DNS (accepted until SNTP), and SNTP then
#                        sets the RTC ("rtc ... was N s off, set") and the
#                        check after the last write finds it within 100 ms.
#                        With LAB_ROUTER_ARGS=rtc_lab_phase=300 (the
#                        first write ticks 300 ms into the second, later
#                        ones without the divider reset: QEMU keeps the
#                        phase, as the apu4's RTC does) the router must
#                        conclude the phase is fixed and the check be
#                        within 550 ms (a first check within 100 ms:
#                        INVALID); control: also
#                        rtc_fixed_phase=0 (3 writes, then it stays off).
#   LAB_TCP_LOSS=N       a relay between the router's LAN and the client
#                        (scripts/lab/relay.py) drops N % of the TCP frames
#                        both ways (docs/own-tcp.md §5): the web page check
#                        must still get the page byte-exact. Valid only when
#                        the relay dropped frames and the router
#                        retransmitted (else INVALID). Negative control
#                        LAB_TCP_LOSS=100 (nothing gets through: it fails).
#                        No shaping phase, ECN or queue checks (the relay
#                        drops the forwarded TCP too).
#                        Always (relay or not): the web page check (the page
#                        against kernel/src/net/mgmt.html's SHA-256; also
#                        asked gzipped: unpacked, the same; with gzip;q=0:
#                        plain, the negotiation's control), /api/status
#                        ?since=SEQ&leases=0 (only new CPU samples, since
#                        echoed, no leases; control: the query ignored),
#                        /api/events (whole status, a line a second, a ping
#                        shown within 2 s; a SIGSTOPped reader cut: control
#                        LAB_ROUTER_ARGS=events_stall=0), a
#                        closed router port refused at once (RST; negative
#                        control LAB_ROUTER_ARGS=tcp_rst=0), and the other-
#                        protocol check: the host injects 4 frames with IP
#                        protocol LAB_OTHER_PROTO (253) from the client to
#                        the router, which drops them (local.other_dropped
#                        rises, no ICMP back in the LAN capture). Negative
#                        control LAB_OTHER_PROTO=17 with LAB_ROUTER_ARGS=
#                        udp_unbound_drop=0 (UDP to port 9: a port
#                        unreachable comes back, nothing counted).
#   LAB_OTHER_PROTO=253  the IP protocol of the other-protocol probes
#   LAB_TCP_RST=blind    the blind-RST check (RFC 5961, docs/own-tcp.md §5):
#                        the relay (as LAB_TCP_LOSS, 0 % unless that is set)
#                        injects RSTs with the client's addresses and ports
#                        into a half-sent request to the web interface, in
#                        the window but off the exact sequence number (and
#                        one outside it): the request must still be
#                        answered and the router count challenge ACKs.
#                        INVALID if the relay injected nothing. Negative
#                        control LAB_TCP_RST=exact (one RST at the exact
#                        number: the connection ends, the check fails).
#   LAB_WAN_OPEN=1       (implies LAB_GUEST=1) negative control for the WAN
#                        input check: a rule accepting wan -> router, so the
#                        router answers the ISP's probes (RST, ping) again.
#   LAB_ND_FLOOD=1       (implies LAB_GUEST=1 and LAB_IPV6=1) the WAN's IPv6
#                        neighbor cache under a flood (docs/security-audit.md
#                        §4.2): rule lab-wan-ping6 lets the ISP ping the
#                        router's WAN address from 2001:db8::/32; the ISP
#                        (cgi-bin/ndflood) pings it once from each of 1500
#                        addresses of 2001:db8:eeee::/64 (replies via its
#                        default router): at most 2 lost. INVALID unless
#                        100+ were answered. (Its negative control,
#                        wan_hints6=all, went with smoltcp's neighbor
#                        hints: off-link sources never enter the datapath's
#                        neighbor table.)
#   LAB_ROUTES=1         (implies LAB_GUEST=1) static routes: [[route]]
#                        lab-behind = 10.30.0.0/24 via the client
#                        (192.168.1.100), which puts 10.30.0.5 on its
#                        loopback. Checks: DHCP option 121 (the route plus
#                        the default), 10.30.0.5 reaches the ISP through
#                        NAT and the router itself, /api/status lists the
#                        route, the ISP forging 10.30.0.5 is dropped as
#                        spoofed, the router's DNS and web interface answer
#                        10.30.0.5 (no local_no_route). Negative control:
#                        LAB_ROUTES=0 (the route
#                        disabled: every check fails). With LAB_IPV6=1 also
#                        lab-behind6 = fd00:30::/64 via the client's ULA:
#                        the router answers fd00:30::5 on the client's
#                        loopback, /api/status routes6 lists it active.
#   LAB_IPV6=1           (or pd; LAB_IPV6=static: step 2b's boot arguments
#                        instead) the ISP VM sends RAs (dnsmasq, ra-only)
#                        and delegates prefixes (Kea, 2001:db8:100::/48 →
#                        /56, renew 10 s); the router gets ipv6=1 only and
#                        learns its default router and prefix (step 3):
#                        status wan_ipv6 from dhcpv6-pd, every check below
#                        through it, then a prefix change (cgi-bin/pd?change:
#                        2001:db8:200::/48): new addresses, the old one
#                        deprecated, traffic through the new one. Negative
#                        control LAB_IPV6_PD=0 (no Kea: no delegated prefix).
#                        LAB_RA_MTU=1380 (default): the MTU option of the
#                        ISP's RAs, the WAN's MTU for IPv6 (Packet Too Big
#                        for 1390 B); negative control LAB_RA_MTU=0 (1500).
#                        Step 5: the router's WAN address from the prefix
#                        (the last /64's ::1) and the default router's
#                        source (ra / ipv6cp) in its status; its own DNS
#                        over IPv6: Kea hands out 2001:db8:ffff::53, an
#                        IPv6-only resolver answering v6dns.isp.example,
#                        resolved with the ISP's IPv4 DNS stopped (negative
#                        control LAB_IPV6_DNS6=0: no servers handed out).
#                        With a store (LAB_GUEST=1): the prefix kept across
#                        a reboot while the ISP's server forgot every lease
#                        and allocates at random (cgi-bin/pd?fresh);
#                        negative control LAB_ROUTER_ARGS=pd_keep=0.
#                        Step 5b, with LAB_GUEST=1: rule v6-pinhole (wan ->
#                        lan tcp 8087, dst_iid = the client's EUI-64 id):
#                        the ISP reaches the client's :8087, not on a second
#                        address with another id, and again after the
#                        prefix change. Negative control
#                        LAB_IPV6_PINHOLE=0.
#                        labclient.home.arpa answers AAAA with the client's
#                        global and ULA addresses (neighbor discovery x
#                        its DHCP lease) and the PTR of the global one;
#                        negative control LAB_ROUTER_ARGS=dns_aaaa=0.
#                        The client's lease in /api/status lists both
#                        addresses (`ipv6`, the Clients page); no run-time
#                        negative control (ipv6=0 skips the section):
#                        checked with a build listing none.
#                        Right after DHCP, before any IPv6 traffic: the
#                        client's SLAAC ULA, made without DAD, is listed on
#                        its lease from the router's probes of its EUI-64
#                        address (client6_probe=2; negative control
#                        LAB_ROUTER_ARGS=client6_probe=0), and an address
#                        it adds with DAD and never uses from its DAD probe
#                        (negative control LAB_ROUTER_ARGS=client6_dad=0).
#                        IPv6 on the router's networks (docs/ipv6.md step
#                        1; router ipv6=1): the client gets a SLAAC
#                        address from the main LAN's ULA /64, no default
#                        route (router lifetime 0), pings the router's ULA
#                        and link-local address, resolves router.home.arpa AAAA
#                        over IPv6 and opens the web interface on the ULA;
#                        the router's RA counters; /api/status routes
#                        lists the ULA /64 (with a global prefix also that
#                        /64), ::/0 via the WAN's IPv6 router if it has
#                        one. With LAB_GUEST=1 also
#                        the guest network: its own ULA, DNS over IPv6
#                        allowed, the web interface refused (zone input).
#                        Negative controls: LAB_ROUTER_ARGS=ipv6=0 (every
#                        IPv6 check fails), LAB_GUEST_ZONE=lan (the guest's
#                        web-refused check fails).
#                        The WAN side (step 2b): the ISP VM gets
#                        2001:db8:ffff::1/64 and routes 2001:db8:100::/56 to
#                        the router (wan6_ip=2001:db8:ffff::2/64
#                        wan6_gw=2001:db8:ffff::1 lan6_prefix=...::/56
#                        wan_mtu=1400; the IPv4 big ping becomes 1372). The
#                        client: a global SLAAC address and a default
#                        route, ping6 and HTTP to the ISP, the ISP sees the
#                        client's own address (no NAT), traceroute6 through
#                        the router, inbound refused (cgi-bin/fetch back to
#                        the client's [::]:8086; firewall drops rise), Packet
#                        Too Big (ping6 -s 1452: route cache mtu 1400), a
#                        forged source dropped (spoofed rises); with
#                        LAB_GUEST=1 the guest's global address reaches the
#                        ISP; fragments both ways (ping6 -s 3000, step 2c,
#                        negative control LAB_ROUTER_ARGS=fw_frag=0). Negative controls: LAB_IPV6_OPEN=1 (implies
#                        LAB_GUEST=1; a rule wan -> lan accept: inbound
#                        reaches the client), LAB_ROUTER_ARGS=wan_mtu=1500
#                        (no PTB), LAB_ROUTER_ARGS=lan_antispoof=0 (the
#                        forged source passes). Packet Too Big about a
#                        fragment (the ISP routes 2001:db8:dead::/64 with
#                        MTU 1280, cgi-bin/ptb): the client learns 1280;
#                        negative control LAB_ROUTER_ARGS=icmp6_ext=0.
#                        A ping6 from the client's ULA to the ISP stops at
#                        the router (martian; control fw_martians=0); with
#                        LAB_GUEST=1 the guest's IPv6 HTTP to the ISP is
#                        rejected with a RST (control LAB_GUEST_REJECT=drop).
#                        Also (pd): the client probes the router with
#                        unicast NS (2 s reachable time) for 15 s: no
#                        resolution fails, the default route stays (Router
#                        flag in the NAs). Negative controls
#                        LAB_ROUTER_ARGS=nd_unicast=0 / na_router=0.
#   LAB_PORTS=1          (implies LAB_GUEST=1) more LAN ports, up to the cap
#                        (docs/dynamic-ports.md): the router gets lan1 and
#                        lan2 and a 5th NIC past the 4-port cap; networks
#                        "wired" 10.40.0.1/24 on lan1 and "wired2"
#                        10.41.0.1/24 on lan2, untagged (zone lan); the
#                        client gets a NIC on each wire (eth1, eth2), each
#                        in its own network namespace. Checks: a lease from
#                        the network on each, ping router and ISP from
#                        there, /api/status shows each network on its port,
#                        main LAN -> wired runs above twice the download
#                        rate; router log: lan2 brought up, the 5th NIC
#                        reported unused. Negative controls:
#                        LAB_PORTS_NET=lan0 (both networks on lan0, VLANs
#                        40 and 41: the wires get no lease, so the checks
#                        fail); LAB_PORTS_EXTRA=0 (no 5th NIC: its check
#                        fails). With LAB_GUEST_LIVE=1 the networks are
#                        added live.
#   LAB_PORT_PINS=1      (implies LAB_GUEST=1) ports by MAC: the router's
#                        config pins wan0 to mac 52:54:00:00:00:01 and lan0
#                        to :02 ([port.<name>] mac). Check: wan0 comes up on
#                        :01. With LAB_NIC_SWAP=1 (the LAN NIC first in PCI
#                        order, QEMU_NIC_SWAP) the pins put them back and the
#                        whole lab passes; negative control: LAB_NIC_SWAP=1
#                        alone (no pins: wan0 is the LAN NIC, the lab fails).
#   LAB_NIC_SWAP=1       the router's LAN NIC before its WAN NIC in PCI order
#   LAB_PORTS_EXTRA=1    with LAB_PORTS: the 5th NIC (0 = the control);
#                        default 0 with QEMU_PROXMOX=1 QEMU_NIC=igb (its root
#                        port is scanned first: it would become wan0)
#   LAB_GUEST_LIVE=1     the same, but added live: the router boots with the
#                        main LAN only (and mgmt_pass=lab-pass); the client
#                        POSTs the guest config (in its initrd) to
#                        /api/config first, expects it applied without a
#                        reboot, then runs every check against it.
#
# SNTP: the router syncs from the ISP's ntpd (ntp=ntp.isp.example: resolved
# through the router's DNS forwarder) and its clock must then be within 5 s
# of the host's. Negative control: LAB_ROUTER_ARGS=ntp=203.0.113.99
# (nothing answers there) must fail the check.
set -euo pipefail
cd "$(dirname "$0")/.."
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)

TIMEOUT="${LAB_TIMEOUT:-210}"
NEIGH="${LAB_NEIGH:-}"
NEIGH_HOSTS="${LAB_NEIGH_HOSTS:-40}"
NEIGH_SECS="${LAB_NEIGH_SECS:-35}"
if [[ -n "$NEIGH" ]]; then
  SHAPE_KBIT="${LAB_SHAPE_KBIT:-0}"
  [[ -z "${LAB_TIMEOUT:-}" ]] && TIMEOUT=$((TIMEOUT + NEIGH_HOSTS * 4 + NEIGH_SECS + 60))
fi
KERNEL_FEATURES=""
SHAPE_KBIT="${LAB_SHAPE_KBIT:-${SHAPE_KBIT:-10000}}"
EXPECT_KBIT="${LAB_EXPECT_KBIT:-$SHAPE_KBIT}"
ROUTER_ARGS=""
[[ "$SHAPE_KBIT" != 0 ]] && ROUTER_ARGS="shape_up=$SHAPE_KBIT shape_down=$SHAPE_KBIT"
ACK="${LAB_ACK:-}"
[[ -n "$ACK" && "$SHAPE_KBIT" != 0 ]] && ROUTER_ARGS="shape_up=${LAB_ACK_UP_KBIT:-150} shape_down=$SHAPE_KBIT ack_filter=${LAB_ACK_FILTER:-1}"
SWARM="${LAB_SWARM:-}"
[[ "$SWARM" == 1 ]] && SWARM=256
SWARM_KBIT="${LAB_SWARM_KBIT:-98000}"
if [[ -n "$SWARM" ]]; then
  ROUTER_ARGS="shape_up=${LAB_SWARM_UP_KBIT:-20000} shape_down=$SWARM_KBIT"
  EXPECT_KBIT=0 # no single-download shaping phase
fi
FLOOD="${LAB_FLOOD:-}"
[[ -n "$FLOOD" ]] && EXPECT_KBIT=0 # no single-download shaping phase
UPLOAD="${LAB_UPLOAD:-}"
if [[ -n "$UPLOAD" ]]; then
  ROUTER_ARGS="shape_up=${LAB_UPLOAD_KBIT:-18000} shape_down=98000"
  EXPECT_KBIT=0 # no single-download shaping phase
fi
BIDIR="${LAB_BIDIR:-}"
if [[ -n "$BIDIR" ]]; then
  ROUTER_ARGS="" # unshaped: as much traffic as the VMs move
  EXPECT_KBIT=0 # no single-download shaping phase
fi
TRAFFIC="${LAB_TRAFFIC:-}"
TRAFFIC_DATA="${LAB_TRAFFIC_DATA:-1}"
TRAFFIC_REBOOT=""
# The first of two wins: only without one of its own.
[[ -n "$TRAFFIC" && " ${LAB_ROUTER_ARGS:-} " != *" traffic="* ]] && ROUTER_ARGS="$ROUTER_ARGS traffic=1"
ROUTER_ARGS="$ROUTER_ARGS ${LAB_ROUTER_ARGS:-}"
# A password in every mode: live config changes (LAB_GUEST_LIVE, the recheck
# check) and the web interface's CSRF check need it.
[[ " ${LAB_ROUTER_ARGS:-} " == *" mgmt_pass="* ]] || ROUTER_ARGS="$ROUTER_ARGS mgmt_pass=lab-pass"
[[ -n "$NEIGH" ]] && ROUTER_ARGS="$ROUTER_ARGS neigh_secs=${LAB_NEIGH_LIFETIME:-10}"
# The first ntp= wins: only add the default when the caller sets none.
[[ " ${LAB_ROUTER_ARGS:-} " == *" ntp="* ]] || ROUTER_ARGS="$ROUTER_ARGS ntp=ntp.isp.example"
ISP_VLAN="${LAB_VLAN:-}"
# The router takes the first occurrence of an argument: LAB_ROUTER_ARGS wins.
[[ -n "$ISP_VLAN" ]] && ROUTER_ARGS="$ROUTER_ARGS wan_vlan=$ISP_VLAN"
ISP_PPPOE="${LAB_PPPOE:-}"
[[ "$ISP_PPPOE" == 1 ]] && ISP_PPPOE=pap
ISP_PPPOE_IPV6="${LAB_PPPOE_IPV6:-}"
BIG_PING="${LAB_BIG_PING:-1472}"
if [[ -n "$ISP_PPPOE" ]]; then
  # No user name with LAB_PPPOE=none (or the LAB_PPPOE_ANON=1 control).
  if [[ "$ISP_PPPOE" == none || -n "${LAB_PPPOE_ANON:-}" ]]; then
    ROUTER_ARGS="$ROUTER_ARGS wan_mode=pppoe"
  else
    ROUTER_ARGS="$ROUTER_ARGS wan_mode=pppoe pppoe_user=leatos pppoe_pass=lab-secret"
  fi
  BIG_PING="${LAB_BIG_PING:-1464}"
fi
ISP_STATIC="${LAB_WAN_STATIC:-}"
ISP_LEASE="${LAB_WAN_LEASE:-}"
ISP_WAN_MTU="${LAB_WAN_MTU:-}"
ISP_LEASE32="${LAB_WAN_LEASE32:-}"
[[ -n "$ISP_WAN_MTU" ]] && BIG_PING="${LAB_BIG_PING:-$((ISP_WAN_MTU - 28))}"
WAN_LEASE_STOP="${LAB_WAN_LEASE_STOP:-}"
[[ -n "$ISP_STATIC" ]] && ROUTER_ARGS="$ROUTER_ARGS wan_mode=static wan_ip=203.0.113.60/24 wan_gw=203.0.113.1 wan_dns=203.0.113.1"
# 1 (or pd): the ISP delegates a prefix (DHCPv6-PD, docs/ipv6.md step
# 3); static: the development boot arguments of step 2b.
IPV6="${LAB_IPV6:-}"
IPV6_OPEN="${LAB_IPV6_OPEN:-}"
[[ -n "$IPV6_OPEN" && -z "$IPV6" ]] && IPV6=1
ND_FLOOD="${LAB_ND_FLOOD:-}"
[[ -n "$ND_FLOOD" && -z "$IPV6" ]] && IPV6=1
# The flood adds and removes 1500 addresses on the ISP around its 15 s.
[[ -n "$ND_FLOOD" && -z "${LAB_TIMEOUT:-}" ]] && TIMEOUT=$((TIMEOUT + 90))
[[ "$IPV6" == 1 ]] && IPV6=pd
# The client's IPv6 neighbor-discovery check (15 s of probes).
[[ "$IPV6" == pd && -z "${LAB_TIMEOUT:-}" ]] && TIMEOUT=$((TIMEOUT + 100))
ISP_IPV6="$IPV6"
ISP_PD="${LAB_IPV6_PD:-1}"
ISP_DNS6="${LAB_IPV6_DNS6:-1}"
ISP_RA_MTU="${LAB_RA_MTU:-1380}"
ISP_DOT6="${LAB_DOT_V6:-1}"
ISP_DOT_KX="${LAB_DOT_KX:-}"
if [[ "$IPV6" == static && -n "$ISP_PPPOE" ]]; then
  echo "lab-test: LAB_IPV6=static is for an Ethernet WAN; with LAB_PPPOE use LAB_IPV6=1" >&2
  exit 2
fi
if [[ "$IPV6" == static ]]; then
  ROUTER_ARGS="$ROUTER_ARGS ipv6=1 wan6_ip=2001:db8:ffff::2/64 wan6_gw=2001:db8:ffff::1 lan6_prefix=2001:db8:100::/56 wan_mtu=1400"
elif [[ -n "$IPV6" && -n "$ISP_PPPOE" ]]; then
  # Over PPPoE (step 4): IPv6CP, the session's MTU (1492).
  ROUTER_ARGS="$ROUTER_ARGS ipv6=1"
  export LAB_INITRD_KEA=1
elif [[ -n "$IPV6" ]]; then
  ROUTER_ARGS="$ROUTER_ARGS ipv6=1 wan_mtu=1400"
  export LAB_INITRD_KEA=1 # the ISP's prefix delegation server
fi
[[ -n "$IPV6" && -z "$ISP_PPPOE" ]] && BIG_PING="${LAB_BIG_PING:-1372}"
# The client's address check right after DHCP needs the router's probes of
# its EUI-64 address within seconds (default every 300 s).
[[ -n "$IPV6" && " ${LAB_ROUTER_ARGS:-} " != *" client6_probe="* ]] && ROUTER_ARGS="$ROUTER_ARGS client6_probe=2"
GUEST="${LAB_GUEST:-}"
GUEST_LIVE="${LAB_GUEST_LIVE:-}"
[[ -n "$GUEST_LIVE" ]] && GUEST=1
MDNS="${LAB_MDNS:-}"
MDNS_RULES="${LAB_MDNS_RULES:-1}"
UNIFI="${LAB_UNIFI:-}"
[[ -n "$UNIFI" ]] && GUEST=1
[[ -n "$MDNS" ]] && GUEST=1
# Its checks wait about 15 s (duplicate windows, TTLs running out).
[[ -n "$UNIFI" && -z "${LAB_TIMEOUT:-}" ]] && TIMEOUT=$((TIMEOUT + 60))
[[ -n "$MDNS" && -z "${LAB_TIMEOUT:-}" ]] && TIMEOUT=$((TIMEOUT + 30))
WAN_OPEN="${LAB_WAN_OPEN:-}"
DNS_VIEWS="${LAB_DNS_VIEWS:-}"
BLOCK="${LAB_BLOCK:-}"
BLOCK_LISTS="${LAB_BLOCK_LISTS:-1}"
BLOCK_CA="${LAB_BLOCK_CA:-1}"
BLOCK_DATA="${LAB_BLOCK_DATA:-1}"
ROUTES="${LAB_ROUTES:-}"
[[ -n "$ROUTES" ]] && GUEST=1
PORTS="${LAB_PORTS:-}"
# Its checks on every port run after the default ones (iperf lan0 -> lan1,
# DHCP and pings per port).
[[ -n "$PORTS" && -z "${LAB_TIMEOUT:-}" ]] && TIMEOUT=$((TIMEOUT + 60))
# The silent loss is noticed only after 5 unanswered LCP echoes (50 s).
[[ "${LAB_PPPOE_KICK:-}" == silent && -z "${LAB_TIMEOUT:-}" ]] && TIMEOUT=$((TIMEOUT + 120))
PORTS_NET="${LAB_PORTS_NET:-lan1}"
PORTS_EXTRA="${LAB_PORTS_EXTRA:-1}"
PINS="${LAB_PORT_PINS:-}"
NIC_SWAP="${LAB_NIC_SWAP:-}"
[[ -n "$PINS" ]] && GUEST=1
# Proxmox with igb passthrough: a 5th NIC is hostpci4 on a root port at
# pcie.0 10.0, which a PCI scan reaches before hostpci0-3 at 1c.x, so it
# would become wan0 (as it would on a real Proxmox VM; docs/dynamic-ports.md
# §5). Left out there unless asked for.
PORTS_EXTRA_SKIP=""
if [[ -z "${LAB_PORTS_EXTRA:-}" && "${QEMU_PROXMOX:-0}" == 1 && "${QEMU_NIC:-virtio}" == igb ]]; then
  PORTS_EXTRA=0 PORTS_EXTRA_SKIP=1
fi
[[ -n "$PORTS" ]] && GUEST=1
DNS_HOSTS="${LAB_DNS_HOSTS:-1}"
[[ -n "$DNS_VIEWS" ]] && GUEST=1
[[ -n "$BLOCK" ]] && GUEST=1
[[ -n "$WAN_OPEN" ]] && GUEST=1
[[ -n "$IPV6_OPEN" ]] && GUEST=1
[[ -n "$ND_FLOOD" ]] && GUEST=1
GUEST_ZONE="${LAB_GUEST_ZONE:-guest}"
GUEST_RULES="${LAB_GUEST_RULES:-1}"
GUEST_REJECT="${LAB_GUEST_REJECT:-reject}"
FORWARD="${LAB_FORWARD:-1}"
FWD_CUT="${LAB_FWD_CUT:-}"
CT_TIMEOUT="${LAB_CT_TIMEOUT:-}"
REDIRECT="${LAB_REDIRECT:-1}"
REDIRECT_DNS="${LAB_REDIRECT_DNS:-1}"
GUEST_DOMAIN="${LAB_GUEST_DOMAIN:-1}"
GUEST_IPV6="${LAB_GUEST_IPV6:-1}"
DOT="${LAB_DOT:-}"
WG="${LAB_WG:-}"
WG_KEY="${LAB_WG_KEY:-right}"
WG_ALLOWED="${LAB_WG_ALLOWED:-1}"
WG_ZONE="${LAB_WG_ZONE:-lan}"
WG_SECTION="${LAB_WG_SECTION:-1}"
WG_LIVE="${LAB_WG_LIVE:-add}"
# The session after the old-initiation check: Linux starts it after 15 s.
[[ -n "$WG" && "$WG_LIVE" == add && -z "${LAB_TIMEOUT:-}" ]] && TIMEOUT=$((TIMEOUT + 60))
WG_UPLINK="${LAB_WG_UPLINK:-on}"
WG_SITE="${LAB_WG_SITE:-on}"
WG_NAME="${LAB_WG_NAME:-on}"
WG_CLIENT="${LAB_WG_CLIENT:-on}"
WG_REPLAY_OFF="${LAB_WG_REPLAY_OFF:-}"
[[ "$WG_REPLAY_OFF" == 1 ]] && KERNEL_FEATURES="$KERNEL_FEATURES --features wg-replay-off"
[[ -n "$WG" ]] && export ISP_WG=1
TCP_LOSS="${LAB_TCP_LOSS:-}"
TCP_RST="${LAB_TCP_RST:-}"
case "$TCP_RST" in ""|blind|exact) ;; *) echo "LAB_TCP_RST must be blind or exact"; exit 2 ;; esac
# The relay drops forwarded TCP too (and is slow): no shaping phase, no ECN /
# queue checks.
[[ -n "$TCP_LOSS$TCP_RST" ]] && EXPECT_KBIT=0
OTHER_PROTO="${LAB_OTHER_PROTO:-253}"
DOT_NAME="${LAB_DOT_NAME:-dns.isp.example}"
DNS_SERVERS="${LAB_DNS_SERVERS:-}"
case "$DNS_SERVERS" in "" | fail | slow | outage) ;; *) echo "LAB_DNS_SERVERS must be fail, slow or outage"; exit 2 ;; esac
if [[ -n "$DNS_SERVERS" ]]; then
  [[ -z "${LAB_PORTS:-}$IPV6" ]] || { echo "LAB_DNS_SERVERS does not go with LAB_PORTS or LAB_IPV6"; exit 2; }
  ISP_DNS2=1
  [[ -n "$DOT" ]] || ROUTER_ARGS="$ROUTER_ARGS dns=203.0.113.2,203.0.113.1"
  [[ "$DNS_SERVERS" == outage ]] && ISP_LEASE=60
  [[ -n "${DNS_SERVERS#fail}" && -z "${LAB_TIMEOUT:-}" ]] && TIMEOUT=$((TIMEOUT + 180))
fi
DOT_CA="${LAB_DOT_CA:-1}"
LAN_PORT="${LAB_LAN_PORT:-10003}"
WAN_PORT="${LAB_WAN_PORT:-10005}"
LAN1_PORT="${LAB_LAN1_PORT:-10007}"
# LAB_PORTS: lan2 and the NIC past the cap (peers +1, as for lan1).
LAN2_PORT=$((LAN1_PORT + 2))
EXTRA_PORT=$((LAN1_PORT + 4))
WORK=$(mktemp -d "${TMPDIR:-/tmp}/leatos-lab.XXXXXX")
PCAP_DIR="${LAB_PCAP_DIR:-}"
[[ -n "$MDNS" && -z "$PCAP_DIR" ]] && PCAP_DIR="$WORK/pcap"
# The client-port checks read the WAN capture (not in swarm mode: its rate).
[[ -z "$SWARM$UPLOAD$BIDIR$FLOOD" && -z "$PCAP_DIR" ]] && PCAP_DIR="$WORK/pcap"
PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [[ "${LAB_KEEP_LOGS:-0}" == "1" ]]; then echo "logs: $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

source scripts/lab/common.sh
lab_cpu_flags

echo "== build"
BOOT_MODE="${LEATOS_BOOT:-kernel}"
case "$BOOT_MODE" in kernel) ;; uefi) LEATOS_ARCH=x86_64 ;; *) echo "LEATOS_BOOT must be kernel or uefi" >&2; exit 2 ;; esac
ARCH="${LEATOS_ARCH:-aarch64}"
cargo build -q -p leatos-kernel --target "$ARCH-unknown-none" $KERNEL_FEATURES
MODLOOP=""
[[ -n "$ISP_VLAN$ISP_PPPOE$GUEST$WG" ]] && MODLOOP=modloop
ALPINE_DIR=$(scripts/lab/fetch-alpine.sh $MODLOOP ${LAB_INITRD_KEA:+kea} | tail -1)
ISP_INITRD=$(scripts/lab/build-initrd.sh isp | tail -1)
CLIENT_INITRD=$(scripts/lab/build-initrd.sh client | tail -1)

if [[ -n "$DOT" || "$BLOCK" == 1 ]]; then
  # A CA and the ISP's DoT certificate (RSA under an ECDSA CA), made per run
  # and valid from now; the server's half goes into the ISP's initrd. It
  # also serves HTTPS as lists.isp.example (LAB_BLOCK's lists).
  mkdir -p "$WORK/dot/etc/dot"; d="$WORK/dot"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$d/ca.key" -out "$d/ca.pem" -days 30 \
    -subj "/CN=leatos lab CA" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -keyout "$d/etc/dot/server.key" -out "$d/server.csr" -subj "/CN=dns.isp.example" 2>/dev/null
  printf 'subjectAltName=DNS:dns.isp.example,DNS:lists.isp.example\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' >"$d/ext.cnf"
  openssl x509 -req -in "$d/server.csr" -CA "$d/ca.pem" -CAkey "$d/ca.key" -CAcreateserial -days 30 -extfile "$d/ext.cnf" -out "$d/etc/dot/server.pem" 2>/dev/null
  ( cd "$d" && find etc | cpio -o -H newc 2>/dev/null | gzip -9 ) >"$WORK/isp-dot.cpio.gz"
  cat "$ISP_INITRD" "$WORK/isp-dot.cpio.gz" >"$WORK/isp-initrd.img"
  ISP_INITRD="$WORK/isp-initrd.img"
fi
if [[ -n "$WG" ]]; then
  # Key pairs for the router and the ISP (LAB_WG_KEY=wrong: the router is
  # told a third one for the ISP); the ISP's private key and the router's
  # public key go into the ISP's initrd.
  cargo build -q -p leatstore --release
  wgkey() { "$CARGO_OUT"/release/leatstore wg-key; }
  k=$(wgkey); WG_ROUTER_PRIV=$(echo "$k" | sed -n 's/^private_key = "\(.*\)"/\1/p'); WG_ROUTER_PUB=$(echo "$k" | sed -n 's/^# public key: //p')
  k=$(wgkey); WG_ISP_PRIV=$(echo "$k" | sed -n 's/^private_key = "\(.*\)"/\1/p'); WG_ISP_PUB=$(echo "$k" | sed -n 's/^# public key: //p')
  [[ "$WG_KEY" == wrong ]] && WG_ISP_PUB=$(wgkey | sed -n 's/^# public key: //p')
  # The peer added live, and the control's pre-shared key (any 32 bytes).
  WG_LIVE_PUB=$(wgkey | sed -n 's/^# public key: //p')
  WG_LIVE_PSK=$(wgkey | sed -n 's/^private_key = "\(.*\)"/\1/p')
  # The ISP's second identity, reached by name (LAB_WG_NAME).
  k=$(wgkey); WG_ISP2_PRIV=$(echo "$k" | sed -n 's/^private_key = "\(.*\)"/\1/p'); WG_ISP2_PUB=$(echo "$k" | sed -n 's/^# public key: //p')
  mkdir -p "$WORK/wg/etc/wg"
  echo "$WG_ISP_PRIV" >"$WORK/wg/etc/wg/isp.key"
  echo "$WG_ISP2_PRIV" >"$WORK/wg/etc/wg/isp2.key"
  echo "$WG_ROUTER_PUB" >"$WORK/wg/etc/wg/router.pub"
  ( cd "$WORK/wg" && find etc | cpio -o -H newc 2>/dev/null | gzip -9 ) >"$WORK/isp-wg.cpio.gz"
  cat "$ISP_INITRD" "$WORK/isp-wg.cpio.gz" >"$WORK/isp-initrd-wg.img"
  ISP_INITRD="$WORK/isp-initrd-wg.img"
fi
# The router's [wireguard] section (LAB_WG=1).
wg_toml() {
  [[ -n "$WG" && "$WG_SECTION" == 1 ]] || return 0
  printf '\n[wireguard]\nprivate_key = "%s"\naddress = "10.99.0.1/24"\naddress6 = "fd00:99::1/64"\n' "$WG_ROUTER_PRIV"
  [[ -n "${LAB_WG_MTU:-}" ]] && printf 'mtu = %s\n' "$LAB_WG_MTU"
  [[ "$WG_ZONE" == closed || "$WG_ZONE" == peer ]] && printf 'zone = "vpn"\n'
  printf '\n[[wireguard.peer]]\nname = "isp"\npublic_key = "%s"\nallowed_ips = ["%s", "fd00:99::2/128"]\n' \
    "$WG_ISP_PUB" "$([[ "$WG_ALLOWED" == 1 ]] && echo 10.99.0.2 || echo 10.99.0.9)"
  [[ "$WG_ZONE" == peer ]] && printf 'zone = "lan"\n'
  [[ "$WG_ZONE" == peer-closed ]] && printf 'zone = "vpn"\n'
  [[ "$WG_ZONE" == lan ]] || printf '\n[[zone]]\nname = "vpn"\ninput = "accept"\nforward_to = []\n'
  return 0
}
# The router's [dns] section: DNS over TLS (LAB_DOT=1), views and local
# records (LAB_DNS_VIEWS), blocked names (LAB_BLOCK=1); nothing without
# any.
dns_toml() {
  [[ -n "$DOT$DNS_VIEWS$BLOCK" ]] || return 0
  printf '\n[dns]\n'
  if [[ -n "$DOT" ]]; then
    # With LAB_IPV6: the ISP's IPv6 address only (step 5b: DoT over IPv6;
    # negative control LAB_DOT_V6=0, the ISP listening on IPv4 only).
    if [[ -n "$IPV6" ]]; then
      printf 'tls = true\nupstreams = ["[2001:db8:ffff::1]:853#%s"]\n' "$DOT_NAME"
    else
      printf 'tls = true\nupstreams = ['
      [[ -n "$DNS_SERVERS" ]] && printf '"203.0.113.2#%s", ' "$DOT_NAME"
      printf '"203.0.113.1#%s"]\n' "$DOT_NAME"
    fi
    if [[ "$DOT_CA" == 1 ]]; then printf 'tls_ca = """\n'; cat "$WORK/dot/ca.pem"; printf '"""\n'; fi
  fi
  # The lab CA for the blocklists' HTTPS (LAB_DOT puts it in above).
  if [[ -z "$DOT" && "$BLOCK" == 1 && "$BLOCK_LISTS" == 1 && "$BLOCK_CA" == 1 ]]; then
    printf 'tls_ca = """\n'; cat "$WORK/dot/ca.pem"; printf '"""\n'
  fi
  [[ "$DNS_VIEWS" == 1 ]] && printf 'views = "firewall"\n'
  if [[ -n "$DNS_VIEWS" && "$DNS_HOSTS" == 1 ]]; then
    printf '\n[[dns.host]]\nname = "split"\nip = "192.168.1.50"\nnetworks = ["lan"]\n'
    printf '\n[[dns.host]]\nname = "split"\nip = "10.20.0.50"\nnetworks = ["guest"]\n'
    printf '\n[[dns.host]]\nname = "files.isp.example"\nip = "192.168.1.100"\nnetworks = ["lan"]\n'
  fi
  if [[ "$BLOCK" == 1 ]]; then
    printf '\n[dns.block]\ndeny = ["ads.lab.example", "ntp.isp.example"]\nallow = ["ok.ads.lab.example"]\n'
    if [[ "$BLOCK_LISTS" == 1 ]]; then
      printf '\n[[dns.blocklist]]\nurl = "https://lists.isp.example/blocklist-hosts.txt"\n'
      printf '\n[[dns.blocklist]]\nurl = "https://lists.isp.example/blocklist-adblock.txt"\nnetworks = ["guest"]\n'
    fi
  fi
  return 0
}

echo "== start ISP (203.0.113.1${ISP_VLAN:+ on VLAN $ISP_VLAN}${ISP_PPPOE:+, PPPoE $ISP_PPPOE}${DOT:+, DNS over TLS})"
ISP_PORT="$WAN_PORT"
if [[ "$DNS_SERVERS" == slow ]]; then
  # The relay between the router's WAN NIC and the ISP.
  ISP_PORT=$((WAN_PORT + 2))
  python3 -I scripts/lab/delay.py "$WAN_PORT" $((WAN_PORT + 1)) $((ISP_PORT + 1)) "$ISP_PORT" 203.0.113.2 60 "$WORK/delay.stats" &
  PIDS+=($!)
  echo "== relay: router WAN <-> ISP, frames from 203.0.113.2 60 ms late"
fi
start_isp "$ISP_PORT" "$WORK/isp.log" || exit 1

ROUTER_STORE=""
if [[ -n "$GUEST" ]]; then
  # Two networks; the stored config replaces the VM fixtures, so the nas
  # reservation the client resolves is listed here.
  cat >"$WORK/config.toml" <<CFG
version = 2

[[network]]
name = "lan"
ipv4 = "192.168.1.1/24"
[[network.dhcp.static]]
mac = "52:54:00:00:00:05"
ip = "192.168.1.10"
hostname = "nas"
[[network.dhcp.static]]
mac = "52:54:00:00:00:10"
ip = "192.168.1.100"
hostname = "labclient"

[[network]]
name = "guest"
vlan = 20
ipv4 = "10.20.0.1/24"
zone = "$GUEST_ZONE"
$([[ "$GUEST_DOMAIN" == 1 ]] && echo 'domain = "guest.home.arpa"')
$([[ "$GUEST_IPV6" == 0 && -z "${LAB_GUEST_IPV6_CONTROL:-}" ]] && echo 'ipv6 = false')

[[zone]]
name = "guest"
input = "drop"
allow = ["dhcp", "dns", "ping"$([[ -n "$MDNS" ]] && echo ', "mdns"')]
forward_to = ["wan"]

$([[ -n "$PINS" ]] && printf '\n# Ports by MAC (LAB_PORT_PINS).\n[port.wan0]\nmac = "52:54:00:00:00:01"\n\n[port.lan0]\nmac = "52:54:00:00:00:02"\n')
$([[ -n "$PORTS" ]] && printf '\n# The LAN ports (LAB_PORTS): untagged on lan1 and lan2, or the negative\n# control on lan0 as VLANs 40 and 41.\n[[network]]\nname = "wired"\nports = ["%s"]\n%s\nipv4 = "10.40.0.1/24"\n\n[[network]]\nname = "wired2"\nports = ["%s"]\n%s\nipv4 = "10.41.0.1/24"\n' "$PORTS_NET" "$([[ "$PORTS_NET" == lan0 ]] && echo 'vlan = 40')" "$([[ "$PORTS_NET" == lan0 ]] && echo lan0 || echo lan2)" "$([[ "$PORTS_NET" == lan0 ]] && echo 'vlan = 41')")

# The client's "lan to guest" throughput check (WAN ingress shaping).
[[firewall.rule]]
name = "lab-lan-to-guest"
from = "lan"
to = "guest"
proto = "tcp"
dst_port = 8081
action = "accept"
CFG
  [[ -n "$MDNS" ]] && cat >>"$WORK/config.toml" <<CFG

[[mdns.reflect]]
name = "guest-printers"
enabled = $([[ "$MDNS_RULES" == 1 ]] && echo true || echo false)
from = "guest"
to = ["lan"]
services = ["_ipp._tcp"]

[[mdns.proxy]]
name = "guest-printers-dns"
enabled = $([[ "$MDNS_RULES" == 1 ]] && echo true || echo false)
from = "guest"
to = ["lan"]
services = ["_ipp._tcp"]
domain = "guest.home.arpa"
CFG
  [[ -n "$UNIFI" ]] && cat >>"$WORK/config.toml" <<CFG

[unifi]
enabled = $([[ "$UNIFI" == 1 ]] && echo true || echo false)
CFG
  [[ "$GUEST_RULES" == 1 ]] && cat >>"$WORK/config.toml" <<CFG

[[firewall.rule]]
name = "guest-ping-nas"
from = "guest"
to = "lan"
proto = "icmp"
dst = "192.168.1.10"
action = "accept"

[[firewall.rule]]
name = "guest-no-isp-web"
from = "guest"
to = "wan"
proto = "tcp"
dst_port = 80
action = "$GUEST_REJECT"
CFG
  [[ -n "$WAN_OPEN" ]] && cat >>"$WORK/config.toml" <<'CFG'

[[firewall.rule]]
name = "wan-open"
from = "wan"
to = "router"
action = "accept"
CFG
  # The WAN neighbor-cache flood (LAB_ND_FLOOD): the ISP's IPv6 pings to
  # the router's WAN address, from its documentation /32 only (the WAN
  # input probe pings over IPv4 and stays silent).
  [[ -n "$ND_FLOOD" ]] && cat >>"$WORK/config.toml" <<'CFG'

[[firewall.rule]]
name = "lab-wan-ping6"
from = "wan"
to = "router"
proto = "icmp"
src = "2001:db8::/32"
action = "accept"
CFG
  # IPv6 pinhole (docs/ipv6.md step 5b): the client's interface
  # identifier, any prefix. Negative control LAB_IPV6_PINHOLE=0.
  [[ -n "$IPV6" && "${LAB_IPV6_PINHOLE:-1}" != 0 ]] && cat >>"$WORK/config.toml" <<'CFG'

[[firewall.rule]]
name = "v6-pinhole"
from = "wan"
to = "lan"
proto = "tcp"
dst_iid = "::5054:ff:fe00:10"
dst_port = 8087
action = "accept"
CFG
  [[ -n "$IPV6_OPEN" ]] && cat >>"$WORK/config.toml" <<'CFG'

[[firewall.rule]]
name = "v6-open"
from = "wan"
to = "lan"
action = "accept"
CFG
  [[ "$FORWARD" == 1 ]] && cat >>"$WORK/config.toml" <<'CFG'

[[firewall.forward]]
name = "lab-web"
wan_port = 8080
to = "192.168.1.100:8080"

[[firewall.forward]]
name = "lab-src"
wan_port = 8090
to = "192.168.1.100:8090"
CFG
  [[ "$REDIRECT" == 1 ]] && cat >>"$WORK/config.toml" <<'CFG'

[[firewall.redirect]]
name = "lab-ntp"
from = "any"
dst_port = 123
to = "192.168.1.101"
CFG
  [[ "$REDIRECT" == router ]] && cat >>"$WORK/config.toml" <<'CFG'

[[firewall.redirect]]
name = "lab-ntp"
from = "any"
dst_port = 123
to = "router"
CFG
  [[ "$REDIRECT" == router && "$REDIRECT_DNS" == 1 ]] && cat >>"$WORK/config.toml" <<'CFG'

[[firewall.redirect]]
name = "lab-dns"
from = "any"
proto = "tcp+udp"
dst_port = 53
to = "router"
CFG
  [[ -n "$ROUTES" ]] && cat >>"$WORK/config.toml" <<CFG

[[route]]
name = "lab-behind"
enabled = $([[ "$ROUTES" == 1 ]] && echo true || echo false)
dst = "10.30.0.0/24"
via = "192.168.1.100"
CFG
  # IPv6 (docs/ipv6.md step 5b): fd00:30::/64 via the client's ULA. The
  # lab router's ULA /48 is derived from its WAN MAC 52:54:00:00:00:01:
  # fd13:34ac:fcc9::/48 (config::ula_prefix), on both architectures.
  [[ -n "$ROUTES" && -n "$IPV6" ]] && cat >>"$WORK/config.toml" <<CFG

[[route]]
name = "lab-behind6"
enabled = $([[ "$ROUTES" == 1 ]] && echo true || echo false)
dst = "fd00:30::/64"
via = "fd13:34ac:fcc9::5054:ff:fe00:10"
CFG
  dns_toml >>"$WORK/config.toml"
  wg_toml >>"$WORK/config.toml"
  cargo build -q -p leatstore --release
  # LAB_BLOCK: a data partition for the saved blocklist set.
  DATA_ARGS=(); [[ "$BLOCK" == 1 && "$BLOCK_DATA" == 1 ]] && DATA_ARGS=(--data-mib 32)
  "$CARGO_OUT"/release/leatstore create "$WORK/store.img" --mib 32 ${DATA_ARGS[@]+"${DATA_ARGS[@]}"} >/dev/null
  "$CARGO_OUT"/release/leatstore put "$WORK/store.img" config "$WORK/config.toml" >/dev/null
  if [[ -n "$GUEST_LIVE" ]]; then
    # Boot with the main LAN only (everything before the second network);
    # the client adds the rest live.
    awk '/^\[\[network\]\]$/ { n++ } n < 2' "$WORK/config.toml" >"$WORK/boot.toml"
    "$CARGO_OUT"/release/leatstore create "$WORK/store.img" --mib 32 ${DATA_ARGS[@]+"${DATA_ARGS[@]}"} >/dev/null
    "$CARGO_OUT"/release/leatstore put "$WORK/store.img" config "$WORK/boot.toml" >/dev/null
    # The full config goes into the client's initrd (an extra cpio archive).
    mkdir -p "$WORK/extra"; cp "$WORK/config.toml" "$WORK/extra/guest.toml"
    ( cd "$WORK/extra" && echo guest.toml | cpio -o -H newc 2>/dev/null | gzip -9 ) >"$WORK/extra.cpio.gz"
    cat "$CLIENT_INITRD" "$WORK/extra.cpio.gz" >"$WORK/client-initrd.img"
    CLIENT_INITRD="$WORK/client-initrd.img"
  fi
  ROUTER_STORE="$WORK/store.img"
  echo "== router config${GUEST_LIVE:+ (added live by the client)}: networks lan + guest (VLAN 20, zone $GUEST_ZONE)$([[ "$GUEST_RULES" == 1 ]] && echo ", 2 rules")$([[ "$FORWARD" == 1 ]] && echo ", port forward")$([[ "$REDIRECT" == 1 ]] && echo ", NTP redirect")$([[ "$REDIRECT" == router ]] && echo ", NTP$([[ "$REDIRECT_DNS" == 1 ]] && echo " + DNS") redirect to the router")$([[ "$GUEST_DOMAIN" == 1 ]] && echo ", domain guest.home.arpa")$([[ -n "$MDNS" ]] && echo ", mdns reflect (enabled: $MDNS_RULES)")$([[ -n "$ROUTES" ]] && echo ", route lab-behind (enabled: $([[ "$ROUTES" == 1 ]] && echo yes || echo no))")$([[ -n "$DNS_VIEWS" ]] && echo ", dns views $([[ "$DNS_VIEWS" == 1 ]] && echo firewall || echo all), dns hosts $DNS_HOSTS")$([[ -n "$BLOCK" ]] && echo ", dns block $([[ "$BLOCK" == 1 ]] && echo on || echo off)")"
fi

if [[ -n "$DOT$WG" && -z "$GUEST" ]]; then
  # The main LAN as the VM defaults have it (the nas reservation; the client
  # at .100), plus DNS over TLS (LAB_DOT) or WireGuard (LAB_WG).
  cat >"$WORK/config.toml" <<'CFG'
version = 2

[[network]]
name = "lan"
ipv4 = "192.168.1.1/24"
[[network.dhcp.static]]
mac = "52:54:00:00:00:05"
ip = "192.168.1.10"
hostname = "nas"
[[network.dhcp.static]]
mac = "52:54:00:00:00:10"
ip = "192.168.1.100"
hostname = "labclient"
CFG
  dns_toml >>"$WORK/config.toml"
  wg_toml >>"$WORK/config.toml"
  cargo build -q -p leatstore --release
  "$CARGO_OUT"/release/leatstore create "$WORK/store.img" --mib 32 >/dev/null
  "$CARGO_OUT"/release/leatstore put "$WORK/store.img" config "$WORK/config.toml" >/dev/null
  ROUTER_STORE="$WORK/store.img"
fi
[[ -n "$WG" ]] && echo "== router config: WireGuard wg0 10.99.0.1/24, peer isp (key $WG_KEY, allowed_ips $([[ "$WG_ALLOWED" == 1 ]] && echo 10.99.0.2 || echo 10.99.0.9), zone $WG_ZONE$([[ "$WG_SECTION" == 1 ]] || echo ', NO SECTION'))"
[[ -n "$DOT" ]] && echo "== router config: DNS over TLS to 203.0.113.1#$DOT_NAME$([[ "$DOT_CA" == 1 ]] && echo ", lab CA trusted" || echo ", Mozilla's roots only")"

# LAB_TRAFFIC: a store without a config, and a data partition as made before
# there was a traffic area.
if [[ -n "$TRAFFIC" && -z "$ROUTER_STORE" && "$BOOT_MODE" != uefi ]]; then
  cargo build -q -p leatstore --release
  DATA_ARGS=(); [[ "$TRAFFIC_DATA" == 1 ]] && DATA_ARGS=(--data-mib 32)
  ROUTER_STORE="$WORK/store.img"
  "$CARGO_OUT"/release/leatstore create "$ROUTER_STORE" --mib 32 ${DATA_ARGS[@]+"${DATA_ARGS[@]}"} >/dev/null
  if [[ "$TRAFFIC_DATA" == 1 ]]; then "$CARGO_OUT"/release/leatstore data format "$ROUTER_STORE" --force --no-traffic >/dev/null; fi
  TRAFFIC_REBOOT=1
  [[ -z "${LAB_TIMEOUT:-}" ]] && TIMEOUT=$((TIMEOUT + 60))
fi

# LAB_TCP_LOSS: the relay between the router's LAN NIC and the client.
CLIENT_PEER="$LAN_PORT"
ROUTER_PEER=""
INJECT_PORT="$LAN_PORT"
if [[ -n "$TCP_LOSS$TCP_RST" ]]; then
  ROUTER_PEER=$((LAN_PORT + 10))
  CLIENT_PEER=$((LAN_PORT + 11))
  INJECT_PORT=$((LAN_PORT + 12))
  python3 -I scripts/lab/relay.py "$LAN_PORT" "$ROUTER_PEER" $((LAN_PORT + 1)) "$CLIENT_PEER" "${TCP_LOSS:-0}" 1 "$INJECT_PORT" "$WORK/relay.stats" &
  PIDS+=($!)
  echo "== relay: router LAN <-> client, ${TCP_LOSS:-0} % of the TCP frames dropped${TCP_RST:+, RST injection ($TCP_RST)}"
fi
PAGE_SHA=$(shasum -a 256 kernel/src/net/mgmt.html | cut -d' ' -f1)
# The page's inline script as the browser hashes it, for the CSP check.
CSP_SHA=$(perl -0777 -ne 'print $1 if m{<script>(.*?)</script>}s' kernel/src/net/mgmt.html | openssl dgst -sha256 -binary | openssl base64 -A)

echo "== start LeatOS${ROUTER_ARGS:+ ($(echo "$ROUTER_ARGS" | sed 's/pppoe_pass=[^ ]*/pppoe_pass=***/'))}"
BOOT_WAIT=40
if [[ "$BOOT_MODE" == uefi ]]; then
  [[ -z "$ROUTER_STORE" ]] || { echo "LEATOS_BOOT=uefi: this mode seeds a store, which the image's own would replace" >&2; exit 2; }
  # qemu-run.sh adds log=console only to -kernel boots: here the image's command line needs it.
  uefi_args="$ROUTER_ARGS"; [[ " $uefi_args" == *" log="* ]] || uefi_args="log=console $uefi_args"
  scripts/build-image.sh --debug --uefi $KERNEL_FEATURES --cmdline "$uefi_args" --out "$WORK/router.img" >/dev/null
  BOOT_WAIT=150 # OVMF under TCG
  QEMU_FIRMWARE=uefi QEMU_DISK="$WORK/router.img" QEMU_NIC_SWAP="${NIC_SWAP:+1}" QEMU_NET=lab LAB_LAN_PORT="$LAN_PORT" LAB_LAN_PEER="$ROUTER_PEER" LAB_WAN_PORT="$WAN_PORT" LAB_LAN_PORTS="${PORTS:+$LAN1_PORT $LAN2_PORT$([[ "$PORTS_EXTRA" == 1 ]] && echo " $EXTRA_PORT")}" QEMU_PCAP_DIR="$PCAP_DIR" QEMU_ACCEL="$QEMU_ACCEL" \
    scripts/qemu-run.sh >"$WORK/router.log" 2>&1 &
else
QEMU_NIC_SWAP="${NIC_SWAP:+1}" QEMU_STORE="$ROUTER_STORE" QEMU_NET=lab LAB_LAN_PORT="$LAN_PORT" LAB_LAN_PEER="$ROUTER_PEER" LAB_WAN_PORT="$WAN_PORT" LAB_LAN_PORTS="${PORTS:+$LAN1_PORT $LAN2_PORT$([[ "$PORTS_EXTRA" == 1 ]] && echo " $EXTRA_PORT")}" QEMU_PCAP_DIR="$PCAP_DIR" QEMU_ACCEL="$QEMU_ACCEL" QEMU_APPEND="$ROUTER_ARGS" \
  scripts/qemu-run.sh "$CARGO_OUT/$ARCH-unknown-none/debug/leatos" >"$WORK/router.log" 2>&1 &
fi
PIDS+=($!)
wait_for "$WORK/router.log" "leatos: boot ok" "$BOOT_WAIT" || { echo "router did not boot:"; cat "$WORK/router.log"; exit 1; }
if [[ "$BOOT_MODE" == uefi ]]; then
  tr -d '\r' <"$WORK/router.log" | grep -q '^leatos-efi: kernel' || { echo "  LAB FAIL: LEATOS_BOOT=uefi: the router did not come up through leatos-efi"; exit 1; }
  tr -d '\r' <"$WORK/router.log" | grep -E '^leatos-efi: kernel|^  kernel          :' | sed 's/^/  /'
fi
# When the host sees the router's first SNTP sync (compared with the time
# the router then reports).
( wait_for "$WORK/router.log" "ntp  .*synced to" 90 && date -u +%s >"$WORK/ntp-seen" ) &
PIDS+=($!)

echo "== start client"
VM_DISK="${GUEST:+$ALPINE_DIR/modloop-virt}" \
  VM_NIC2="${PORTS:+52:54:00:00:00:11 $((LAN1_PORT + 1)) $LAN1_PORT}" \
  VM_NIC3="${PORTS:+52:54:00:00:00:12 $((LAN2_PORT + 1)) $LAN2_PORT}" \
  linux_vm "$CLIENT_INITRD" 52:54:00:00:00:10 $((LAN_PORT + 1)) "$CLIENT_PEER" "$WORK/client.log" "lab_page_sha=$PAGE_SHA lab_csp_sha=$CSP_SHA${TCP_LOSS:+ lab_tcp_loss=$TCP_LOSS}${TCP_RST:+ lab_tcp_rst=$TCP_RST} lab_shape_kbit=$EXPECT_KBIT${TRAFFIC:+ lab_traffic=$TRAFFIC}${TRAFFIC_REBOOT:+ lab_traffic_reboot=1}${NEIGH:+ lab_neigh=1 lab_neigh_hosts=$NEIGH_HOSTS lab_neigh_secs=$NEIGH_SECS}${ACK:+ lab_ack=1}${FLOOD:+ lab_flood=1 lab_flood_kbit=$SHAPE_KBIT lab_flood_load=${LAB_FLOOD_LOAD:-130} lab_flood_secs=${LAB_FLOOD_SECS:-15}}${SWARM:+ lab_swarm=$SWARM lab_swarm_kbit=$SWARM_KBIT lab_swarm_secs=${LAB_SWARM_SECS:-15} lab_swarm_mtu=${LAB_SWARM_MTU:-680} lab_swarm_ovf=${LAB_SWARM_OVF:-10}}${UPLOAD:+ lab_upload=$UPLOAD lab_upload_secs=${LAB_UPLOAD_SECS:-30}}${LAB_UPLOAD_WG:+ lab_upload_wg=$LAB_UPLOAD_WG}${BIDIR:+ lab_bidir=$BIDIR lab_bidir_secs=${LAB_BIDIR_SECS:-20}} lab_big_ping=$BIG_PING${ISP_WAN_MTU:+ lab_wan_mtu=$ISP_WAN_MTU}${ISP_PPPOE:+ lab_pppoe_kick=${LAB_PPPOE_KICK:-kick}}${ISP_LEASE:+ lab_wan_lease=$ISP_LEASE}${WAN_LEASE_STOP:+ lab_wan_lease_stop=1}${GUEST:+ lab_guest=$GUEST_ZONE lab_guest_rules=$GUEST_RULES lab_forward=$FORWARD${FWD_CUT:+ lab_fwd_cut=1}${CT_TIMEOUT:+ lab_ct_timeout=$CT_TIMEOUT} lab_redirect=$REDIRECT lab_guest_domain=$GUEST_DOMAIN lab_guest_v6=$GUEST_IPV6}${GUEST_LIVE:+ lab_guest_live=1}${LAB_MGMT_SAME_SOURCE:+ lab_mgmt_same=1}${MDNS:+ lab_mdns=$MDNS_RULES}${UNIFI:+ lab_unifi=1}${DOT:+ lab_dot=1}${DNS_SERVERS:+ lab_dns_servers=$DNS_SERVERS}${WG:+ lab_wg=1 lab_wg_live=$WG_LIVE lab_wg_live_pub=$WG_LIVE_PUB lab_wg_live_psk=$WG_LIVE_PSK lab_wg_uplink=$WG_UPLINK lab_wg_site=$WG_SITE lab_wg_name=$WG_NAME lab_wg_client=$WG_CLIENT lab_wg_name_pub=$WG_ISP2_PUB}$([[ -n "$WG" && -n "$PCAP_DIR" ]] && echo ' lab_wg_replay=1')${DNS_VIEWS:+ lab_dns_views=$DNS_VIEWS lab_dns_hosts=$DNS_HOSTS}${BLOCK:+ lab_block=$BLOCK}${ROUTES:+ lab_routes=$ROUTES}${PORTS:+ lab_ports=$PORTS_NET}${IPV6:+ lab_ipv6=$IPV6}${ND_FLOOD:+ lab_nd_flood=1}$([[ "$IPV6" == pd && -n "$ROUTER_STORE" ]] && echo ' lab_pd_keep=1')"
# The other-protocol check: the client says when (its counter read first).
( wait_for "$WORK/client.log" "LAB other-proto: inject" "$TIMEOUT" \
  && python3 -I scripts/lab/inject.py "$INJECT_PORT" "$OTHER_PROTO" 4 ) &
PIDS+=($!)
# The WireGuard replay check: the client says when (its counters read first).
if [[ -n "$WG" && -n "$PCAP_DIR" ]]; then
  ( wait_for "$WORK/client.log" "LAB wg-replay: inject" "$TIMEOUT" \
    && python3 -I scripts/lab/wg-replay.py "$PCAP_DIR/wan.pcap" "$WAN_PORT" 3 >"$WORK/wg-replay.out" 2>&1 ) &
  PIDS+=($!)
  ( wait_for "$WORK/client.log" "LAB wg-old: inject" "$TIMEOUT" \
    && python3 -I scripts/lab/wg-replay.py "$PCAP_DIR/wan.pcap" "$WAN_PORT" 1 initiation 2>&1 | sed 's/^/  LAB INFO: /' ) &
  PIDS+=($!)
fi
# The blind-RST check: the relay injects when the client says.
if [[ -n "$TCP_RST" ]]; then
  ( wait_for "$WORK/client.log" "LAB tcp-rst: inject" "$TIMEOUT" \
    && python3 -I -c 'import socket,sys; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(("rst " + sys.argv[2]).encode(), ("127.0.0.1", int(sys.argv[1])))' "$INJECT_PORT" "$TCP_RST" ) &
  PIDS+=($!)
fi
wait_for "$WORK/client.log" "LAB DONE" "$TIMEOUT" || echo "client did not finish within ${TIMEOUT}s"
sleep 0.5
# The router prints qdisc counters every 10 s: wait for one more round so
# they include the client's last (upload) phase.
if [[ "$SHAPE_KBIT" != 0 ]]; then
  n0=$(tr -d '\r' <"$WORK/router.log" | grep -c "qdisc wan0" || true)
  for _ in $(seq 1 130); do
    [[ $(tr -d '\r' <"$WORK/router.log" | grep -c "qdisc wan0" || true) -gt "$n0" ]] && break
    sleep 0.1
  done
fi

if [[ "${LAB_VERBOSE:-0}" == "1" ]]; then
  for vm in isp router client; do
    echo "== $vm console"; tr -d '\r' <"$WORK/$vm.log" | sed "s/^/  ${vm:0:1}| /"
  done
fi

# The router's checks read its log up to a reboot (the client's last
# check, LAB_IPV6=1 with a store, reboots it: counters start over).
RLOG="$WORK/router-checks.log"
tr -d '\r' <"$WORK/router.log" | awk '/leatos: boot ok/ { n++ } n < 2' >"$RLOG"

echo "== router"
tr -d '\r' <"$WORK/router.log" | grep -E "dhcp  |lan services|dns-over-tls|rtc  |dns upstreams|net lan0  |net wan0 .*(lease|vlan|PPPoE)|pppoe |net ping|qos |qdisc |cpu  |ntp  |watchdog  |vlan  " | sed 's/^/  /' || true
echo "== results"
tr -d '\r' <"$WORK/client.log" | grep -E "^LAB (PASS|FAIL|INFO|WARN)|^    \|" | sed 's/^/  /' || true

# Per-direction ECN (router side): with ECN on, the AQM marks the client's
# ECN-capable traffic; with it off, it drops and never marks. Upload = WAN
# egress, download = the WAN ingress stage (LAN egress with
# shape_ingress=0).
router_fails=0
# Parallel uploads (LAB_UPLOAD): info only, the WAN queue every 10 s.
if [[ -n "$UPLOAD" ]]; then
  echo "  LAB INFO: upload, $UPLOAD flows, wan0 every 10 s (max sojourn, overflow drops):"
  cat "$RLOG" | grep "qdisc wan0 " | sed -n 's/.*flows \([0-9]* new + [0-9]* old\).*overflow drops \([0-9]*\), backlog \([0-9]*\) pkts, max sojourn \(.*\)$/    \4, overflow \2, backlog \3, flows \1/p'
fi
# Swarm mode has no upload phase: its check is the client's.
if [[ "$SHAPE_KBIT" != 0 && -z "$SWARM$UPLOAD$BIDIR$FLOOD$TCP_LOSS$TCP_RST" ]]; then
  bootarg() { echo " $ROUTER_ARGS " | sed -n "s/.* $1=\([0-9]*\) .*/\1/p"; }
  all=$(bootarg ecn)
  up=$(bootarg ecn_up); up=${up:-${all:-0}}
  down=$(bootarg ecn_down); down=${down:-${all:-1}}
  if [[ -n "${LAB_EXPECT_ECN:-}" ]]; then up=${LAB_EXPECT_ECN%%:*}; down=${LAB_EXPECT_ECN##*:}; fi
  downq=ingress
  [[ " $ROUTER_ARGS " == *" shape_ingress=0 "* ]] && downq=lan0
  pairs=("wan0 upload $up" "$downq download $down")
  # ACK mode: no upload phase, so only the download's ECN is checked.
  [[ -n "$ACK" ]] && pairs=("$downq download $down")
  for pair in "${pairs[@]}"; do
    set -- $pair
    # The last whole line (the router may be writing one right now).
    line=$(cat "$RLOG" | grep "qdisc $1 " | grep 'max sojourn' | tail -1 || true) # none: reported below, not set -e
    drops=$(echo "$line" | sed -n 's/.*aqm drops \([0-9]*\).*/\1/p')
    marks=$(echo "$line" | sed -n 's/.*ecn marks \([0-9]*\).*/\1/p')
    what="$2 ($1): aqm drops ${drops:-?}, ecn marks ${marks:-?}"
    if [[ -z "$drops" || -z "$marks" ]]; then
      echo "  LAB FAIL: ecn $what (no router counters; last line: '${line:0:200}', $(grep -c "qdisc $1 " "$RLOG") lines)"; router_fails=$((router_fails + 1))
    elif [[ "$3" == 1 && "$marks" -gt 0 ]]; then
      echo "  LAB PASS: ecn $2 on: $what"
    elif [[ "$3" == 0 && "$marks" == 0 && "$drops" -gt 0 ]]; then
      echo "  LAB PASS: ecn $2 off: $what"
    else
      echo "  LAB FAIL: ecn $2 expected $([[ "$3" == 1 ]] && echo marks || echo 'drops, no marks'): $what"
      router_fails=$((router_fails + 1))
    fi
  done
  # Queue limit follows the rate (shaping.queue_ms, docs/bufferbloat-cake.md):
  # the client's UDP burst fills the WAN queue (overflow drops prove it did,
  # else the check is invalid), and the worst delay of a full queue stays
  # near LAB_EXPECT_QUEUE_MS (default 100) + 20 ms. Negative control
  # LAB_ROUTER_ARGS=queue_ms=0 (the fixed 384 packets: ~465 ms at 10 Mbit/s).
  # ACK filter (LAB_ACK=1): the download's ACKs queue on the slow upload;
  # CAKE must drop redundant ones (its "ack drops" counter on wan0), and
  # the client's download check shows TCP still delivered the file whole.
  # Negative control LAB_ACK_FILTER=0: no ACK drops, the check fails.
  if [[ -n "$ACK" ]]; then
    wl=$(cat "$RLOG" | grep "qdisc wan0 " | tail -1 || true)
    ackd=$(echo "$wl" | sed -n 's/.*ack drops \([0-9]*\).*/\1/p')
    sent=$(echo "$wl" | sed -n 's/.*, sent \([0-9]*\),.*/\1/p')
    if [[ -n "$ackd" && "$ackd" -gt 0 ]]; then
      echo "  LAB PASS: ack filter: wan0 dropped $ackd redundant ACKs, sent ${sent:-?}"
    else
      echo "  LAB FAIL: ack filter: wan0 ack drops ${ackd:-?} (sent ${sent:-?})"; router_fails=$((router_fails + 1))
    fi
  fi
  qms=${LAB_EXPECT_QUEUE_MS:-100}
  wq=$(cat "$RLOG" | grep "qdisc wan0 " || true)
  ovf=$(echo "$wq" | tail -1 | sed -n 's/.*overflow drops \([0-9]*\).*/\1/p')
  worst=$(echo "$wq" | sed -n 's/.*max sojourn \([0-9]*\)\.[0-9]* ms.*/\1/p' | sort -n | tail -1)
  what="wan0 worst sojourn ${worst:-?} ms, overflow drops ${ovf:-?} (expected <= $((qms + 20)) ms)"
  if [[ -n "$ACK" ]]; then
    echo "  LAB INFO: queue limit: not checked in ACK mode (no upload burst)"
  elif [[ -z "$ovf" || -z "$worst" ]]; then
    echo "  LAB FAIL: queue limit: no router counters"; router_fails=$((router_fails + 1))
  elif [[ "$ovf" == 0 ]]; then
    echo "  LAB FAIL: queue limit: INVALID, the burst never filled the queue ($what)"; router_fails=$((router_fails + 1))
  elif [[ "$worst" -le $((qms + 20)) ]]; then
    echo "  LAB PASS: queue limit follows the rate: $what"
  else
    echo "  LAB FAIL: queue limit: $what"; router_fails=$((router_fails + 1))
  fi
fi

# PPPoE: the session came up (MTU 1492, DNS from IPCP) before the client
# ran; the reconnect is the client's check.
if [[ -n "$ISP_PPPOE" ]]; then
  up=$(cat "$RLOG" | grep "pppoe wan0 .*: up," | head -1 || true)
  if echo "$up" | grep -q "203.0.113.50 peer 203.0.113.1 dns \[203.0.113.1\] mtu 1492 (AC isp-ac)"; then
    echo "  LAB PASS: pppoe ($ISP_PPPOE): ${up##*: }"
  else
    echo "  LAB FAIL: pppoe ($ISP_PPPOE): no session (${up:-no 'up' line in the router log})"
    cat "$RLOG" | grep "pppoe " | tail -3 | sed 's/^/    | /'
    router_fails=$((router_fails + 1))
  fi
  if [[ -n "$IPV6" || " $ROUTER_ARGS " != *" ipv6=0 "* ]]; then
    # IPv6CP negotiated (docs/ipv6.md step 4; IPv6 is on by default).
    v6=$(cat "$RLOG" | grep "pppoe wan0 .*: IPv6CP up, fe80::" | head -1 || true)
    if [[ -n "$v6" ]]; then
      echo "  LAB PASS: pppoe ipv6: ${v6##*: }"
    else
      echo "  LAB FAIL: pppoe ipv6: no 'IPv6CP up' in the router log"
      router_fails=$((router_fails + 1))
    fi
  else
    # ipv6=0: the ISP's IPv6CP offer is logged (docs/ipv6.md step 0).
    v6=$(cat "$RLOG" | grep "pppoe wan0 .*: the access concentrator offers IPv6 (IPv6CP, interface id " | head -1 || true)
    if [[ -n "$v6" ]]; then
      echo "  LAB PASS: pppoe ipv6 offer: ${v6##*: }"
    else
      echo "  LAB FAIL: pppoe ipv6 offer: no IPv6CP offer in the router log"
      router_fails=$((router_fails + 1))
    fi
  fi
fi

# DHCP WAN (docs/local-stack.md step 2b): the datapath answered the ISP's
# ARP and the router's own DHCP client holds the lease at the end. With
# LAB_WAN_LEASE also a renewal, lease never lost; negative control for
# both LAB_WAN_LEASE_STOP=1 (the ISP's server gone: the lease is lost).
if [[ -z "$ISP_STATIC" && -z "${ISP_PPPOE:-}" ]]; then
  arp=$(tr -d '\r' <"$WORK/client.log" | grep "LAB PASS: wan arp:" | head -1 || true)
  wd=$(tr -d '\r' <"$WORK/client.log" | grep "LAB INFO: wan_dhcp " | head -1 || true)
  if echo "$arp" | grep -q "medium ip," && echo "$wd" | grep -q '"state":"bound"'; then
    echo "  LAB PASS: dhcp wan ip-only: our DHCP client bound, the datapath answered ARP (${wd##*wan_dhcp })"
  else
    echo "  LAB FAIL: dhcp wan ip-only: ${arp:-no 'wan arp' pass}; ${wd:-no wan_dhcp from the client}"
    router_fails=$((router_fails + 1))
  fi
  if [[ -n "$ISP_LEASE32" ]]; then
    l=$(tr -d '\r' <"$RLOG" | grep "net wan0 .*dhcp lease [0-9]" | head -1 || true)
    if echo "$l" | grep -q "dhcp lease 203\.0\.113\.[0-9]*/32 gw 203\.0\.113\.1 " && grep -q "net ping .*203\.0\.113\.1 seq=" "$RLOG"; then
      echo "  LAB PASS: dhcp wan /32: ${l##*dhcp }, the gateway outside it answers"
    else
      echo "  LAB FAIL: dhcp wan /32: ${l:-no lease} (or no answer from the gateway)"
      router_fails=$((router_fails + 1))
    fi
  fi
  if [[ -n "$ISP_LEASE" && "$DNS_SERVERS" != outage ]]; then
    rcv=$(echo "$wd" | sed -n 's/.*"received":\([0-9]*\).*/\1/p')
    lost=$(grep -c "dhcp lease lost" "$RLOG" || true)
    if [[ "${rcv:-0}" -ge 3 && "$lost" -eq 0 ]]; then
      echo "  LAB PASS: dhcp wan renewal: $rcv replies taken, lease never lost (lease ${ISP_LEASE} s)"
    else
      echo "  LAB FAIL: dhcp wan renewal: ${rcv:-?} replies taken, lease lost $lost time(s) (${wd:-no wan_dhcp})"
      router_fails=$((router_fails + 1))
    fi
  fi
fi

# Ports by MAC (LAB_PORT_PINS / LAB_NIC_SWAP): wan0 is the NIC with mac
# :01 on the ISP's wire, whatever the PCI order (control: LAB_NIC_SWAP=1
# alone puts :02 there).
if [[ -n "$PINS$NIC_SWAP" ]]; then
  w=$(grep -E "net wan0 +: .* mac 52:54:00:00:00:0[0-9]" "$RLOG" | head -1 || true)
  if echo "$w" | grep -q "mac 52:54:00:00:00:01"; then
    echo "  LAB PASS: ports by mac: wan0 on mac :01 (${w##*: })$([[ -n "$NIC_SWAP" ]] && echo ', NICs swapped in PCI order')"
  else
    echo "  LAB FAIL: ports by mac: wan0 is ${w##*: } (expected mac 52:54:00:00:00:01)"; router_fails=$((router_fails + 1))
  fi
fi

# LAN ports up to the cap (LAB_PORTS, docs/dynamic-ports.md): lan2 came
# up as the 4th port, and the 5th NIC was reported unused, not used and
# not silently dropped (control LAB_PORTS_EXTRA=0: no such line).
if [[ -n "$PORTS" ]]; then
  l2=$(grep -E "net lan2 +: .* mac 52:54:00:00:00:04" "$RLOG" | head -1 || true)
  if [[ -n "$l2" ]]; then
    echo "  LAB PASS: ports: lan2 up (${l2##*: })"
  else
    echo "  LAB FAIL: ports: no 'net lan2' line with mac 52:54:00:00:00:04"; router_fails=$((router_fails + 1))
  fi
  x=$(grep -E "net +: NIC .* not used \(at most 4 ports\)" "$RLOG" | head -1 || true)
  if [[ -n "$x" ]]; then
    echo "  LAB PASS: ports: 5th NIC reported (${x##*: })"
  elif [[ -n "$PORTS_EXTRA_SKIP" ]]; then
    echo "  LAB INFO: ports: no 5th NIC on the Proxmox igb layout (its root port at 10.0 is scanned before 1c.x, so it would be wan0)"
  else
    echo "  LAB FAIL: ports: no 'NIC .. not used (at most 4 ports)' line for the 5th NIC"; router_fails=$((router_fails + 1))
  fi
fi

# Static WAN: the router configured its address (no DHCP server at the
# ISP), and the ISP saw it as the NATed source.
if [[ -n "$ISP_STATIC" ]]; then
  st=$(cat "$RLOG" | grep "net wan0 .*: static " | head -1 || true)
  seen=$(tr -d '\r' <"$WORK/client.log" | grep "LAB PASS: nat: ISP sees source" | head -1 || true)
  if echo "$st" | grep -q "static 203.0.113.60/24 gw 203.0.113.1 dns \[203.0.113.1\]" && echo "$seen" | grep -q "source 203.0.113.60 "; then
    echo "  LAB PASS: static wan: ${st##*: } (NATed source 203.0.113.60)"
  else
    echo "  LAB FAIL: static wan: ${st:-no 'static' line in the router log}; ${seen:-no NAT pass from the client}"
    router_fails=$((router_fails + 1))
  fi
  # IP-only WAN: the datapath answered the ISP's ARP, not smoltcp.
  arp=$(tr -d '\r' <"$WORK/client.log" | grep "LAB PASS: wan arp:" | head -1 || true)
  r0=$(echo "$arp" | sed -n 's/.*datapath replies \([0-9]*\) -> \([0-9]*\).*/\1/p')
  r1=$(echo "$arp" | sed -n 's/.*datapath replies \([0-9]*\) -> \([0-9]*\).*/\2/p')
  if echo "$arp" | grep -q "medium ip," && [[ -n "$r0" && -n "$r1" && "$r1" -gt "$r0" ]]; then
    echo "  LAB PASS: static wan ip-only: the datapath answered the ISP's ARP (replies $r0 -> $r1)"
  else
    echo "  LAB FAIL: static wan ip-only: ${arp:-no 'wan arp' pass from the client}"
    router_fails=$((router_fails + 1))
  fi
fi

# DNS over TLS: the router's connection came up, and the ISP's DoT server
# (dnsmasq behind stunnel) answered queries.
if [[ -n "$DOT" ]]; then
  # The ISP's IPv4 address, or with LAB_IPV6 its IPv6 one.
  srv="203.0.113.1#"; [[ -n "$DNS_SERVERS" ]] && srv="203.0.113.2#"; [[ -n "$IPV6" ]] && srv="[2001:db8:ffff::1]:853#"
  up=$(cat "$RLOG" | grep -F "dns-over-tls    : $srv" | grep " up:" | head -1 || true)
  n=$(tr -d '\r' <"$WORK/isp.log" | grep -c "isp-dot: .*query\[" || true)
  if [[ -n "$up" && "$n" -gt 0 ]]; then
    echo "  LAB PASS: dns over tls: ${up##*: $srv} ($n queries at the ISP's DoT server)"
    if [[ "$up" == *" X25519MLKEM768 in "* ]]; then
      echo "  LAB PASS: dns over tls key exchange: X25519MLKEM768"
    else
      echo "  LAB FAIL: dns over tls key exchange: not X25519MLKEM768 ($up)"; router_fails=$((router_fails + 1))
    fi
    want=${LAB_EXPECT_DATES:-$([[ "$ARCH" == x86_64 ]] && echo rtc || echo issue)}
    case "$want" in
      rtc) pat="dates checked against the RTC" ;;
      issue) pat="dates checked at issue time" ;;
      expired) pat="expired by the RTC: accepted until SNTP" ;;
    esac
    if [[ "$up" == *"$pat"* ]]; then
      echo "  LAB PASS: dns over tls dates before SNTP: $pat"
    else
      echo "  LAB FAIL: dns over tls dates before SNTP: expected '$pat' ($want)"; router_fails=$((router_fails + 1))
    fi
    if [[ "$want" == expired ]]; then
      set_line=$(cat "$RLOG" | grep "rtc  .*: was .* s off.*, set to" | head -1 || true)
      if [[ -n "$set_line" ]]; then
        echo "  LAB PASS: rtc corrected after SNTP: ${set_line##*: }"
      else
        echo "  LAB FAIL: rtc not corrected after SNTP"; router_fails=$((router_fails + 1))
      fi
      # The check after the last write: within the tolerance (100 ms, or
      # 550 ms once the router found the RTC's phase cannot be set).
      rtc_within() { # check line, limit ms
        local off ok=0
        off=$(echo "$1" | sed -n 's/.*: set, -\{0,1\}\([0-9.]*\) \([^ ]*\) from the wall clock.*/\1 \2/p')
        # The unit compared by bash: macOS awk in a UTF-8 locale takes "s" == "µs".
        case "${off#* }" in
          µs) ok=1 ;;
          ms) LC_ALL=C awk -v v="${off% *}" -v l="$2" 'BEGIN { exit !(v <= l) }' && ok=1 ;;
        esac
        [[ -n "$off" && "$ok" == 1 ]]
      }
      checks=$(cat "$RLOG" | grep "rtc  .*: set, .* from the wall clock" || true)
      chk=$(echo "$checks" | tail -1)
      fixed=$(cat "$RLOG" | grep "rtc  .*: a write does not move its phase" | head -1 || true)
      limit=100; [[ -n "$fixed" ]] && limit=550
      if [[ " ${LAB_ROUTER_ARGS:-} " == *" rtc_lab_phase="* ]] && rtc_within "$(echo "$checks" | head -1)" 100; then
        echo "  LAB FAIL: rtc check INVALID: rtc_lab_phase set, yet the first write landed within 100 ms"
        router_fails=$((router_fails + 1))
      elif rtc_within "$chk" "$limit"; then
        echo "  LAB PASS: rtc within $limit ms after its last write: ${chk##*: set, }${fixed:+ (phase fixed: ${fixed##*: })}"
      else
        echo "  LAB FAIL: rtc after its last write (limit $limit ms): ${chk:-no check line}"; router_fails=$((router_fails + 1))
      fi
    fi
  else
    echo "  LAB FAIL: dns over tls: ${up:-no connection} ($n queries at the ISP's DoT server)"
    cat "$RLOG" | grep "dns-over-tls" | tail -3 | sed 's/^/    | /'
    router_fails=$((router_fails + 1))
  fi
fi

# SNTP: synced, and the time it then reported is the host's (±5 s; the
# ISP VM's clock comes from the host's RTC).
sync=$(cat "$RLOG" | grep "ntp  .*synced to" | head -1 || true)
utc=$(echo "$sync" | sed -n 's/.*: \([0-9-]*T[0-9:]*Z\)$/\1/p')
router_s=$( [[ -n "$utc" ]] && { date -j -u -f "%Y-%m-%dT%H:%M:%SZ" "$utc" +%s 2>/dev/null || date -u -d "$utc" +%s 2>/dev/null; } || true)
seen_s=$(cat "$WORK/ntp-seen" 2>/dev/null || true)
if [[ -n "$router_s" && -n "$seen_s" ]]; then
  skew=$((router_s - seen_s)); abs=${skew#-}
  if [[ "$abs" -le 5 ]]; then
    echo "  LAB PASS: ntp: ${sync##*ntp             : } (host clock difference ${skew} s)"
  else
    echo "  LAB FAIL: ntp: router says $utc, host $(date -u -r "$seen_s" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d "@$seen_s" +%Y-%m-%dT%H:%M:%SZ) (${skew} s)"; router_fails=$((router_fails + 1))
  fi
else
  echo "  LAB FAIL: ntp: no sync (${sync:-no 'synced' line in the router log})"; router_fails=$((router_fails + 1))
fi

# CPU time per task (M11). Forwarding runs in the datapath tasks: dp_down
# (WAN RX -> LAN TX) and dp_up (LAN RX -> WAN TX); DHCP/DNS/web in svc.
# 1. split: svc did work, and each direction's task (loaded by the client's
#    download resp. upload phase) more of it, counted over that load phase
#    (the client's "LAB CPU load:" line, from /api/status before and after):
#    over the whole run svc's idle work (~3 ms/s, ~35 ms/s under TCG) would
#    decide it. Without a load phase (the client expects no shaping) the
#    split is not checked, only that the counters exist.
#    Negative control: a kernel with one task doing everything (bdcf72e)
#    has no svc/dp_* tasks.
# 2. placement (docs/smp.md): dp_ctl always on core 0; with QEMU_SMP >= 4
#    it has core 0 to itself and dp_down / dp_up run on cores 1 / 2, with 3
#    on 0 / 1, else both on 0 (LAB_EXPECT_DOWN_CORE / LAB_EXPECT_UP_CORE
#    override). Negative controls: QEMU_SMP=4 with
#    LAB_ROUTER_ARGS=ctl_core=0 (dp_down back on core 0) or cores=2 fails.
# The last complete line: the router may be stopped in the middle of one.
line=$(cat "$RLOG" | grep "  cpu  .*dev irqs \[[0-9, ]*\]" | tail -1 || true)
task_ms() { echo "$line" | sed -n "s/.*, $1@[0-9]* \([0-9]*\) ms.*/\1/p"; }
task_core() { echo "$line" | sed -n "s/.*, $1@\([0-9]*\) .*/\1/p"; }
load=$(tr -d '\r' <"$WORK/client.log" | grep "^LAB CPU load:" | tail -1 || true)
load_ms() { echo "$load" | sed -n "s/.* $1=\([0-9]*\).*/\1/p"; }
if [[ -n "$(load_ms svc)" ]]; then
  down_ms=$(load_ms dp_down); up_ms=$(load_ms dp_up); svc_ms=$(load_ms svc); span="load phase"
else
  down_ms=$(task_ms dp_down); up_ms=$(task_ms dp_up); svc_ms=$(task_ms svc); span="whole run"
fi
what="$span: dp_down ${down_ms:-?} ms, dp_up ${up_ms:-?} ms, svc ${svc_ms:-?} ms"
if [[ -z "$down_ms" || -z "$up_ms" || -z "$svc_ms" ]]; then
  echo "  LAB FAIL: cpu split: $what (no per-task counters)"; router_fails=$((router_fails + 1))
elif [[ -z "$load" ]]; then
  echo "  LAB INFO: cpu split: not checked without a load phase ($what)"
elif [[ "$svc_ms" -gt 0 && "$down_ms" -gt "$svc_ms" && "$up_ms" -gt "$svc_ms" ]]; then
  echo "  LAB PASS: cpu split: $what"
else
  echo "  LAB FAIL: cpu split: expected svc > 0 and each direction > svc: $what"; router_fails=$((router_fails + 1))
fi
smp="${QEMU_SMP:-1}"
if [[ "$smp" -ge 4 ]]; then def_down=1; def_up=2
elif [[ "$smp" -ge 3 ]]; then def_down=0; def_up=1
else def_down=0; def_up=0; fi
want_down=${LAB_EXPECT_DOWN_CORE:-$def_down}
want_up=${LAB_EXPECT_UP_CORE:-$def_up}
up_core=$(task_core dp_up); down_core=$(task_core dp_down); ctl_core=$(task_core dp_ctl)
if [[ "$up_core" == "$want_up" && "$down_core" == "$want_down" && "$ctl_core" == 0 ]]; then
  echo "  LAB PASS: cpu placement: dp_ctl on core 0, dp_down on core ${down_core}, dp_up on core ${up_core} (QEMU_SMP=$smp)"
else
  echo "  LAB FAIL: cpu placement: expected dp_ctl/dp_down/dp_up on cores 0/$want_down/$want_up, got ${ctl_core:-?}/${down_core:-?}/${up_core:-?}"
  router_fails=$((router_fails + 1))
fi
# 3. interrupts: the LAN NIC's interrupts are delivered to dp_up's core
#    (x86_64: MSI-X destination; aarch64: GIC routing on unmask), so with
#    QEMU_SMP >= 3 dp_up's core handles device interrupts. Same negative
#    controls.
irqs=$(echo "$line" | sed -n 's/.*dev irqs \[\(.*\)\].*/\1/p' | tr -d ' ')
irq_up=$(echo "$irqs" | cut -d, -f$((want_up + 1)))
if [[ -n "$irq_up" && "$irq_up" -gt 0 ]]; then
  echo "  LAB PASS: irq placement: device interrupts per core [$irqs], core $want_up handles the LAN NIC"
else
  echo "  LAB FAIL: irq placement: expected device interrupts on core $want_up, got [${irqs:-?}]"
  router_fails=$((router_fails + 1))
fi

# mDNS on the wire (LAB_MDNS=1): the reflected copy on the main LAN comes
# from the router's LAN address, to the group, with TTL 255, and carries
# only the allowed service; the router joined 224.0.0.251 on both networks.
if [[ -n "$MDNS" ]]; then
  tcpdump -nn -e -v -r "$PCAP_DIR/lan.pcap" 'udp port 5353 or igmp or (vlan and (udp port 5353 or igmp))' 2>/dev/null \
    | awk '/^[^ \t]/ { if (l != "") print l; l = $0; next } { l = l " " $0 } END { if (l != "") print l }' >"$WORK/mdns.txt"
  if ! tr -d '\r' <"$WORK/client.log" | grep -q "LAB MDNS SENT"; then
    echo "  LAB FAIL: mdns wire: the client's reflection check did not pass"; router_fails=$((router_fails + 1))
  else
    copy=$(grep -v "vlan 20" "$WORK/mdns.txt" | grep "192.168.1.1.5353 > 224.0.0.251.5353" || true)
    if [[ "$copy" == *"ttl 255"* && "$copy" == *"labprn._ipp._tcp.local"* && "$copy" != *"_ssh"* ]]; then
      echo "  LAB PASS: mdns wire: copy from 192.168.1.1 to 224.0.0.251, ttl 255, _ipp only"
    else
      echo "  LAB FAIL: mdns wire: no proper copy on the LAN (${copy:0:300})"; router_fails=$((router_fails + 1))
    fi
  fi
  # IPv6 (LAB_IPV6, docs/ipv6.md step 5b): the copy from the router's
  # link-local address to ff02::fb, hop limit 255, _ipp only.
  if [[ -n "$IPV6" ]]; then
    tcpdump -nn -e -v -r "$PCAP_DIR/lan.pcap" 'ip6 and udp port 5353' 2>/dev/null \
      | awk '/^[^ \t]/ { if (l != "") print l; l = $0; next } { l = l " " $0 } END { if (l != "") print l }' >"$WORK/mdns6.txt"
    if ! tr -d '\r' <"$WORK/client.log" | grep -q "LAB MDNS6 SENT"; then
      echo "  LAB FAIL: mdns ipv6 wire: the client's reflection check did not pass"; router_fails=$((router_fails + 1))
    else
      copy=$(grep -v "vlan 20" "$WORK/mdns6.txt" | grep "fe80::5054:ff:fe00:2.5353 > ff02::fb.5353" | grep "labprn._ipp._tcp.local" | head -1 || true)
      if [[ "$copy" == *"hlim 255"* && "$copy" != *"_ssh"* ]]; then
        echo "  LAB PASS: mdns ipv6 wire: copy from fe80::5054:ff:fe00:2 to ff02::fb, hlim 255, _ipp only"
      else
        echo "  LAB FAIL: mdns ipv6 wire: no proper copy on the LAN (${copy:0:300})"; router_fails=$((router_fails + 1))
        grep -v "vlan 20" "$WORK/mdns6.txt" | head -3 | cut -c1-200 | sed 's/^/    | /'
      fi
    fi
  fi
  # The router's MLDv2 report (net::groups, docs/local-stack.md step 4):
  # from its link-local address to ff02::16, listing ff02::fb. Negative
  # control (with the IGMP one below): LAB_ROUTER_ARGS=groups=0.
  if [[ -n "$IPV6" ]]; then
    mld=$(tcpdump -nn -v -r "$PCAP_DIR/lan.pcap" 'ip6 dst ff02::16' 2>/dev/null \
      | awk '/^[^ \t]/ { if (l != "") print l; l = $0; next } { l = l " " $0 } END { if (l != "") print l }' \
      | grep -v "vlan 20" | grep "fe80::5054:ff:fe00:2 > ff02::16" | grep "ff02::fb" | head -1 || true)
    if [[ -n "$mld" ]]; then
      echo "  LAB PASS: mdns mld: router reported ff02::fb from fe80::5054:ff:fe00:2 (MLDv2)"
    else
      echo "  LAB FAIL: mdns mld: no MLDv2 report with ff02::fb from the router"; router_fails=$((router_fails + 1))
    fi
  fi
  # The proxy's question on the guest VLAN, from the router's address there.
  if ! tr -d '\r' <"$WORK/client.log" | grep -q "LAB MDNS PROXY ASKED"; then
    echo "  LAB FAIL: mdns proxy wire: the client's proxy check did not pass"; router_fails=$((router_fails + 1))
  else
    ask=$(grep "vlan 20" "$WORK/mdns.txt" | grep "10.20.0.1.5353 > 224.0.0.251.5353" | grep "SRV (QM)? labprn._ipp._tcp.local" | head -1 || true)
    if [[ -n "$ask" ]]; then
      echo "  LAB PASS: mdns proxy wire: question SRV labprn._ipp._tcp.local from 10.20.0.1 on the guest VLAN"
    else
      echo "  LAB FAIL: mdns proxy wire: no question from 10.20.0.1 on the guest VLAN"; router_fails=$((router_fails + 1))
      grep "vlan 20" "$WORK/mdns.txt" | grep "5353" | head -3 | cut -c1-200 | sed 's/^/    | /'
    fi
  fi
  # Negative answer: the copy of labbot.local carries its A and an NSEC
  # (no AAAA) in place of the link-local AAAA (docs/mdns.md §3).
  if ! tr -d '\r' <"$WORK/client.log" | grep -q "LAB MDNS NSEC SENT"; then
    echo "  LAB FAIL: mdns nsec wire: the client's check did not pass"; router_fails=$((router_fails + 1))
  else
    copy=$(grep -v "vlan 20" "$WORK/mdns.txt" | grep "192.168.1.1.5353 > 224.0.0.251.5353" | grep "labbot.local" | head -1 || true)
    if [[ "$copy" == *"A 10.20.0.99"* && "$copy" == *NSEC* && "$copy" != *AAAA* ]]; then
      echo "  LAB PASS: mdns nsec wire: labbot.local copy on the LAN: A 10.20.0.99 + NSEC, no AAAA"
    else
      echo "  LAB FAIL: mdns nsec wire: no NSEC in the LAN copy (${copy:0:300})"; router_fails=$((router_fails + 1))
    fi
    # The answer with only a link-local AAAA: the copy = one NSEC whose
    # list holds A (header, owner, type 47, TTL 120, next name, bitmap A).
    nsec_a=000084000000000100000000066c6162626f74056c6f63616c00002f8001000000780011066c6162626f74056c6f63616c00000140
    if xxd -p "$PCAP_DIR/lan.pcap" | tr -d '\n' | grep -q "$nsec_a"; then
      echo "  LAB PASS: mdns nsec wire: labbot.local AAAA-only answer: NSEC on the LAN lists A"
    else
      echo "  LAB FAIL: mdns nsec wire: no NSEC listing A for the AAAA-only answer"; router_fails=$((router_fails + 1))
    fi
  fi
  # The host outlives its SRV: the LAN's question for labold.local, asked
  # after the SRV's TTL, copied onto the guest VLAN by the router.
  if ! tr -d '\r' <"$WORK/client.log" | grep -q "LAB MDNS HOST ASKED"; then
    echo "  LAB FAIL: mdns host wire: the client's check did not pass"; router_fails=$((router_fails + 1))
  else
    ask=$(grep "vlan 20" "$WORK/mdns.txt" | grep "10.20.0.1.5353 > 224.0.0.251.5353" | grep "A (QM)? labold.local" | head -1 || true)
    if [[ -n "$ask" ]]; then
      echo "  LAB PASS: mdns host wire: A labold.local asked from 10.20.0.1 on the guest VLAN after the SRV's TTL"
    else
      echo "  LAB FAIL: mdns host wire: no question for labold.local on the guest VLAN"; router_fails=$((router_fails + 1))
      grep "vlan 20" "$WORK/mdns.txt" | grep "labold" | head -3 | cut -c1-200 | sed 's/^/    | /'
    fi
  fi
  igmp_lan=$(grep -v "vlan 20" "$WORK/mdns.txt" | grep -c "192.168.1.1 > 224.0.0.251: igmp v2 report 224.0.0.251" || true)
  igmp_guest=$(grep "vlan 20" "$WORK/mdns.txt" | grep -c "10.20.0.1 > 224.0.0.251: igmp v2 report 224.0.0.251" || true)
  if [[ "$igmp_lan" -ge 1 && "$igmp_guest" -ge 1 ]]; then
    echo "  LAB PASS: mdns igmp: router joined 224.0.0.251 on lan ($igmp_lan) and guest ($igmp_guest)"
  else
    echo "  LAB FAIL: mdns igmp: joins lan=$igmp_lan guest=$igmp_guest"; router_fails=$((router_fails + 1))
  fi
fi

# Router client ports (docs/security-audit.md §5 item 7), judged on the
# router's WAN capture: the ISP's UDP probes (cgi-bin/wanprobe, source ports
# 40120-40127) to unbound client ports and to 68 draw no ICMP unreachable
# of any code (smoltcp, without UDP sockets, would send protocol
# unreachable), and the router's upstream DNS queries leave from many
# ports. Negative controls: LAB_ROUTER_ARGS="fw_client_ports=0
# udp_unbound_drop=0" (unreachable again; fw_client_ports=0 alone is caught
# by the client's "wan client ports" check, the router's UDP drops them),
# LAB_ROUTER_ARGS=dns_port_random=0 (one port).
if [[ -z "$SWARM$UPLOAD$BIDIR$FLOOD" ]]; then
  if ! command -v tcpdump >/dev/null || [[ ! -f "$PCAP_DIR/wan.pcap" ]]; then
    echo "  LAB FAIL: client ports: INVALID, no WAN capture or no tcpdump to read it"; router_fails=$((router_fails + 1))
  else
    pre=""
    [[ -n "$ISP_VLAN" ]] && pre="vlan and "
    [[ -n "$ISP_PPPOE" ]] && pre="${pre}pppoes and "
    td() { tcpdump -nr "$PCAP_DIR/wan.pcap" "$1" 2>/dev/null || true; }
    probes=$(td "${pre}udp src portrange 40120-40127" | grep -c . || true)
    unreach=$(td "${pre}icmp[icmptype] == 3 and (icmp[30:2] >= 60000 or icmp[30:2] == 68)" | grep -c . || true)
    if [[ "$probes" -lt 8 ]]; then
      echo "  LAB FAIL: client ports: INVALID, $probes of 8 UDP probes in the WAN capture"; router_fails=$((router_fails + 1))
    elif [[ "$unreach" == 0 ]]; then
      echo "  LAB PASS: client ports: $probes UDP probes to unbound client ports and 68, no ICMP unreachable back"
    else
      echo "  LAB FAIL: client ports: $unreach ICMP unreachable answers to $probes UDP probes"; router_fails=$((router_fails + 1))
    fi
    # Unbound UDP from the LAN (docs/local-stack.md): the client's probes
    # (source ports 40130-40133) to router ports nobody bound draw no ICMP
    # unreachable (IPv4: type 3, the inner UDP source port at icmp[28]).
    # Negative control LAB_ROUTER_ARGS=udp_unbound_drop=0 (the router's
    # port unreachable, net::local::other).
    if [[ -f "$PCAP_DIR/lan.pcap" ]]; then
      tl() { tcpdump -nr "$PCAP_DIR/lan.pcap" "$1" 2>/dev/null || true; }
      # To and from the router only: the client's other UDP (to the ISP's
      # port 9) may use these source ports, and the ISP answers it.
      lprobes=$(tl "udp and src portrange 40130-40133 and dst host 192.168.1.1" | grep -c . || true)
      lunreach=$(tl "src host 192.168.1.1 and icmp[icmptype] == 3 and icmp[28:2] >= 40130 and icmp[28:2] <= 40133" | grep -c . || true)
      if [[ "$lprobes" -lt 4 ]]; then
        echo "  LAB FAIL: unbound udp: INVALID, $lprobes of 4 LAN UDP probes in the LAN capture"; router_fails=$((router_fails + 1))
      elif [[ "$lunreach" == 0 ]]; then
        echo "  LAB PASS: unbound udp: $lprobes LAN UDP probes to unbound router ports, no ICMP unreachable back"
      else
        echo "  LAB FAIL: unbound udp: $lunreach ICMP unreachable answers to $lprobes LAN UDP probes"; router_fails=$((router_fails + 1))
      fi
    else
      echo "  LAB FAIL: unbound udp: INVALID, no LAN capture"; router_fails=$((router_fails + 1))
    fi
    # Other protocols (docs/own-tcp.md §3.4): the host's 4 injected frames
    # (IP protocol $OTHER_PROTO from 192.168.1.100) are in the LAN capture
    # and draw no ICMP unreachable (type 3 quoting that protocol at
    # icmp[17]). Negative control: LAB_OTHER_PROTO=17 with
    # LAB_ROUTER_ARGS=udp_unbound_drop=0.
    if [[ -f "$PCAP_DIR/lan.pcap" ]]; then
      oprobes=$(tl "src host 192.168.1.100 and ip proto $OTHER_PROTO and ip[4:2] >= 0x4c00 and ip[4:2] <= 0x4c03" | grep -c . || true)
      ounreach=$(tl "dst host 192.168.1.100 and icmp[icmptype] == 3 and icmp[17] == $OTHER_PROTO" | grep -c . || true)
      if [[ "$oprobes" -lt 4 ]]; then
        echo "  LAB FAIL: other protocol: INVALID, $oprobes of 4 injected frames in the LAN capture"; router_fails=$((router_fails + 1))
      elif [[ "$ounreach" == 0 ]]; then
        echo "  LAB PASS: other protocol: $oprobes frames with IP protocol $OTHER_PROTO to the router, no ICMP unreachable back"
      else
        echo "  LAB FAIL: other protocol: $ounreach ICMP unreachable answers to $oprobes frames with IP protocol $OTHER_PROTO"; router_fails=$((router_fails + 1))
      fi
    fi
    if [[ -n "$DOT" ]]; then
      echo "  LAB INFO: dns upstream ports, dns special-use wire: not checked (DNS over TLS)"
    else
      qports=$(td "${pre}udp dst port 53 and src portrange 60000-65535" | sed -n 's/.* IP6\{0,1\} [^ ]*\.\([0-9]*\) > .*/\1/p')
      total=$(echo "$qports" | grep -c . || true)
      distinct=$(echo "$qports" | sort -u | grep -c . || true)
      if [[ "$total" -lt 10 ]]; then
        echo "  LAB FAIL: dns upstream ports: INVALID, $total upstream queries in the WAN capture"; router_fails=$((router_fails + 1))
      elif [[ $((distinct * 10)) -ge $((total * 9)) ]]; then
        echo "  LAB PASS: dns upstream ports: $distinct ports for $total queries"
      else
        echo "  LAB FAIL: dns upstream ports: $distinct ports for $total queries"; router_fails=$((router_fails + 1))
      fi
      # The router's own IPv4 identifications (RFC 6864): its upstream
      # DNS queries (DF clear) carry distinct ones. Negative control
      # LAB_ROUTER_ARGS=ip_ids=0 (all 0).
      ids=$(tcpdump -nv -r "$PCAP_DIR/wan.pcap" "${pre}ip and udp dst port 53 and src portrange 60000-65535" 2>/dev/null \
        | sed -n 's/.* id \([0-9]*\), offset 0, flags \[none\].*/\1/p' || true)
      itotal=$(echo "$ids" | grep -c . || true)
      idistinct=$(echo "$ids" | sort -u | grep -c . || true)
      izero=$(echo "$ids" | grep -cx 0 || true)
      if [[ "$itotal" -lt 10 ]]; then
        echo "  LAB FAIL: ip identification: INVALID, $itotal IPv4 upstream queries without DF in the WAN capture"; router_fails=$((router_fails + 1))
      elif [[ $((idistinct * 10)) -ge $((itotal * 9)) && "$izero" -le 1 ]]; then
        echo "  LAB PASS: ip identification: $idistinct distinct for $itotal of the router's own datagrams ($izero zero)"
      else
        echo "  LAB FAIL: ip identification: $idistinct distinct for $itotal of the router's own datagrams ($izero zero)"; router_fails=$((router_fails + 1))
      fi
      # Special-use names (proto_dns::special): the client's queries for
      # leakcheck.onion, the single label leakcheck and 172.31.250.1's
      # reverse name never reach the WAN. Valid only if the capture shows
      # forwarded queries (isp.example). Negative control
      # LAB_ROUTER_ARGS=dns_special=0 (they are forwarded: this and the
      # client's "dns special-use" check fail).
      dnsq=$(td "${pre}udp dst port 53")
      seen=$(echo "$dnsq" | grep -c 'isp\.example' || true)
      leaked=$(echo "$dnsq" | grep -c 'leakcheck\|250\.31\.172\.in-addr' || true)
      if [[ "$seen" -lt 1 ]]; then
        echo "  LAB FAIL: dns special-use wire: INVALID, no forwarded isp.example query in the WAN capture"; router_fails=$((router_fails + 1))
      elif [[ "$leaked" == 0 ]]; then
        echo "  LAB PASS: dns special-use wire: no query for the client's special-use names upstream ($seen isp.example queries seen)"
      else
        echo "  LAB FAIL: dns special-use wire: $leaked queries for special-use names went upstream"; router_fails=$((router_fails + 1))
      fi
    fi
  fi
fi

# LAB_TCP_LOSS: the loss happened (the relay dropped TCP frames) and the
# router recovered from it (it retransmitted); else the page check proves
# nothing.
if [[ -n "$TCP_LOSS" ]]; then
  rs=$(cat "$WORK/relay.stats" 2>/dev/null || true)
  dropped=$(echo "$rs" | sed -n 's/.*dropped=\([0-9]*\).*/\1/p')
  rtx=$(tr -d '\r' <"$WORK/client.log" | sed -n 's/^LAB INFO: tcp: router retransmits \([0-9]*\).*/\1/p' | tail -1)
  if [[ -z "$dropped" || "$dropped" == 0 ]]; then
    echo "  LAB FAIL: tcp loss: INVALID, the relay dropped nothing ($rs)"; router_fails=$((router_fails + 1))
  elif [[ -z "$rtx" || "$rtx" == 0 ]]; then
    echo "  LAB FAIL: tcp loss: INVALID, the router retransmitted nothing (relay: $rs)"; router_fails=$((router_fails + 1))
  else
    echo "  LAB PASS: tcp loss: the relay dropped $dropped TCP frames ($rs), the router retransmitted $rtx segments"
  fi
fi
# LAB_TCP_RST: the relay injected (the client judges the connection).
if [[ -n "$TCP_RST" ]]; then
  rs=$(cat "$WORK/relay.stats" 2>/dev/null || true)
  nrst=$(echo "$rs" | sed -n 's/.*rst=\([0-9]*\).*/\1/p')
  if [[ "${nrst:-0}" == 0 ]]; then
    echo "  LAB FAIL: tcp blind rst: INVALID, the relay injected no RST ($rs)"; router_fails=$((router_fails + 1))
  else
    echo "  LAB PASS: tcp blind rst: the relay injected $nrst RSTs ($TCP_RST)"
  fi
fi

# LAB_TRAFFIC: the area added to the partition, and nothing left in it once
# the client deleted the history.
if [[ -n "${TRAFFIC_REBOOT:-}" && "$TRAFFIC_DATA" == 1 ]]; then
  shown=$("$CARGO_OUT"/release/leatstore data show "$WORK/store.img" 2>&1 || true)
  saved=$("$CARGO_OUT"/release/leatstore data traffic "$WORK/store.img" 2>&1 || true)
  if echo "$shown" | grep -q "header copy [01] generation 3," && [[ "$saved" == "traffic: empty (all zeros)" ]] \
    && tr -d '\r' <"$WORK/router.log" | grep -q "traffic         : saved history loaded: "; then
    echo "  LAB PASS: traffic: area added to the data partition, deleted from the disk"
  else
    echo "  LAB FAIL: traffic: data partition: $(echo "$shown" | head -1); $saved"; router_fails=$((router_fails + 1))
  fi
fi

# LAB_BLOCK: the saved set on the data partition holds both lists.
if [[ "$BLOCK" == 1 && "$BLOCK_LISTS" == 1 ]]; then
  saved=$("$CARGO_OUT"/release/leatstore data blocklist "$WORK/store.img" 2>&1 || true)
  if echo "$saved" | grep -q "blocklist-hosts.txt: [1-9][0-9]* entries" && echo "$saved" | grep -q "blocklist-adblock.txt: [1-9][0-9]* entries"; then
    echo "  LAB PASS: blocklist saved set: $(echo "$saved" | head -1)"
  else
    echo "  LAB FAIL: blocklist saved set: $(echo "$saved" | tr '\n' ' ')"; router_fails=$((router_fails + 1))
  fi
fi

# The WireGuard replay check is valid only if the copies were sent (it
# runs only with a WAN capture: not in the swarm, upload, bidir modes).
if [[ -n "$WG" && -n "$PCAP_DIR" ]]; then
  sent=$(sed -n 's/^wg-replay: sent \([0-9]*\) .*/\1/p' "$WORK/wg-replay.out" 2>/dev/null || true)
  if [[ "${sent:-0}" -ge 3 ]]; then
    echo "  LAB INFO: $(cat "$WORK/wg-replay.out")"
  else
    echo "  LAB FAIL: wg replay: INVALID, nothing replayed ($(cat "$WORK/wg-replay.out" 2>/dev/null || echo 'no helper output'))"; router_fails=$((router_fails + 1))
  fi
fi
if [[ "$router_fails" == 0 ]] && tr -d '\r' <"$WORK/client.log" | grep -q "LAB DONE fails=0" && ! tr -d '\r' <"$WORK/client.log" | grep -q "LAB FAIL"; then
  echo "LAB TEST: PASS"
else
  echo "LAB TEST: FAIL" >&2
  if [[ "${LAB_VERBOSE:-0}" != "1" ]]; then
    echo "-- client console tail"; tr -d '\r' <"$WORK/client.log" | tail -25
  fi
  exit 1
fi
