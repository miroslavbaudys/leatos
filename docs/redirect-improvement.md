# Redirect improvement: iptables-style redirects to the router, and IPv6

Status: stage 0 done (2026-12-12, §1), steps 1–3 (§8) not scheduled (roadmap,
"Later"); M25 closed with stage 0.
Today's redirects: docs/config-v2.md `[[firewall.redirect]]`.

The aim: a redirect to the router (`to = "router"`) that works the way iptables `REDIRECT`
does, so that no service needs special code to answer as the server the client asked; and
redirects for IPv6, so that dual-stack devices with hard-coded servers cannot bypass them
(to the router: done in stage 0, §6.1; to a host: §6.3).

## 1. Where it stands

`to = "router"` came with the NTP redirect (2026-11) and was extended to DNS over UDP and TCP
on 2026-12-12 (stage 0, below), for IPv4 and IPv6 (§6.1). Both hand the request to the
router's stack **as it is, untracked**: `Forwarder::process4` (`crates/fwd/src/forwarder.rs`,
`redirect_to_router`; `forward6`, `redirect_to_router6`) returns `Verdict::Local`, and the
packet is still addressed to the outside server (8.8.8.8:53). Each service then has to answer
from that address itself:

- NTP: nearly free, it answers at once by swapping the request's addresses (`me = e.dst` in
  `kernel/src/net/services.rs`).
- DNS (stage 0) needed plumbing through every layer:
  - `Resolver::handle_query_asked` keeps the address asked with each waiter while a query is
    upstream; `Action::Reply` got a `from` field;
  - `services.rs` works out `asked` per network and for the WireGuard tunnel, and patches the
    mDNS discovery proxy's answers;
  - `svc::redirected_tcp` lets TCP to port 53 of a foreign address into `proto_tcp`. It must
    stop at port 53: `proto_tcp`'s listeners take any destination address, so anything else
    would reach every listener of the link (the web interface on :80);
  - DNS over TCP answers find their connection by both ends: `dns_tcp::Listener` keeps each
    connection's local address (the address the client connected to),
    `Resolver::handle_query_tcp_on` keeps it with the waiter as `from`, and
    `Listener::send` matches client **and** local address. Before redirects, one client
    endpoint could hold only one connection (all went to the router's address); with them it
    can hold one to the router and one to a redirected server, or two to two servers, and an
    answer matched by the client alone could go out on the wrong one.
- Any further service (a forced HTTP proxy, a captive portal) would need the same again.

Stage 0 is verified in the lab (`scripts/matrix/dns-redirect.txt`, 10 of 10 on 2026-12-12:
`LAB_GUEST=1 LAB_REDIRECT=router` on aarch64 HVF and TCG, x86_64 with 4 cores and igb, the
host redirect, plain, DoT, DNS views; control `LAB_REDIRECT_DNS=0` fails exactly the DNS
checks). Its checks test what the client sees, so they stay valid for the design below and
prove it. Unit tests: `redirected_queries_are_answered_from_the_server_asked`,
`tcp_answers_name_the_connection_they_belong_to`; the `dns` fuzz target asks with and without
an address (`handle_query_asked`, `handle_query_tcp_on`) and checks every answer's `from`.

### 1.1 What stage 0 covers, and what not

Stage 0 answers per query, not per connection tuple, so it does not have the conntrack limits
of §5:

| Case | Stage 0 |
|---|---|
| UDP: one client port, two servers | right: each waiter keeps its `from` (merged too) |
| UDP: a direct and a redirected query, one port | right (`from: None` for the direct one) |
| TCP: two connections from one client endpoint | right: routed by both ends (above) |
| Clashes, held entries | none: nothing is tracked |
| A redirect removed or changed | each packet matched again; older tracked ones: `recheck` |
| A query to another router address (WAN, another network) | from the address asked (was dropped) |

Gaps of stage 0:
- **IPv6 fragments** to a redirected port stay as addressed (the router's stack takes no
  fragmented datagram); DNS and NTP queries are small.
- **Host redirects over IPv6** (§6.3).
- **DoT, DoH**: as in every design (§5).
- **Answers the mDNS discovery proxy holds** for a moment go out later from the router's own
  address, so a redirected client drops them. Only a device with a hard-coded server asking for
  the proxy's DNS-SD domain is affected.
- **Hits** count every packet (a TCP connection adds several); host redirects count
  connections.
- **ICMP errors** about a redirected packet: none in practice (unbound UDP is dropped
  silently); only the lab control `udp_unbound_drop=0` sends a port unreachable, from the
  router's own address.

## 2. What iptables does

`-j REDIRECT --to-ports 53` in `nat PREROUTING` is a DNAT to the address of the interface the
packet came in on, with a conntrack entry. The service sees an ordinary connection to the
router's own address. Its reply passes the conntrack hook on the way out (OUTPUT /
POSTROUTING), which puts the original server address back as the source. No service knows a
redirect happened.

LeatOS has the first half already (a tracked DNAT for `to = <host>`: `Conntrack::create_dnat`,
`Dnat::Redirect`, incremental checksums, `recheck`). The second half is missing: **the router's
own packets never pass conntrack**. Everything it sends (UDP, TCP, echo, RSTs) leaves through
one function, `net::local::send_frame`, then `Datapath::send_local` → neighbor table → qdisc.

## 3. Two ways to get there

**A. Conntrack in the forwarder (chosen).** The forwarder DNATs the connection to the router's
address on the ingress link and tracks it; a hook in `send_frame` looks up the reply tuple in
its shard and rewrites the source back.

**B. A table of its own in `svc`.** Rewrite the destination of a redirected frame in
`poll_stacks`, remember `(proto, client, router port) → address asked`, rewrite the source
back in `send_frame`. Nothing in the datapath changes.

| | A (conntrack) | B (table in `svc`) |
|---|---|---|
| Timeouts | `[firewall.timeouts]`, as configured | its own |
| TCP states, FIN / RST | the existing ones | its own |
| Redirect removed or changed | `recheck` drops the connections | its own flush |
| Budget, per-host limit, status | the existing ones | new counters |
| ICMP errors about the connection | related translation exists | none |
| Hits | per connection, as host redirects | per packet, as today |
| Datapath risk | a branch in `process4`, a hook in `send_frame` | none |
| IPv6 | needs DNAT in `Conntrack<Ipv6Addr>` (§6.2) | free (no forwarder NAT) |

B duplicates a NAT state machine for a gain only in risk. A's coupling is no new kind: `svc`
already calls into the datapath for every packet it sends (`send_frame` → `send_local` takes
the neighbor and qdisc locks), and a shard lock taken first keeps the documented order (NIC →
forwarder shard → neighbor → qdisc; `svc` holds no NIC lock there). The shards are a private
field of `Datapath`, so the hook is one new `Datapath` method.

## 4. Design (A)

1. **Inbound** (`fwd`): `RedirectTo::Router` becomes a DNAT to the ingress link's IPv4 address
   (the tunnel's address for WireGuard peers), the port kept (a `to_port` later if wanted). The
   connection is tracked like a host redirect's; the packet goes to `Verdict::Local` rewritten,
   so the router's services see their own address and `HostIf::is_ours` passes. Hits count new
   connections, as for host redirects.
2. **Outbound** (`Forwarder::output4`, called in `send_frame` before `send_local` and
   `send_tunnel`): only while the policy has a redirect to the router (one atomic or flag check
   otherwise), and only for UDP / TCP from a router address to an address inside a network.
   Look up the reply tuple; on a hit with a DNAT, rewrite the source address and port back with
   the incremental checksum. A RST from `proto_tcp` for a redirected SYN takes the same path.
   ICMP errors the router sends about a redirected packet (only with `udp_unbound_drop=0`, the
   lab control) need the related translation the forwarder already does for forwarded traffic.
3. **Shards**: the client's flow to 8.8.8.8 lands in the client endpoint's shard already
   (`redirect_endpoint` finds no host target for `Router`, so `shard_of` falls through to the
   source endpoint). The hook picks the shard by the reply's destination, the client endpoint,
   the same way. A unit test pins it.
4. **Exclusions stay** (`redirect_for`): connections to a router address for a port it serves
   (`router_serves`), to addresses inside the networks, broadcast and multicast are never
   redirected. A direct query to the router stays untracked; a test shows it.
5. **Firewall**: as now, a redirect is its own permission (like a port forward); iptables
   would run INPUT after the DNAT. Validation keeps `to = "router"` to the services the router
   has: NTP (UDP 123, with `time.serve`) and DNS (53, `udp` / `tcp` / `tcp+udp`). The mechanism
   is generic, the policy stays strict.
6. **Removed** once A works: `Resolver::handle_query_asked`, `Action::Reply.from` and the
   waiter's `from`, the `asked` matches in `services.rs` (networks and tunnel), the proxy
   fix-up, `svc::redirected_tcp`. NTP's reply from `e.dst` stays (harmless), and so does the TCP
   routing by both ends (`handle_query_tcp_on`): with A both connections of §1 would have the
   router's address as their local end, but it costs nothing and keeps answers exact.
7. **Kept** from stage 0: the validation of `tcp+udp` 53, the docs on DoT / DoH, the web page
   hint, the lab checks (with their waits for the 10 s counter publish, `STATS_MS`) and
   `LAB_REDIRECT_DNS=0`.

## 5. Limits (A and B both; Linux too)

- **One client port, two servers.** A client sending to 8.8.8.8:53 and 1.1.1.1:53 from the same
  socket gets two connections with the same reply tuple (both become `router:53`).
  `Conntrack::insert` refuses the second (`clashes`), and it stays refused while the first
  lives: 30 s for UDP to a well-known port (`UDP_WELL_KNOWN`), 180 s once a stream. Stage 0
  answers per query and has no such limit. Common stub resolvers (glibc, Android,
  systemd-resolved) use a socket per server or per query. Counted, and documented.
- **Direct and redirected from the same port.** The router's answer to a direct query has the
  same tuple as a tracked redirect from that port, so the hook would rewrite it to come from
  8.8.8.8 and the client would drop it. Needs the same socket for both, rare.
- **Encrypted DNS** (DoT 853, DoH 443) cannot be redirected: a reject rule for TCP 853 to the
  WAN makes clients fall back to port 53; DoH only by blocking the resolvers' names.

## 6. IPv6

A dual-stack device with a hard-coded server (2001:4860:4860::8888) bypasses an IPv4-only
redirect. Many devices that hard-code DNS (TVs, Chromecast, Android) have IPv6.

### 6.1 Stage 0: redirects to the router over IPv6 (done 2026-12-12, QEMU)

Untracked as for IPv4, so no NAT66 was needed:
- `fwd`: `redirect_to_router6` in `forward6`, **before routing** (it works without IPv6 on the
  WAN): a new UDP / TCP flow from a network of the redirect's zone, on a redirected port, to a
  global unicast address (2000::/3) outside every network and our delegated prefix
  (`inside_networks6`) → hit counted, `Verdict::Local`, the packet as it is. A flow tracked
  before the redirect existed goes on until `recheck` (`still_allowed6`) ends it. Never:
  the router's own addresses (`input6` takes them first), link-local, ULA, multicast, from the
  WAN, fragments (the router's stack takes no fragmented datagram; they stay as addressed).
  Host targets are not applied to IPv6. Tests: `ipv6_redirect_to_the_router_*` (with the
  check switched off both fail).
- Kernel: the network's and the tunnel's DNS loops take `asked` = the destination when it is
  not one of the link's own addresses (`HostIf::is_ours`, both families); answers go out from
  it over IPv6 as over IPv4; `redirected_tcp` takes both families. NTP and DNS over TCP needed
  nothing (the address asked / the connection's tuple). `send_dns` finds an IPv6 client's
  network by its ULA **or global** /64: a redirected client asks from its global address (the
  destination is global), and before this only the ULA /64 matched, so UDP answers to a
  global address were dropped (found by the lab's first IPv6 run; it also hit direct queries
  to the router's global address, which RAs do not advertise).
- Lab: with `LAB_IPV6=1 LAB_GUEST=1 LAB_REDIRECT=router` the client asks 2001:db8:53::99 (no
  such host) for NTP and DNS over UDP and TCP from its global address.

### 6.2 Under design A

A would have to keep IPv6 untracked (two mechanisms, one per family) or bring it into
conntrack as well:
1. `forward6`: DNAT to the router's address on the ingress link **of the client's scope**:
   its global address if the client's source is global, else its ULA (`source6`), never
   link-local (forwarded sources are never link-local).
2. **DNAT in `Conntrack<Ipv6Addr>`**: `create_dnat` generic over `Addr`, or an IPv6 twin. DNAT
   needs no port allocation (only the destination changes), so it is the small part of NAT.
   IPv6 has no header checksum; the L4 checksum covers the pseudo-header, so a 128-bit
   incremental update (a `wire` helper, new).
3. **Shards**: `shard6` must hash a redirected flow and the router's reply on the client
   endpoint alone (both directions no longer look the same). A redirect hint for `shard6`, as
   `ShardHints::redirects` for IPv4.
4. **Fragments**: every fragment's destination rewritten (the L4 checksum sits in the first
   fragment only, later ones change only the IPv6 header); `Decision6` gets an optional new
   destination. Or left as addressed, as stage 0 does.
5. **Output hook** `output6` next to `output4`.
6. **ICMPv6 errors** about a redirected flow (Packet Too Big, unreachable) need the related
   translation, as for IPv4.

This is the cost of A that stage 0 and B do not have; it weighs in the decision of §3 when
steps 1–3 start.

### 6.3 Host targets over IPv6 (later)

`to = <host>` for IPv6 (a Pi-hole's IPv6 address) is harder:
- **The target's address**: a delegated prefix changes, so the target must be named by its
  ULA or by its interface identifier, as rules do (`::1:238/-64`, docs/ipv6.md).
- **Clients on the target's own network** need SNAT66 to the router's address too (the target
  would answer them directly, from its own address), i.e. full NAT66 in both directions.
- A host redirect for IPv4 plus a router redirect for IPv6 covers the common case meanwhile.

### 6.4 Configuration

- `to = "router"` covers both families while IPv6 is on (stage 0): the router's service
  answers on both, so one entry closes the dual-stack bypass. That changed what an existing
  NTP redirect to the router catches (IPv6 NTP too): wanted; no trial needed (no reachability
  can be lost).
- Host redirects stay IPv4 until §6.3; the docs and the web page keep the `::/0` reject-rule
  hint for them.
- Status: hits per redirect summed over both families (one counter).

## 7. Done when

- A DNS and an NTP redirect to the router work over IPv4 and IPv6 (UDP and TCP for DNS) with
  no service-specific code: the stage-0 plumbing (§4.6) is gone, and the lab's client checks
  pass unchanged, with `LAB_REDIRECT_DNS=0` failing them.
- `fwd` has sans-IO tests for the reply translation, recheck, shards, the clash and the
  direct-query cases (§4, §5), for both families.
- It runs on the apu4 for a week with the home config's redirects, no `clashes` rise beyond
  the documented case, and the datapath's numbers (`fwd_bench`, CPU) unchanged.

## 8. Steps and tests

1. **`fwd`, IPv4**: DNAT to the router + `output4`, sans-IO tests in `forwarder.rs`: a reply
   after the DNAT, a RST, recheck after the redirect is removed, the reply's shard, a direct
   query untracked, the clash case. `fwd` fuzz target.
2. **Kernel, IPv4**: the hook in `send_frame` and the tunnel path; remove the stage-0 plumbing
   (§4.6). `scripts/matrix/dns-redirect.txt` unchanged (it proves the replacement), plus
   `LAB_WG=1` (a peer's query redirected) and an apu4 trial: it touches the datapath.
3. **IPv6** (§6.2): keep it untracked, or DNAT in `Conntrack<Ipv6Addr>`, a `shard6` hint,
   `output6`; tests as in step 1. The lab's IPv6 checks (§6.1) prove it either way.
5. Later: host targets over IPv6 (§6.3).

Tests to run per CLAUDE.md for the datapath: `LAB_GUEST=1` (also `QEMU_SMP=4`, `QEMU_NIC=igb`,
x86_64, TCG), `LAB_IPV6=1`, `LAB_WG=1`, `LAB_DOT=1`, plain `lab-test.sh` with TCG.
