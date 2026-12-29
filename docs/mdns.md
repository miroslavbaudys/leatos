# mDNS across networks (design)

Status (2026-11-15): steps 1–3 done in QEMU: `crates/proto-mdns` (wire
format + the filtered reflector, host tests incl. mutation fuzzing), the
config (`[[mdns.reflect]]`, zone service `mdns`, validation) and the
kernel (`net/mdns.rs`, counters on `/api/status` and the CLI), with a
first lab check (`LAB_MDNS=1`, §7), and the web page section (§5).
Open: a browse test with real mDNS software (§7). Runs on the apu4 (IoT
VLAN → lan, `_hap._tcp`; counters in §2).
Since 2026-11-26 (docs/local-stack.md steps 3–4) the transport is the
router's own: port 5353 on `net::local`, the IGMP / MLD reports from
`net::groups`; smoltcp has no part in mDNS any more (§4).
Since 2026-12-01 a discovery proxy (§9, `[[mdns.proxy]]`) answers DNS-SD
over the router's unicast DNS from an mDNS cache, done in QEMU
(`LAB_MDNS=1`). On the apu4 since 2026-12-04 (`_hap._tcp` from `iot` to
`lan` and WireGuard): a Mac on `lan` browses `iot.home.arpa` with
`dns-sd -B` and finds the 4 HomeKit devices, `-L` resolves one to
`Aqara-Hub-D242.iot.home.arpa:4567` (A 192.168.2.50, TXT intact); the
browse domain comes from `lb._dns-sd._udp.0.1.168.192.in-addr.arpa`; a
type outside the entry gets NXDOMAIN. Open: a WireGuard peer.

mDNS (RFC 6762) and DNS-SD (RFC 6763) are link-local: queries and
announcements go to `224.0.0.251:5353` (IPv6 `ff02::fb`) with TTL 255, and
receivers ignore packets whose source is not on their own link. With more
than one network (`docs/config-v2.md`: main, guest, IoT on VLANs) a phone on
the main LAN no longer finds the printer, AirPlay speaker or Chromecast on
the IoT network. Forwarding the packets cannot fix that; the router must
receive them on one link and **send them again from its own address** on
another.

## 1. Before the reflector (verified in the code, 2026-11-15)
The starting point; §3–§5 describe what changed (smoltcp `multicast`,
`svc::MDNS`, the reflector).
- `crates/fwd` `Forwarder::process`: a multicast destination counts as "to
  us" and goes to `input()`; multicast is never forwarded. Stays so.
- `input()` service mask: UDP 5353 maps to no service, so a zone with
  `input = drop` (guest) drops it (`DropReason::Input`); the main zone
  (accept) passes it to smoltcp.
- smoltcp is built without its `multicast` feature: `has_multicast_group`
  accepts only 224.0.0.1, so 224.0.0.251 is dropped there. Nothing leaks
  and nothing works.
- NICs: igb accepts all multicast (`drivers/igb.rs`); virtio-net never
  negotiates `CTRL_RX`, so QEMU delivers everything. No driver work.
- One router-stack `HostIf` per link (`net/svc.rs`; smoltcp's `Interface` +
  `SocketSet` when this was written),
  per-network service state in `net/services.rs` (`Net`): an mDNS socket
  per network fits the existing pattern.
- IPv6 (since 2026-11-20, docs/ipv6.md step 5b): with `ipv6` on the router
  also joins `ff02::fb`; a message reflects in the family it came in on, from
  the router's link-local address; IPv6 sources must be link-local or in the
  network's /64s.
- `crates/proto-dns::wire` cannot be reused for names: its `read_name`
  rejects non-ASCII bytes and dots inside labels, and DNS-SD instance
  names (`Living Room._airplay._tcp.local`) need both. `proto-mdns` keeps
  names as raw labels.

## 2. Reflector first, proxy later
| | Filtered reflector | Caching proxy (gateway) |
|---|---|---|
| Mechanism | parse, filter by service type, send again on the allowed networks from the router's address there | cache records per network, answer queries from the cache, announce selected services |
| State | short duplicate cache | records with TTLs, goodbyes (TTL 0), cache-flush bit |
| Multicast on Wi-Fi | grows with the number of networks | lower |
| Effort | 1–2 weeks | 4–6 weeks |
| Risk | name conflicts across networks (`MacBook (2)`) | conflict probing is subtle |

Build the reflector; keep the crate's interface so a cache can be added
behind it without changing the kernel side.

Decided 2026-12-01 from the apu4's counters (one rule, `_hap._tcp` iot →
lan, 48.9 h): the reflector put 420 queries on IoT (8.6 an hour, under a
tenth of IoT's own 104 mDNS messages an hour) and 610 copies on the LAN
(12.5 an hour beside its own 2,660); no legacy unicast (`foreign` 0). A
caching proxy on the multicast side would save almost nothing there, so it
is not built. What is built instead is a cache behind unicast DNS (§9):
the one thing the reflector cannot do, discovery for clients that see no
multicast from the network at all (WireGuard's peers).

## 3. `crates/proto-mdns` (sans-IO, `no_std`, `forbid(unsafe_code)`)
- `wire::Message`: a whole message parsed into owned parts (names as raw
  labels, names inside PTR/CNAME/NS/MX/SRV/NSEC rdata decompressed) and
  written back with compression (never inside NSEC). Pointers must point
  strictly backwards (no loops); counts are checked against the length
  before allocating.
- `Reflector::handle(now_ms, from, src, &[u8]) -> Vec<Output>`, configured
  with `Config { nets: [Option<Net { addr, prefix_len }>], rules }`;
  `stats(net)`, `takes_part(net)`, `reconfigure` (keeps counters, and the
  learned hosts while the network's subnet is the same and a rule names their service; until
  2026-12-29 every saved config forgot them all, and a host was unreachable from the other network
  until its next announcement).
- Accept only source port 5353, a valid header, opcode 0. Legacy unicast
  queries (source port ≠ 5353, RFC 6762 §6.7) are dropped in the first
  version (they would need ID mapping and a unicast reply path).
- **Filter and rebuild**: a rule allows `from` → `to` for listed service
  types (`_airplay._tcp`, `_ipp._tcp`, …). Devices announce many services
  in one message, so each copy is **rebuilt** with only what is allowed
  for its target network: names under an allowed type (instances,
  subtypes, the browse name), and names of hosts learned from allowed SRV
  records (per source network and type, 128 entries; a goodbye (TTL 0)
  teaches nothing). A host stays 75 min after its last SRV or allowed
  address answer, not the SRV's own TTL: 2026-12-12 the robot's SRV had
  TTL 120, Safari on the LAN asked for its A minutes later, the reflector
  had forgotten the name and dropped the question; the page loaded only
  when something browsed `_http._tcp` again (from the Mac, `dns-sd -G`:
  answered right after a browse, nothing ~3.5 min later). Fixed in
  83ea25a, verified on the apu4 the same day: one browse, then `dns-sd -G`
  and the page by name at 3, 5 and 8 min with no browse in between, all
  answered through the router (the Mac's 120 s cache had run out; name
  lookup 0.4-0.6 s); Safari loads the page at once. A/AAAA records with
  link-local addresses (169.254/16, fe80::/10) are always removed, and so
  are those with an address outside the network the record is about (the
  source network's subnet and /64s; known answers in a query: the target
  network's), so a device cannot point another network's clients at a
  host elsewhere (2026-12-01, `foreign_addresses`). A
  response with no allowed answer, or a query with no allowed question,
  is not sent. `_services._dns-sd._udp` (list everything) never passes.
- **What a hostile device on the source network may not do** (2026-12-29):
  - open a service no rule allows: an SRV target is learned only if it can be a host (in `.local`,
    no label starting with `_`), and a learned host is good for A, AAAA and NSEC only. Before, an
    allowed SRV with the target `_ssh._tcp.local` let that service through;
  - lead a service elsewhere: a PTR must point at an allowed service, an SRV at a host in
    `.local` (not `nas.home.arpa`); CNAME, NS and MX never pass;
  - take over a `.local` name: host names said on a target network (an A / AAAA record there, kept
    75 min, freed by a goodbye, 256 names) are not reflected to it from another network, neither
    their records nor an SRV that leads to them, and questions for them stay there. A name not
    heard there since the router started is not known. A device that moves to the other network
    without a goodbye is found from the first one again after at most 75 min;
  - push out the others' hosts: one device teaches at most 64 of the 128 (by its source address; a
    device that forges many is not stopped, only the rate limit bounds it).
- **Negative answers** (2026-12-07, RFC 6762 §6.1): when every A or AAAA
  record of an allowed name was removed (link-local or foreign), the copy
  gets an NSEC for the name listing the address types still in it, so the
  other network's clients learn there is no such address. Found on the
  apu4: a robot on `iot` (no IPv6 there) answered AAAA with fe80 only, the
  copy was dropped, and macOS waited 5 s on every lookup of its `.local`
  name. A device's own NSEC for the name is replaced (its types without
  the removed ones); the NSEC goes with the answers when a removed record
  was an answer, TTL = the lowest removed one; goodbyes are not negated.
  A sender that spoke IPv4 has an A record, so the list names A even when
  the message holds none (2026-12-12: the robot's answer to an AAAA
  question is its fe80 AAAA alone; the NSEC listed no type, denied the A
  too, and Safari on the LAN stalled on the name until the A came again),
  unless its A records were the ones removed.
- Over IPv6 the list names A too, unless the device's own NSEC does not (2026-12-29: it was left
  out, which denied an A the device has).
- **QU bit cleared** on reflected questions: otherwise the responder
  unicasts to the router's address and that answer would need relaying.
  Queries lose their authority section (probes become plain questions, so
  a name in use on the other network is still defended) and additional
  records; known answers are filtered like records.
- **Loops and duplicates**: packets from the router's own addresses are
  ignored; a hash of recently sent messages (about 1 s) catches a second
  reflector on a segment.
- **Rate limit**: a token bucket per source network (50 messages/s, burst
  100), so a storm is not multiplied onto every other network.
- Copies over 1472 bytes (one unfragmented datagram at MTU 1500) are
  dropped and counted.
- Counters per network: received, sent, filtered, duplicate,
  rate-limited, malformed, foreign (wrong port, off-subnet, the router),
  oversize.
- Host tests for each point above, plus a fuzz target (M9).

## 4. Kernel (`kernel/src/net/mdns.rs`)
- Transport (since 2026-11-26, docs/local-stack.md steps 3–4; before, a
  smoltcp UDP socket and its `multicast` feature): port 5353 bound on the
  link in `net::local` (64 datagrams queued, the rest dropped and counted
  in `local.udp_dropped`), copies sent with `local::send` and TTL 255;
  the memberships (`Mdns::members`, `generation`) go to `net::groups`,
  which sends the IGMPv2 / MLDv2 reports and answers queries.
- `Mdns`, owned by `LanServices` like `Ntp`: for each network a rule
  involves (`Reflector::takes_part`), a membership of 224.0.0.251 (and
  ff02::fb with IPv6) on that link and port 5353; never on the WAN. Network `k` of
  `config::networks` is reflector network `k`; `config::mdns_rules()`
  maps the enabled entries to those indices.
- `reconfigure` (boot and every live config apply): memberships that
  stay (same interface, same VID) are kept; the others are left at once
  (the leave goes out on the tag still in effect); new or retagged ones
  are joined only once the datapath shows the link active with the
  network's VID (`step`, rechecked every 20 ms while one waits). The
  services task runs ahead of the datapath after a live change: a report
  queued before `Datapath::apply` would carry the link's old tag (none,
  for a network just added) and never reach the network. This was caught
  by `LAB_MDNS=1 LAB_GUEST_LIVE=1` (no IGMP join on the live-added guest
  VLAN). Ports are unbound and bound again. Counters stay while the network
  names stay the same.
- `step` (end of `LanServices::step`): each received datagram goes to
  `Reflector::handle`; its copies are sent to `224.0.0.251:5353` on the
  target networks' links, from the router's address there (IPv6: its
  link-local address); `fwd::local` maps the group to its multicast MAC.
  A full port queue drops (bounded). `Priority::Service`;
  the datapath is untouched (the forwarder passes 5353 up when the zone
  allows `mdns`); reflected packets reach the LAN qdisc like any local
  traffic.
- `net::groups` sends the report when a group is joined (once the link has
  its address) and answers IGMP / MLD queries; the forwarder passes
  queries from every network, the guest zone's included (not from the
  WAN), for snooping switches (`groups=0`: none sent, the lab's control).
- Status: `GET /api/status` `"mdns":[{network, received, sent, filtered,
  duplicate, rate_limited, malformed, foreign, oversize,
  foreign_addresses}]` (networks taking
  part), the CLI `status` an `mdns :` line per network.
- Ports: 5353 is a server socket like 53; the ≥ 60000 rule for router
  client sockets does not apply.

## 5. Config (`crates/config`) and firewall (`crates/fwd`)
```toml
[[mdns.reflect]]
name = "iot-to-lan"
from = "iot"
to = ["lan"]
services = ["_airplay._tcp", "_raop._tcp", "_googlecast._tcp", "_ipp._tcp"]
```
- `from` and `to` are **network** names (reflection is per link), not
  zones. Answers flow back along the same rule; a rule is needed only per
  direction of discovery. `enabled = false` keeps an entry without it
  taking effect. CLI paths by name (`mdns.reflect.iot-to-lan.services`).
- `fwd` maps UDP 5353 to `svc::MDNS` for the zone input policy.
- `Service::Mdns` (`allow = ["mdns"]`) and `svc::MDNS` = UDP 5353: a
  zone with a restrictive input policy must allow it for its network to
  take part. Validation (paths like `mdns.reflect.iot-to-lan.to[1]`):
  names are keys and unique, at most 32 entries; `from` and every `to`
  are existing networks whose zone accepts input or allows `mdns`; `to`
  is non-empty, without `from` or repeats; `services` non-empty, each
  parsed by `proto_mdns::ServiceType::parse`, no repeats (any case); at
  most 128 distinct types over the enabled entries. A config with
  `[mdns]` needs schema version 2. Applied live, no trial.
- Default: no rules, nothing reflected.
- Web page (Firewall, "mDNS across networks"): a row per entry (on, name,
  "Services on" = `from`, "Discoverable on" = `to` as a drop-down of the
  networks (search, a box each), service types with presets: AirPlay, Chromecast, printers,
  scanners, HomeKit, ESPHome, Spotify Connect, file shares), the counters
  per network from `/api/status`. Before saving it warns about a zone that
  does not allow `mdns` (the router would refuse) and about clients that
  could not open connections to the devices found (no `forward_to`, no
  accept rule); network renames update the menus.

## 6. Pitfalls
1. **Discovery is not reachability.** Answers carry the device's real
   (routed, not NATed) address; the connection still needs `forward_to`
   or a `[[firewall.rule]]` (main → IoT). AirPlay 2 and some printers also
   connect back to the client. The web page warns when a reflect rule has
   no matching forward path.
2. **Privacy**: reflecting guest → main exposes main's host names. Off by
   default; only what a rule names.
3. **Size**: mDNS allows up to 9000 B; the router does not reassemble
   (`net::local` drops fragments), so fragmented messages are lost.
   Accepted (≤ MTU), counted as malformed.
4. **Link-local addresses** in answers are useless on another link; the
   rebuild removes them (IPv6 transport: `ff02::fb`, docs/ipv6.md step 5b),
   and addresses outside the record's network too (since 2026-12-01).
5. **Name conflicts**: probes reflected across networks make names unique
   across them, so a host may rename itself (`Name (2)`) once. Known
   reflector behaviour.

## 7. Tests
- Host tests and fuzzing in `crates/proto-mdns` (§3); config validation
  in `crates/config`; the zone input bit in `crates/fwd`.
- ✅ `LAB_MDNS=1 scripts/lab-test.sh` (implies `LAB_GUEST=1`): the guest
  zone allows `mdns`, rule `guest-printers` reflects `_ipp._tcp` guest →
  lan. The client sends a crafted announcement (`_ipp._tcp` + `_ssh._tcp`)
  from 5353 on VLAN 20 (busybox `nc -u`); checks: the router's counters
  (guest received +1, lan sent +1), and on the LAN capture (QEMU
  `filter-dump`, decoded by the host's tcpdump): the copy from
  192.168.1.1 to 224.0.0.251 with TTL 255 carrying `_ipp` and not `_ssh`,
  and the router's IGMP reports for 224.0.0.251 on both networks.
  Negative control `LAB_MDNS_RULES=0` (the rule disabled: all three
  fail). Combines with `LAB_GUEST_LIVE=1` (added live) and
  `LEATOS_ARCH=x86_64`. The discovery proxy's checks (§9) run in the same
  mode, and so do the negative answers (§3: `labbot.local`'s NSEC, also
  for an answer holding only its fe80 AAAA) and the host lifetime
  (`labold.local`, SRV TTL 2 s, its A asked from the LAN 4 s later and
  copied onto the guest VLAN; control: the pre-83ea25a reflector fails
  only those two checks).
- Open: a browse test with real mDNS software (`avahi-publish` on one
  network, `avahi-browse` on the other, in **separate network
  namespaces**: a host on both links finds the service directly and
  proves nothing; avahi in the pinned Alpine packages).

## 8. Order
1. ✅ `crates/proto-mdns` reflector + tests.
2. ✅ Config schema, `Service::Mdns`, validation.
3. ✅ Kernel: smoltcp multicast, sockets, wiring, counters on
   `/api/status` and the CLI; first lab check (§7).
4. ✅ Web page section (reflect entries, warnings, counters). Open: a
   browse test with avahi (§7).
5. ✅ On the apu4 with a real IoT VLAN (`_hap._tcp` iot → lan, counters in §2).
6. Later: legacy unicast (IPv6 `ff02::fb` done with M7 step 5b). A caching proxy on
   the multicast side: not built (§2, the apu4's counters).
7. ✅ Discovery proxy over unicast DNS (§9), in QEMU; on the apu4 since 2026-12-04
   (a Mac on `lan` browses and resolves `iot.home.arpa`). Open: a client through
   WireGuard (`dns-sd -B _hap._tcp iot.home.arpa`). Web page done (Firewall, "Browse
   over DNS"), checked in Safari against QEMU.

## 9. Discovery proxy: DNS-SD over unicast DNS (RFC 8766 subset)
For clients that see no multicast from the services' network: WireGuard's
peers above all, but also any network a reflect rule would make noisy.
The router answers DNS-SD questions on its DNS port (UDP and TCP, every
network's socket and the tunnel's) from what mDNS says on another network.

```toml
[[mdns.proxy]]
name = "homekit-dns"
from = "iot"
to = ["lan", "wireguard"]      # networks, and "wireguard" for the peers
services = ["_hap._tcp", "_ipp._tcp"]
# domain = "iot.home.arpa"     # default: the from network's domain
```

- **Names**: `.local` becomes the domain: `_hap._tcp.iot.home.arpa` PTR is
  `_hap._tcp.local` PTR on `iot`, the answer's `Lamp._hap._tcp.local` is
  `Lamp._hap._tcp.iot.home.arpa`, its SRV target `lamp.iot.home.arpa`. Only
  names under the entry's service types and hosts learned from their SRV
  records (kept 75 min after the last SRV or address answer, as in the
  reflector) are the proxy's; every other name goes to the resolver as before
  (the zone's DHCP names in the same domain keep working). The domain must
  be local (a network's or `dns.domain`, or under one: never forwarded
  upstream) and hold one network's services.
- **Browse domains** (RFC 6763 §11): `b`, `db` and `lb._dns-sd._udp.` under
  every local domain and under the `in-addr.arpa` name of each subnet
  (`lb._dns-sd._udp.0.1.168.192.in-addr.arpa`) list the domains the asking
  network may browse; macOS and iOS ask these by themselves and add the
  domain to what apps browse. `_services._dns-sd._udp.<domain>` lists the
  entry's types that have instances.
- **Cache** (`crates/proto-mdns` `Proxy`): every response heard on `from`
  (announcements, answers to anyone) is kept per record for its TTL, with
  the cache-flush bit (other records of the set older than 1 s go in 1 s)
  and goodbyes (TTL 0: gone in 1 s); at most 512 records, 128 hosts;
  link-local addresses never, nor A / AAAA records whose address lies
  outside `from` (its IPv4 subnet, its /64s; counter `foreign_addresses`):
  a device there cannot point the clients in `to` at a host elsewhere,
  such as one on their own network (2026-12-01, docs/security-audit.md).
- **The zone first** (2026-12-29): a host name the resolver's zone has for the asking view (a DHCP
  client, a reservation, `[[dns.host]]`, `router`) is never the proxy's, and an answer's additional
  records leave its addresses out. Before, any device announcing a service on the host name of
  another took its DNS name over, and a device that slept lost its own. A name the view may not see
  in the zone is still answered from mDNS.
- **Limits** (2026-12-29): a PTR or SRV that leads out of the rule's services or `.local` is not
  kept, nor a CNAME; a record stays at most 75 min whatever its TTL; one device holds at most half
  of the records and hosts, and in a full table the device with the most loses one; each network
  is heard 50 times a second (burst 100, counter `rate_limited`); a client causes at most 10
  multicast questions a second (burst 50), all clients 40 (burst 200), and waits for at most 32 at
  once. Beyond that the cache alone answers.
- **Negative answers** (2026-12-29): a host that says it has no AAAA (its NSEC, or link-local or
  foreign addresses alone) has none for the clients: no data at once, now and while that answer's
  TTL lasts (asked again behind it). Before, every AAAA lookup of an IPv4-only device could wait
  the whole second. Other types of a host's name (HTTPS) get no data without a question.
- **A saved config** keeps the cache, the hosts and the waiting clients as far as the rules and
  subnets still allow them (before 2026-12-29: nothing).
- **Asking**: nothing cached → the question goes out on `from` (from the
  router's address there, no known answers) and the client waits until the
  answers settle (150 ms after the first) or 1 s, then gets what came, or
  no data with a SOA. Cached → answered at once, and asked again in the
  background at most every 10 s per question while clients ask.
- **Freshness**: every answer has TTL ≤ 10 s (RFC 8766 §5.5.1), so clients
  ask again; a record that two background questions in a row got no answer
  for is dropped (RFC 6762 §10.5): a device unplugged without a goodbye
  disappears within about 20 s of browsing instead of its 75-minute TTL.
- **Answers**: PTR answers carry the instances' SRV and TXT and the
  targets' addresses; SRV targets are written uncompressed (RFC 2782); EDNS
  sizes as the resolver (512 without, ≤ 1232 over UDP, TC when larger, whole
  over TCP). Too large with the additional records: as many whole sets of them as fit, without TC
  (before 2026-12-29: TC and nothing else).
- **Views**: `to` names DNS views (docs/dns-views.md), not zones: a query
  from a network or the tunnel not named is the resolver's (NXDOMAIN for
  these names, as before).
- **Kernel**: `net/mdns.rs` owns the proxy beside the reflector: it listens
  on `from` like on a reflector's network (the zone must allow `mdns`),
  feeds what it hears to both, sends the proxy's questions, and
  `LanServices::dns_query` offers every DNS query to the proxy before the
  resolver; held answers go out from `step` (its deadline in
  `next_deadline`). Counters: `/api/status` `mdns_proxy` (queries,
  answered, no_data, held, mdns_queries, purged, truncated,
  foreign_addresses, rate_limited, records), the
  CLI `status` line `mdns dns`.
- **Web page** (Firewall, "Browse over DNS", below the reflect rules): a
  row per entry (on, name, "Services on" = `from`, "Browsable from" =
  networks and "WireGuard peers" while WireGuard is on, service types with
  the reflector's presets, domain with the `from` network's as its
  placeholder), the counters from `/api/status` `mdns_proxy`. Before saving
  it warns about what the router refuses (the source zone without `mdns`,
  one domain for two networks, `wireguard` with WireGuard off) and, once
  per client network and source, about clients that could not open
  connections to the devices found.
- **Not done**: DNS Push (RFC 8765, clients poll every 10 s instead),
  registration (`r._dns-sd._udp`), rewriting addresses (those in `from`
  pass as they are, link-local and foreign ones are dropped).
- **Reachability** (§6.1) applies as for the reflector: a peer that finds
  the printer still needs a path to it (the tunnel's zone `forward_to`, or
  a rule).
- Tests: host tests (`proxy_tests.rs`: browse domains, views, cache hits
  and misses, holding, goodbyes, cache flush, failure detection, bounds,
  EDNS / TC, uncompressed SRV targets), the `mdns` fuzz target (answers
  parse, fit, only for named views, questions only on the rule's network),
  config validation, `LAB_MDNS=1` (§7: browse domain, the printer from the
  cache, nothing for `_ssh`, the SRV question on the guest VLAN's wire;
  control `LAB_MDNS_RULES=0`).
