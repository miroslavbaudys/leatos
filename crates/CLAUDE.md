# crates/ in detail

All `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, sans-IO (bytes and `now` in, bytes and
events out), host-tested with `cargo test`. Fuzz targets in `fuzz/` (fuzz/README.md).

## Forwarding: `fwd`

- `wire`: packet views; `Ipv6View` (bounded extension-header walk); `SplitPlan` (RFC 791
  fragmentation of non-DF packets above the egress MTU: `Verdict::Forward` `split`, cut by the
  datapath). `IpIds` / `stamp_ip_id`: IPv4 identifications of the router's own datagrams without
  DF (RFC 6864 / 7739: keyed per-destination counters); its small ones (ICMP errors, IGMP, RSTs)
  set DF instead.
- IPv6: `process6`/`input6` (the zone input policy, ND hop limit 255, rules without addresses;
  `reject` answered by `refuse6`: RST / port unreachable; a router address on any network is
  input, `is_mine6_from`; at the WAN no ULA crosses; `::`, IPv4-mapped and unicast in a multicast
  frame never pass: `martian`; our networks' sources from the WAN are `spoofed`, to the router too;
  MLD queries only link-local with hop limit 1);
  `forward6`: untranslated, `ct6`, zones and rules without addresses for new flows, anti-spoofing
  both ways, ICMPv6 Time Exceeded / Packet Too Big, MSS clamp, `Verdict::Forward6`; fragments via
  `frag` like IPv4 (`Decision6`, no rewrite); `ipv6` off = dropped.
- `route`: connected, default and static routes (`Forwarder::set_static_routes`), active while a
  connected subnet holds the router; routed subnets count as inside.
- `nd`: the router's link layer for its own addresses (docs/lan-neighbors.md; the datapath's
  `Datapath::link_layer` on every link but PPPoE): `nd::answer` gives the ARP reply / NA (R, S, O
  flags; DAD defended to all nodes;
  unicast NS answered) and conflicts (another MAC claiming or probing for our address); RFC 4861
  §7.1.1 checks; `Config` switches for the lab's negative controls (`nd_unicast=0`,
  `na_router=0`). Tests parse every reply with smoltcp.
- `udp`: the router's own UDP datagrams, `build4` (with a TTL) / `parse4`, `build6` / `parse6`
  (all lengths and the checksums, extension headers skipped, fragments refused; the kernel's
  `net::local`, docs/local-stack.md steps 2b–3); tested against smoltcp's parser.
  `port_unreachable` only for the lab control `udp_unbound_drop=0`.
- `tcp`: the IP layer of the router's own TCP (docs/own-tcp.md): `frame` puts the IPv4 / IPv6
  header around a `proto_tcp` segment, `parse` checks a frame for the router down to its segment
  (header checksum, no fragments, unicast ends); tested against smoltcp's parsers.
- `local::LocalLink::source4` / `source6`: the router's source address (an RFC 6724 subset).
- `echo`: ICMP / ICMPv6 echo for the router (parse, `reply`, `build`); `mcast`: IGMPv2 report /
  leave, MLDv2 report, IGMP / MLD query parse (docs/local-stack.md step 4). Both against
  smoltcp's parsers where it has them; the `fwd` fuzz target runs them on every frame.
- The forwarder passes IGMP membership queries from networks (not the WAN) to the router.
- `local`: the next hop of the router's own packets on a link without a link layer
  (docs/lan-neighbors.md step 2): `LocalLink::next_hop` = a fixed MAC (broadcast, directed
  broadcast, IPv4 / IPv6 multicast mapping) or a neighbor (on the link, or a `[[route]]`'s
  gateway), else `NoRoute` (no default route on a LAN).
- `neigh`: entries in use are probed at the end of their 300 s lifetime and kept meanwhile (RFC 4861
  PROBE); unused ones age out. Drops are drop reason `neighbor`, probes `/api/status`
  `neigh_probes`. At most `MAX_ENTRIES` (2048) per table: when full, an unused one goes first, and
  one in use only for a neighbor a packet waits for.
- `conntrack` with NAPT, generic over the address family: `Conntrack<A: Addr = Ipv4Addr>`.
  - NAPT/DNAT in `impl Conntrack<Ipv4Addr>`; IPv6 routed only, via `create_routed`.
  - One `Budget` shared by the shards and families; per-host limit `Budget::with_host_limit` (drop
    reason `host-limit`), by /64 for IPv6.
  - A full table or a shard's NAT ports taken early-drops a sampled not-assured connection
    (`EVICT_SCAN`, `early_drops`).
  - TCP states SynSent → SynRecv → Established → FinWait (one FIN) / TimeWait (both) / Close
    (RST; reopened by the next non-SYN/FIN packet if it was established); established only after
    the handshake's last ACK.
  - `Timeouts` (defaults = RFC minimums, `conntrack::timeout`) per table, set through
    `Policy::timeouts` (config `[firewall.timeouts]`, `config::Timeouts::DEFAULT` must match:
    a const check in the kernel's `config.rs`).
  - `expire_some` bounded per call (the kernel: ≤ 32 per shard, ≤ 256 per pass); expired entries
    invisible via `lookup_live`.
- `frag`: IP fragments without reassembly, IPv4 and IPv6 (`Key`/`Decision` enums): the first
  fragment's decision per datagram in a `Table` per ingress port, later fragments via
  `Forwarder::forward_fragment`, early ones held ≤ 16 / 250 ms; tiny and offset-1 TCP fragments
  refused, IPv6 ones overlapping the first too (`Decision6::first_len`).
- `forwarder` pipeline, shardable (`shard_of`, `Forwarder::new_shard`):
  - A LAN endpoint's shard (`endpoint_shard`): its port % shards when in `NAT_PORTS`
    (10000–59999; the port is then kept when free, parity always), else a keyed hash of the
    port's parity; `ShardHints::hashed_ports` = hash only (lab control `nat_keep_ports=0`).
    `Policy::router_udp` (WireGuard's listen port) is never allocated.
  - WireGuard uplink (`set_uplink`, `Uplink`, docs/wireguard-uplink.md): the default route of
    the interfaces in `from` leaves through the tunnel (`route4`); an address on the tunnel
    neither in `others` nor, inside its subnet, in `own` (the uplink peer's `allowed_ips`) is
    the WAN side (`at4`: role `Wan`, the WAN's zone, NAT to
    the tunnel address; anti-spoofing as on the WAN); `recheck` drops masqueraded flows whose
    NAT address would change, and unmasqueraded ones that would now need NAT.
  - WireGuard site-to-site (`set_tunnel_routes`, docs/wireguard-site.md): peers' subnets as
    `Static` routes without a gateway on the tunnel (after the `[[route]]`s, while the tunnel
    has an address; IPv6 while it has IPv6), so anti-spoofing, `inside_networks` (no NAT) and
    the MSS clamp treat them as any static route's.
  - Client of a WireGuard server (`set_client_peers`, `ClientPeer`, docs/wireguard-client.md): on
    the server's prefixes the tunnel has role `Wan` and our address there (`at4`), in the peer's
    zone; the server's side opens no flow. Shard hints: its prefixes are not `routed`.
  - Zone firewall `Policy`: forward bitmask + input service mask per zone + ordered `Rule`s (first
    match, `rule_hits`; `Action::Reject` answers with a RST / ICMP port unreachable,
    rate-limited).
  - `Forwarder::recheck` after a new policy: tracked connections it refuses are removed
    (`revoked`).
  - ICMP errors pass by the flow they quote (`Key::Related`), only when addressed to the quoted
    packet's sender; else `invalid`.
  - Anti-spoofing: from the WAN sources in our networks or loopback, from a network (forwarded)
    sources outside it are `DropReason::Spoofed`. Forwarded IPv4 martians (`martian4`: 0/8,
    127/8, 169.254/16, 240/4; multicast sources; unicast in a broadcast frame) are
    `DropReason::Martian`, and no ICMP error goes to such a source (`Forwarder::martians`,
    boot argument `fw_martians=0`).
  - Replies to the router's own clients (ports ≥ 60000, UDP 68, ICMP non-echo) always pass
    (`ROUTER_CLIENT_PORTS`, `ClientPorts`); TCP only from `Policy::router_tcp_peers` or to a port
    open in `set_tcp_client_ports` (upstream DNS over TCP).
  - Port forwards (`PortForward`, DNAT via `Conntrack::create_dnat`, hairpin (a client outside
    `src` only where the zones let it: `may_reach`), `forward_hits`,
    `ShardHints`); the target's own connections out keep the forwarded WAN port
    (`Conntrack::create_from`); tuple collisions are drop reason `clash`.
  - Redirects (`Redirect`): the networks' connections to outside servers or to router ports it does
    not serve (`router_serves`) DNAT'd to a device inside, SNAT on the target's own network,
    `redirect_hits`, target-endpoint shard; `RedirectTo::Router` (NTP, DNS UDP / TCP; config
    validation) = untracked, to the router's stack as addressed (`Verdict::Local`), IPv4 and
    IPv6 (`redirect_to_router6` in `forward6` before routing: global unicast outside the
    networks and the delegated prefix; `recheck` too).
  - `Role::Wan` = masquerade only. Per-interface MTU: ICMP frag-needed for DF, else dropped. MSS
    clamp on SYNs.

## Queues: `qdisc`

`Qdisc` trait, `BFifo`; `codel` = RFC 8289 with ECN; `fq_codel` = RFC 8290 flow queueing (DRR,
new-flows list, fattest-flow overflow drop, slab storage); `cake` = the CAKE core on top (8-way
set-associative hashing, host isolation from pre-NAT host hashes, COBALT = CoDel + BLUE,
conservative ACK filter `ack_filter`, IPv4 and IPv6; `Flow::bulk` = share of the rate, `Flow::heavy`
= builds a queue: target and flow limit; `skip_rounds` bounds a dequeue); `testutil` = shared simulation with Reno-like, unresponsive
and sparse senders. How the kernel uses it: kernel/src/net/CLAUDE.md.

## Protocols

- `proto-dhcp`:
  - DHCPv4 server. Against pool exhaustion: DECLINE only for the client's own address, a full
    pool's oldest unrequested offer taken over, leases indexed by address. `Stats` → `/api/status`
    `networks[].dhcp_stats`. `persist` lease snapshots + `Server::restore`: `encode_record`
    writes version 3, or 4 while a lease was given for longer than the config's time now; over
    4096 leases the largest networks give way (`kept`). A reserved address the client DECLINEd is
    replaced by one of the pool for 10 min. Option 121/249 classless routes when asked.
  - `v6::ra` Router Advertisements: SLAAC prefixes, RDNSS, DNSSL, MTU, router lifetime, RFC 4861
    timers, solicited ≥ 3 s apart, prefixes that leave deprecated for 2 h (the newest 4 named),
    also the one from before a restart (`deprecate`), lifetimes at most the delegation's
    (`set_lifetime`), `retire`, `parse_frame` for upstream RAs; tested against smoltcp's parser.
  - `v4::client` DHCPv4 client (RFC 2131: DISCOVER/REQUEST, INIT-REBOOT with `Config::last`,
    renew unicast at T1, rebind at T2, NAK backoff, lease checks, option 26 MTU); returns
    `Transmit` with source and destination; fuzz target `dhcp_client`. The WAN's client
    (`net::wan4`, docs/local-stack.md step 2b).
  - `v6::router`: the ISP's routers from their RAs (`Heard`, `Discovery`: default router, MTU, when
    to solicit); fuzz target `dhcp6`.
  - `v6::pd` DHCPv6 prefix delegation client (RFC 8415: Solicit/Advertise/Request/Reply,
    Renew/Rebind, DUID-LL, retransmission with jitter); a held prefix ends only at its lifetime,
    by NoBinding or when taken back, not with the link (`link_down`, `link_up`:
    Rebind); refused Requests back off; T1 ≥ 60 s; fuzz target `dhcp6`.
- `proto-dns`: the forwarder: zone → special-use names → blocked names → cache (TTL aging,
  prefetch, serve-stale) → upstream. Answers are shared by all clients: upstream goes a query of
  our own (`wire::upstream_query`: the question, DO, CD, AD), each client gets its ID, RD and
  spelling back (`wire::answer_to`). Every path to a client checks `Resolver::rebinds`.
  - `block` (docs/dns-blocklists.md): `ListBuilder` reads a source (list text in chunks: hosts,
    domains, `*.x`, adblock `||x^` / `@@||x^`, dnsmasq; or names one by one) into keyed SipHash
    entries with a "subdomains" bit, sorted in runs of `RUN` (8192) as they come; `SetBuilder`
    merges the runs of ≤ 16 sources (shared `Arc<List>`s) through a heap, `step(budget)` entries
    at a time (the kernel bounds it by time); `BlockSet` = the result, a view per source; `check` =
    the name, then parents of ≥ 2 labels, allow wins. `Resolver::set_block`: never for
    `View::ROUTER`; `0.0.0.0` / `::` / no data (or NXDOMAIN, `Config::block_nxdomain`), TTL 10 s,
    EDE 15; counters `blocked`, `block_allowed`, `block_hits` per source, `blocked_views`.
  - `block_saved`: the blocklist set as saved on the data partition (the key and, per list, URL,
    validators, fetch time and entries; `List::encode` / `decode`, checked, never panics).
  - `special`: RFC 6761 / 6303 / 7686 names answered locally (`localhost` loopback; `onion`,
    `invalid`, `test`, `local`, single-label A/AAAA, private reverse names NXDOMAIN), after the
    zone; `Resolver::set_forwarded_reverse` = the WAN's subnet, whose reverse names still go up;
    `Config::special_use` (boot argument `dns_special=0`), counter `special`; `special::apex` =
    the zone of a negative answer.
  - Negative local answers carry a SOA (`wire::add_soa`, RFC 2308). Failure cache (RFC 9520):
    SERVFAIL + EDE 13 without asking, 5 s doubling to 5 min, cleared by an answer,
    `Config::fail_cache` (boot argument `dns_fail_cache=0`), counter `cached_failures`.
    `wire::pad` (RFC 8467, 128-byte blocks) for queries over TLS (`net::dot`).
  - The zone also answers `router.<domain>` AAAA (`add_router6`) and `ip6.arpa` of the networks'
    /64s. A name with IPv6 addresses but no A record (a WireGuard peer with only an IPv6
    address) answers AAAA, and no data for A. `set_router_for(view, …)`: a view on a link of its
    own (WireGuard) gets that link's router address for `router.<domain>`.
  - Per-network answers (`View`): records carry the networks that see them; `handle_query_in` takes
    the asking network (the DNS socket a query came in on). `handle_query_asked`: a datagram
    sent to another server (a redirect to the router); the waiter keeps the address, every
    answer to it is `Action::Reply` `from: Some(addr)`; `handle_query_tcp_on` the same for a
    TCP connection's local address (the kernel finds the connection by both ends). Hidden
    names NXDOMAIN (counter `hidden`); overrides of public names.
  - Extended DNS Errors, RFC 8914: stale 3/19, unreachable 22, rebind 15. Rebind protection on A
    and AAAA.
  - Several upstreams (`upstream::Servers`, docs/dns-upstreams.md): one preferred server; down
    after misses, refusals or `upstream_failed`; a second server asked early (`hedge_ms`), errors
    passed on to the next one; copies to compare the speed (`copy_to`). `Pending::asks` = who was
    asked; `late` = unanswered queries of settled questions. `Config::order` (`Strict`:
    `dns.strict_order`), `Config::measure`.
  - Answers cut to the client's UDP size with TC, whole over TCP (`handle_query_tcp`,
    `Action::Reply` `tcp`). Upstream queries always EDNS 1232; OPT stripped for clients without
    EDNS. A truncated UDP answer from upstream is asked again over TCP (`Action::UpstreamTcp`,
    `Config::tcp_retry`, `handle_upstream_tcp`; UDP answers then ignored); a failure
    (`upstream_tcp_failed`) or `tcp_timeout_ms` gives the truncated answer, uncached. DoT answers
    go to `handle_upstream_tcp` too. `tcp::Exchange`: the client side's framing. `tcp::evict`:
    which server connection to cut so one slot listens (most-held source, idle first).
    EDNS Padding is removed from every upstream answer (`wire::strip_padding`, counter
    `unpadded`) before caching: the padding of DoT servers never reaches clients.
  - Hits per `[[dns.host]]` entry (`host_hits`, records tagged by `Zone::add_host_in` /
    `add_host_override`; `/api/status` `dns.hosts`, the Hits column on the DNS page, kept across
    config saves by name + address). Counters in `/api/status` `dns`.
- `proto-dot`: TLS client and DNS over TLS: `Stream` = one TLS connection as a byte stream
  (TCP bytes and plain bytes in and out, `peer_closed` = close_notify seen; also HTTPS for
  blocklists), `Conn` = DNS framing on a `Stream`. rustls 0.23 without std (unbuffered API),
  own RustCrypto provider (TLS 1.3 + 1.2 ECDHE/AEAD; key exchange X25519MLKEM768, then P-384,
  X25519, P-256: docs/dns-over-tls.md; ECDSA/Ed25519/RSA),
  Mozilla roots (`webpki-roots`) + `dns.tls_ca`; dates checked at the leaf's notBefore (≥ build
  time) until the clock is known; sessions from before are never resumed after.
  `provider::precompute` fills the P-384 table at boot (55 KiB of stack in a debug build: the
  services task has no room for it). Tested against rustls servers (ring, aws-lc-rs).
- `proto-pppoe`: PPPoE client: discovery, LCP + echo keepalive, PAP, CHAP-MD5 (`md-5`), IPCP + DNS,
  backoff.
  - IPv6CP with `Config::ipv6` (RFC 5072: EUI-64 interface identifiers, `Event::Ipv6Up`/
    `Ipv6Down`, failure keeps IPv4); else offers counted and rejected (`Event::PeerOffersIpv6`).
  - RFC 4638 MTU 1500 with a full-size echo check and fallback to 1492.
  - A negotiation ends after 10 unanswered requests, 10 naks or rejects either way, or 60 s; a
    repeated request that was acked is acked again (lost Ack), another one while open ends the
    session. The backoff starts over only after 30 s up. A PADS nobody waits for gets a PADT.
    Texts from the AC go through `peer_text` (no control characters, 100 at most).
  - `wire` encap/decap (IPv4 and IPv6) for the datapath, which drops data of other sessions
    (`SessionRx::Stray`). Tested against a simulated AC.
- `proto-sntp`: SNTP client: packet checks, burst + backoff state machine, steady samples with a
  slow delay skipped, kiss-o'-death obeyed (a server rests); cookies from the caller's random
  function; `discipline`: the counter's rate error by least squares over 8 offsets,
  `Clock` = Unix ns from monotonic ns, slewed at 5000 ppm (steps only beyond 128 ms); `server`:
  replies to LAN clients (mode 3 only, 48 bytes, stratum + 1, root delay / dispersion passed on,
  unsynchronised after 24 h without a sample).
- `proto-mdns`: mDNS across networks: whole-message parse/rebuild with raw labels and compression,
  filtered `Reflector` with rules from → to per service type, hosts learned from SRV, link-local
  addresses and addresses outside the record's network removed (`foreign_addresses`; a name
  left without A or AAAA gets an NSEC, `wire::nsec_bitmap`), QU cleared, echo/rate/source checks,
  no host name in use on the target network, no SRV / PTR that leads elsewhere;
  docs/mdns.md §3. `shared` = what both have in common (host names, rate buckets, `make_room`: no
  device fills a table). `Proxy`: discovery proxy (RFC 8766 subset, docs/mdns.md §9): DNS-SD over
  unicast
  DNS in a rule's domain for DNS view bits, from an mDNS cache (TTL, cache flush, goodbyes, bounded; A / AAAA only inside `from`,
  `foreign_addresses`), questions on a miss with the
  client held ≤ 1 s, background re-asks ≤ every 10 s with POOF, answers TTL ≤ 10 s, browse
  domains `b`/`db`/`lb._dns-sd._udp`, names `Known` to the resolver's zone left to it, "no AAAA"
  remembered, asks and answers rate-limited; both keep what they learned across `reconfigure`
  (same networks by index: the caller's promise); `Message::to_bytes_unicast` (no SRV target
  compression).
- `proto-tcp`: the router's own TCP (docs/own-tcp.md; the kernel has no host stack): `Socket`
  with smoltcp's API shape (listen / connect, one socket per connection, no backlog), `Tcp` = the
  sockets of one link (demultiplexing, RST for segments nobody takes, `next_deadline`), `wire`
  (header, MSS option, checksum). RFC 9293 states, RFC 6298 RTO, fast retransmit, user timeout,
  bounded out-of-order ranges, zero-window probes, RFC 5961 (exact-sequence RST / SYN, challenge
  ACKs ≤ 10/s), RFC 6528 ISNs (SipHash). No window scaling, SACK, Nagle, congestion control.
  Tests on a lossy simulated link and against smoltcp's TCP (dev-dependency); fuzz target `tcp`.
- `proto-wg`: WireGuard (docs/wireguard.md §5, M12; the kernel's `net/wg.rs`, and
  `wg_bench`): `noise` (Noise_IKpsk2; `Identity` = our static key, `Remote` = a peer's
  with the precomputed static-static secret; responder in two halves, `open_initiation` → find
  the peer by its public key → `respond`), `cookie` (`Checker`: mac1, mac2 under load, cookie
  replies, secret rotated every 2 min; `CookieState`: the sender's mac1 / mac2), `session`
  (`SendKey` / `RecvKey` split for two tasks; 2048-bit replay window, checked before and recorded
  after decryption; `Keyring` = current / previous / next with Linux's rotation and the
  responder's key confirmation; returns freed local indices), `timers` (Linux's timers on `now`:
  retransmit with jitter, give up after 90 s, keepalive, new handshake, zero keys after 540 s,
  persistent keepalive, which goes on without a key), `limit` (handshakes per source under load),
  `endpoint` (which address of a name), `peer` (timestamp replay and 50/s flood checks, rate limit, rekey once
  per session on receive), `allowed_ips` (sorted lists, longest prefix first), `slots` (a
  peer keeps its slot across config changes by public key; freed slots held), `wire`. Crypto
  only through RustCrypto / dalek (`blake2`, `chacha20poly1305`, `x25519-dalek`, `subtle`); on
  aarch64 `crypto::Batched` puts `chacha20` and `poly1305` together itself, for whole NEON batches.
  Tests: RFC 7693 / 7748 vectors, negative cases, timers on simulated time, interop with
  boringtun (dev-dependency) both ways, with PSK and cookies; fuzz target `wg`.
- `proto-qga`: the QEMU guest agent protocol, the subset Proxmox uses (docs/proxmox.md step 4):
  JSON objects back to back (`serde_json`), 0xFF resets the parser, `guest-sync-delimited`
  answered with a leading 0xFF; ping, info, osinfo, host name, time, timezone,
  network-get-interfaces (from a `Guest` trait), fsfreeze (thawed, 0), `guest-shutdown` as an
  `Event` (no answer); exec / file / ssh / password / set-time refused; requests ≤
  `MAX_REQUEST`; fuzz target `qga`.
- `unifi-proto`: UniFi switches and access points, the controller's side (M32,
  docs/unifi-devices.md): `packet` (`TNBU` header, AES-128-CBC / GCM,
  zlib or `snappy` (USW Flex);
  `Packet::parse` → `open(key)` → `answer`), `report` (`Report::parse`: device, ports, hosts;
  untrusted, so wrong types count as missing and lists are bounded, `lax.rs`), `reply` (`Reply`,
  `MgmtCfg`), `cfg` (`system_cfg` as `key=value` lines, unknown lines kept), `discovery` (UDP
  10001), `firmware` (Ubiquiti's list of releases, §34); fuzz target `unifi_proto`.
- `unifi-control`: which device is ours, with which key, and the answer to each report
  (`Control::inform`; a key is saved before it is sent, the factory key never gets a configuration,
  an unconfirmed configuration is sent 3 times), `switch` (`Switch::config`: a switch's `system_cfg`
  from port VLANs and PoE, one for all models, ports from the report; `support`: tested, untested or
  only watched; `Control::first`: an untested one starts with the defaults, docs/unifi-devices.md
  §10; the uplink port cannot be changed), `saved` (the store's record of the keys), `away` (that of
  the clients kept away, §27); `Control::take`: another controller's device with its key, `foreign`
  until our first configuration (§11); `import`: port settings from that controller's `system.cfg`
  (§12); `leave` drops a device only once it is seen in factory state and was silent with its key;
  fuzz target `unifi_control`; tried on devices with `tools/unifi-tool`; `switch::plan`: a switch's
  configuration from its report and the router's networks (`Site`, and the management network: moved
  only once the switch hears the router there, docs/unifi-devices.md §9); `ap::plan`: an access
  point's from its Wi-Fi networks, radios and mesh link (§14). `import_ap`: the way back, from
  another controller's settings (§15). A device confirms anything (even what it does not apply), so
  try each new kind of line on a real one.
- `proto-http`: incremental HTTP/1.1 parser with streaming bodies (`Head::path` without the
  query, `Head::query` after the `?`), Basic auth, `bearer_token`, `image_crc32`, JSON escaping,
  `check_browser_origin`, `query_param`, `StatusOpts` (what a status poll asks for).
  `api`: the management API's routes (`route`), who may use each (`Route::access`, `admit`:
  a new route must be named there and in the test's table) and what must be so (`ready`:
  store, trials, a restart under way).
  `csp`: security headers; `page_csp` = the page's policy with its inline scripts by SHA-256
  (a test checks `mgmt.html` against it: one script, no inline handlers, nothing external).
  `json_patch` (the event stream's patches: objects by member, same-length arrays by index;
  `diff` / `apply` / `canonical`, strict JSON, no duplicate names, depth ≤ 32; fuzz target
  `json_patch`), `stream_head` (a response without a length), `accepts_gzip`.
  `client` (docs/dns-blocklists.md §5): `Url` (`https://` only, no user info, `join` for
  redirects), `request` (GET, identity, close, validators only when safe),
  `Head::answer` (what a status means for a download; a 304 only with an earlier copy),
  `Response` (head ≤ 16 KiB, 1xx skipped, 204 / 304 empty, Content-Length / chunked / until a
  clean close, `max_body`); fuzz target `http_client`.

## System

- `auth`: `crypt` = SHA-512 crypt hashes for UniFi devices' logins; PBKDF2-SHA256
  password hashes (stored ones ≤ `MAX_ITERATIONS` = 100000), SHA-256 entropy
  `Pool`, login `Sessions`, verify `Cache`, login `Throttle` per source +
  a budget for all password checks (`check_cost`).
- `boot-image`: ELF64 validation/flattening, Multiboot2 header check + boot-info builder
  (framebuffer tag 8: `Framebuffer::parse`, passed on by kexec), CRC-32; `place::place`: where a
  kexec puts the next kernel (`efi::place`: the UEFI loader); `ram`: the free gaps of RAM, the
  staging area's and the persistent log's place in them.
- `install-image`: the installer's image (docs/install.md §3.3): `build` (non-zero sector runs,
  merged across short gaps) / `parse` (header, ascending disjoint extents, SHA-256 over all but
  the hash field) / `Image::plan` (every sector of the image once, gaps as zeros, then the
  target's last 33 sectors); fuzz target `install_image`.
- `cli`: line editor + command parser.
- `disk-health`: one health model for every disk (docs/disk-health.md §2.1): `Health` (fields
  `Option`, stated by the disk), `assess` → `Verdict` + `Finding`s (severities here only),
  `rises` (media / link errors, unsafe shutdowns, highest temperature) and `write_rate`.
- `nvme`: NVMe for the M20 driver and health (docs/disk-health.md §1.2, §3): `regs` (CAP, CC,
  CSTS, AQA, doorbell offsets), `command` (64-byte entries: Identify, queues, Get Log Page, Set
  Features, self-test, read / write / flush), `queue` (`Completion`, `Status` text, `SqRing` /
  `CqRing` with the phase, `Prp::for_buffer`: PRP1 / PRP2 / one list page), `identify`
  (`Controller`: MDTS, `WCTEMP` / `CCTEMP`, OACS; `Namespace`: LBA formats, `plain_512`),
  `log` (SMART 02h, self-test 06h) → `report` → `Health` (critical warning = fails; read-only /
  reliability findings). Fuzz target `nvme`.
- `ata`: ATA health into `disk-health`: `identify`, `smart` (attributes, thresholds by ID,
  checksums, names of the common IDs), `log` (self-test log newest first, Device Statistics,
  Phy Event Counters and `phy_errors`), `report`. Standard sources first, vendor attributes as
  marked fallbacks; temperatures outside −40..=125 °C (80h: no sensor) dropped; raw counters'
  low 32 bits; 233 never used as wear; 241 checked against Device Statistics
  (`CountersDisagree`). Fixtures in `tests/fixtures` (QEMU, the apu4's mSATA, serial blanked);
  fuzz target `ata`.
- `devtree`: the flattened device tree reader for `kernel/src/platform/dtb.rs` (replaced the
  `fdt` crate, which panicked on the NOP tokens libfdt edits leave): every walk skips NOPs,
  every read bounds-checked (a bad blob: `None`, never a panic), no allocation (used before the
  heap). `Node` carries its ancestors (≤ `MAX_DEPTH`), so `Tree::cpu_addr` / `Node::reg_cpu`
  translate a bus address through each ancestor's `ranges` (the Pi: `0x7e..` → `0xfe..`);
  paths, aliases, `stdout`, `find_compatible` (enabled nodes), `/memreserve/`. Tests on built
  blobs (Pi and virt layouts, NOPs, every truncation and byte flip); fuzz target `dtb`.
- `pcf85063`: the NXP PCF85063A RTC (the CM4 IO board's, `kernel/src/rtc.rs`): `decode` of
  Control_1 through years (OS flag = `Stopped`, BCD and date checked, 12- / 24-hour mode),
  `stop` / `time` / `start` writes (24-hour mode, OS cleared, load capacitance kept),
  `FIRST_TICK_NS` = 500 ms after the start (measured on the board); fuzz target `rtc`.
- `emc2301`: the CM4 IO board's fan controller (`kernel/src/fan.rs`): registers, `arm` (duty set,
  the chip's 4 s watchdog running), `rpm`, `Control` (a round: temperature and speed in, duty out:
  curve or a fixed speed, hysteresis, full speed when the temperature is unknown or the fan
  stopped); fuzz target `fan`.
- `bcm2711-pcie`: the CM4's PCIe host controller (`kernel/src/drivers/bcm2711_pcie.rs`): register
  offsets, inbound / outbound window and root port values, which functions config space may be
  asked for (others hang the controller). No fuzz target: its input is the device tree's windows.
- `nic-common`: what the Ethernet drivers decide alike: `poll` (descriptors per round, dropped ones
  count), `TxWatch` (a transmitter that stopped), `Retry` (a failed restart, tried less and less),
  `DropCounter` (clears or wraps), `bcm_link` (a Broadcom PHY's link and speed, `None` = not known
  now). No fuzz target: every PHY status value is a host test.
- `pci-window`: places PCI BARs in the host bridge's memory window, around the BARs that keep their
  address and what bridges forward (`kernel/src/pci.rs`; aarch64 only, x86 firmware assigns all).
  No fuzz target: its input is what the PCI scan found.
- `rtl8168`: the Realtek RTL8111H (`kernel/src/drivers/rtl8168.rs`, docs/realtek-nic.md): register
  offsets and bits, `model` (version check), descriptor words (`rx_give`, `tx_give`, `rx_frame` =
  a length only for a whole, good frame that fits), PHY access words, link byte, missed-frame
  count, `Doorbell` (when to ring again, when to look); fuzz target `rtl8168`.
- `ps2-kbd`: PS/2 scan codes (set 1) to the bytes a serial terminal sends (US layout, Shift,
  Caps Lock, Ctrl-letter, arrows / Home / End / Delete as VT100 sequences, keypad with Num Lock);
  the kernel's `arch::kbd`; fuzz target `ps2_kbd`.
- `text-screen`: a text screen fed with console output (UTF-8 → CP437, `\r`, `\n`, backspace,
  tab, `ESC [ K`, deferred wrap, scrolling, dirty ranges), 80x25 until `resize` (fixed storage
  `MAX_CELLS`, no allocation, `const` constructor: used before the heap); `glyph`: 7x16 Noto Sans
  Mono (`noto-sans-mono-bitmap`, 8-bit intensities) for framebuffers. The kernel's
  `drivers::screen`; fuzz target `text_screen`.
- `backup`: the full backup file (docs/backup.md): `Backup::{to_toml, parse}` around
  `config::Config` with secrets and `proto_dhcp::v4::persist` leases and the UniFi devices' keys;
  `fitting` = leases its own config still allows. Used by the kernel (`net/backup.rs`) and `leatstore backup` / `restore`.
- `config-store`: the power-fail-safe store partition: MBR lookup, store header with areas and a
  store ID (`Layout::with_area` adds one to a store in use; `Layout::id`, bytes 280..288, 0 = none;
  no layout version bump), A/B record slots, write plans, trial flags (docs/config-and-storage.md). Magics `RRSTORE1`/`RREC` keep
  the old name. `data` (docs/data-partition.md, M22): the data partition p3, header `LEATDATA`
  in two copies (generation; format ID, random per format and in every batch, so an earlier
  format's batches are not read), blob areas (the store's records) and ring areas (`RLOG` batches
  in 1 MiB blocks: `RingScan`, `walk_block`, `RingHead`, `RingRead` (`skip` for pages));
  `mbr::find_data`, `mbr::with_partition`; `logfmt`: the log's batch header line and rendering
  (`[uptime]` stamps → UTC); fuzz target `data`.
- `config`: the `config.toml` schema v2 (docs/config-v2.md) via `toml` + serde; JSON via
  `serde_json` for the web form; defaults, `deny_unknown_fields`, cross-field validation with paths,
  `needs_trial`. What goes into the store is `to_stored` (refused when longer than `parse` takes),
  not `to_toml`.
  - `bootargs`: the kernel's boot arguments that have a config field: `apply` on top of a config,
    `overrides` (what they set, for the web form), `arg` / `arg_u64`, `Redacted`.
  - Sections: `[[network]]`, `[[zone]]`, `[[firewall.rule]]`, `[[firewall.forward]]`,
    `[[firewall.redirect]]`, `[firewall.timeouts]` (seconds, `Timeouts::seconds`),
    `[[mdns.reflect]]` (from/to networks, service types; zone service
    `mdns`), `[[mdns.proxy]]` (from, to = networks or `wireguard`, services, optional
    `domain`: local, one network's; `MdnsProxy::domain_in`).
  - `dhcp.range` at most 4096 addresses (`MAX_DHCP_POOL`).
  - `[[route]]`: static routes via a router on a network or the WAN subnet (DHCP option 121); IPv6
    routes via a host in a network's ULA /64. `Route::v4/v6`, `Config::route_via`,
    `network_routes`.
  - `[dns.block]`: `reply` (null / nxdomain), `allow`, `deny` (names of ≥ 2 labels, ≤ 1024
    each, none in both), `refresh_hours` (1–168); `[[dns.blocklist]]` `url` (`proto_http`'s
    `Url` rules, ≤ 512 bytes, each once, ≤ 15) + `networks` (`Config::blocklists` = URL and view
    bits). The kernel's `net::blocklist`: source 0 = allow / deny for every view, then the lists.
  - `[dns]`: `domain` (default) + per-network `domain`/`[[dns.host]]`; `upstreams`
    (`ip[:port][#name]`, else the WAN lease's) + `tls` (strict DoT) + `tls_ca`. `views` +
    `[[dns.host]] networks` = split horizon (docs/dns-views.md): `names.rs`
    `Config::name_visibility` = who resolves which address's names from zones (WireGuard's peers
    are viewer bit `WG_VIEW`, peers in a zone of their own one bit per zone after it
    (`wg_views`), name `wireguard` = all of them in `[[dns.host]] networks`), `forward_to` and
    accept rules; `local_hosts` = records as domain + label or overrides of public names; refused on
    save, `leatstore put` and load.
  - `[ipv6]`: `enabled` (default on; the section is always written, so an older kernel after a
    rollback does not read it as off), `ula_prefix`, `dhcpv6_pd`, `prefix_hint`. The kernel's
    `config::ula_prefix` derives the /48 from the WAN MAC; network `i` gets `<ula>:<i>::/64` and
    `<delegated>:<i>::/64`.
  - `[wan]`: VLAN, `mode` = dhcp/pppoe/static, `[wan.pppoe]`, `[wan.static]` (kernel
    `config::wan_link`, `net/svc.rs` `configure_static`, applied live); written only when set. The
    PPPoE password is a secret (`without_secrets`/`keep_secrets`: never shown by API/CLI, kept when
    a save leaves it out).
  - Ports: `MAX_PORTS` (4, the cap everything sized by the port count derives from,
    docs/dynamic-ports.md), `PORT_NAMES` (`wan0`, `lan{i-1}`), `port_index`, `is_port_name`,
    `is_lan_port`; `validate::MAX_NETWORK_PORTS` = ports listed per network (a bridge, later).
    Ports by MAC: `[port.<name>] mac` (unicast, each once; a change `needs_trial`),
    `Config::port_pins`, `assign_ports` (pinned NICs to their names, the rest in PCI order,
    `PinNote`s for missing MACs or names past the count).
  - `[port.<name>]` (`Config::ports`, `Config::port`): per physical port in `PORT_NAMES`,
    `rx_moderation_us`, `tx_moderation_us` (0–`MAX_RX_MODERATION_US`); a port without a table
    gets the defaults; tables holding only defaults are dropped on read and not written (the
    `config` fuzz target's round trip found the asymmetry).
  - Version 1 (`[lan]`) is refused with a hint (`Error::OldVersion`); record header version =
    `VERSION`.
  - `[wireguard]` + `[[wireguard.peer]]` (M12, docs/config-v2.md): `WgKey` (canonical base64),
    `private_key` / `preshared_key` secrets (`without_secrets`, `keep_secrets` by public key),
    `generate_wireguard_key` (after `keep_secrets`, like `hash_new_password`),
    `wireguard_public_key`; `is_secret_path` = what the CLI's diff masks.
  - `unsupported()` lists what the kernel does not implement yet (today: a network on several ports
    (bridge), port names past the cap: other than lan0–lan2).
  - CLI paths by name: `network.guest.vlan`; `lan.` = the first network.

## `connection-quality`

Rounds of pings (gateway, internet over IPv4 and IPv6) in, connection problems with a likely
cause out (docs/connection-quality.md). The kernel's side: `net::connection_quality`.

## `traffic`

Traffic per device (docs/traffic.md): `Book` = who has which address (`set_owners`), hourly totals
(`add`, `tick`), `report` per period; `saved.rs` = the history as bytes for the data partition
(`save`, `restore`; fuzz `traffic`). Everything bounded. The kernel's side: `net::traffic`; the
amounts: `fwd::Forwarder::take_traffic`.
