# WireGuard server (design)

Status (2026-11-29): done (M12), in QEMU and on the apu4 (§10 "On the apu4"). The lab's replay and
CAKE-in-the-tunnel checks with their controls: docs/lab-tests.md `LAB_WG=1`. DNS over TCP and
over IPv6 for peers, and their AAAA names, since 2026-12-04 (§7). Site-to-site
(docs/wireguard-site.md) and the uplink (docs/wireguard-uplink.md) are done since; later: an
IPv6 outer header. 192.168.1.1 stays silent for peers by design (each link answers only its own
address); `router.<domain>` gives them 10.99.0.1 (2026-11-30, §7).
Step 1: `crates/proto-wg` (tests against boringtun, fuzz target `wg`); `wg_bench` on the apu4:
32.5 µs per 1420 B packet, 2.3 ms per responder handshake, go for the 90/18 line (§8). Step 2:
`[wireguard]` in `crates/config` (docs/config-v2.md). Step 3: a link without a port (§2). Step 4:
the kernel (`net/wg.rs`, "As built" in §10), `LAB_WG=1` with its negative controls
(docs/lab-tests.md). Step 5: §7 "As built". Roadmap row M12.
Written 2026-11-18; §1–§4, §8–§10 refreshed 2026-11-29 for M7 (IPv6), M11
(cores, shards), M15 (own TCP), M17 (ports) and the WAN ingress stage.

A WireGuard endpoint on the router itself: phones and laptops (road
warriors) reach the home networks and the internet through it, and later
other sites (site-to-site). Protocol: the WireGuard paper (Donenfeld,
NDSS 2017) and the reference implementations; Noise_IKpsk2 handshake,
ChaCha20-Poly1305 transport, BLAKE2s, X25519.

## 0. What already works without it
A port forward (`[[firewall.forward]]`, UDP 51820, docs/config-v2.md §6)
to a WireGuard server on a LAN host works today: 51820 is below the
router-local ports and accepted by validation
(`crates/config/src/tests.rs`, "WireGuard's port is fine"). The developer's
remote access currently goes through a WireGuard client on a LAN host to an
outside VPS (SSH tunnel to the router's :80); a forward to a LAN server
would remove the VPS. The native server is worth it for: no extra box,
CAKE seeing the flows inside the tunnel (§3), zones for VPN clients, and
the router's own web page and DNS over the tunnel.

## 1. Today (verified in the code, 2026-11-29)
- `crates/fwd` forwards IPv4 and IPv6 (M7 done, on by default): inner
  IPv4 and IPv6 from the start; the outer header IPv4 first, IPv6 (the
  WAN's global address, also over PPPoE) as a later step.
- Datapath (`kernel/src/net/datapath.rs`): NIC RX → VLAN untag → PPPoE
  decap → `shard_of` (one of 16 forwarder shards by flow, M11) →
  `Forwarder::process` → `Verdict::{Local, Forward, Drop}`. Forwarded
  from a LAN port: neighbor → egress port qdisc. Forwarded from the WAN:
  the **WAN ingress stage** (`Shared::ingress`, CAKE behind a shaper at the
  download rate, docs/bufferbloat-cake.md §3.4), released by
  `drain_ingress` to the neighbor table and the egress port's qdisc; every
  other WAN frame (for the router, dropped, PPPoE control) is charged to
  that shaper (`Batch::charge`). LAN egress is unshaped CAKE. Then PPPoE
  encap → VLAN tag → NIC TX. `Local` packets go to `svc` through
  `LinkShared::local_rx`; forwarded packets never leave `dp_down`/`dp_up`.
- Ports and links (M17, docs/dynamic-ports.md): `wan0` + `lan0`–`lan2`
  (`config::MAX_PORTS` = 4). Links: `links[0]` = WAN, then
  `MAX_NETWORKS` network slots, **each on a port** (`LinkShared::port`,
  `NetSlot::port`, a VID on it); each link is a forwarder `IfIndex` and a
  `HostIf` with a `Role` and a zone. Qdiscs are per port, not per link.
  A link without a link layer already exists: the PPPoE WAN (no ARP / ND;
  `LinkShared::ip_only` applies to Ethernet links only).
- Packet buffers (`net/packet.rs`): 128 B headroom, 2048 B RX area: room
  for 60 B of WireGuard + UDP + IPv4 header (80 B with IPv6) in front of
  an inner packet (plus Ethernet, VLAN, PPPoE) and the 16 B tag behind a
  1500 B one.
- Crypto already in the tree (through `crates/proto-dot`):
  `chacha20poly1305` 0.11 (also XChaCha20-Poly1305, for cookies),
  `x25519-dalek` 3, `zeroize`. Missing: `blake2` (added in step 1). The soft backends are
  pinned (`.cargo/config.toml`: no SSE in the kernel, serial curve25519
  backend).
- Shaper accounting is per packet: the frame, `PacketMeta::wire_extra` (what the tunnel
  adds; the qdisc charges both) plus the port's constant `overhead` (`shape_overhead`,
  + 8 B PPPoE, + 4 B VLAN).
- Input firewall: `Policy::input` per zone with a service mask
  (`fwd::forwarder::svc`); the WAN zone admits nothing but replies to the
  router's own clients (ports ≥ `ROUTER_CLIENT_PORTS` = 60000, UDP only to
  bound ones, `net::shared::CLIENT_PORTS`). The router answers no UDP or
  protocol scan (`net::local`, `local.other_dropped`); TCP to a closed
  port gets a RST.
- Router-local TCP is `crates/proto-tcp` per link (M15, smoltcp gone).
- Cost of forwarding (`fwd_bench=N`, docs/bufferbloat-cake.md): 2.7 µs
  per packet on the apu4 (fat LTO), whose cores run at a fixed 1.0 GHz
  (no boost, by choice).
- `arch::rtc` on aarch64 is a stub (no clock before SNTP); x86_64 reads
  the CMOS clock as a hint.
- `boringtun` needs std: usable only as a host-side test peer.

## 2. Packet path
WireGuard is a layer-3 link, `wg0`: a new link (`IfIndex`, `HostIf`)
after the network slots, `Role::Lan`, its own zone (e.g. `vpn`), MTU 1420,
or WAN MTU − 60 on a smaller WAN (− 80 with an IPv6 outer
header later). No ARP / ND: the next hop is a peer, chosen by cryptokey
routing (longest match on the peers' `allowed_ips`, IPv4 and IPv6).

**A link without a port.** Since M17 every link sits on a port
(`LinkShared::port`, `NetSlot`) and the datapath goes link → port → VID →
NIC. `wg0` has no NIC of its own: its egress is the WAN port's qdisc (§3)
and its RX comes out of the WAN port's RX. Every place that maps a link to
a port needs a case for it: VLAN tagging on queueing, the neighbor lookup
(none: the peer is the next hop), the router stack's TX (`local_rx` replies
go the forwarder's way, not to a port), config apply moving slots between
ports, and the per-port status.

Decided and built (step 3, 2026-11-29): `LinkShared` has a fixed kind (`LinkKind::Port` /
`Tunnel`) and `port()` returns `Option<usize>`, `None` for the tunnel, so the compiler made every
link → port site choose (storing the WAN port in the tunnel's link would have let a forgotten
site treat `wg0` as a WAN link, e.g. ARP for a peer's address). The tunnel's link always exists,
inactive, as the last link (`Shared::tunnel`; without a LAN port it follows the WAN directly, so
"is there a LAN" is `Shared::net_links`, no longer the link count), with a router-stack
`HostIf` without addresses and the forwarder MAC `TUNNEL_MAC`. Until step 4 every path to it
drops and counts (`TUNNEL_DROPS`): egress (`enqueue`, `to_next_hop`/`6`, `send_resolved`), the
router stack's TX (`net::local::send_frame`); RX demux, ARP / ND, RAs, IGMP / MLD and the
per-port status skip it. Step 4 replaces the drops with "WAN port qdisc + encrypt for peer p".

**Receive (download direction, `dp_down`).** Before the forwarder, like
the PPPoE decap: a WAN packet that is IPv4/UDP to the WAN address and the
listen port is taken out of the normal path. The check must be a few
compares (ethertype, protocol, destination address and port), since every
WAN packet pays for it. Since this bypasses `Policy::input`, the intercept
itself checks the WAN zone's `wg` input bit (§6); without it the packet
continues to the forwarder and is dropped silently like any UDP to an
unbound port.
- Type 4 (transport): look up the receiver index → keypair, check the
  counter against the replay window, decrypt in place, check that the
  inner source is in that peer's `allowed_ips` (else drop reason
  `wg-src`), then process the inner packet as RX on `wg0`. `shard_of`
  runs on the **inner** packet, after decryption, so a peer's flows
  spread over the 16 shards instead of all landing in the shard of its
  outer UDP flow. An authenticated packet from a new outer source updates
  the peer's endpoint (roaming).
- The decrypted packet is a WAN arrival: forwarded, it goes into the WAN
  ingress stage like any download (§3), charged as the
  **outer** frame (`wire_extra` = the difference), since that is what used the downlink.
- Types 1–3 (handshake initiation, response, cookie reply): to `svc`
  through a bounded queue on `wg0` (drop when full), like `local_rx`;
  charged to the ingress shaper (`Batch::charge`) like other frames for
  the router.
- Anything else to the port: drop (`wg-bad`), also charged. No reply of
  any kind: WireGuard is silent to packets without a valid mac1, which
  keeps "the router answers no UDP scan".
- WAN anti-spoofing applies to the outer header as today.

**Send (upload direction, `dp_up`).** The forwarder routes to `wg0`
(peers' `allowed_ips` are connected routes there). The packet is queued
**in plaintext** in the WAN qdisc, with `PacketMeta` noting the peer,
and is encrypted and encapsulated when the WAN TX pulls it (§3): counter
assigned, ChaCha20-Poly1305 in place, WireGuard header, UDP (source = the
listen port), IPv4 to the peer's current endpoint, then PPPoE/VLAN as
usual. No session key: drop (`wg-nokey`) and kick `svc` to start a
handshake (the first packets of a session are lost; the reference
implementations queue a few, which would be a second queue outside the
qdisc and is not done here).

Packets to `wg0` arrive from three places: LAN RX (`dp_up`, same task as
the WAN TX), WAN RX forwarded to a peer, i.e. a peer browsing the
internet through the tunnel, or peer to peer (`dp_down`, through the
ingress stage), and `svc` (the router's replies). All of them enqueue into
the WAN port's qdisc as forwarded and router traffic do today; only the
dequeue side (`dp_up`) encrypts.

**Peer to peer** (`wg0` → `wg0`): decrypted on `dp_down`, shaped in the
ingress stage, re-encrypted on dequeue by `dp_up`. Allowed only when the
`vpn` zone's `forward_to` permits it (to check: how the forwarder treats a
zone forwarding to itself); covered by a lab check (§9).

**Traffic from and to the router itself** (DNS, the web page over the
tunnel): `Verdict::Local` on `wg0` to `svc`'s router stack for that link
(`HostIf`: `net::local`, `proto_tcp`), like the network slots; its replies
route back to `wg0`.

**NAT.** Tunnel subnets count as inside: a peer reaching the internet is
masqueraded on the WAN like a LAN host. The router's own outer packets
(source port 51820) never pass NAPT; validation reserves the listen port
against port forwards and `mgmt.on_wan`, like `:80`.

## 3. CAKE: encrypt when the packet leaves the queue
On Linux the physical interface's qdisc sees one UDP flow per peer: flow
and host fairness inside the tunnel are lost, and a bulk transfer over
the VPN shares one CAKE flow with a call over the same tunnel. Here the
inner packet is queued and encryption happens on dequeue:
- CAKE hashes the inner 5-tuple and the inner (pre-NAT) host, so flows
  inside the tunnel get the same isolation as LAN flows.
- Nonce counters are assigned in send order: monotonic without
  coordination.
- The shaper must charge what goes on the wire: inner length + 60 B
  (IPv4 20 + UDP 8 + WireGuard header 16 + tag 16; + 80 B with an IPv6
  outer header), plus the port's PPPoE/VLAN overhead, which the port's
  `overhead` already adds. Queueing for `wg0` sets
  `PacketMeta::wire_extra` to those 60 B and WireGuard's padding, which
  the qdisc charges with the frame (until 2026-12-29 it charged only the
  frame: too fast by 4 % with full packets, by half with small ones;
  `WG_TEST_PART=shaping scripts/wg-test.sh`).
- Downloads through the tunnel arrive encrypted on the WAN and are
  decrypted before the forwarder (§2), so the WAN ingress stage's CAKE
  hashes the inner 5-tuple and the inner hosts, like any download. It
  charges the outer frame (`wire_extra`, 0 again for the LAN), so the download shaper stays exact.
  LAN egress is unshaped as today.
- Decryption happens before the ingress CAKE, so packets the ingress
  stage drops were decrypted for nothing. That is accepted: they are few
  (CAKE drops early, by design), and authenticating before queueing is
  what keeps forged packets out of the queue.
- The rule "the qdisc is the only place packets wait" holds: no
  per-peer staging queue.
- A peer using the tunnel for the internet (full tunnel) crosses the
  line twice: its upload arrives on the downlink and leaves on the
  uplink, and the same goes for its download. Both shapers apply, so its
  throughput is at most min(upload, download), i.e. 18 Mbit/s on the
  home 90/18 line. The bufferbloat runs through the tunnel (§10 step 6)
  are read against that.

## 4. Cores and ownership
Per peer, each direction owns its half of the session:
- `dp_up` (core 1): the sending key, the send counter.
- `dp_down` (core 0): the receiving keys (current, previous, next), the
  replay window (2048-bit bitmap), the endpoint learned from
  authenticated packets.
- `svc` (core 2): static keys, handshake state, cookies, timers.

`svc` publishes a new keypair through `net::shared` (a `spin::Mutex`
swapped per peer, taken once per batch, not per packet); counters and
"bytes sent/received", "last handshake" are atomics read by `/api/status`.
The endpoint is an atomic (address + port in one `u64`) written by
`dp_down`, read by `dp_up`. This matches `stack::layout`: with 3+ cores
`dp_down` on 0, `dp_up` on 1, `svc` on 2; with 2 cores both directions
share core 0 and `svc` runs on 1; with 1 core everything runs on 0.
Conntrack for the inner flows lives in the forwarder shards like any other
flow (§2); the per-peer state is outside them.

**Handshakes stay out of the datapath.** A responder handshake costs
about three X25519 operations plus BLAKE2s: estimated a few hundred µs
on the apu4's 1 GHz Jaguar with the serial backend (measured: 2.3 ms, §8).
They run in `svc` (`Priority::Service`). Under load (handshake queue
above a threshold) the cookie mechanism (mac2, XChaCha20-Poly1305 cookie
reply) is mandatory, plus a per-source handshake rate limit; drops are
counted.

## 5. `crates/proto-wg` (sans-IO, `no_std`, `forbid(unsafe_code)`)
- `Noise_IKpsk2` initiator and responder; TAI64N timestamp check (per
  peer, strictly increasing); mac1/mac2; cookie generation (secret
  rotated every 2 min) and cookie replies.
- `Session`: in-place `encrypt(counter, buf)` / `decrypt(buf) ->
  Result<Range>` + `ReplayWindow` (RFC 6479 style).
- Timer state machine driven by `now` (nanoseconds, like the other
  crates): rekey after 120 s or 2^60 messages, reject after 180 s,
  handshake retry every 5 s with jitter up to 90 s, keepalive after 10 s
  without sending when data was received, optional persistent keepalive;
  zero the keys after 540 s. Returns events (`SendHandshake`,
  `SendKeepalive`, `Expired`) and the next deadline.
- Cryptokey routing table: peers' `allowed_ips`, longest match, both
  directions.
- Dependencies: `chacha20poly1305`, `x25519-dalek`, `blake2`, `zeroize`.
- Tests: the protocol's known vectors, handshake + transport against
  `boringtun` (dev-dependency, host only), replay and reorder cases,
  timers on simulated time, mutation fuzzing of the four message parsers
  (roadmap M9: all parsers) as a `wg` target in `fuzz/` (builders in
  `fuzz/src/lib.rs`, listed in CLAUDE.md).

As built (2026-11-29), where it differs from or adds to the list above:
- Timers as Linux's since 2026-12-29: a handshake that is no retransmission gets all 90 s of
  attempts, also after a give-up; zeroing the keys leaves a handshake under way and its retries.
- Randomness comes in through `proto_wg::Rng` (ephemeral keys, cookie secret and nonce); timer
  jitter from a per-peer xorshift seeded once. Local indices are the caller's (unique, random).
- `Keyring` holds current / previous / next as Linux does and hands back the local indices of
  dropped sessions; the kernel's split of `SendKey` (dp_up) and `RecvKey` (dp_down) is step 4.
- The responder consumes an initiation in two halves (`noise::open_initiation`, then
  `Peer::respond`), so the peer lookup by static key sits between them.
- HMAC-BLAKE2s is written out (RFC 2104 over `blake2`, 32-byte keys); no `hmac` crate.
- The handshake rate per peer: one initiation per REKEY_TIMEOUT unless retrying; responses to
  at most 50 initiations/s from one peer (`Error::Flood`).

## 6. Config (`crates/config`)
```toml
[wireguard]
listen_port = 51820
private_key = "…"           # secret: generated on the router, never shown
address = "10.99.0.1/24"     # the router on wg0
zone = "vpn"
# mtu = 1420                 # default: 1420, or WAN MTU − 60 if less

[[wireguard.peer]]
name = "phone"
public_key = "…"
preshared_key = "…"          # secret, optional
allowed_ips = ["10.99.0.2/32"]
# endpoint = "198.51.100.7:51820"   # only needed to initiate (site-to-site)
# keepalive = 25
```
- Secrets like the PPPoE password (`without_secrets` / `keep_secrets`):
  never shown by the API or the CLI, kept when a save leaves them out.
- A missing `private_key` is generated at save from `kernel/src/entropy.rs`
  (like `mgmt.password` → `password_hash`); the public key is shown.
- Validation: key encodings (32 bytes, base64), `address` not overlapping
  a network or the WAN subnet, `allowed_ips` not overlapping each other,
  a network or `address`'s subnet except the peer's own address in it,
  `listen_port` below 60000 and not a forward's port, zone exists, peer
  names unique.
- Zones: `vpn` is an ordinary zone (`forward_to`, `input`, rules apply).
  The WAN zone gets a new input service bit `wg` (accept UDP
  `listen_port` from the WAN), set automatically when `[wireguard]`
  exists.
- `unsupported()` lists `wireguard` until the kernel side lands (no longer since step 4).
- Live apply: peers added or removed without a restart; a new private key
  or listen port drops all sessions.
- `needs_trial`: no (the management path does not depend on it), unless
  `mgmt` is reached only over the tunnel; keep it simple: no trial. The
  `input` / `allow` of the tunnel's and the peers' zones are one (2026-12-29).

As built (2026-11-29, step 2; the reference is docs/config-v2.md `[wireguard]`):
- `zone` defaults to `lan` (peers count as devices at home); a `vpn` zone is the user's choice.
- `address6` (optional) for IPv6 inside the tunnel; `allowed_ips` take both families.
- Pre-shared keys kept across a save by the peer's public key, not its name.
- Also refused: weak (low-order) peer keys, the router's own key as a peer's, `/0` in
  `allowed_ips`, a prefix holding the router's tunnel address.
- `leatstore wg-key` makes a key pair for config files; `leatstore put` refuses a section
  without a private key.

As built (2026-12-07): a zone per peer. `[[wireguard.peer]] zone` (optional; unset or empty =
`wireguard.zone`, which stays the default) puts that peer's `allowed_ips` in another zone; it
must exist and not be `wan`.
- Firewall: zones stay per interface in the forwarder, plus one table of zones by address on
  the tunnel's link (`Forwarder::set_addr_zones`, from `Networks::peer_zones4/6`): a packet
  from the tunnel takes the zone of its source address, one into it the zone of its destination;
  anything else the tunnel's zone. Forwarding, the router's input policy, redirects and the
  conntrack recheck all use it. The source can be trusted: the tunnel drops inner packets whose
  source is not in the sending peer's `allowed_ips` (`wg.src`), and those never overlap.
- Peer to peer stays refused as before (in and out of the same link: `Hairpin`).
- DNS views: each further zone peers are in gets a viewer bit after `WG_VIEW`
  (`Config::wg_views`, at most `WG_EXTRA_VIEWS` = 14, validated); a query on the tunnel's
  link is answered with the view of its source's peer (`TunnelDns::view_of`), and such a peer
  owns its IPv4 `allowed_ips` in `name_visibility`. `wireguard` in `[[dns.host]] networks` or
  `[[mdns.proxy]] to` means every tunnel bit (`Config::view_mask`).
- Live peer changes (2026-12-07): a peer keeps its slot, keys and session while its public key
  stays configured (`proto_wg::slots::plan`; slots no longer follow the config order). Its
  name, `allowed_ips`, zone, `keepalive` (`Timers::set_persistent_keepalive`) and `endpoint`
  change in place; a new `preshared_key` restarts only its session; a removed peer's session
  ends; the tunnel's address, zone and MTU touch no session. Only a new `private_key` or
  `listen_port` restarts every session. A freed slot goes to a new peer only after 10 s, or when
  no other is free: packets queued for the tunnel carry their slot and are sealed as they leave
  the WAN queue. Lab: `LAB_WG=1` adds and removes a peer live (`LAB_WG_LIVE=psk` is the
  control). A peer made anew for the same public key (another `preshared_key`, `listen_port` or
  `private_key`) keeps the timestamp of its newest initiation (2026-12-29,
  `Peer::with_last_timestamp`): the pre-shared key does not protect an initiation, so a recorded
  one was answered again and its sender taken for the peer. The same lab run checks it. A
  restart of the router still forgets it, as Linux does.
- Web page: a Zone column in the peer table ("as the server" = unset). CLI:
  `config set wireguard.peer.phone.zone = vpn`.
- Lab: `LAB_WG_ZONE=peer` (tunnel in a closed zone, the peer in `lan`: must pass) and
  `LAB_WG_ZONE=peer-closed` (the reverse: fails like `closed`), docs/lab-tests.md.

## 7. Web page, CLI, DNS
- Page section "WireGuard": the router's public key and endpoint, the
  peer table (name, allowed IPs, endpoint, last handshake, RX/TX bytes),
  "Add peer" generating a key pair in the browser (WebCrypto X25519 where
  available) and showing the peer's config as text and a QR code; the
  private key leaves the browser only in that config.
- `/api/status` `wg`: per peer handshake age, bytes, endpoint; drop
  reasons `wg-src`, `wg-bad`, `wg-nokey`, `wg-replay`; handshake and
  cookie counters.
- CLI: `status` shows peers; `config set wireguard.peer.phone.…`.
- DNS: peers' first address resolves as `<name>.<domain>`, and `wg0`'s
  network serves DNS to the peers (the address the peer config names).
  Split-horizon views (docs/dns-views.md) are per network: `wg0` takes
  part like a network (named `wireguard` in `[[dns.host]] networks`), and
  with `views = "firewall"` peers see the names of the networks the `vpn`
  zone may reach.

As built (step 5a, 2026-11-29): CLI `status` has a `wg0` line and one per peer (endpoint, handshake
age, bytes; `wg::status_lines`). DNS: the tunnel is a viewer and owner in `Config::name_visibility`
(bit `WG_VIEW` = 16, after the 16 networks' bits; zone `wireguard.zone`, subnet
`wireguard.address`), `[[dns.host]] networks = ["wireguard"]` names it (a network called that wins);
the services bind UDP :53 on the tunnel's link and answer as that view, from the router's tunnel
address; a peer's name is `<peer>.<dns.domain>` = its /32 in the tunnel subnet (A and reverse;
AAAA since 2026-12-04, below). For the tunnel's view
`router.<domain>` (every local domain) is the tunnel address, AAAA `wireguard.address6` or none
(`Zone::set_router_for`, 2026-11-30): the tunnel's link answers only on its own addresses, not the
LAN's. Lab: `LAB_WG=1` resolves `labclient.home.arpa` through the
tunnel and `isp.home.arpa` from the LAN, `router.home.arpa` to 10.99.0.1 for the peer (its page
loads there) and 192.168.1.1 for the LAN; `cli-test.sh` adds a peer, saves (key made, the private
key never shown, masked in `config diff`) and reads `status`.

As built (2026-12-04): DNS over TCP on the tunnel's link (`LanServices::tunnel_tcp`, a
`dns_tcp::Listener` like each network's, 4 connections, `dns_tcp=0` off), and UDP answers to
peers asking over IPv6 (from `wireguard.address6`; before, only IPv4 peers got an answer). Lab
`LAB_WG=1`: the peer asks `fd00:99::1`, and `big.isp.example` (a TXT answer too big for UDP) over
TCP; controls: the build before (no answer, a RST) and `LAB_ROUTER_ARGS=dns_tcp=0` (TCP).

As built (2026-12-04, AAAA): a peer's name also has AAAA = its first /128 in `allowed_ips` inside
`wireguard.address6`'s prefix, and its `ip6.arpa` name (the /64s of the router's and the peers'
addresses are local). The clients' AAAA refresh (`refresh_aaaa`, every 5 s) clears and rebuilds
the zone's IPv6 hosts, so the peers' records are part of what it rebuilds (from the config, not
switched off by `dns_aaaa=0`); they are seen where the peer's A record is, or as the tunnel subnet
for a peer with an IPv6 address only (the zone now answers AAAA for a name without an A record,
`proto_dns::zone`, and no data for A). "Add peer…" asks for an IPv6 address too when
`address6` is set (the IPv4 host number in its prefix, 10.99.0.5 → `fd00:99::5`) and puts it in
the device's config (`Address`, the router's IPv6 as a second `DNS`, and for "home networks only"
the tunnel's IPv6 prefix and the networks' ULA /64s) and in the peer's `allowed_ips`. Lab
`LAB_WG=1`: AAAA `fd00:99::2` and the PTR for `isp.home.arpa` from the LAN, AAAA through the
tunnel; control: the build before (no AAAA, no PTR).
Checked in Chrome against a QEMU router (2fe88dc, `address6 = "fd00:99::1/64"`, one peer):
"Add peer…" suggests `fd00:99::3` beside 10.99.0.3 and refuses one outside the prefix, the
router's own and a non-address; the config has both addresses, both DNS servers and (home
networks only) the tunnel's and the network's ULA /64; the row's public key matches the config's
private key, which is in no row; saved (stored as `fd00:99::3`), no console errors; without
`address6` the field is hidden.

As built (step 5b, 2026-11-29): the web page's WireGuard section (`mgmt.html`): server settings
(on/off, port, tunnel address and IPv6, zone, MTU, "new router key at the next save" = an empty
`private_key`), status (`/api/status` `wg` now also has `public_key`, `address`, `mtu`), the
peer table (pre-shared keys write-only: empty keeps the stored one) with each peer's session.
"Add peer…" needs the router's key (WireGuard saved once), suggests the first free tunnel address
and the WAN address as the endpoint (editable: a name for a dynamic address), makes the key pair
in the browser and shows the device's config (all traffic or the home networks only, DNS = the
router's tunnel address, keepalive 25 s) as text, a QR code and a `.conf` download; only the
public key goes into the peer's row. The page is plain HTTP, where WebCrypto's X25519 is
unavailable (secure contexts only), so X25519 is a BigInt Montgomery ladder in the page (checked
against RFC 7748 and 200 random keys from Node's X25519) and the QR code an encoder of its own
(byte mode, level M; 49 codes of versions 1–39 decoded by macOS's Core Image; a corrupted table
entry fails the version it belongs to). Checked in Chrome against a QEMU router: on, save (key
made, shown), add peer (config, QR = the config, public key matches its private key, which is in
neither the table nor the saved config), save (peer stored without secrets), no console errors.

## 8. Performance on the apu4 (measured 2026-11-29: go)
No SSE in the x86_64 kernel: soft ChaCha20 and the crate's 32-bit Poly1305. The guess was 10–15
cycles/byte at the fixed 1.0 GHz (14–21 µs per 1420 B packet). `wg_bench=10` on the apu4 (build
120fadd, core 3, best / median of 10 rounds, 0 failures):

| | 1420 B | 64 B |
|---|---|---|
| seal | 32.5 / 32.6 µs (349 Mbit/s) | 2.72 / 2.74 µs |
| open | 32.4 / 32.5 µs (350 Mbit/s) | 2.71 / 2.73 µs |

| handshake | best / median |
|---|---|
| initiate (2 X25519) | 1.14 / 1.15 ms |
| respond (mac1, both decryptions, response: 4 X25519) | 2.28 / 2.29 ms |
| complete (initiator consumes the response: 2 X25519) | 1.13 / 1.14 ms |

- Per packet ≈ 1.3 µs + 22 ns/byte: about 22 cycles/byte, 1.5–2× the guess. For scale, the
  same build on an M-series Mac (QEMU HVF) does 1420 B in 2.6 µs (≈ 6 cycles/byte).
- **Go for the 90/18 Mbit/s line.** The worst case for core 0 is a peer uploading at the full
  90 Mbit/s into the home: ~7.9k packets/s × 32.4 µs ≈ 26 % of the core on top of forwarding
  (21 % measured at 90/18, docs/bufferbloat-cake.md). Anything leaving through the tunnel is held
  to the 18 Mbit/s uplink: ~1.6k packets/s × 32.5 µs ≈ 5 % of core 1. Encrypt-on-dequeue adds
  32 µs to the WAN TX pull of a full packet against ~660 µs of serialisation at 18 Mbit/s: no
  latency concern.
- **Not for gigabit:** ~350 Mbit/s per core of pure crypto. A faster line or site-to-site at
  line rate needs SIMD, which on this soft-float target means assembly files: rustc refuses SSE
  intrinsics. Each core would switch SSE on (CR4.OSFXSR), but nothing has to save its registers:
  interrupt code never uses them and tasks do not preempt each other.
- **Handshakes are expensive:** 2.3 ms per responder handshake in `svc`, so ~430 per second
  would fill that core. Normal rekeying (one per peer per 2 minutes) costs nothing, but the
  cookie mechanism's "under load" threshold must be low: a handful of queued initiations, not
  hundreds.
- A 64 B packet (a TCP ACK) costs 2.7 µs, about the whole forwarding path (2.7 µs).

**aarch64 (2026-12-26):** `chacha20` uses NEON there, 8 blocks at a time, but makes any remainder
block by block: 2 batches and 8 single blocks for a 1420 B packet. `crypto::Batched` makes the
Poly1305 key and the packet's keystream in 3 whole batches (messages above 128 B, aarch64 only;
scalar code gains nothing). `wg_bench=10`, QEMU / HVF on an M-series Mac, best round, median of 3
alternating boots; not yet measured on the CM4:

| | before | batched |
|---|---|---|
| seal 1420 B | 1948 ns | 1426 ns (−27 %) |
| open 1420 B | 1976 ns | 1441 ns (−27 %) |
| seal 64 B (unchanged code) | 309 ns | 311 ns |

Still to measure (step 4): the per-packet cost the WAN port check (§2) adds to every WAN packet,
with `fwd_bench` before and after.

## 9. Tests
- Host: `cargo test -p proto-wg` (§5).
- Lab `LAB_WG=1 scripts/lab-test.sh`: the router boots from a store with
  `[wireguard]` and one peer; the ISP VM is that peer (outside, like a
  phone on mobile data): handshake, ping the router's `wg0` address,
  reach the client VM on the LAN, resolve `labclient.home.arpa` through the
  tunnel, reach the ISP's web server back through the tunnel (NAT),
  IPv6 inside the tunnel (`LAB_IPV6=1` combination), `/api/status`
  counters. A second peer (a second interface or namespace on the ISP
  VM) for peer to peer. First check whether Alpine's virt kernel ships
  `wireguard.ko` in the modloop (it lacks `pppoe.ko`); otherwise
  `wireguard-go` (user mode) on the ISP VM.
- CAKE check: a bulk transfer and a ping through the same tunnel; the
  ping's latency stays low (negative control: a build/boot argument that
  encrypts before the qdisc, `wg_flows=0`, makes it one flow). Both
  directions: the upload through the WAN qdisc, the download through the
  ingress stage (with a download rate set).
- Shaper accounting: with a download rate, a bulk download through the
  tunnel reaches the shaped rate in outer bytes, not inner (negative
  control: charging the inner length shows up as ~4 % over the rate).
- Negative controls: wrong peer public key (no handshake), `allowed_ips`
  excluding the source (`wg-src` counter rises, no reply), a replayed
  captured packet (`wg-replay`), the `vpn` zone without `forward_to`
  (LAN unreachable), no `wg` input bit (`LAB_WG_INPUT=0`: silent).
- The WAN probe check keeps TCP 22/80/61000 and ping silent; UDP 51820
  answers only valid handshakes.
- Matrix: `QEMU_SMP=4`, `LEATOS_ARCH=x86_64`, `QEMU_ACCEL=tcg`,
  `QEMU_NIC=igb`, `LAB_PPPOE=pap` (MTU 1432).

## 10. Order of work

As built (step 4, 2026-11-29; `kernel/src/net/wg.rs`):
- **State** (`net::shared::WgShared`): 32 peer slots, each a `proto_wg::Keyring` behind its own
  lock (one lock per packet; both directions take it: the split of §4 into `SendKey` on `dp_up`
  and `RecvKey` on `dp_down` is left for when contention shows), the endpoint as an atomic,
  event flags for the services' timers (set by the datapath, a flag that was clear wakes `svc`),
  the allowed-IPs table, a bounded handshake queue (32). A local index carries the peer's slot in
  its low byte: the datapath needs no index table.
- **Receive** as §2: the intercept after VLAN / PPPoE, inner packets RX on the tunnel's link with
  an Ethernet header to `TUNNEL_MAC`; `Batch::extra` charges the outer length to the ingress
  stage; RFC 6040 decapsulation (outer CE onto an ECN-capable inner packet).
- **Send** as §2–§3: `Datapath::to_tunnel` (from `to_next_hop` / `to_next_hop6` when the link has
  no port) picks the peer, marks `PacketMeta::wg_peer`, `wire_extra` = the outer headers and
  padding, and resolves the WAN's next hop (the endpoint on the WAN's subnet, else the gateway;
  PPPoE: the AC) through the normal neighbor / PPPoE path into the WAN qdisc; `flush_port` seals
  before PPPoE encap (outer DSCP / ECN copied, CE as ECT(0), UDP checksum 0). Router-local traffic
  to `wg0` and keepalives take the same path (`send_tunnel`), so counters stay in send order.
- **Control** (`Wg` in `svc`): mac1 always, mac2 when more than 8 handshake messages wait and
  for a second after; then also at most 20 messages/s per source address, bursts of 5
  (`proto_wg::limit`, counter `hs_limited`), before any X25519;
  initiations answered (rate and replay checks in `proto_wg::Peer`), responses consumed,
  cookie replies taken; timers from the datapath's flags; initiating needs the wall clock (TAI64N
  across reboots), else the router waits for the peer. Handshake messages leave from the listen
  port via `net::local::send`. `/api/status` `wg`: per peer endpoint, handshake age, bytes,
  session (a usable key: under 180 s old, `Keyring::usable`); counters `bad`, `src`, `replay`,
  `decrypt`, `unknown`, `hs_dropped`, `hs_limited`, `fragments`, `no_peer`,
  `no_key`, `no_endpoint`, `tunnel_drops`; refreshed once a second.
- **Config**: any change to `[wireguard]` restarted every session; since 2026-12-07 only a new
  private key or listen port does (§6, live peer changes). The tunnel's MTU is
  `wireguard.mtu`, else 1420, or the WAN's MTU − 60 where that is less (since 2026-12-21, when
  the DHCP lease or `wan_mtu=` says so; `proto_wg::tunnel_mtu`). The tunnel's subnet counts as inside for the
  shard hints (found by the lab: replies landed in another shard). The WAN
  needs no input bit: without `[wireguard]` nothing is taken out of the path and the forwarder
  drops UDP to the port silently, as before.
- Not yet: an IPv6 outer header. Routes to a peer's other subnets (site-to-site) came with M24
  (docs/wireguard-site.md); until then `allowed_ips` outside the tunnel subnet were checked on
  receive only. DNS over TCP and AAAA names for the peers followed on 2026-12-04 (§7).

1. `crates/proto-wg` with host tests and fuzzing; the apu4 benchmark
   (§8) decides whether to continue.
2. Config schema, validation, secrets, key generation (`leatstore` and the
   CLI see it; `unsupported()` until step 4).
3. A link without a port (§2): decide the `LinkShared` model and adapt
   the link → port mappings, with no behaviour change (lab-test,
   `LAB_PORTS=1`, `LAB_VLAN`). (The per-packet shaper length this step
   used to be is `PacketMeta::wire_extra`.)
4. Kernel: `wg0` link, receive path in `dp_down` (inner `shard_of`, outer
   length into the ingress stage), encrypt-on-dequeue in `dp_up`, drop
   reasons; `svc` handshakes, timers, key publication, roaming;
   `LAB_WG=1` with the negative controls.
5. Web page, CLI, DNS names.
6. On the apu4: a phone on mobile data reaches the router page and the
   LAN; bufferbloat through the tunnel.
7. Later: site-to-site (M24, docs/wireguard-site.md; initiating needs an
   increasing TAI64N across reboots, which the RTC and SNTP give), an IPv6
   outer header (inner IPv6 is in step 4).

### On the apu4 (step 6, 2026-11-29)
Deployed over the SSH tunnel (89e0d90, then f097ac2: slot A seq 33, confirmed); `[wireguard]`
turned on through the API (10.99.0.1/24, zone lan, UDP 51820 on the PPPoE address; the rest of
the stored config unchanged). Peer: the developer's MacBook on a remote network (the macOS
WireGuard app, config from the page), not a phone.
- Session at once, no error counter moved (`bad`, `decrypt`, `replay`, `src`, `unknown`, …), and
  re-established by itself after the router's reboot.
- Through the tunnel: ping 10.99.0.1 16 ms, DNS from 10.99.0.1, a LAN host (ping 15 ms, TCP).
- Found: the web interface did not listen on the tunnel's link (the SYN got a RST); fixed in
  f097ac2 (+ a `LAB_WG` check whose control fails the same way). The page works on 10.99.0.1;
  192.168.1.1 and `router.home.arpa` do not answer peers (the tunnel's stack answers only its own
  address; the name pointed at the LAN address). The name gives peers 10.99.0.1 since 2026-11-30
  (§7); 192.168.1.1 stays silent by design.
- Full tunnel (AllowedIPs 0.0.0.0/0, `networkQuality` on `utun10`, the tunnel counters +22 MB /
  +24 MB during it, so valid): down 6.2, up 15.8 Mbit/s: both directions leave home on its
  18 Mbit/s uplink (§3). Responsiveness "Low" (1.9 s), but only on the loaded connections
  themselves ("HTTP loaded" 3.7 s); new connections under load kept 32 ms (idle 34 ms), and the
  WAN queue's average wait during the test was 40 ms (7380 AQM drops): the 3.7 s sits in the
  ends' send buffers (the macOS WireGuard app, the test servers), not in the router. The 1259
  overflow drops in the WAN queue during the test are not the tunnel's: in the lab, 16 uploads at
  18 Mbit/s overflow the same plain (43) and through the tunnel (46; `LAB_UPLOAD=16
  LAB_UPLOAD_WG=1`); it is the known many-macOS-flows case on the real line (577 without a
  tunnel, docs/bufferbloat-cake.md).
- The remote network itself was slow (28 up / 39 down direct, "Medium" 126 ms).

## 11. Risks
- A new internet-facing crypto protocol: fuzzing, the cookie mechanism
  and rate limits are not optional. Constant-time code stays in the
  RustCrypto crates.
- Every WAN packet pays the port check (§2): keep it minimal and
  measure the per-packet cost before and after.
- A peer whose outer datagrams arrive in fragments loses them: the router does not reassemble
  them, it counts them (`fragments`, also in the console's `status`). Small packets work and
  transfers hang: the peer's MTU has to be at most the path's − 60.
- First packets of a new session are dropped (no staging queue): fine
  for TCP and ping, visible as one lost packet after idle.

## 12. A router with one NIC (a VPS)

Without a LAN port every `[[network]]` is left out (`config::networks` is empty); the config still
needs one, and the default `lan` will do. Since 2026-12-15 (QEMU, `scripts/wan-only-test.sh`) such
a router has:

- the wall clock from SNTP, and with it handshakes it starts itself and endpoints by name;
- DNS for the peers on the tunnel address, which the web page's "Add peer" writes into their config;
- live config changes: firewall, zones, tunnel address, site-to-site routes (they were saved but
  reached the datapath only at the next boot);
- the store's `leases` record (the RTC's mark). Leases of networks whose port is missing are kept
  in it, so a NIC that does not come up does not cost them.

Two uses: a gateway for phones and laptops (their traffic leaves with the VPS's address), and the
other end of a home router's uplink (docs/wireguard-uplink.md). There the home router starts the
session. IPv6 of the uplink's networks and the home router's own DNS queries still leave directly.

Before choosing a provider:

- It must boot an own disk image or ISO (`scripts/build-image.sh`, virtio or NVMe disk, virtio NIC).
- Seed `[wireguard]` with the first peer (`--config`): the web interface is closed on the WAN.
- The WAN takes the MTU of the DHCP lease (1280–1500; `wan_mtu=` wins). The tunnel
  follows a WAN below 1480 with 60 less (1400 for 1460), unless `wireguard.mtu` is set. A peer
  added on the web page gets that MTU in its config; one made before needs it set by hand.
- A `/32` lease with a gateway outside it works since 2026-12-21 (QEMU, `LAB_WAN_LEASE32=1`).
