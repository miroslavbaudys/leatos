# kernel/src/net/ in detail

The protocol logic lives in `crates/*` (crates/CLAUDE.md); this directory is the glue.
Docs: architecture, bufferbloat-cake, ipv6, dns-over-tls, dns-views, mdns, security-audit.

## Datapath

- `packet.rs`: bounded pool (one 64-byte-aligned slab, `BUF_ALIGN`: each buffer owns its cache
  lines for non-coherent DMA), headroom, `PacketMeta`, `pop_vlan`/`push_vlan`.
- `datapath.rs`: NIC RX → VLAN check/untag → PPPoE decap → `fwd::Forwarder` → (from the WAN:
  the ingress qdisc, `drain_ingress`) → neighbor (PPPoE: the AC) → qdisc → PPPoE encap → VLAN
  tag → NIC TX. PPPoE control frames → `ctrl_rx`.
- `Datapath::send_local` / `set_local_link` (docs/lan-neighbors.md step 2): every packet the
  router sends on a link without a link layer (all but PPPoE), next hop by `fwd::local`, then the
  same neighbor table and qdisc as forwarded packets; `LOCAL_NO_ROUTE` counts the rest.
- `stack.rs`: port bring-up + the **datapath direction tasks** `dp_down`/`dp_up` (`run_dir`):
  NAPI-style IRQ loop; the control task `dp_ctl` (`run_ctl`, core 0: `Control` messages,
  housekeeping, link poll, the action path); placement `layout` (docs/smp.md). Lock order NIC →
  forwarder shard → neighbor table → qdisc.
- Queues: CAKE is the default qdisc on both ports' egress and in the WAN ingress stage
  (`device.rs` `Aqm`), wrapped in `shaper::Shaper`.
  - WAN egress = upload rate.
  - The ingress stage (`Shared::ingress`, `Shaper::ingress`: drops and bypassing WAN traffic charged
    to the rate, at most 50 ms ahead; a failsafe keeps kept packets at >= 2/3 of the rate,
    docs/bufferbloat-cake.md) = download rate. Forwarded WAN packets wait there before the
    neighbor lookup, drained by `dp_down`.
  - LAN egress unshaped, so traffic between networks runs at line rate.
  - Boot arguments `shape_up=`/`shape_down=` kbit/s, `shape_overhead=`.

## Coupling: `shared.rs`

The only coupling between the datapath and the services:

- Per port: locked qdisc + PPPoE `ctrl_rx`/`pppoe_session`, stats snapshot, `RateRing` (lock-free
  throughput history, 1 s × 5 min, written by `poll_links`; the WAN's is `/api/status`
  `interfaces[0].rate_history_kbit`, the overview chart).
- Per **link** `local_rx` (`LinkShared`): link 0 = WAN on port 0, then `MAX_NET_LINKS` network
  slots (only with a LAN port; `Shared::net_links`) created on `lan0` at boot and
  switched on/retagged/readdressed live (`assign_slots`, `Networks` → `Datapath::apply`), then
  the **tunnel** (`Shared::tunnel`, last; `LinkKind::Tunnel`, WireGuard's `wg0`,
  docs/wireguard.md §2): no port (`LinkShared::port()` is `None`: every caller decides), no link
  layer, active with `[wireguard]` (`Networks::tunnel`); without a peer or key what is sent to it
  is dropped (`TUNNEL_DROPS`, `WgShared` counters). Forwarder
  interfaces, ARP tables and the router stack's `HostIf`s are per link; a VLAN network's tag is
  pushed when a frame is queued on the port. A link moves while other cores send: take port and
  tag together (`LinkShared::place`, one atomic word), never `port()` and then `vid()`.
- `Control` messages (WAN lease, zone `Policy`, reboot/exec), `dp_kick`/`svc_kick` events.

**`svc` and the disk:** `svc` awaits its store operations one at a time. The long ones (a kernel
stored, the blocklist set, the saved log read) run in `svc::serve_during`, which serves DNS, DHCP,
NTP and TCP whenever the disk driver yields; a new long one must too. Config and lease saves wait
alone (short, and their order matters). The web, CLI, WAN and WireGuard control planes wait in both.

## The router's own stack (no host stack; docs/own-tcp.md, docs/local-stack.md)

Per link a `svc::HostIf`: its addresses and routes (`fwd::local::LocalLink`), its TCP
(`proto_tcp::Tcp`), the RX tap and MAC. `svc::poll_stacks` takes the link's `local_rx` frames:
`device::tap` (the WAN's RAs, RS seen), then `local::take` (UDP, ICMP echo, IGMP / MLD queries), then
TCP to one of the link's own addresses (`fwd::tcp::parse`, `HostIf::is_ours`), or to port 53 of a
foreign IPv4 address (`redirected_tcp`: a DNS redirect to the router; the connection's tuple answers
as that address), into `proto_tcp`; anything else `local::other` (dropped, `/api/status`
`local.other_dropped`). TCP segments out: `fwd::tcp::frame` around `proto_tcp`'s segment,
`local::send_frame`; a segment that cannot be queued counts `local.tcp.tx_drops` and the
retransmission timer covers it. TCP counters `/api/status` `local.tcp`. `svc` sleeps until the
earliest `Tcp::next_deadline`.

- **The datapath does the link layer on every link but PPPoE** (`HostIf::ip_only` =
  `LinkShared::ip_only`; the MAC is `HostIf::mac`): `Datapath::send_local` (next hop by
  `fwd::local`, the datapath's neighbor table). It answers ARP / NS for the router's addresses
  (`Datapath::link_layer`, `fwd::nd`; counters `/api/status` `lan_nd`, switches `nd_unicast=0`,
  `na_router=0`). The networks' addresses and routes come from `stack::local_links`, the one
  source for both `HostIf::link` and the datapath (`set_local_links` after every
  `set_host_addrs`).
- The WAN's `HostIf::link` is set from its lease, PPPoE or static config (`svc::lease_bound`,
  `configure_static`, `net::pppoe`) and `set_host_addrs` (IPv6), and copied to the datapath
  (`stack::set_wan_local_link`) after every change (`svc::publish_wan`, `reapply_networks`);
  `restart_wan` switches DHCP / static ⇄ PPPoE live. Counters `/api/status` `wan_nd` (`medium` ip
  / ppp). On PPPoE the frame goes into the qdisc for the session's headers; the session's MTU
  sets the MSS of new TCP connections (`Tcp::set_mtu`).
- Neighbor table limits: `neigh_secs=`, `neigh_probe=0`, `neigh_pending=0` (nothing held while
  resolving: the lab's first-contact control).
- `local.rs`: the router's own UDP (docs/local-stack.md steps 2b, 3): one port table per link owned
  by the module (`bind` / `recv`; `svc` offers every frame to `take` first; bounded queue per port,
  `/api/status` `local.udp_dropped`; UDP to an unbound port dropped silently, `local.udp_unbound`;
  `udp_unbound_drop=0`, the lab's control, answers it with a port unreachable via `local::other`),
  IPv4 and IPv6 (`Ends`), `send` through `Datapath::send_local` or, on PPPoE, into the WAN qdisc;
  `source` = the datapath's view of the link (`Datapath::local_source`); headers by `fwd::udp`. Also
  ICMP echo (step 4: requests to the router's addresses answered by `fwd::echo::reply`, the gateway
  pinger's replies queued: `ping_bind` / `ping_recv`, `send_echo`; only from links it asked on)
  and IGMP / MLD queries
  (`take_query`, for `groups.rs`). `send_frame` (UDP, TCP, echo) stamps IPv4 datagrams without DF
  with an identification from `IP_IDS` (`fwd::wire::IpIds`, RFC 6864; keyed in `Datapath::new`,
  also the WireGuard outer header in `wg.rs`); `ip_ids=0` leaves 0 (lab control).
- `connection_quality.rs`: pings (docs/connection-quality.md) to the gateway and the internet
  (IPv4, IPv6) once a second, timed by the datapath (`local::Pong::at_ns`), judged by
  `connection_quality::Monitor`.
- `traffic.rs`: traffic per device (docs/traffic.md): `Collector` in the housekeeping copies
  each connection's new bytes under the shard's lock (no allocation; buffers swapped with `svc`),
  `Traffic::step` in `svc` adds them up in `traffic::Book`.
  `job` = the history to save (every hour, before a restart) or to wipe (deleted), done by
  `datapart::traffic_job`, never with the `BOOK` lock held across an await.
- `groups.rs`: the router's multicast memberships per link (solicited-node groups, ff02::2,
  mDNS's 224.0.0.251 / ff02::fb from `mdns.rs`), IGMPv2 / MLDv2 reports on change and to queries
  (`fwd::mcast`), recomputed when `Datapath::local_gen`, `Shared::place_gen`
  (a link on another port or VLAN: groups left there, joined here) or the mDNS generation moves; `groups=0`
  sends none (lab control).
- `wan4.rs`: the WAN's DHCPv4 client (`proto_dhcp::v4::client`) on port 68 over `local`, events
  into `svc::lease_bound` / `lease_lost`; `/api/status` `wan_dhcp`.
- `RxTap` (`HostIf::tap`, `device::tap`): the RAs a link received, the newest per router (the WAN's
  for `net::wan6`) and RS seen (`LinkShared::rs_seen`, the network's advertiser answers).
- Per-queue `Delay`: time waited summed, pings apart (`/api/status` per queue `delay`, the lab's
  latency-under-load check).

## WireGuard: `wg.rs` (docs/wireguard.md §10 "As built")

- Datapath: `rx` (the WAN RX intercept before the forwarder: transport decrypted into RX on the
  tunnel's link, handshakes to `WgShared::hs_rx`), `tx_peer` / `outer_hop` (`Datapath::to_tunnel`
  marks `PacketMeta::wg_peer` and resolves the WAN's next hop), `seal` (in `flush_port`, before
  PPPoE encap). State in `shared::WgShared` (peer slots: keyring, endpoint, event flags).
- `Wg` in `svc`: config (`config::wireguard`; peers keep slot and session by public key,
  `proto_wg::slots`, only a new private key or listen port restarts all; the uplink,
  docs/wireguard-uplink.md: `Networks::uplink` → `Forwarder::set_uplink`, its slot in
  `WgShared::uplink` (its packets sharded as the WAN's), cryptokey route `0.0.0.0/0`, session
  retried every 5 s while down), mac1 /
  cookies, handshakes, timers, keepalives (`Datapath::send_tunnel`), `/api/status` `wg`
  (`wg::status`). Peers in a zone of their own: `Networks::peer_zones4/6` →
  `Forwarder::set_addr_zones` on the tunnel's link (zone by source / destination address).
  Site-to-site (docs/wireguard-site.md): peers' `allowed_ips` outside the tunnel's prefixes,
  `Networks::tunnel_routes4/6` → `Forwarder::set_tunnel_routes`, inside for the shard hints
  (`Topo::routed`); route rows `wireguard`, named after the peer. Client of a VPN server (peer
  `address`, docs/wireguard-client.md): `Networks::client_peers` → `Forwarder::set_client_peers`,
  `WgShared::clients` (slots sharded as the WAN's, session kept up as the uplink's), prefixes
  not in `Topo::routed`. Endpoints by name
  (`NameEndpoint`, docs/wireguard-site.md §6): `Wg::lookups` → `LanServices::wg_lookup`
  (resolver, as from `wg::SELF_CLIENT`) → `take_wg_answers` → `Wg::dns_answer` (in `svc`).

## Services task: `svc.rs`

`svc`, `Priority::Service`: the router stack (`poll_stacks`), the WAN DHCP client (`net::wan4`) or
PPPoE, LAN services, mgmt. A saved WAN change restarts the WAN live, DHCP ⇄ PPPoE included; static
WAN via `configure_static`. `LeaseStore`: see kernel/CLAUDE.md (store).

- `pppoe.rs`: svc side of `proto_pppoe::Client`: `ctrl_rx` in, frames into the WAN qdisc (with
  the VLAN tag the session started on, `PacketMeta::port_tagged`: it ends there too), `Session`
  → `PortShared::pppoe_session`, up/down → router-stack address + `LeaseChange`. PADT at
  reboot/upgrade/power-off from the datapath (`mgmt::Action`; `PowerOff` = the ACPI power
  button, polled by `svc` at most every 250 ms, then leases saved like a reboot).
- `Datapath::apply` runs while other cores forward: everything a verdict depends on (zones,
  addresses, policy, routes) changes in one locked section per shard, and a slot that moves is out
  of `Topo` until all shards are done (`datapath-test.sh`). Fragments are keyed by link too.
- A shaper charges `PacketBuf`'s length + `PacketMeta::wire_extra` (the tunnel's headers).
- `services.rs` (`LanServices`) always runs: without networks (one NIC, docs/wireguard.md §12) it
  is SNTP, the resolver for the router's own lookups, and the tunnel's DNS; never index `nets[0]`.
- `services.rs`: per network a DHCP server + DNS, one resolver/zone (the WAN's subnet passed on as
  `set_wan_subnet`: its private reverse names still go upstream), all UDP on `net::local` (step 3):
  DNS :53 per network's link (an answer goes out on the link of the view it was asked as, from
  the address asked: `Action::Reply` `view`, `from`; never look the link up by the client's
  address: a route may lead around another network). A view's bit is `Lan::index` (the config's
  order), not the place in `config::networks()`, which leaves networks without a port out;
  `services::Upstream` a fresh random upstream port per query on the WAN (bound in `local` and
  `CLIENT_PORTS`), DHCP :67 (replies broadcast from the network's address). With IPv6 an RA
  `Advertiser` per network, frames straight into the port qdisc; one
  whose network left its place sends a last RA, unless another has it now (`ra::hand_over`).
  RAs go by the network's config (`place_of`), not its link: the datapath sets the slot up
  later. With
  `[wireguard]` also DNS :53 on the tunnel's link (`TunnelDns`: view `WG_VIEW`, or a peer's own
  zone's by source address (`view_of`), UDP and TCP (`tunnel_tcp`), IPv4 and IPv6, replies from the
  tunnel address, the peers' names: A, and AAAA from `address6`, rebuilt with the clients' AAAA in
  `refresh_aaaa`).
- `dns_tcp.rs`: DNS over TCP from clients (RFC 7766): 8 TCP :53 sockets per network, one always
  listening (`proto_dns::tcp::evict` picks the connection to abort, `dns.tcp.evicted`), framing in
  `proto_dns::tcp`, length-prefixed queries → `Resolver::handle_query_tcp_on`, answers by client
  endpoint and local address (one client port may hold a connection to the router and one to a
  redirected server), pipelining, bounded buffers, 10 s idle close; `/api/status` `dns.tcp`.
- `dns_up_tcp.rs`: DNS over TCP to the upstreams: a UDP answer with TC is asked again
  (`Action::UpstreamTcp`), one `proto_tcp` connection per query on the WAN from a random port
  in 61000–64999, open in `shared::TCP_CLIENT_PORTS` while it exists (the forwarder passes TCP
  to those from any server: lease upstreams are not in `Policy::router_tcp_peers`); answers to
  `Resolver::handle_upstream_tcp`, failures to `upstream_tcp_failed` (truncated answer given);
  `/api/status` `dns.upstream_tcp`; `dns_up_tcp=0` off (lab control). Not with `dns.tls`.
- `qga.rs`: the QEMU guest agent (docs/proxmox.md step 4): `crates/proto-qga` on a
  virtio-serial port (`drivers::virtio_serial`, Proxmox's default `agent: 1`; found by `probe`
  after the NICs, MSI-X vector `MSI_INDEX` to `svc`'s core; reset by `stop` before a kexec,
  reboot or power-off) or else COM2 (`arch::serial2`, `agent: 1,type=isa`), VMs only, `qga=0`
  off; its IRQ event wakes `svc`; `Guest` = host name `router.<domain>`, ports with their
  links' addresses and counters (`wg0` while active); `guest-shutdown` →
  `mgmt::Action::PowerOff` / `Reboot`.
- `ntp.rs`: SNTP client on the WAN (a port in 60000–60999 on `net::local`, from the WAN's source
  address); names resolved through the forwarder as client `127.0.0.1:1`. The NTP server for the
  networks (`Ntp::answer`, `time.serve`): UDP 123 bound with DNS by `services.rs`, DHCP option 42.
- `unifi.rs`: UniFi devices (docs/unifi-devices.md §6), with `[unifi]` on the networks whose zone
  allows `unifi` (`config::Lan::unifi`): reports on TCP 8080 (`POST /inform`, 4 connections per
  network), announcements on UDP 10001, answered by `unifi_control::Control`; the name `unifi` in
  `services::build_zone`; `/api/status` `unifi`. Adopt / forget (§7): `Unifi::plan` on a copy, `svc`
  stores the keys (store area `unifi`), then `commit`; never send a key that is not stored.
  Clients kept away from an access point: store area `blocked` (`unsaved_blocked`), let in after a
  restart.
  Switch ports (§8): `Unifi::configure` after each report and save. A switch to be moved to
  another network hears the router there by `Unifi::probe`'s broadcasts, UDP and ARP (§9).
- `https.rs`: one HTTPS download at a time (`Https`), for `blocklist.rs` and `unifi_firmware.rs`:
  resolver, TCP, TLS, redirects, deadlines; the owner gets the body in parts. `step` stops at the
  time it is given, `busy` = come back. The host's addresses in turn (`next_address`);
  `End::Content::undated` = the certificate's dates went unchecked: fetch again after SNTP.
- `unifi_firmware.rs`: the newest firmware per model from Ubiquiti's list, daily, only a notice
  (docs/unifi-devices.md §34); lookups as client `127.0.0.1:4`; `unifi_firmware=` = the lab's list.
- `unifi_history.rs`: where Wi-Fi clients were (§23) and what went through the devices (§31), one
  `Log<T>` each, and how busy the channels were (§28): when a history goes to or off the data
  partition; `datapart` does it.
- `dot.rs`: DNS over TLS (docs/dns-over-tls.md): one `proto_dot::Conn` per `dns.upstreams` server
  over a `proto_tcp` socket on the WAN (local ports 61000–64999, source address from the WAN's
  `LocalLink::source_for`: never link-local to a server further away), opened on demand, 30 s idle
  close, backoff on failure (reset by an answer, not by a handshake), given up when nothing is
  acknowledged for 3 s, dropped when our address changes, reconnect once SNTP sets the
  clock (`wallclock::synced_now`: not the RTC's held time). Strict: with `dns.tls` no UDP upstream
  query and UDP answers ignored. Entropy from `entropy`, clock `wallclock`, build time floor `LEATOS_BUILD_TIME`.
- `blocklist.rs`: DNS blocklists (docs/dns-blocklists.md §5) inside `LanServices`: source 0 =
  `[dns.block]` allow / deny, then each `[[dns.blocklist]]`. One fetch at a time (`https.rs`): the
  host resolved as client `127.0.0.1:2` (`View::ROUTER`, never blocked), a `proto_tcp` socket on the
  WAN from 61000–64999 (`TCP_CLIENT_PORTS`), `proto_dot::Stream` (`dot::tls_config`: Mozilla +
  `dns.tls_ca`), `proto_http::client` (conditional GET, ≤ 3 redirects, ≤ 32 MiB), the body parsed as
  it streams. Every `step` stops after 500 µs (reading, parsing and the `block::SetBuilder` merge);
  `busy` makes `svc` yield and come back. Built set swapped in with `Resolver::set_block`; small
  sets (≤ 4096 entries: boot, config edits) at once. Retries 5 / 15 / 60 min, refresh
  `refresh_hours` ± 10 %; an answer without names keeps the old list; a config change is built at
  once (`changed`), also while a list downloads. `POST /api/dns/block/update` (`request_update`),
  `GET /api/dns/block/test?name=&network=` (`LanServices::block_test`, built in `step` like the
  status); `/api/status` `dns.block` `sources`, `longest_step_us` (and its parts `longest_fetch_us`,
  `longest_build_us`), `build`; the DNS page's "Blocked names" card (lists, deny / allow, reply,
  refresh: a config form); CLI `dns block`. Saved set (docs/data-partition.md §6): `load` at boot
  (the saved key, lists matched by URL, phase `Stored`), `take_save` (in steps too) after a round
  that changed a list; `datapart` reads and writes the `blocklst` record; `dns.block.stored`.
- `wan6.rs`: the WAN's IPv6 (docs/ipv6.md steps 3–5a).
  - The WAN's own address `config::wan_address6` (::1 in the prefix's last /64); the ISP's IPv6 DNS
    servers after the lease's (`LanServices::set_dns6`).
  - The last prefix asked for again after a restart (lease record v2, `pd_keep=0` off).
  - The ISP's RAs (`RxTap::take_ras`) into `v6::router::Discovery` (default router, the WAN's IPv6
    MTU, solicitations), `proto_dhcp::v6::pd::Client` on UDP :546 (`net::local`, from the
    link-local address).
  - `wan6::state` feeds `config::wan6`/`gua_router`; changes reapply the networks
    (`svc::reapply_networks`).
  - On PPPoE while IPv6CP is up (`set_ppp_link` from `net::pppoe`): the WAN link-local address,
    `Forwarder::set_ll6`, default router = the RA's or the IPv6CP peer. The prefix outlives the
    session: `Wan6::session` (Rebind on the next one, given up after 10 s without an answer).
  - Not with the `wan6_*`/`lan6_prefix` boot arguments.
- `mdns.rs`: mDNS reflector glue inside `LanServices`: joins 224.0.0.251 / ff02::fb (the reports
  from `groups.rs`) and port 5353 on `net::local` per network a `[[mdns.reflect]]` entry involves
  (copies to the group with TTL 255, from the network's address / link-local),
  `proto_mdns::Reflector`, counters in `/api/status` `mdns` and CLI `status`. Also the
  discovery proxy (`[[mdns.proxy]]`, `proto_mdns::Proxy`, docs/mdns.md §9): listens on its
  `from` networks, sends its questions there; `LanServices::dns_query` offers every DNS query
  (UDP, TCP, tunnel) to it before the resolver, with the zone's names (`in_zone`: never the
  proxy's); held answers go out from `Mdns::step`;
  `/api/status` `mdns_proxy`, CLI `mdns dns`.

## Management: `mgmt.rs` + `mgmt.html`

The web interface on :80. `mgmt.html` is built from `web/src` (docs/web-ui.md): edit the
sources and run `cd web && npm run build`; `scripts/web-check.sh` fails on a page edited by hand.
`build.rs` gzips it (`OUT_DIR/mgmt.html.gz`, miniz_oxide, deterministic); `GET /` sends that to a
browser whose `Accept-Encoding` takes gzip (`proto_http::accepts_gzip`), with `Vary`.
`GET /api/makers` (login) = `makers.txt`, who makes network cards by MAC prefix, always gzipped;
made by `scripts/makers-table.py`, never by hand (docs/web-ui.md §8).

- **Page:** one hash-routed page: overview, interfaces, clients, WAN, WireGuard (server, peers,
  "Add peer…": keys made in the browser by a BigInt X25519, the device's config as text and QR
  code from the page's own encoder; docs/wireguard.md §7), networks (every network, the
  first included: VLANs, zone, DHCP, reservations), routes (table in use + `[[route]]` list),
  DNS (local domain, upstreams, local names: `dns.views` + `[[dns.host]]` table), firewall (zones, rules, port forwards, redirects, mDNS
  reflect rules and browse-over-DNS rules, each with warnings and counters), shaping, system,
  logs. Pending changes with a diff; a config form with import/export.
- **Login:** a screen covering the page (LuCI-style) via `POST /api/login` (Basic `admin` +
  `mgmt_pass=` boot argument, else the config's `mgmt.password_hash` via `crates/auth` PBKDF2,
  cached) returns a session token used as `Authorization: Bearer`, kept in `localStorage`;
  `POST /api/logout`. A 401 brings the screen back and the request is retried. `X-Leatos-UI: 1`
  suppresses `WWW-Authenticate`.
- **Who may do what:** with a password everything but `/` and `GET /api/info` (`{auth}`) needs auth,
  reads included (scripts: `curl -u admin:…`); without one reads are public and changes refused.
  Decided per route in `proto_http::api` (`Route::access`); `Mgmt::authorized` checks the
  credentials.
- **Origin checks** (before routing, `proto_http::check_browser_origin`): a `Host` that is not an
  address, single label or name in the router's DNS domains gets 421 (DNS rebinding); a non-GET from
  another `Origin` / `Sec-Fetch-Site: cross-site` 403 (CSRF). Counters `/api/status`
  `mgmt.refused`; docs/security-audit.md.
- **Lockout:** wrong passwords back off their source only (`auth::source_key`: IPv4 address, IPv6
  address on the link, /64 of one further away; 1 s doubling to 30 s, `auth::Throttle`); password
  checks ≤ 4/s in all, counted by their iterations, one of the 4 only for sources that logged in
  before or have a DHCP lease. 8 connection slots per network, one kept listening by cutting what
  `proto_http::slots::evict` picks (`Conn::authed` never; `mgmt_evict=0` off); request head within
  5 s. `/api/status` `mgmt.throttle`.
- **Sessions:** `POST /api/login` takes the password only, never a session token. A request is
  refused (401) when its session ended or the password changed before its body was complete
  (`Mgmt::on_done`, `password_gen`).
- **Restarts:** an accepted reboot, power-off or kernel is `Mgmt::after`, not part of the
  connection: it happens once the answer is delivered, the client is gone or after 1 s. Until then
  (`restarting`) saves and upgrades get 409, on the console too: a trial may be stored, and a save
  would overwrite the confirmed config. `Route::ready` is asked at the head and again when the
  body is there. `Mgmt::recycle` frees a connection.
- **Passwords:** a saved clear `mgmt.password` is hashed first (`Config::hash_new_password`, salt
  from `kernel/src/entropy.rs`); any change of the hash ends all sessions. A `[wireguard]` section without a private
  key gets one the same way (`Config::generate_wireguard_key`, web and CLI saves; the log prints
  the public key).
- **Full backup** (docs/backup.md, `net/backup.rs`): `GET /api/backup` (Basic auth only, never a
  session token), `POST /api/restore/check`, `POST /api/restore[?then=poweroff]` →
  `StoreOp::Restore`, done in `svc` (leases through `LeaseStore::replace`, then the config;
  `LeaseStore::hold` keeps this boot's leases from overwriting them before the reboot).
- **API:**
  - `GET /api/status[?since=N&rate_since=N&leases=0]` (whole without a query; the page asks
    only for new history samples, `StatusOpts`, docs/web-ui.md step 6; `GET /api/events` the
    same as a stream of lines, a patch each second, `Stream`, step 7; incl. `drop_reasons`,
    `mgmt.auth`, `routes`, per queue `delay`, `page` = FNV-1a of `mgmt.html`: an open tab
    reloads when it changes, or with unsaved edits shows a banner), `GET /api/log` (RAM log,
    auth), `/api/log/boot` (boot log, auth),
    `/api/log/prev` (previous boot's log, `pstore`, auth), `/api/log/disk[?before=SEQ]` (the log
    saved on the data partition, a store op `LogRead`, auth), `GET /api/disk`
    (every disk's health, ATA details) and
    `/api/disk/raw` (raw sectors as hex), `POST /api/disk/selftest/short|extended` (a store op in
    `svc`: 501 without a store, 409 while one runs or the disk has none), all auth
    (`disk_health.rs`); `/api/status` `disk_health`. The Disk page's "Disk health" card.
    `POST /api/storage/data/{create,format}[/confirm]` (store op `Data`: the plan, then written;
    `datapart::run`, shared with the CLI); `/api/status` `data` (`datapart::json`: partitions,
    store and data areas' use); the Disk page's "Disk usage" card. `POST
    /api/storage/enlarge[/confirm]`: `storage enlarge` (docs/upgrades.md §8), not on the page.
  - `POST /api/upgrade` streamed into the staging area; `POST /api/upgrade/persist` (stored as a
    trial, reboot) + `/api/upgrade/confirm|revert`; `POST /api/reboot`.
  - `GET /api/config[.json]`, `GET /api/config/effective[.json]` (boot arguments applied: for moving
    them into the config).
  - `POST /api/config` (TOML or JSON): validate, save to the store, then apply live
    (`config::apply`, `stack::apply_qos`, `LanServices::reconfigure`); trials reboot.
    `POST /api/config/confirm|revert`: LAN/management changes boot as a trial that reverts without
    confirm (docs/config-and-storage.md §6).
