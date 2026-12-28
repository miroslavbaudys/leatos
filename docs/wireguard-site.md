# WireGuard site-to-site (M24, plan 2026-12-07)

Status: done 2026-12-07 (QEMU, Proxmox), the endpoint by name too.

Two sites' networks reach each other through a WireGuard peer, without NAT: a host at home
talks to `192.168.2.5` in the office with its own address, and the office's router sees it.
The other end is another LeatOS (the same config there, mirrored) or Linux. Built on M12
(docs/wireguard.md) and M23 (docs/wireguard-uplink.md); the uplink takes the internet through
a peer, this takes only the peer's subnets.

What was there before the work: `allowed_ips` may hold subnets (validated apart from the
networks, the tunnel subnet and the other peers); a packet to an address in a peer's
`allowed_ips` goes to that peer once it is in the tunnel, and one from it is checked against
them; the router starts a handshake when traffic needs one and the peer has an `endpoint`
(the wall clock, which docs/wireguard.md §10 named as the blocker, comes from NTP and the RTC);
a peer's own zone (`zone`) is its firewall zone. Missing: the forwarder routed only the tunnel
subnet into the tunnel, so traffic to a peer's subnet followed the default route out of the
WAN, masqueraded.

## 1. Config

Nothing new:

```toml
[[wireguard.peer]]
name = "office"
public_key = "…"
endpoint = "203.0.113.9:51820"     # the router starts the session (one side needs it)
allowed_ips = ["10.99.0.2/32", "192.168.2.0/24"]  # its tunnel address and its network
keepalive = 25                     # NAT on the way
zone = "office"                    # optional: what the office may reach (Firewall page)
```

- Every `allowed_ips` prefix outside the tunnel's subnet (IPv4) or the tunnel's IPv6 prefix
  is routed into the tunnel, to that peer, without NAT.
- Validation as before (no `/0`, apart from the networks, the WAN's static subnet, the
  router's address and the other peers), and apart from the `[[route]]` destinations.

## 2. Forwarder (`crates/fwd`)

- `Forwarder::set_tunnel_routes(ifx, v4, v6)`: routes of kind `Static` without a gateway on
  the tunnel's interface (after the `[[route]]`s, only while the tunnel has an address). So,
  as for any static route: the source check accepts the subnet from the tunnel, the subnet
  counts as inside (no NAT from the networks to it, `inside_networks`), MSS is clamped to the
  tunnel's MTU, and `recheck` moves tracked flows when the routes change.
- The uplink: a peer's subnet is not the uplink's side (`Uplink::others` already holds every
  other peer's prefixes), and the longer match wins over the uplink's default.

## 3. Kernel

- `place_networks`: the prefixes (`Networks::tunnel_routes4/6`); the datapath applies them
  with the tunnel and counts them as inside for the shard hints (`Topo::routed`).
- Routes page: the rows say `wireguard` and the peer's name.

## 4. Web page

Hint at the peers' Allowed IPs: a subnet there is routed to the peer (site-to-site).

## 5. Tests

- `crates/fwd`: a subnet behind a peer forwarded into the tunnel without NAT, its source
  accepted from the tunnel and refused from a network; off again, out of the WAN.
- `LAB_WG_SITE` (in `LAB_WG=1`): a subnet behind the ISP's WireGuard peer (192.0.2.80 is the
  uplink's; here 10.77.0.1 on its loopback); the client reaches it and the ISP sees the
  client's own LAN address. Control: without the subnet in `allowed_ips` the client's packet
  leaves through the WAN and the check fails.
- Proxmox: two LeatOS routers with a network each, both directions, the peers' zones.

## 6. Endpoint by name

Two sites on dynamic addresses (homes) cannot write each other's address; a VPS or a fixed
address on one side does not need this (the other roams).

```toml
endpoint = "office.example.net:51820"   # a host name (with a dot) and port, or an address
```

- Config: `WgEndpoint` (`Addr` or `Name`, lower case); validation: a domain name with a dot,
  port 1–65535. The uplink may use a name too.
- Kernel (`net::wg`, `NameEndpoint`): the name is looked up (A) through the router's own
  resolver, as NTP's names are (`LanServices::wg_lookup`, as from `wg::SELF_CLIENT`
  127.0.0.1:3, view `ROUTER`: its cache, upstreams and port rules); `svc` hands the queries
  over and the answers back (`take_wg_answers`). Looked up at configure, again after the
  answer's TTL (60 s – 1 h), after 10 s when it failed, and early (at most every 30 s) while
  initiations are retried or a handshake is wanted without an endpoint: the other site's
  address changed. A new address becomes the endpoint and a handshake starts; the same address
  leaves an endpoint the peer roamed to. A name with several addresses
  (`proto_wg::endpoint::pick`): with a session the one in use stays while the name has it, in
  whatever order the answers come; without one the next is tried at each lookup.
- A handshake wanted before the wall clock is set starts once it is (since 2026-12-15; it was
  lost when the name resolved before the first SNTP sync).
- Works on a router without networks too (a one-NIC VPS, docs/wireguard.md §12).
- Status: `endpoint_name` per peer; the web page shows `at <address> (<name>)`, or
  "resolving".
- `LAB_WG_NAME` (in `LAB_WG=1`): the ISP's second WireGuard interface wg1 (UDP 51821, no
  endpoint of its own, so only the router can start its session) and `wg2.isp.example` in
  its DNS; the client adds a peer with that name as endpoint, live: wg1 must record a
  handshake and the router report `203.0.113.1:51821` for it. Control `LAB_WG_NAME=control`:
  a name that does not exist (no handshake).

## 7. Later

- The session up from the start (as the uplink's) for peers with an endpoint and subnets.
- A domain's DNS forwarded to the other site's router (`office.home.arpa`).

## Steps

1. ✅ 2026-12-07 Forwarder, kernel, validation, host tests (`site_subnet_*` in `crates/fwd`,
   `wg_site_subnets_apart_from_the_routes`). Found on the way: `recheck` kept an unmasqueraded
   flow whose route into the tunnel was removed (it would have left the WAN with its LAN
   address); now it is revoked like a masqueraded one whose address changes.
2. ✅ 2026-12-07 Lab check `LAB_WG_SITE` (passes on aarch64 HVF, TCG, `LAB_PPPOE=pap`, x86_64
   `QEMU_SMP=4 QEMU_NIC=igb`; the control fails the first check only: the ISP saw the WAN
   address); web page hint; docs. Fuzz `fwd` (`Op::SetTunnelRoutes`) 10 min, `config` 5 min.
3. ✅ 2026-12-07 Proxmox (3a17b42, release images by `build-image.sh --config`): VM 967 site A
   (WAN 198.51.100.3, LAN 192.168.50.0/24 on vmbr9, tunnel 10.99.0.1), VM 968 site B (WAN .4,
   LAN 192.168.60.0/24 on vmbr10, a test bridge made at runtime, tunnel 10.99.0.2), each the
   other's peer with endpoint, keepalive 25 and the other's LAN in `allowed_ips`; B puts A in a
   zone `remote` that forwards nowhere. Files in /root/pve-s2s (setup.sh, stop.sh, t1–t3.sh).
   - The session starts with the first packet (none before: no traffic, no handshake, §6).
   - B's LAN → A's LAN: the server sees 192.168.60.10 (no NAT); 1 MB through the tunnel
     complete (MSS clamp). A's LAN → B's LAN refused (zone `remote`), pings too; the internet
     from both LANs still leaves their WANs masqueraded.
   - B's peer moved to zone lan live: A's LAN reaches B's LAN (the server sees 192.168.50.10),
     pings pass, B's handshake count unchanged (the session kept). Back to `remote`: refused
     again.
   - A's subnet removed live: A's route to 192.168.60.0/24 gone, a connection open across the
     change cut, new packets leave the WAN masqueraded to 198.51.100.3 (captured on the
     "internet": no LAN source); put back: the route is listed as `wireguard`, named `wireguard
     peer site-b`, and the internet side sees nothing to 192.168.60.10 again.
4. ✅ 2026-12-07 Endpoint by name (§6). Host test `wg_endpoint_by_name`; lab `LAB_WG_NAME`
   passes on aarch64 HVF, TCG, `LAB_PPPOE=pap`, x86_64 `QEMU_SMP=4 QEMU_NIC=igb`; the control
   (a name that does not exist) fails: no endpoint, no handshake. Fuzz `config` 5 min (seed
   `wireguard-site.toml`). Proxmox (VMs 967 / 968, /root/pve-s2s t4–t6.sh, dns.py: a test
   DNS server on the "internet" with TTL 5): A has B by name, B has no endpoint for A and no
   keepalive, so only A's lookups can find B.
   - Boot (name given live): resolved and the session up within 2 s, without traffic.
   - First try with `.test`: never resolved. Right: the router's resolver keeps special-use
     names local (RFC 6761); the test then used `s2s-lab.net`.
   - B moved while the tunnel was busy: back in 16 s, but by roaming (B still had replies to
     send from its new address); a control with a stale name recovered the same way. So the
     checks below move B while the tunnel is quiet.
   - Control, quiet, the name stale: A's LAN got no answer for 90 s, A kept the old endpoint.
   - Quiet, the name follows (after the control's failed handshakes): answered at once, A at
     B's new address. From a healthy session (B moved, the name changed, then A's LAN pings):
     answered after 12 s, A's endpoint B's new address (the session's keys kept).
