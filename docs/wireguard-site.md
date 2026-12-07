# WireGuard site-to-site (M24, plan 2026-12-07)

Two sites' networks reach each other through a WireGuard peer, without NAT: a host at home
talks to `192.168.2.5` in the office with its own address, and the office's router sees it.
The other end is another leatos (the same config there, mirrored) or Linux. Built on M12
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
- Proxmox: two leatos routers with a network each, both directions, the peers' zones.

## 6. Later

- An endpoint by name (`office.example.net:51820`), resolved again when handshakes fail: two
  sites on dynamic addresses (homes) need it; a VPS or a fixed address on one side does not
  (the other roams).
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
3. ✅ 2026-12-07 Proxmox (3a17b42, release images by `apu-image.sh --config`): VM 967 site A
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
4. Endpoint by name (separate).
