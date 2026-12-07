# WireGuard uplink (M23, plan 2026-12-07)

The router sends its networks' internet traffic through one WireGuard peer (a VPS, another
leatos or Linux) instead of straight out of the WAN. The peer sees one client: the router's
tunnel address. Built on M12 (docs/wireguard.md); site-to-site (routes to a peer's subnets
without NAT) is separate and later.

Tried before the work (2026-12-07, Proxmox VMs 965 / 966, set up by hand):
leatos-to-leatos handshake, keepalives, a VPS with one NIC, a VPS reset (session back in
~36 s); LAN traffic of the home router reached the VPS with its LAN source and was dropped
there (`wg.src`): the missing NAT below.

## 1. Config

```toml
[[wireguard.peer]]
name = "vps"
public_key = "…"
endpoint = "198.51.100.2:51820"   # required: the router starts the session
allowed_ips = ["10.99.0.1/32"]    # the VPS's tunnel address, as for any peer
keepalive = 25                    # default 25 for the uplink (NAT on the way)
uplink = true                     # at most one peer
uplink_networks = ["lan"]         # optional: these networks only; absent = all
```

- `uplink = true` needs an IPv4 `endpoint` (no IPv6 outer header yet). `allowed_ips` stays
  as validated today (no `/0`): the uplink's "everything else" is implied, never written.
- `uplink_networks`: names of networks; each once. Absent = every network.
- A change of the uplink is applied live (no session restart: docs/wireguard.md §6).

## 2. Behaviour

- **Which traffic:** IPv4 from an uplink network whose route is the default route (not a
  network, not a static route, not the tunnel subnet or another peer) leaves through the
  tunnel to the uplink peer, masqueraded to the router's tunnel address. The firewall sees it
  as going to zone `wan` (the same rules as the internet). Port forwards stay on the WAN.
- **What stays on the WAN:** the router's own traffic (DNS upstream, NTP, blocklists, the
  WireGuard packets themselves: `fwd::local` picks the link, not the forwarder's routes);
  other peers' traffic (a phone on the tunnel goes out of the WAN as before); networks not in
  `uplink_networks`; IPv6 (step 1: documented, see §4).
- **Replies** come out of the tunnel from the uplink peer: the forwarder treats a source on the
  tunnel that no other peer owns as the WAN side (`Forwarder::at4`: role `Wan`, zone `wan`,
  address = the tunnel address), so NAT replies, anti-spoofing and ICMP errors work as on the
  WAN. The datapath shards them like WAN traffic (NAT port % shards), knowing the peer from
  the decryption (`PacketMeta::wg_peer`).
- **Tunnel down = no internet** for the uplink networks (a kill switch): their packets wait for
  nothing (no queue), the first one starts a handshake, the rest are dropped (`no_key`) until
  the session is up. A fallback to the WAN is a later option (§4).
- **Starting:** the router starts the session itself when the config is applied and keeps it
  up (keepalive), not only when traffic comes. It needs the wall clock (the handshake's
  timestamp must grow across reboots): NTP over the WAN, or the RTC once NTP has set it.
- **Connections across a change:** when the uplink is switched on or off, tracked NAT
  connections of the uplink networks that now leave elsewhere are removed
  (`Forwarder::recheck`), so they restart on the new path instead of hanging.
- **MTU:** the tunnel's (1420 by default); the forwarder clamps the TCP MSS and answers DF
  packets with "fragmentation needed" as on any link.

## 3. Steps

1. ✅ 2026-12-07 Config: `uplink`, `uplink_networks`, checks, `WgPeer::uplinks`,
   `keepalive_secs`; test `wg_uplink`, fuzz seed `wireguard-uplink.toml`.
2. ✅ 2026-12-07 `fwd`: `Forwarder::set_uplink(Uplink { ifx, from, others })`, `route4` (an
   uplink network's default route into the tunnel), `at4` / `uplink_side` (the WAN's role and
   zone, NAT to the tunnel address), anti-spoofing as on the WAN, `recheck` removes
   masqueraded flows whose NAT address would change; tests `uplink_*` (each fails with the
   route override or the WAN view removed), fuzz op `SetUplink`. `shard_of` needs nothing new:
   the datapath passes role `Wan` for the uplink peer's packets (step 3).
3. Kernel: `Networks` → `set_uplink`; the datapath's shard role for the uplink peer's packets;
   `net::wg`: the uplink peer accepts any inner source, starts its session at configure and
   after a loss; `/api/status` `wg.uplink` (peer, session, packets).
4. Lab `LAB_WG_UPLINK=1`: the ISP's Linux WireGuard is the VPS (it forwards and masquerades
   its peers); the client's fetch reaches the ISP's web server from the ISP's tunnel side, and
   the server sees the router's tunnel address, not its WAN address. Controls: uplink off (the
   WAN address), `uplink_networks` without the client's network.
5. Web page (a peer's "Uplink" switch and networks), CLI paths.
6. Proxmox: leatos to leatos (VMs 965 / 966), then the apu4 to a real VPS (ask first).

## 4. Later

- Fallback to the WAN while the tunnel is down (per network: strict or fallback).
- IPv6 through the uplink (the VPS's routed prefix, or blocked for uplink networks instead of
  leaving directly).
- The router's DNS upstream through the tunnel (so the ISP sees no names).
- Site-to-site: subnets behind a peer routed without NAT.
