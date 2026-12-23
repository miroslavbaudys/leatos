# WireGuard uplink (M23, plan 2026-12-07)

Status: steps 1–6 done 2026-12-07 (QEMU, Proxmox), a real VPS open; what still leaves directly
(IPv6, the router's DNS queries): §5.

The router sends its networks' internet traffic through one WireGuard peer (a VPS, another
leatos or Linux) instead of straight out of the WAN. The peer sees one client: the router's
tunnel address. Built on M12 (docs/wireguard.md); site-to-site (routes to a peer's subnets
without NAT) is separate: docs/wireguard-site.md.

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

- `uplink = true` needs an IPv4 `endpoint` or a host name (no IPv6 outer header yet).
  `allowed_ips` stays as validated today (no `/0`): the uplink's "everything else" is implied,
  never written.
- `uplink_networks`: names of networks; each once. Absent = every network.
- A change of the uplink is applied live (no session restart: docs/wireguard.md §6).

## 2. Behaviour

- **Which traffic:** IPv4 from an uplink network whose route is the default route (not a
  network, not a static route, not the tunnel subnet or another peer) leaves through the
  tunnel to the uplink peer, masqueraded to the router's tunnel address. The firewall sees it
  as going to zone `wan` (the same rules as the internet). Port forwards stay on the WAN.
- **The WAN's own subnet stays direct** (a connected route, not the default one): the modem
  and the ISP's gateway stay reachable with the uplink up (found by the first lab run: the
  lab ISP's server is on the WAN subnet).
- **What stays on the WAN:** the router's own traffic (DNS upstream, NTP, blocklists, the
  WireGuard packets themselves: `fwd::local` picks the link, not the forwarder's routes);
  other peers' traffic (a phone on the tunnel goes out of the WAN as before); networks not in
  `uplink_networks`; IPv6 (a leak, as is the DNS: see §5).
- **Replies** come out of the tunnel from the uplink peer: the forwarder treats a source on the
  tunnel that no other peer owns, nor the uplink peer itself in the tunnel's subnet (its
  `allowed_ips`: in its zone), as the WAN side (`Forwarder::at4`: role `Wan`, zone `wan`,
  address = the tunnel address), so NAT replies, anti-spoofing and ICMP errors work as on the
  WAN. The datapath shards them like WAN traffic (NAT port % shards), knowing the peer from
  the decryption (`PacketMeta::wg_peer`).
- **Tunnel down = no internet** for the uplink networks (a kill switch): their packets wait for
  nothing (no queue), the first one starts a handshake, the rest are dropped (`no_key`) until
  the session is up. A fallback to the WAN is a later option (§5).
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
2. ✅ 2026-12-07 `fwd`: `Forwarder::set_uplink(Uplink { ifx, from, others, own })`, `route4` (an
   uplink network's default route into the tunnel), `at4` / `uplink_side` (the WAN's role and
   zone, NAT to the tunnel address), anti-spoofing as on the WAN, `recheck` removes
   masqueraded flows whose NAT address would change; tests `uplink_*` (each fails with the
   route override or the WAN view removed), fuzz op `SetUplink`. `shard_of` needs nothing new:
   the datapath passes role `Wan` for the uplink peer's packets (step 3).
3. ✅ 2026-12-07 Kernel: `Networks::uplink` (`UplinkSlot`: the links of its networks, the other
   peers' IPv4 prefixes; `stack::place_networks`) → `Forwarder::set_uplink` on every shard;
   `wg::Rx::Inner` carries the peer's slot and `WgShared::uplink` names the uplink's, whose
   packets are sharded with role `Wan`; `net::wg`: the uplink's cryptokey route `0.0.0.0/0`
   (other peers' longer prefixes win), its session started at configure and retried every
   5 s while it has none (`UPLINK_RETRY_NS`: the clock may come later, the peer may be back);
   `/api/status` `wg.peers[].uplink`; the status is refreshed at once after a change.
4. ✅ 2026-12-07 Lab, part of `LAB_WG=1` (`LAB_WG_UPLINK=on`): the client posts the config
   with the ISP's peer as the uplink (`endpoint`, `uplink = true`); its fetch of
   `http://192.0.2.80/cgi-bin/ip` (an address on the ISP's loopback, beyond the WAN subnet)
   must come from 10.99.0.1, and from the WAN address again once the original config is
   back. The ISP's Linux WireGuard needs nothing new: it answers its own address. Control
   `LAB_WG_UPLINK=control` (the post without `uplink = true`): fails.
5. ✅ 2026-12-07 Web page: the peer table's Uplink column (a switch and a drop-down of the
   router's networks, a box each, none ticked = all; a saved name that is gone shows as
   "(gone)"; the drop-down is greyed out while the switch is off), "uplink:" in the peer's state, an
   Uplink row in the status (up, or down: "its networks have no internet"); the peers' State
   column keeps 14em (with one more column the table had crushed it to one character). CLI:
   `config set wireguard.peer.vps.uplink = true`, `… .uplink_networks = ["lan"]` (test
   `wg_cli_paths_and_secrets`). Checked in Chrome on a QEMU router: a second uplink without an
   endpoint refused with both fields marked; off and on with networks saved and applied.
6. ⏳ Proxmox, leatos to leatos (2026-12-07, VMs 965 "vps" with one NIC and 966 "home", the
   test bridges; an SNTP server and a web server at 192.0.2.80 in a namespace): the home LAN's
   fetch arrives from the VPS's address (the VPS masquerades as for any peer); VPS stopped:
   no internet and nothing leaves home's WAN (kill switch); VPS started: back after 10 s;
   uplink off live: home's WAN address, on again: the VPS's; booted with no LAN traffic: the
   session is up 18 s after boot (before the retry: none after 30 s). Left: the apu4 to a
   real VPS (ask first).

## 4. Later

- The leaks (IPv6, DNS), a kill switch setting, IPv6 through the VPS: decided, §5.
- Site-to-site: done as M24 (docs/wireguard-site.md).

## 5. Next: no leaks, kill switch, IPv6 (decided 2026-12-21, not started)

Until step 1 is done, an uplink network's IPv6 and the DNS questions the router asks for it
leave directly by the WAN. The setting names below are proposals.

1. **Close the leaks.**
   - DNS: the questions of the uplink's networks are asked through the tunnel only, never on the
     WAN and never of the WAN lease's servers (the ISP's). Asked are `uplink_dns` of the peer if
     set, else the servers in `dns.upstreams` (public ones, best over TLS: no setup on the VPS,
     failover between them, and with TLS the VPS's provider sees no names). With neither, saving
     the uplink is refused with the reason; a config already stored must still boot.
   - `uplink_dns = ["10.99.0.1"]`, e.g. a VPS whose DNS has overrides: it replaces the public
     servers, it does not join them (else an override would count only when that server happens
     to answer first). No TLS needed to the VPS itself, also with `dns.tls`: the tunnel encrypts.
   - Rebind protection refuses private addresses for public names, so also such overrides: a
     list of domains whose answers may be private, not trust in everything the server says.
   - The resolver keeps the two paths apart: servers and their health, cache, merging, failures.
   - The router's own lookups (NTP, blocklists, the tunnel's endpoint) stay on the WAN: the
     tunnel cannot start without them.
   - IPv6 of the uplink's networks is refused ("destination unreachable", so clients go on with
     IPv4), and their router advertisements drop the default router and the global prefix.
2. **Kill switch**, one setting per uplink, on by default. On: tunnel down = no internet and no
   DNS for its networks (IPv4 today). Off: after about 30 s without the tunnel IPv4 and DNS go
   by the WAN, and back once it is up (connections restart each time); the status shows it. IPv6
   stays refused meanwhile: the VPS's addresses do not work on the WAN.
3. **DNS servers per domain** (`[[dns.forward]]`: `domain`, `servers`): only those names are
   asked there, the rest as usual; also the domain's exception from rebind protection. Useful
   without an uplink too (a company's names over a site-to-site tunnel).
4. **IPv6 through the uplink** with a prefix the VPS's provider *routes* to the VPS: entered at
   the uplink, a /64 of it per network. No prefix: refused as in step 1. No NAT for IPv6 for now.
   Needs a real VPS with such a prefix; before that the lab and Proxmox.
