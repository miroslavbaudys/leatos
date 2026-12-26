# Client of a WireGuard VPN server (M33)

The router connects to somebody's WireGuard server as one ordinary client, and every network here
reaches the server's network through it, without a VPN app on each device. The server needs
nothing but the usual client entry: the router's public key and one address.

```
PC 192.168.1.55 ──► router: source becomes 172.16.0.10 ──► tunnel ──► server ──► 172.16.0.20
```

The two older ways to use a peer do not fit: site-to-site (docs/wireguard-site.md) sends the
networks' own addresses, so the server and every host behind it need routes to them, and two
places with the same LAN (192.168.1.0/24) clash there; the uplink (docs/wireguard-uplink.md)
masquerades, but takes the whole internet and uses the router's own tunnel address.

## 1. Config

```toml
[[wireguard.peer]]
name = "vps"
public_key = "…"                   # the server's
endpoint = "198.51.100.7:51820"    # required: the router starts the session
address = "172.16.0.10"            # the server's name for us (its config's Address)
allowed_ips = ["172.16.0.0/24"]    # what to reach there
keepalive = 25                     # default 25 with an address
zone = "vps"                       # optional: for rules from the networks to it
```

On the server, as for any client (the key: `/api/status` `wg.public_key`, the WireGuard page):

```ini
[Peer]
PublicKey = <the router's public key>
AllowedIPs = 172.16.0.10/32
```

- The router keeps its one key and its own tunnel (`wireguard.address`); its other peers are not
  affected. A client config made elsewhere brings its own private key: give the server the
  router's public key instead. One key on two devices does not work: the server answers the last.
- Checked: an IPv4 or name `endpoint`; `address` outside the networks, the static WAN subnet, the
  router's own tunnel and other peers' `allowed_ips`, one per server; not with `uplink`; an IPv4
  prefix in `allowed_ips`, and none in the router's own tunnel subnet.
- IPv4 only: an IPv6 prefix in `allowed_ips` is routed without NAT, as a site's.
- Kernels from before this setting refuse a config with it: remove it before going back to one.

## 2. Behaviour

- **Out:** a network's flow to `allowed_ips` leaves masqueraded to `address` (TCP, UDP, ping), if
  its zone may reach the peer's. The rest of the internet stays where it was.
- **In:** only answers. The server's side opens nothing: a new flow from it to a network or the
  internet is dropped (`firewall`), whatever its zone may do. To the router's own addresses the
  zone's `input` decides, so a server one does not own belongs in a zone of its own with
  `input = "drop"`; a port forward is reachable through it as from the internet.
- **`address` counts as the router's:** a host here cannot send to it through the tunnel.
- **Session:** started when the config is applied, retried every 5 s while down, kept up by the
  keepalive, as the uplink's.
- Not from other WireGuard peers of the router (a phone on the tunnel): the forwarder sends nothing
  back into the tunnel, as with sites.
- Not counted as internet traffic per device (docs/traffic.md).

## 3. How

- `crates/fwd`: `Forwarder::set_client_peers` (`ClientPeer`: our address, the prefixes). `at4` gives
  the tunnel role `Wan` and that address for the server's prefixes, in the peer's zone, so NAT,
  ICMP errors and `recheck` work as on the WAN. The routes are `set_tunnel_routes`'.
- Shards: the prefixes are left out of `Topo::routed` (a flow out goes by its own endpoint), and the
  server's packets come in with role `Wan` (`WgShared::clients`: by the NAT port).
- Found on the way: a port forward's target going out through a tunnel (the uplink too) kept its
  forwarded port, whose answers then came to another shard and were dropped. It keeps that port
  only when it leaves from the WAN address.

## 4. Tests

- `crates/fwd` `client_*`, `two_clients_with_the_same_lan_do_not_clash`; `crates/config`
  `wg_client_address`; fuzz `fwd` (`Op::SetClientPeers`), `config` (seed `wireguard-client.toml`).
- `LAB_WG_CLIENT` (in `LAB_WG=1`, docs/lab-tests.md): a Linux server that takes only 172.16.0.10,
  while it routes 192.168.1.0/24 to another peer.
