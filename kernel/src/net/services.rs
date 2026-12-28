//! LAN services: DHCPv4 server and DNS forwarder, plus the SNTP client
//! (`net::ntp`), which resolves its server names through the forwarder.
//!
//! Thin glue between the router's own UDP (`net::local`) and the sans-IO crates
//! (`proto_dhcp::v4::server`, `proto_dns::resolver`): receive datagrams, feed
//! them in with the current time, and send what comes out. DHCP lease events
//! update the DNS zone (`host.home.arpa`). The DNS upstreams are `dns.upstreams`
//! if set, else the WAN lease's (DHCP or PPPoE); with `dns.tls` they are
//! asked over TLS only (`net::dot`), never in plain text.
//!
//! Per network (`config::networks`): `0.0.0.0:67` (DHCP, unless switched
//! off) and `:53` (DNS from clients, UDP and TCP: `net::dns_tcp`) on its
//! interface; one resolver and
//! local zone for all of them. WAN `:<random high port>` (queries to
//! upstream servers over UDP), or TCP connections to port 853 for DNS
//! over TLS. `:5353` on networks taking part in mDNS reflection
//! (`net::mdns`). With IPv6 on, a Router Advertisement sender per network
//! (`proto_dhcp::v6::ra`): its ULA /64 for SLAAC and the router's ULA as
//! the DNS server; frames go straight into the port's qdisc, the way the
//! router stack's own do (docs/ipv6.md step 1). With `[wireguard]` also
//! DNS on the tunnel's link for the peers (`TunnelDns`, view `WG_VIEW`).

use crate::config;
use crate::config::schema::{HostName, LocalHost, NameVisibility};
use crate::net::dns_tcp;
use crate::net::dns_up_tcp::UpTcp;
use crate::net::dot::{Dot, Sent};
use crate::net::mdns::Mdns;
use crate::net::ntp::{self, Ntp};
use crate::net::unifi::Unifi;
use crate::net::datapath::WAN;
use crate::net::local;
use crate::net::shared::{self, CLIENT_PORTS, Shared};
use crate::net::svc::HostIf;
use crate::{println, timer};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use proto_dhcp::v4::packet::{CLIENT_PORT, SERVER_PORT};
use proto_dhcp::v4::persist;
use proto_dhcp::v4::server::{self as dhcp, Event as DhcpEvent};
use proto_dhcp::v6::ra::{Advertiser, RaConfig};
use crate::net::blocklist::{self, Blocklists};
use crate::net::unifi_firmware;
use proto_dns::block::{BlockSet, HashKey};
use proto_dns::resolver::{self, Action, Resolver};
use proto_dns::zone::{Source, View, Zone};
use traffic::{Key, Owner};

const DNS_PORT: u16 = 53;
/// The NTP server (`net::ntp`), bound with DNS on every network's link.
const NTP_PORT: u16 = proto_sntp::packet::PORT;
/// How often leases are checked for expiry.
const EXPIRE_EVERY_SECS: u64 = 10;
/// How soon to look again while an mDNS group join waits for the datapath.
const MDNS_RECHECK_MS: u64 = 20;

/// One network's services: its DHCP server (if enabled) and DNS on UDP
/// :53 of its link (the router's own UDP, `net::local`).
struct Net {
    cfg: config::Lan,
    /// Index into the services' `HostIf`s (the network's link).
    host: usize,
    /// On UDP :67 of the link (`net::local`).
    dhcp: Option<dhcp::Server>,
    /// TCP :53 (none with `dns_tcp=0`).
    dns_tcp: Option<dns_tcp::Listener>,
    /// Router Advertisements (IPv6 on: `cfg.ula`).
    ra: Option<Advertiser>,
}

/// DNS for WireGuard's peers (docs/wireguard.md §7): UDP and TCP :53 on
/// the tunnel's link (TCP: [`LanServices::tunnel_tcp`]), IPv4 and IPv6,
/// answered with the tunnel's view (`config::WG_VIEW`, or the view of a
/// peer's own zone: [`TunnelDns::view_of`]); the
/// peers' names (`<peer>.<dns.domain>`: A = its /32 in the tunnel subnet,
/// AAAA = its /128 in `wireguard.address6`'s prefix), and
/// `router.<domain>` = the tunnel addresses (`addr`, `addr6`): the only
/// ones the tunnel's link answers on.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TunnelDns {
    host: usize,
    addr: Ipv4Addr,
    addr6: Option<Ipv6Addr>,
    prefix: u8,
    /// `addr6`'s prefix length (IPv6 peers are inside it).
    prefix6: u8,
    domain: alloc::string::String,
    names: Vec<(alloc::string::String, Ipv4Addr)>,
    /// The peers' IPv6 addresses (AAAA, kept through the clients' AAAA
    /// refresh: [`LanServices::refresh_aaaa`]).
    names6: Vec<(alloc::string::String, Ipv6Addr)>,
    /// Peers with a view of their own (a zone other than the tunnel's):
    /// their `allowed_ips` and view bit.
    views: Vec<(config::schema::AnyNet, usize)>,
    /// Every tunnel view (`router.<domain>` answers them all).
    all_views: View,
}

/// From `[wireguard]`; the tunnel's link is the last (`Shared::tunnel`).
fn tunnel_dns(hosts: usize) -> Option<TunnelDns> {
    let w = config::wireguard()?;
    let mask = if w.prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(w.prefix)) };
    let inside = |ip: Ipv4Addr| u32::from(ip) & mask == u32::from(w.addr) & mask;
    let names = w
        .peers
        .iter()
        .filter_map(|p| {
            let ip = p.allowed.iter().find_map(|n| match n {
                config::schema::AnyNet::V4(n) if n.0.prefix == 32 && inside(n.0.addr) => Some(n.0.addr),
                _ => None,
            })?;
            Some((p.name.clone(), ip))
        })
        .collect();
    let names6 = match w.addr6 {
        Some((a6, l)) => {
            let m = if l == 0 { 0 } else { u128::MAX << (128 - u32::from(l.min(128))) };
            w.peers
                .iter()
                .filter_map(|p| {
                    let ip = p.allowed.iter().find_map(|n| match n {
                        config::schema::AnyNet::V6(n) if n.prefix == 128 && u128::from(n.addr) & m == u128::from(a6) & m => Some(n.addr),
                        _ => None,
                    })?;
                    Some((p.name.clone(), ip))
                })
                .collect()
        }
        None => Vec::new(),
    };
    let views = w
        .peers
        .iter()
        .filter(|p| p.view != config::schema::WG_VIEW)
        .flat_map(|p| p.allowed.iter().map(move |n| (*n, p.view)))
        .collect();
    let all_views = View(config::get().wg_view_mask());
    Some(TunnelDns {
        views,
        all_views,
        host: hosts.checked_sub(1)?,
        addr: w.addr,
        addr6: w.addr6.map(|(a, _)| a),
        prefix: w.prefix,
        prefix6: w.addr6.map_or(128, |(_, l)| l),
        domain: config::get().dns.domain.clone(),
        names,
        names6,
    })
}

impl TunnelDns {
    /// The peers' AAAA records: (domain, name, address, who sees it: as
    /// the peer's A record, or as the tunnel subnet for a peer with an
    /// IPv6 address only).
    fn aaaa(&self, names: &NameVisibility) -> Vec<(String, String, Ipv6Addr, View)> {
        self.names6
            .iter()
            .map(|(n, ip)| {
                let v4 = self.names.iter().find(|(m, _)| m == n).map_or(self.addr, |&(_, a)| a);
                (self.domain.clone(), n.clone(), *ip, seen_by(names, v4))
            })
            .collect()
    }

    /// The view a query from `ip` gets: its peer's own zone's, else the
    /// tunnel's. (`allowed_ips` of different peers never overlap, and the
    /// tunnel lets a peer send only from its own.)
    fn view_of(&self, ip: IpAddr) -> View {
        let has = |n: &config::schema::AnyNet| match (n, ip) {
            (config::schema::AnyNet::V4(n), IpAddr::V4(a)) => n.contains(a),
            (config::schema::AnyNet::V6(n), IpAddr::V6(a)) => {
                let l = u32::from(n.prefix.min(128));
                let m = if l == 0 { 0 } else { u128::MAX << (128 - l) };
                u128::from(a) & m == u128::from(n.addr) & m
            }
            _ => false,
        };
        self.views.iter().find(|(n, _)| has(n)).map_or(TUNNEL_VIEW, |&(_, k)| View::network(k))
    }

    /// `ip` is a peer's address in the tunnel subnet (IPv4 or IPv6): the
    /// router's tunnel address of that family to answer it from.
    fn source_for(&self, ip: IpAddr) -> Option<IpAddr> {
        match ip {
            IpAddr::V4(ip) => {
                let m = if self.prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(self.prefix)) };
                (u32::from(ip) & m == u32::from(self.addr) & m).then_some(IpAddr::V4(self.addr))
            }
            IpAddr::V6(ip) => {
                let a6 = self.addr6?;
                let l = u32::from(self.prefix6.min(128));
                let m = if l == 0 { 0 } else { u128::MAX << (128 - l) };
                (u128::from(ip) & m == u128::from(a6) & m).then_some(IpAddr::V6(a6))
            }
        }
    }
}

/// The tunnel's view of the zone.
const TUNNEL_VIEW: View = View::network(config::schema::WG_VIEW);

pub struct LanServices {
    nets: Vec<Net>,
    /// DNS for the WireGuard peers (`[wireguard]`).
    tunnel: Option<TunnelDns>,
    /// TCP :53 on the tunnel's link (with `tunnel`; none with `dns_tcp=0`).
    tunnel_tcp: Option<dns_tcp::Listener>,
    /// One forwarder and cache for all networks; one local zone, answered
    /// per network (docs/dns-views.md).
    dns: Resolver,
    /// Names to block: `[dns.block]` and the lists it fetches.
    blocklists: Blocklists,
    /// Answers to the tunnel's name lookups (`wg::SELF_CLIENT`), for
    /// [`LanServices::take_wg_answers`].
    wg_answers: Vec<Vec<u8>>,
    /// Who resolves which addresses' names (`dns.views`): new leases.
    names: NameVisibility,
    /// The `[[dns.host]]` entries in the zone (their hits follow them
    /// through config changes).
    local_hosts: Vec<LocalHost>,
    upstream: Option<Upstream>,
    /// The WAN lease's DNS servers (used without `dns.upstreams`).
    lease_dns: Vec<Ipv4Addr>,
    /// The ISP's IPv6 DNS servers (DHCPv6, `net::wan6`): after the lease's,
    /// while the WAN has a global address to ask them from.
    lease_dns6: Vec<Ipv6Addr>,
    /// UDP port per configured upstream (53 unless given).
    udp_ports: Vec<(IpAddr, u16)>,
    /// `dns.tls`: upstream queries only through `dot`; if that is `None`
    /// (trust anchors failed to load), none at all.
    tls: bool,
    dot: Option<Dot>,
    /// Truncated UDP answers asked again over TCP.
    up_tcp: UpTcp,
    /// The WAN address changed: DNS-over-TLS connections start over.
    wan_changed: bool,
    next_expire: u64,
    /// SNTP over the WAN (none without a WAN).
    ntp: Option<Ntp>,
    /// mDNS across networks.
    mdns: Mdns,
    /// UniFi devices on the networks.
    unifi: Unifi,
    /// Advertisers sending their last RA (network or IPv6 gone), with the
    /// port and tag their hosts are on: the link's slot may be free or
    /// another network's by the time it goes out.
    retiring: Vec<((usize, Option<u16>), Advertiser)>,
    /// The clients' IPv6 names in the zone: (domain, host, address, view),
    /// from the datapath's neighbors (`LinkShared::neigh6`) joined with
    /// leases and reservations by MAC; refreshed every [`AAAA_EVERY_MS`].
    aaaa: Vec<(String, String, Ipv6Addr, View)>,
    next_aaaa: u64,
    /// Probing the clients' IPv6 addresses ([`Self::probe_clients`]):
    /// every this many ms (`client6_probe=`, 0 = never), next at
    /// `next_probe`; `probe_round` turns the start of a round's list.
    probe_every: u64,
    next_probe: u64,
    probe_round: usize,
}

/// How often the clients' AAAA records are compared with the neighbors.
const AAAA_EVERY_MS: u64 = 5_000;
/// A neighbor not seen for this long loses its AAAA record.
const AAAA_FORGET_MS: u64 = 30 * 60_000;
/// Neighbor solicitations per network and probe round at most.
const PROBES_PER_ROUND: usize = 64;

/// A network's RA settings: its ULA /64 (and global /64), the router's
/// ULA as DNS server, its domain to search, the MAC of its link's
/// interface; a default router only with an IPv6 default route.
fn ra_config(cfg: &config::Lan, host: &HostIf) -> Option<RaConfig> {
    let ula = cfg.ula?;
    let mac = host.mac;
    // A default router only while the WAN has an IPv6 default route and
    // the network a global prefix (RFC 7084 G-4: with a ULA alone there
    // is no source address to go out with).
    let default = config::wan6().is_some() && cfg.gua.is_some();
    Some(RaConfig {
        mac,
        prefixes: [Some(ula), cfg.gua].into_iter().flatten().collect(),
        router_lifetime: if default { proto_dhcp::v6::ra::ROUTER_SECS } else { 0 },
        mtu: 1500,
        rdnss: vec![ula],
        dnssl: vec![cfg.domain.clone()],
    })
}

/// A frame of the router's own (an RA, a router solicitation) into the
/// qdisc of `link`'s port (with its VLAN tag).
pub fn send_frame(sh: &Shared, link: usize, frame: &[u8]) {
    // RAs and solicitations go to networks, which are on ports.
    if let Some(place) = sh.links[link].place() {
        send_frame_at(sh, place, frame);
    }
}

/// Where a network's hosts are, by its config: port and tag. Not its
/// link's place: the datapath sets that up later, on another core, and a
/// new network's first RA would go out untagged, to another network.
fn place_of(cfg: &config::Lan) -> (usize, Option<u16>) {
    (cfg.port, shared::tci_of(cfg.vid))
}

/// [`send_frame`] to a port and tag ([`place_of`]).
fn send_frame_at(sh: &Shared, (port, tci): (usize, Option<u16>), frame: &[u8]) {
    let Some(mut pkt) = crate::net::packet::PacketBuf::alloc() else {
        return; // pool empty: the next RA is a few minutes away at most
    };
    pkt.set_len(frame.len());
    pkt.data_mut().copy_from_slice(frame);
    if let Some(tci) = tci {
        pkt.push_vlan(tci);
    }
    let now = crate::net::datapath::now_ns();
    pkt.meta.wire_len = pkt.len() as u32;
    pkt.meta.enqueue_ts = now;
    if qdisc::Qdisc::enqueue(&mut *sh.ports[port].qdisc.lock(), pkt, now).is_ok() {
        sh.tx_kick[port].signal();
    }
}
/// Upstream DNS over UDP (docs/security-audit.md §5 item 7): each query
/// leaves from a socket bound to a fresh random port in
/// [`UPSTREAM_PORTS`] (RFC 5452 §9.2: port and ID to guess, not the ID
/// alone), freed by an answer from the server it went to or after
/// [`UPSTREAM_SLOT_MS`]; all [`UPSTREAM_SLOTS`] busy: the oldest goes (its
/// query is retried by the resolver). The forwarder passes UDP only to
/// ports bound here or by SNTP (`shared::CLIENT_PORTS`), so the others
/// stay silent. `dns_port_random=0`: one port for the whole boot.
const UPSTREAM_SLOTS: usize = 64;
const UPSTREAM_SLOT_MS: u64 = 3_000;
const UPSTREAM_PORTS: (u16, u16) = (61_000, 65_535);

struct Slot {
    /// 0: unbound.
    port: u16,
    /// Where its query went: the only source of its answer.
    server: Option<SocketAddr>,
    sent_ms: u64,
}

/// The upstream query ports on the WAN (`net::local`), each bound to one
/// query at a time.
struct Upstream {
    slots: Vec<Slot>,
    /// `dns_port_random=0`: slot 0 only, bound for good.
    fixed: bool,
}

impl Upstream {
    fn new() -> Self {
        let fixed = !config::dns_port_random();
        let n = if fixed { 1 } else { UPSTREAM_SLOTS };
        let slots = (0..n).map(|_| Slot { port: 0, server: None, sent_ms: 0 }).collect();
        let mut up = Upstream { slots, fixed };
        if fixed {
            up.bind(0);
        }
        up
    }

    /// Bind slot `i` to a random free port of the range.
    fn bind(&mut self, i: usize) {
        let (lo, hi) = UPSTREAM_PORTS;
        let span = u64::from(hi - lo) + 1;
        let port = loop {
            let p = lo + (crate::entropy::u64() % span) as u16;
            if !CLIENT_PORTS.is_open(p) {
                break p;
            }
        };
        local::bind(WAN, port);
        CLIENT_PORTS.open(port);
        self.slots[i].port = port;
    }

    fn free(&mut self, i: usize) {
        let sl = &mut self.slots[i];
        if sl.port != 0 {
            local::unbind(WAN, sl.port);
            CLIENT_PORTS.close(sl.port);
        }
        sl.port = 0;
        sl.server = None;
    }

    /// A query to `to` from a fresh port (the source address toward it:
    /// `local::source`; none yet, no WAN address: not sent, the resolver
    /// is told: `false`).
    fn send(&mut self, sh: &Shared, to: SocketAddr, data: &[u8], now: u64) -> bool {
        let Some(src) = local::source(WAN, to.ip()) else { return false };
        let i = if self.fixed {
            0
        } else {
            self.expire(now);
            let i = (0..self.slots.len())
                .find(|&i| self.slots[i].port == 0)
                .or_else(|| (0..self.slots.len()).min_by_key(|&i| self.slots[i].sent_ms))
                .unwrap_or(0);
            self.free(i);
            self.bind(i);
            i
        };
        let sl = &mut self.slots[i];
        sl.server = Some(to);
        sl.sent_ms = now;
        if let Some(e) = ends(src, sl.port, to) {
            local::send(sh, WAN, &e, fwd::udp::TTL, data);
        }
        true
    }

    fn expire(&mut self, now: u64) {
        for i in 0..self.slots.len() {
            if self.slots[i].port != 0 && now.saturating_sub(self.slots[i].sent_ms) > UPSTREAM_SLOT_MS {
                self.free(i);
            }
        }
    }

    /// Datagrams received: (from, data). A random-port slot takes one
    /// answer, from the server its query went to, and is freed.
    fn recv(&mut self, now: u64) -> Vec<(SocketAddr, Vec<u8>)> {
        let mut out = Vec::new();
        for i in 0..self.slots.len() {
            if self.slots[i].port == 0 {
                continue;
            }
            let mut answered = false;
            while let Some(d) = local::recv(WAN, self.slots[i].port) {
                let from = from_of(&d.ends);
                if self.fixed || Some(from) == self.slots[i].server {
                    out.push((from, d.payload));
                    answered = !self.fixed;
                }
            }
            if answered {
                self.free(i);
            }
        }
        if !self.fixed {
            self.expire(now);
        }
        out
    }
}

/// The datagram's sender.
fn from_of(e: &local::Ends) -> SocketAddr {
    match e {
        local::Ends::V4(e) => SocketAddr::new(e.src.into(), e.sport),
        local::Ends::V6(e) => SocketAddr::new(e.src.into(), e.sport),
    }
}

/// Ends from `src`:`sport` to `to` (`None` if the families differ).
fn ends(src: IpAddr, sport: u16, to: SocketAddr) -> Option<local::Ends> {
    Some(match (src, to.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => local::Ends::V4(fwd::udp::Ends { src: s, dst: d, sport, dport: to.port() }),
        (IpAddr::V6(s), IpAddr::V6(d)) => local::Ends::V6(fwd::udp::Ends6 { src: s, dst: d, sport, dport: to.port() }),
        _ => return None,
    })
}

fn dhcp_config(cfg: &config::Lan) -> dhcp::Config {
    dhcp::Config {
        server_ip: cfg.addr,
        netmask: cfg.netmask(),
        router: Some(cfg.addr),
        dns: vec![cfg.addr],
        ntp: if config::ntp_serve() { vec![cfg.addr] } else { Vec::new() },
        domain: Some(cfg.domain.clone()),
        range: cfg.dhcp_range,
        lease_secs: cfg.lease_secs,
        statics: cfg.statics.clone(),
        routes: cfg.routes.clone(),
    }
}

fn resolver_config(d: &config::Dns) -> resolver::Config {
    resolver::Config {
        cache_entries: d.cache_entries,
        rebind_protection: d.rebind_protection,
        prefetch: d.prefetch,
        max_stale_secs: d.stale_secs,
        special_use: d.special_use,
        fail_cache: d.fail_cache,
        order: d.order,
        measure: d.measure,
        // Over TLS the first query after a while also waits for TCP and
        // the TLS handshake (two more round trips).
        timeout_ms: if d.tls { 3000 } else { 1500 },
        // Over TLS answers are whole already.
        tcp_retry: !d.tls && config::dns_up_tcp(),
        block_nxdomain: d.block_nxdomain,
        ..Default::default()
    }
}

fn block_log(set: Option<&BlockSet>, nxdomain: bool) {
    if let Some(s) = set {
        println!(
            "  dns block       : {} name(s) blocked, {} allowed, reply {}",
            s.blocked_len(),
            s.allowed_len(),
            if nxdomain { "nxdomain" } else { "null" }
        );
    }
}

/// Who gets a name of `ip` (docs/dns-views.md): the networks
/// `dns.views` lets see it, and the router itself.
fn seen_by(names: &NameVisibility, ip: Ipv4Addr) -> View {
    View(names.seen_by(ip)).union(View::ROUTER)
}

/// The name a UniFi device in factory state reports to.
const UNIFI_NAME: &str = "unifi";

fn is_unifi(name: &str) -> bool {
    name.eq_ignore_ascii_case(UNIFI_NAME)
}

/// The local zone: every network's domain with `router.<domain>` (the
/// address of the first network using that domain), reservations with a
/// hostname, and bound DHCP leases with a hostname, each in its network's
/// domain, then `[[dns.host]]` (taking names over for their networks);
/// reverse lookups for all their subnets. Each record is answered to the
/// networks that see its address (`dns.views`), or to a host's own
/// `networks`.
fn build_zone<'a>(
    nets: &[config::Lan],
    tunnel: Option<&TunnelDns>,
    names: &NameVisibility,
    hosts: &[LocalHost],
    leases: impl Iterator<Item = (&'a str, &'a dhcp::Lease)>,
) -> Zone {
    // Without networks (a WAN-only router) the tunnel comes first; without
    // a tunnel too, only the router itself asks.
    let mut zone = match (nets.first(), tunnel) {
        (Some(n), _) => Zone::new(&n.domain, n.addr, (n.addr, n.prefix)),
        (None, Some(t)) => Zone::new(&t.domain, t.addr, (t.addr, t.prefix)),
        (None, None) => Zone::new(&config::get().dns.domain, Ipv4Addr::LOCALHOST, (Ipv4Addr::LOCALHOST, 8)),
    };
    for n in nets.iter().skip(1) {
        zone.add_domain(&n.domain, n.addr);
        zone.add_subnet((n.addr, n.prefix));
    }
    for n in nets {
        if let Some(ula) = n.ula {
            zone.add_router6(&n.domain, ula);
        }
        if let Some(gua) = n.gua {
            zone.add_subnet6(gua);
        }
    }
    // WireGuard's peers by name, their subnet for reverse lookups.
    if let Some(t) = tunnel {
        zone.add_domain(&t.domain, t.addr);
        zone.add_subnet((t.addr, t.prefix));
        // Reverse names of the peers' IPv6 addresses (their /64s).
        for a in t.addr6.into_iter().chain(t.names6.iter().map(|&(_, a)| a)) {
            zone.add_subnet6(a);
        }
        for (name, ip) in &t.names {
            zone.add_in(&t.domain, name, *ip, Source::Static, seen_by(names, *ip));
        }
        // The peers' `router.<domain>`: the tunnel address, not the LAN's
        // (the tunnel's link does not answer on that).
        zone.set_router_for(t.all_views, t.addr, t.addr6);
    }
    // Where a UniFi device in factory state looks for its controller
    // (`net::unifi`), unless the name is taken: a reservation or a
    // `[[dns.host]]` of that name is another controller.
    let taken = nets.iter().flat_map(|n| &n.statics).any(|s| s.hostname.as_deref().is_some_and(is_unifi))
        || hosts.iter().any(|h| match &h.name {
            HostName::Local { label, .. } => is_unifi(label),
            HostName::Override(name) => is_unifi(name),
        });
    for (k, n) in nets.iter().enumerate().filter(|(_, n)| n.unifi && !taken) {
        zone.add_in(&n.domain, UNIFI_NAME, n.addr, Source::Static, View::network(k));
        zone.add_override(UNIFI_NAME, n.addr, View::network(k));
    }
    for n in nets {
        for s in &n.statics {
            if let Some(h) = &s.hostname {
                zone.add_in(&n.domain, h, s.ip, Source::Static, seen_by(names, s.ip));
            }
        }
    }
    for (net, l) in leases.filter(|(_, l)| l.state == dhcp::LeaseState::Bound) {
        let (Some(h), Some(n)) = (&l.hostname, nets.iter().find(|n| n.name == net)) else {
            continue;
        };
        zone.add_in(&n.domain, h, l.ip, Source::Dhcp, seen_by(names, l.ip));
    }
    for (i, h) in hosts.iter().enumerate() {
        let view = match h.networks {
            Some(mask) => View(mask).union(View::ROUTER),
            None => seen_by(names, h.ip),
        };
        // Tagged with the entry's index: its hits (`/api/status` dns.hosts).
        let i = i as u16;
        match &h.name {
            HostName::Local { domain, label } => zone.add_host_in(domain, label, h.ip, view, i),
            HostName::Override(name) => zone.add_host_override(name, h.ip, view, i),
        }
    }
    zone
}

/// The IPv6 neighbors the datapath saw on `net`'s link
/// (`LinkShared::neigh6`) in the last [`AAAA_FORGET_MS`], in one of the
/// network's /64s: global before unique local, newest first.
fn neighbors6(net: &Net, sh: &Shared, now_ms: u64) -> Vec<(Ipv6Addr, [u8; 6])> {
    let prefixes: Vec<u128> = [net.cfg.ula, net.cfg.gua].into_iter().flatten().map(|a| u128::from(a) >> 64).collect();
    if prefixes.is_empty() {
        return Vec::new();
    }
    let mut seen: Vec<(Ipv6Addr, [u8; 6], u64)> = sh.links[net.host]
        .neigh6
        .lock()
        .iter()
        .filter(|e| now_ms.saturating_sub(e.2) <= AAAA_FORGET_MS && prefixes.contains(&(u128::from(e.0) >> 64)))
        .copied()
        .collect();
    let ula = |a: &Ipv6Addr| a.segments()[0] & 0xfe00 == 0xfc00;
    seen.sort_by(|a, b| ula(&a.0).cmp(&ula(&b.0)).then(b.2.cmp(&a.2)));
    seen.into_iter().map(|(ip, mac, _)| (ip, mac)).collect()
}

/// The WireGuard peer with `ip` in its `allowed_ips` (not one that takes
/// everything: an uplink).
fn peer_of(ip: IpAddr) -> Option<String> {
    let has = |n: &config::schema::AnyNet| match (n, ip) {
        (config::schema::AnyNet::V4(n), IpAddr::V4(a)) => n.0.prefix > 0 && n.contains(a),
        (config::schema::AnyNet::V6(n), IpAddr::V6(a)) => {
            n.prefix > 0 && (u128::from(a) ^ u128::from(n.addr)) >> (128 - u32::from(n.prefix.min(128))) == 0
        }
        _ => false,
    };
    Some(config::wireguard()?.peers.iter().find(|p| p.allowed.iter().any(has))?.name.clone())
}

fn now_ms() -> u64 {
    timer::uptime().as_millis() as u64
}

/// The discovery proxy's answers as resolver output (`send_dns` routes
/// them like any other answer).
fn proxy_actions(replies: Vec<crate::net::mdns::DnsReply>) -> Vec<Action> {
    replies.into_iter().map(|(to, data, tcp)| Action::Reply { to, data, tcp, from: None }).collect()
}

fn now_secs() -> u64 {
    timer::uptime().as_secs()
}

/// A network's services on its link's interface: DHCP (if on) and DNS.
fn open_net(cfg: config::Lan, host: usize, hosts: &mut [HostIf]) -> Net {
    let sockets = &mut hosts[host].tcp;
    let dhcp = cfg.dhcp.then(|| open_dhcp(&cfg, host));
    local::bind(host as fwd::IfIndex, DNS_PORT);
    local::bind(host as fwd::IfIndex, NTP_PORT);
    let dns_tcp = config::dns_tcp().then(|| dns_tcp::Listener::open(sockets));
    log_net(&cfg);
    let ra = ra_config(&cfg, &hosts[host]).map(|c| {
        println!("  lan services    : {}: ipv6 {}/64, router advertisements", cfg.name, c.prefixes[0]);
        Advertiser::new(c, now_ms(), timer::ticks() ^ host as u64)
    });
    Net {
        cfg,
        host,
        dhcp,
        dns_tcp,
        ra,
    }
}

/// The tunnel's DNS: UDP :53 bound, TCP :53 listening (unless `dns_tcp=0`).
fn open_tunnel_dns(t: &TunnelDns, hosts: &mut [HostIf]) -> Option<dns_tcp::Listener> {
    local::bind(t.host as fwd::IfIndex, DNS_PORT);
    println!(
        "  lan services    : wireguard: dns {}:53 {}, {} peer name(s) in .{} ({} with IPv6)",
        t.addr,
        if config::dns_tcp() { "udp+tcp" } else { "udp" },
        t.names.len(),
        t.domain,
        t.names6.len()
    );
    config::dns_tcp().then(|| dns_tcp::Listener::open(&mut hosts[t.host].tcp))
}

fn open_dhcp(cfg: &config::Lan, host: usize) -> dhcp::Server {
    local::bind(host as fwd::IfIndex, SERVER_PORT);
    dhcp::Server::new(dhcp_config(cfg))
}

fn log_net(cfg: &config::Lan) {
    println!(
        "  lan services    : {}: {}, dns {}:53 {} (.{})",
        cfg.name,
        if cfg.dhcp {
            alloc::format!(
                "dhcp {}..{} ({} static)",
                cfg.dhcp_range.0,
                cfg.dhcp_range.1,
                cfg.statics.len()
            )
        } else {
            alloc::string::String::from("no dhcp")
        },
        cfg.addr,
        if config::dns_tcp() { "udp+tcp" } else { "udp" },
        cfg.domain,
    );
}

impl LanServices {
    /// `hosts[0]` is the WAN; network `k` of `config::networks` is on
    /// `hosts[links[k]]`. Without networks (a WAN-only router: a VPS, a
    /// board with one port) what is left runs: SNTP, the resolver for the
    /// router's own lookups, DNS for WireGuard's peers.
    pub fn new(hosts: &mut [HostIf], links: &[usize]) -> Self {
        let cfgs = config::networks();
        debug_assert_eq!(links.len(), cfgs.len());
        if cfgs.is_empty() {
            println!("  lan services    : no networks: ntp and dns for the router and its WireGuard peers only");
        }
        let dns_cfg = config::dns();
        let (names, local_hosts) = config::dns_names();
        let tunnel = tunnel_dns(hosts.len());
        let tunnel_tcp = tunnel.as_ref().and_then(|t| open_tunnel_dns(t, hosts));
        let zone = build_zone(&cfgs, tunnel.as_ref(), &names, &local_hosts, core::iter::empty());
        let mut dns = Resolver::new(resolver_config(&dns_cfg), zone, crate::entropy::u64() as u32);
        let mut key = [0u8; 16];
        key[..8].copy_from_slice(&crate::entropy::u64().to_le_bytes());
        key[8..].copy_from_slice(&crate::entropy::u64().to_le_bytes());
        let mut blocklists = Blocklists::new(HashKey::new(key), &dns_cfg);
        if let Some(set) = blocklists.try_build_at_once() {
            dns.set_block(set);
        }
        block_log(dns.block(), dns_cfg.block_nxdomain);
        let nets = cfgs
            .into_iter()
            .zip(links)
            .map(|(cfg, &link)| open_net(cfg, link, hosts))
            .collect();
        // 61000–65535: router-local (fwd::forwarder::ROUTER_CLIENT_PORTS),
        // apart from SNTP's 60000–60999; never a NAT or forwarded port.
        let upstream = Some(Upstream::new());
        let ntp = Some(Ntp::new());
        println!("  lan services    : dns cache {}", dns_cfg.cache_entries);
        let mdns = Mdns::new(hosts, links);
        let unifi = Unifi::new(hosts, links);
        let mut me = Self {
            nets,
            tunnel,
            tunnel_tcp,
            dns,
            blocklists,
            wg_answers: Vec::new(),
            names,
            local_hosts,
            upstream,
            lease_dns: Vec::new(),
            lease_dns6: Vec::new(),
            udp_ports: Vec::new(),
            tls: false,
            dot: None,
            up_tcp: UpTcp::new(),
            wan_changed: false,
            next_expire: 0,
            ntp,
            mdns,
            unifi,
            retiring: Vec::new(),
            aaaa: Vec::new(),
            next_aaaa: 0,
            probe_every: config::client6_probe_ms(),
            next_probe: now_ms() + config::client6_probe_ms(),
            probe_round: 0,
        };
        me.apply_upstreams(hosts);
        me
    }

    /// The resolver's upstreams from the config (`dns.upstreams`,
    /// `dns.tls`) or the WAN lease; DNS-over-TLS connections to match.
    fn apply_upstreams(&mut self, hosts: &mut [HostIf]) {
        let d = config::dns();
        let own = !d.upstreams.is_empty() || d.tls;
        let ips: Vec<IpAddr> = if own { d.upstreams.iter().map(|u| u.ip).collect() } else { self.lease_upstreams() };
        self.dns.set_upstreams(&ips);
        self.udp_ports = d.upstreams.iter().map(|u| (u.ip, u.port(false))).collect();
        self.tls = d.tls;
        match (d.tls, self.dot.as_mut()) {
            (true, Some(dot)) => dot.reconfigure(&mut hosts[0], &d.upstreams, d.tls_ca.as_deref()),
            (true, None) => self.dot = Dot::new(&d.upstreams, d.tls_ca.as_deref()),
            (false, Some(dot)) => {
                dot.shutdown(&mut hosts[0]);
                self.dot = None;
            }
            (false, None) => {}
        }
        if d.tls && d.upstreams.is_empty() {
            println!("  dns upstreams   : DNS over TLS without servers: every query fails (strict)");
        } else if own && !d.tls {
            let list: Vec<String> = d.upstreams.iter().map(|u| alloc::format!("{u}")).collect();
            println!("  dns upstreams   : {} (plain DNS)", list.join(", "));
        }
    }

    /// Per upstream server: preferred, down, response time, counters; and
    /// how often another became the preferred one.
    pub fn dns_servers(&self) -> (Vec<proto_dns::upstream::ServerStatus>, u64) {
        (self.dns.server_status(now_ms()), self.dns.switches())
    }

    /// Where the upstreams come from (status page, CLI).
    pub fn upstream_source(&self) -> &'static str {
        match (self.tls, self.udp_ports.is_empty()) {
            (true, _) => "dns.upstreams, DNS over TLS (strict)",
            (false, false) => "dns.upstreams",
            (false, true) => "WAN lease",
        }
    }

    /// The upstreams the resolver asks.
    pub fn upstreams(&self) -> &[IpAddr] {
        self.dns.upstreams()
    }

    /// The names blocked (`None`: blocking off), blocked queries per
    /// source and per view bit.
    pub fn dns_block(&self) -> (Option<&BlockSet>, &[u64], &[u64; 32]) {
        (self.dns.block(), &self.dns.block_hits, &self.dns.blocked_views)
    }

    /// Queries answered per `[[dns.host]]` entry (config order).
    pub fn dns_host_hits(&self) -> &[u64] {
        &self.dns.host_hits
    }

    /// Resolver counters and how full the cache is (live, stale, expired,
    /// bytes, evictions).
    pub fn dns_stats(&self) -> (resolver::Stats, proto_dns::cache::Fill) {
        (self.dns.stats, self.dns.cache_fill(now_ms()))
    }

    /// DNS-over-TLS connections (`/api/status` `dns.tls`), if on.
    pub fn dot_status_json(&self) -> Option<String> {
        self.dot.as_ref().map(Dot::status_json)
    }

    /// DNS-over-TLS connections, one line each (CLI `status`).
    pub fn dot_status_lines(&self) -> Vec<String> {
        self.dot.as_ref().map(Dot::status_lines).unwrap_or_default()
    }

    /// Apply the current config (`config::apply`) without a restart: a
    /// network that kept its name and link keeps its DHCP server (leases
    /// still valid under the new pool and reservations stay), new networks
    /// get services, removed ones lose them; DHCP is switched on or off;
    /// the DNS zone is rebuilt from the reservations and the bound leases,
    /// the cache keeps what fits.
    pub fn reconfigure(&mut self, hosts: &mut [HostIf], links: &[usize]) {
        let cfgs = config::networks();
        let dns_cfg = config::dns();
        let mut dropped = 0;
        let mut old = core::mem::take(&mut self.nets);
        for (cfg, &link) in cfgs.iter().zip(links) {
            let Some(pos) = old.iter().position(|n| n.host == link && n.cfg.name == cfg.name) else {
                self.nets.push(open_net(cfg.clone(), link, hosts));
                continue;
            };
            let mut net = old.remove(pos);
            match (net.dhcp.take(), cfg.dhcp) {
                (Some(mut server), true) => {
                    dropped += server
                        .reconfigure(now_secs(), dhcp_config(cfg))
                        .iter()
                        .filter(|e| matches!(e, DhcpEvent::Released { .. }))
                        .count();
                    net.dhcp = Some(server);
                }
                (Some(server), false) => {
                    dropped += server.leases().count();
                    local::unbind(net.host as fwd::IfIndex, SERVER_PORT);
                }
                (None, true) => net.dhcp = Some(open_dhcp(cfg, net.host)),
                (None, false) => {}
            }
            let was = place_of(&net.cfg);
            net.cfg = cfg.clone();
            match (net.ra.take(), ra_config(cfg, &hosts[net.host])) {
                (Some(mut ra), Some(c)) => {
                    ra.set_config(c, now_ms());
                    net.ra = Some(ra);
                }
                (Some(mut ra), None) => {
                    ra.retire(now_ms());
                    self.retiring.push((was, ra));
                }
                (None, Some(c)) => {
                    println!("  lan services    : {}: ipv6 {}/64, router advertisements", cfg.name, c.prefixes[0]);
                    net.ra = Some(Advertiser::new(c, now_ms(), timer::ticks() ^ net.host as u64));
                }
                (None, None) => {}
            }
            self.nets.push(net);
        }
        // The first prefix since the boot, and not the one from before it:
        // hosts behind a switch saw no restart and still use the old one.
        if self.nets.iter().any(|n| n.cfg.gua.is_some())
            && let Some(old) = config::delegated6().and_then(crate::net::wan6::take_before_boot)
        {
            println!("  lan services    : IPv6 prefix {}/{} from before the restart: deprecated", old.0, old.1);
            for net in &mut self.nets {
                if let (Some(ra), Some(gua)) = (net.ra.as_mut(), net.cfg.gua)
                    && let Some(before) = config::gua_before(gua, old)
                {
                    ra.deprecate(before, now_ms());
                }
            }
        }
        // Networks that went away (or moved): their sockets go too.
        for net in old {
            let sockets = &mut hosts[net.host].tcp;
            if let Some(server) = net.dhcp {
                dropped += server.leases().count();
                // Unless another network with DHCP took the link over.
                if !self.nets.iter().any(|n| n.host == net.host && n.dhcp.is_some()) {
                    local::unbind(net.host as fwd::IfIndex, SERVER_PORT);
                }
            }
            // :53 stays bound if another network took the link over.
            if !self.nets.iter().any(|n| n.host == net.host) {
                local::unbind(net.host as fwd::IfIndex, DNS_PORT);
                local::unbind(net.host as fwd::IfIndex, NTP_PORT);
            }
            if let Some(l) = net.dns_tcp {
                l.close(sockets);
            }
            if let Some(mut ra) = net.ra {
                ra.retire(now_ms());
                self.retiring.push((place_of(&net.cfg), ra));
            }
            println!("  lan services    : {}: removed", net.cfg.name);
        }
        let (names, local_hosts) = config::dns_names();
        let tunnel = tunnel_dns(hosts.len());
        if tunnel.as_ref().map(|t| t.host) != self.tunnel.as_ref().map(|t| t.host) {
            if let Some(t) = &self.tunnel {
                local::unbind(t.host as fwd::IfIndex, DNS_PORT);
                if let Some(l) = self.tunnel_tcp.take() {
                    l.close(&mut hosts[t.host].tcp);
                }
            }
            self.tunnel_tcp = tunnel.as_ref().and_then(|t| open_tunnel_dns(t, hosts));
        }
        self.tunnel = tunnel;
        *self.dns.zone_mut() = build_zone(&cfgs, self.tunnel.as_ref(), &names, &local_hosts, self.leases_by_network());
        // The clients' IPv6 names again (refreshed at the next step).
        for (d, h, a, v) in &self.aaaa {
            self.dns.zone_mut().add_host6_in(d, h, *a, *v);
        }
        self.next_aaaa = 0;
        // Hit counters follow their entries (same name and address) to
        // their new places; new entries start at 0.
        let old_hits = core::mem::take(&mut self.dns.host_hits);
        self.dns.host_hits = local_hosts
            .iter()
            .map(|h| {
                let same = |o: &LocalHost| o.name == h.name && o.ip == h.ip;
                self.local_hosts.iter().position(same).and_then(|k| old_hits.get(k).copied()).unwrap_or(0)
            })
            .collect();
        self.local_hosts = local_hosts;
        self.names = names;
        self.dns.reconfigure(resolver_config(&dns_cfg));
        if let Some(set) = self.blocklists.reconfigure(&dns_cfg, &mut hosts[0]) {
            self.dns.set_block(set);
            block_log(self.dns.block(), dns_cfg.block_nxdomain);
        }
        self.apply_upstreams(hosts);
        if let Some(n) = self.ntp.as_mut() {
            n.reconfigure();
        }
        self.mdns.reconfigure(hosts, links);
        self.unifi.reconfigure(hosts, links);
        let Some(first) = cfgs.first() else {
            println!("  lan services    : reconfigured: no networks, cache {}", dns_cfg.cache_entries);
            return;
        };
        println!(
            "  lan services    : reconfigured: dhcp {}..{} ({} static, {} lease(s) dropped), domain .{}, cache {}",
            first.dhcp_range.0,
            first.dhcp_range.1,
            cfgs.iter().map(|n| n.statics.len()).sum::<usize>(),
            dropped,
            first.domain,
            dns_cfg.cache_entries
        );
    }

    /// The bound leases of every network with DHCP, for the store
    /// (`persist`); compared by `svc` to decide whether to write.
    pub fn lease_snapshot(&self) -> Vec<persist::Network> {
        self.nets
            .iter()
            .filter_map(|n| {
                n.dhcp.as_ref().map(|s| persist::Network {
                    name: n.cfg.name.clone(),
                    leases: s.snapshot(),
                })
            })
            .collect()
    }

    /// Leases from the store after a restart: each network's (by name)
    /// go to its DHCP server, which keeps what the config still allows,
    /// and into the DNS zone. Returns (restored, saved).
    pub fn restore_leases(&mut self, saved: &[persist::Network]) -> (usize, usize) {
        let mut restored = 0;
        for net in &mut self.nets {
            let (Some(server), Some(s)) = (net.dhcp.as_mut(), saved.iter().find(|s| s.name == net.cfg.name)) else {
                continue;
            };
            for ev in server.restore(now_secs(), &s.leases) {
                if let DhcpEvent::Bound { ip, hostname: Some(h), .. } = ev {
                    let view = seen_by(&self.names, ip);
                    self.dns.zone_mut().add_in(&net.cfg.domain, &h, ip, Source::Dhcp, view);
                }
                restored += 1;
            }
        }
        (restored, saved.iter().map(|s| s.leases.len()).sum())
    }

    /// The DHCP server's refusals and reclaimed offers on network `name`
    /// (`None`: no DHCP there).
    pub fn dhcp_stats(&self, name: &str) -> Option<dhcp::Stats> {
        self.nets.iter().find(|n| n.cfg.name == name)?.dhcp.as_ref().map(|s| s.stats())
    }

    /// Current DHCP leases with their network's name.
    pub fn leases_by_network(&self) -> impl Iterator<Item = (&str, &dhcp::Lease)> {
        self.nets.iter().flat_map(|n| {
            n.dhcp
                .iter()
                .flat_map(move |s| s.leases().map(move |l| (n.cfg.name.as_str(), l)))
        })
    }

    /// Each lease with its network and the IPv6 addresses its MAC was
    /// seen at on that network ([`neighbors6`]: global before unique
    /// local, newest first). For the Clients page and the CLI.
    pub fn leases_with_ipv6(&self, sh: &Shared, now_ms: u64) -> Vec<(&str, &dhcp::Lease, Vec<Ipv6Addr>)> {
        let mut out = Vec::new();
        for n in &self.nets {
            let Some(s) = &n.dhcp else { continue };
            let seen = neighbors6(n, sh, now_ms);
            for l in s.leases() {
                let v6 = seen.iter().filter(|e| e.1 == l.mac).map(|e| e.0).collect();
                out.push((n.cfg.name.as_str(), l, v6));
            }
        }
        out
    }

    /// Who has which address (`net::traffic`): the leases and reservations,
    /// the IPv6 addresses their MACs were seen at, and others' too.
    pub fn owners(&self, sh: &Shared, now_ms: u64) -> Vec<(IpAddr, Owner)> {
        let mut out: Vec<(IpAddr, Owner)> = Vec::new();
        for n in &self.nets {
            let owner = |mac: [u8; 6], name: Option<&String>| Owner {
                key: Key::Mac(mac),
                name: name.cloned().unwrap_or_default(),
                network: n.cfg.name.clone(),
            };
            let from = out.len();
            for s in &n.cfg.statics {
                out.push((s.ip.into(), owner(s.mac, s.hostname.as_ref())));
            }
            for l in n.dhcp.iter().flat_map(|s| s.leases()).filter(|l| l.state == dhcp::LeaseState::Bound) {
                let known = n.cfg.statics.iter().find(|s| s.mac == l.mac).and_then(|s| s.hostname.as_ref());
                out.push((l.ip.into(), owner(l.mac, known.or(l.hostname.as_ref()))));
            }
            for (ip, mac) in neighbors6(n, sh, now_ms) {
                let same = out[from..].iter().find(|(_, o)| o.key == Key::Mac(mac)).map(|(_, o)| o.clone());
                out.push((ip.into(), same.unwrap_or_else(|| owner(mac, None))));
            }
        }
        out
    }

    /// The name of the network `ip` is on or behind (`wireguard`: a peer's).
    pub fn network_of(&self, ip: IpAddr) -> Option<&str> {
        let on = |n: &&Net| match ip {
            IpAddr::V4(a) => n.cfg.contains(a),
            IpAddr::V6(a) => [n.cfg.ula, n.cfg.gua].into_iter().flatten().any(|p| p.segments()[..4] == a.segments()[..4]),
        };
        let behind = |n: &&Net| matches!(ip, IpAddr::V4(a) if n.cfg.reaches(a));
        let net = self.nets.iter().find(on).map(|n| n.cfg.name.as_str());
        net.or_else(|| peer_of(ip).map(|_| config::schema::WG_VIEW_NAME))
            .or_else(|| self.nets.iter().find(behind).map(|n| n.cfg.name.as_str()))
    }

    /// The owner of an address [`Self::owners`] has not: a WireGuard peer,
    /// or an IPv4 host without a lease. (An IPv6 one is seen soon; before
    /// that it would be one more device for each of its addresses.)
    pub fn owner_of(&self, ip: IpAddr) -> Option<Owner> {
        let network = String::from(self.network_of(ip)?);
        let key = match peer_of(ip) {
            Some(p) if network == config::schema::WG_VIEW_NAME => Key::Peer(p),
            _ if ip.is_ipv4() => Key::Addr(ip),
            _ => return None,
        };
        Some(Owner { key, name: String::new(), network })
    }

    /// The clients' IPv6 addresses as AAAA names: each neighbor seen in
    /// the last [`AAAA_FORGET_MS`] on a network, in one of its /64s, whose
    /// MAC holds a bound lease or a reservation with a host name, gets
    /// that name with the A record's view. The zone changes only when the
    /// set does.
    fn refresh_aaaa(&mut self, sh: &Shared, now: u64) {
        let mut want: Vec<(String, String, Ipv6Addr, View)> = Vec::new();
        if config::dns_aaaa() {
            for net in &self.nets {
                for (ip, mac) in neighbors6(net, sh, now) {
                    let lease = net.dhcp.as_ref().and_then(|s| {
                        s.leases()
                            .find(|l| l.mac == mac && l.state == dhcp::LeaseState::Bound && l.hostname.is_some())
                            .map(|l| (l.hostname.clone().unwrap_or_default(), l.ip))
                    });
                    let named = lease.or_else(|| {
                        net.cfg.statics.iter().find(|s| s.mac == mac).and_then(|s| s.hostname.clone().map(|h| (h, s.ip)))
                    });
                    if let Some((host, v4)) = named {
                        want.push((net.cfg.domain.clone(), host, ip, seen_by(&self.names, v4)));
                    }
                }
            }
        }
        // WireGuard's peers: from the config, not from neighbors (and not
        // switched off by `dns_aaaa=0`).
        if let Some(t) = &self.tunnel {
            want.extend(t.aaaa(&self.names));
        }
        want.sort_by(|a, b| (&a.0, &a.1, a.2).cmp(&(&b.0, &b.1, b.2)));
        if want != self.aaaa {
            let z = self.dns.zone_mut();
            z.clear_hosts6();
            for (d, h, a, v) in &want {
                z.add_host6_in(d, h, *a, *v);
            }
            self.aaaa = want;
        }
    }

    /// Solicit the clients' IPv6 addresses, so that their answers (NAs
    /// with the target's MAC, `Datapath::snoop_nd`) keep
    /// `LinkShared::neigh6` current for the Clients page and the AAAA
    /// names: a host that never sends IPv6 through the router (a switch
    /// or access point that talks to its controller over IPv4) is seen
    /// no other way. Per network with IPv6: each known address not seen
    /// for a round, until it is forgotten ([`AAAA_FORGET_MS`]; those from
    /// DAD probes too), and the EUI-64 address of each bound lease's MAC
    /// in each of the network's /64s (a host up since before the router).
    /// At most [`PROBES_PER_ROUND`], the start of the list turning.
    fn probe_clients(&mut self, sh: &Shared, now: u64) {
        let fresh = self.probe_every;
        self.probe_round = self.probe_round.wrapping_add(1);
        for net in &self.nets {
            let prefixes: Vec<Ipv6Addr> = [net.cfg.ula, net.cfg.gua].into_iter().flatten().collect();
            if prefixes.is_empty() {
                continue;
            }
            let in_net = |a: Ipv6Addr| prefixes.iter().any(|p| u128::from(*p) >> 64 == u128::from(a) >> 64);
            let known: Vec<(Ipv6Addr, [u8; 6], u64)> = sh.links[net.host].neigh6.lock().clone();
            let mut targets: Vec<Ipv6Addr> = known
                .iter()
                .filter(|e| in_net(e.0) && (fresh..=AAAA_FORGET_MS).contains(&now.saturating_sub(e.2)))
                .map(|e| e.0)
                .collect();
            if let Some(s) = &net.dhcp {
                for l in s.leases().filter(|l| l.state == dhcp::LeaseState::Bound) {
                    for p in &prefixes {
                        let a = fwd::wire::eui64(*p, l.mac);
                        let recent = known.iter().any(|e| e.0 == a && now.saturating_sub(e.2) < fresh);
                        if !recent && !targets.contains(&a) {
                            targets.push(a);
                        }
                    }
                }
            }
            if targets.is_empty() {
                continue;
            }
            // Networks are on ports.
            let mac = sh.ports[net.cfg.port].mac;
            // From the network's ULA, not the link-local address: a
            // client's entry for its default router (the RA's link-local
            // source) stays as its own neighbor discovery keeps it (a
            // solicitation from it every round kept Linux from ever
            // probing the router: the lab's "ipv6 nd" check).
            let src = net.cfg.ula.unwrap_or_else(|| fwd::wire::link_local(mac));
            let start = self.probe_round.wrapping_mul(PROBES_PER_ROUND) % targets.len();
            let mut ns = [0u8; fwd::wire::NS_LEN];
            for &t in targets.iter().cycle().skip(start).take(targets.len().min(PROBES_PER_ROUND)) {
                fwd::wire::build_ns(&mut ns, mac, src, t);
                send_frame_at(sh, place_of(&net.cfg), &ns);
            }
        }
    }

    /// The WAN lease changed: its DNS servers, used unless the config
    /// names its own (`dns.upstreams`, `dns.tls`).
    pub fn set_upstreams(&mut self, servers: &[Ipv4Addr]) {
        self.lease_dns = servers.to_vec();
        self.refresh_lease_upstreams();
    }

    /// The WAN's address and prefix: private reverse names in its subnet
    /// still go upstream (the router in front of us knows them; the rest
    /// of the private ranges are answered locally, `proto_dns::special`).
    pub fn set_wan_subnet(&mut self, addr: Option<(Ipv4Addr, u8)>) {
        self.dns.set_forwarded_reverse(addr.as_slice());
    }

    /// The ISP's IPv6 DNS servers (`net::wan6`), or the WAN's IPv6 address
    /// came or went: the resolver's list follows.
    pub fn set_dns6(&mut self, servers: &[Ipv6Addr]) {
        self.lease_dns6 = servers.to_vec();
        self.refresh_lease_upstreams();
    }

    /// The WAN's servers: the lease's IPv4 ones, then the IPv6 ones once
    /// the WAN has a global IPv6 address (the source to ask them from).
    fn lease_upstreams(&self) -> Vec<IpAddr> {
        let v6 = config::wan6().is_some_and(|w| w.addr.is_some());
        let mut v: Vec<IpAddr> = self.lease_dns.iter().map(|&a| IpAddr::V4(a)).collect();
        if v6 {
            v.extend(self.lease_dns6.iter().map(|&a| IpAddr::V6(a)));
        }
        v
    }

    fn refresh_lease_upstreams(&mut self) {
        let ups = self.lease_upstreams();
        if !self.tls && self.udp_ports.is_empty() && self.dns.upstreams() != ups.as_slice() {
            self.dns.set_upstreams(&ups);
        }
    }

    /// The WAN got or lost its lease: SNTP starts or stops (IPv4 literals
    /// work without DNS upstreams; names wait for them); DNS-over-TLS
    /// connections start over.
    pub fn set_wan_up(&mut self, up: bool) {
        if let Some(n) = self.ntp.as_mut() {
            n.set_wan(up);
        }
        self.blocklists.set_wan(up);
        self.wan_changed = true;
    }

    /// SNTP state (status page).
    pub fn ntp_status(&self) -> Option<ntp::Status> {
        self.ntp.as_ref().map(Ntp::status)
    }

    /// mDNS reflector counters per network taking part.
    /// mDNS's group memberships (`net::groups`): (link, v6), and a
    /// generation bumped when they change.
    pub fn mdns_members(&self) -> Vec<(usize, bool)> {
        self.mdns.members()
    }

    pub fn mdns_generation(&self) -> u64 {
        self.mdns.generation()
    }

    /// The tunnel's endpoint names (`Wg::lookups`): into the resolver as
    /// from `wg::SELF_CLIENT` (the router's view, its cache and upstreams);
    /// the answers wait in [`LanServices::take_wg_answers`].
    pub fn wg_lookup(&mut self, hosts: &mut [HostIf], sh: &Shared, query: &[u8]) {
        let actions = self.dns.handle_query_in(now_ms(), crate::net::wg::SELF_CLIENT, View::ROUTER, query);
        self.send_dns(hosts, sh, actions);
    }

    pub fn take_wg_answers(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.wg_answers)
    }

    /// The UniFi devices (`net::unifi`), for `svc`, which stores their keys.
    pub fn unifi(&mut self) -> &mut Unifi {
        &mut self.unifi
    }

    pub fn unifi_saved(&self) -> Vec<unifi_control::Saved> {
        self.unifi.saved()
    }

    /// `POST /api/unifi/settings`.
    pub fn unifi_settings_json(&self, mac: [u8; 6], text: &[u8]) -> String {
        self.unifi.settings_json(mac, text)
    }

    /// `GET /api/unifi/traffic`.
    pub fn unifi_traffic_json(&self, mac: [u8; 6], query: &str) -> String {
        self.unifi.traffic_json(mac, query)
    }

    /// `GET /api/unifi/hosts`.
    pub fn unifi_hosts_json(&self) -> String {
        self.unifi.hosts_json()
    }

    /// `GET /api/unifi/air`.
    pub fn unifi_air_json(&self) -> String {
        self.unifi.air_json()
    }

    /// `GET /api/unifi/channels`.
    pub fn unifi_channels_json(&self) -> String {
        self.unifi.channels_json()
    }

    /// `GET /api/unifi/clients`.
    pub fn unifi_clients_json(&self, mac: Option<[u8; 6]>) -> String {
        self.unifi.clients_json(mac)
    }

    /// `/api/status` `unifi`.
    pub fn unifi_status_json(&self) -> String {
        self.unifi.status_json()
    }

    pub fn mdns_status(&self) -> Vec<(&str, proto_mdns::Stats)> {
        self.mdns.status()
    }

    fn apply_dhcp_events(dns: &mut Resolver, names: &NameVisibility, net: &str, domain: &str, events: Vec<DhcpEvent>) {
        for ev in events {
            match ev {
                DhcpEvent::Bound { mac, ip, hostname } => {
                    println!(
                        "  dhcp            : {} -> {ip} ({}.{domain}, {net})",
                        crate::net::shared::mac_text(&mac),
                        hostname.as_deref().unwrap_or("-")
                    );
                    if let Some(h) = hostname {
                        dns.zone_mut().add_in(domain, &h, ip, Source::Dhcp, seen_by(names, ip));
                    }
                }
                DhcpEvent::Released { ip, hostname, .. } => {
                    if let Some(h) = hostname {
                        dns.zone_mut().remove_dhcp_in(domain, &h, ip);
                    }
                }
            }
        }
    }

    /// The UDP port of an upstream: as configured, else 53.
    fn udp_port(&self, server: IpAddr) -> u16 {
        self.udp_ports.iter().find(|(ip, _)| *ip == server).map_or(DNS_PORT, |&(_, p)| p)
    }

    /// Send resolver output: answers to clients go out on the socket of
    /// the network the client is on.
    fn send_dns(&mut self, hosts: &mut [HostIf], sh: &Shared, actions: Vec<Action>) {
        // Queries that could not be sent: the next server, or (a TCP
        // retry) their clients' fallbacks. Bounded by the tries per query.
        let mut more = Vec::new();
        for a in actions {
            match a {
                Action::Reply { to, data, .. } if to == ntp::SELF_CLIENT => {
                    if let Some(n) = self.ntp.as_mut() {
                        n.dns_answer(&data, now_ms());
                    }
                }
                Action::Reply { to, data, .. } if to == blocklist::SELF_CLIENT => {
                    self.blocklists.dns_answer(&data, &mut hosts[0]);
                }
                Action::Reply { to, data, .. } if to == unifi_firmware::SELF_CLIENT => {
                    self.unifi.firmware.dns_answer(&data, &mut hosts[0]);
                }
                Action::Reply { to, data, .. } if to == crate::net::wg::SELF_CLIENT => {
                    // Bounded: a few peers, one lookup each at a time.
                    if self.wg_answers.len() < 64 {
                        self.wg_answers.push(data);
                    }
                }
                Action::Reply { to, data, tcp: true, from } => {
                    // The connection's network (the one its query came in
                    // on), or the tunnel's; the connection by both ends
                    // (`from` = the address the client connected to).
                    let mut sent = false;
                    for net in &mut self.nets {
                        let sockets = &mut hosts[net.host].tcp;
                        if net.dns_tcp.as_mut().is_some_and(|l| l.send(sockets, to, from, &data, now_ms())) {
                            sent = true;
                            break;
                        }
                    }
                    if !sent && let (Some(t), Some(l)) = (&self.tunnel, self.tunnel_tcp.as_mut()) {
                        l.send(&mut hosts[t.host].tcp, to, from, &data, now_ms());
                    }
                }
                Action::Reply { to, data, tcp: false, from } => {
                    // The client's network: its IPv4 subnet, or its IPv6
                    // address in the network's ULA or global /64 (a client
                    // asking the router's ULA asks from its own ULA, RFC
                    // 6724; one asking a global address, as a redirected
                    // query to an outside server does, from its global
                    // one); else the network whose `[[route]]` leads to it
                    // (a host behind a router there).
                    let same64 = |a: Option<Ipv6Addr>, ip: Ipv6Addr| a.is_some_and(|u| u128::from(u) >> 64 == u128::from(ip) >> 64);
                    let ula64 = |n: &Net, ip: Ipv6Addr| same64(n.cfg.ula, ip);
                    let mine = |n: &&Net| match to.ip() {
                        IpAddr::V4(ip) => n.cfg.reaches(ip),
                        IpAddr::V6(ip) => ula64(n, ip) || same64(n.cfg.gua, ip),
                    };
                    let net = self.nets.iter().find(mine).or_else(|| {
                        let IpAddr::V6(ip) = to.ip() else {
                            return None;
                        };
                        let via = crate::config::static_routes6().into_iter().find(|&(dst, len, _)| {
                            let m = if len == 0 { 0 } else { u128::MAX << (128 - u32::from(len.min(128))) };
                            u128::from(ip) & m == u128::from(dst) & m
                        })?;
                        self.nets.iter().find(|n| ula64(n, via.2))
                    });
                    let Some(net) = net else {
                        // A WireGuard peer: from the address it asked (a
                        // redirect), else the router's tunnel address of
                        // the peer's family.
                        let asked = from.filter(|f| f.is_ipv4() == to.is_ipv4());
                        if let Some(t) = &self.tunnel
                            && let Some(e) = asked.or_else(|| t.source_for(to.ip())).and_then(|src| ends(src, DNS_PORT, to))
                        {
                            local::send(sh, t.host as fwd::IfIndex, &e, fwd::udp::TTL, &data);
                        }
                        continue;
                    };
                    let link = net.host as fwd::IfIndex;
                    // From the address the client asked (a redirect), else
                    // the network's own address toward the client.
                    let src = match (to.ip(), from) {
                        (IpAddr::V4(_), Some(f @ IpAddr::V4(_))) => Some(f),
                        (IpAddr::V4(_), _) => Some(IpAddr::V4(net.cfg.addr)),
                        (IpAddr::V6(_), Some(f @ IpAddr::V6(_))) => Some(f),
                        (IpAddr::V6(_), _) => local::source(link, to.ip()),
                    };
                    if let Some(e) = src.and_then(|src| ends(src, DNS_PORT, to)) {
                        local::send(sh, link, &e, fwd::udp::TTL, &data);
                    }
                }
                // Strict: with `dns.tls` never UDP, also when TLS is unavailable.
                Action::Upstream { server, data } if self.tls => {
                    let sent = self.dot.as_mut().map_or(Sent::Failed, |dot| dot.send(&mut hosts[0], server, &data));
                    match sent {
                        Sent::Now => {}
                        Sent::Connecting => self.dns.upstream_connecting(server),
                        Sent::NoAddress => more.extend(self.dns.upstream_unsent(now_ms(), server)),
                        Sent::Failed => more.extend(self.dns.upstream_failed(now_ms(), server, true)),
                    }
                }
                Action::Upstream { server, data } => {
                    let to = SocketAddr::new(server, self.udp_port(server));
                    if let Some(up) = self.upstream.as_mut()
                        && !up.send(sh, to, &data, now_ms())
                    {
                        more.extend(self.dns.upstream_unsent(now_ms(), server));
                    }
                }
                // Same port as over UDP (RFC 7766: a server takes both).
                Action::UpstreamTcp { server, data } => {
                    let to = SocketAddr::new(server, self.udp_port(server));
                    if !self.tls && !self.up_tcp.send(&mut hosts[0], to, &data) {
                        let id = proto_dns::wire::Header::parse(&data).map_or(0, |h| h.id);
                        more.extend(self.dns.upstream_tcp_failed(now_ms(), server, id));
                    }
                }
            }
        }
        if !more.is_empty() {
            self.send_dns(hosts, sh, more);
        }
    }

    /// Process received datagrams and timers. Called by the services task
    /// after polling the interfaces (`hosts` as in [`Self::new`];
    /// `links[i]` is `hosts[i]`'s link).
    pub fn step(&mut self, hosts: &mut [HostIf], sh: &Shared) {
        let links = &sh.links;
        let now_aaaa = now_ms();
        if now_aaaa >= self.next_aaaa {
            self.next_aaaa = now_aaaa + AAAA_EVERY_MS;
            self.refresh_aaaa(sh, now_aaaa);
        }
        if self.probe_every > 0 && now_aaaa >= self.next_probe {
            self.next_probe = now_aaaa + self.probe_every;
            self.probe_clients(sh, now_aaaa);
        }
        // Router Advertisements: solicited, periodic, last ones.
        let now = now_ms();
        let delegated = crate::net::wan6::lifetimes();
        for net in &mut self.nets {
            let Some(ra) = net.ra.as_mut() else { continue };
            if let Some((prefix, preferred, valid)) = delegated {
                ra.set_lifetime(prefix, preferred, valid, now);
            }
            if links[net.host].rs_seen.swap(false, core::sync::atomic::Ordering::Relaxed) {
                ra.solicited(now);
            }
            if let Some(f) = ra.poll(now) {
                send_frame_at(sh, place_of(&net.cfg), &f);
            }
        }
        for (place, ra) in &mut self.retiring {
            if let Some(f) = ra.poll(now) {
                send_frame_at(sh, *place, &f);
            }
        }
        self.retiring.retain(|(_, ra)| !ra.is_done());

        // DHCP servers.
        let expire = now_secs() >= self.next_expire;
        if expire {
            self.next_expire = now_secs() + EXPIRE_EVERY_SECS;
        }
        for net in &mut self.nets {
            let Some(server) = net.dhcp.as_mut() else {
                continue;
            };
            let link = net.host as fwd::IfIndex;
            while let Some(d) = local::recv(link, SERVER_PORT) {
                // From clients only (port 68; IPv4: the server is v4).
                if d.ends.sport() != CLIENT_PORT || !matches!(d.ends, local::Ends::V4(_)) {
                    continue;
                }
                let out = server.handle(now_secs(), &d.payload);
                if let Some(reply) = out.reply {
                    // Broadcast (the server sets the flag in every reply).
                    let e = local::Ends::V4(fwd::udp::Ends {
                        src: net.cfg.addr,
                        dst: Ipv4Addr::BROADCAST,
                        sport: SERVER_PORT,
                        dport: CLIENT_PORT,
                    });
                    local::send(sh, link, &e, fwd::udp::TTL, &reply);
                }
                Self::apply_dhcp_events(&mut self.dns, &self.names, &net.cfg.name, &net.cfg.domain, out.events);
            }
            if expire {
                let ev = server.expire(now_secs());
                Self::apply_dhcp_events(&mut self.dns, &self.names, &net.cfg.name, &net.cfg.domain, ev);
            }
        }

        // DNS: client queries, on every network, answered as that network
        // (the socket it came in on, not the source address: views).
        for i in 0..self.nets.len() {
            let host = self.nets[i].host;
            while let Some(d) = local::recv(host as fwd::IfIndex, DNS_PORT) {
                let client = from_of(&d.ends);
                // Asked at another address than this network's: a redirect
                // to the router (an outside server, answered as that
                // server), or the router's address on another network.
                let asked = match d.ends {
                    local::Ends::V4(e) if !e.dst.is_broadcast() && !e.dst.is_multicast() => Some(IpAddr::V4(e.dst)),
                    local::Ends::V6(e) if !e.dst.is_multicast() => Some(IpAddr::V6(e.dst)),
                    _ => None,
                }
                .filter(|&a| !hosts[host].is_ours(a));
                let actions = self.dns_query(sh, client, false, asked, View::network(i), &d.payload);
                self.send_dns(hosts, sh, actions);
            }
            let host = &mut hosts[host];
            let queries = match self.nets[i].dns_tcp.as_mut() {
                Some(l) => l.recv(&mut host.tcp, now_ms()),
                None => Vec::new(),
            };
            for (client, local, q) in queries {
                let actions = self.dns_query(sh, client, true, Some(local), View::network(i), &q);
                self.send_dns(hosts, sh, actions);
            }
        }
        // NTP from the networks: answered from the address asked, once
        // synced (ignored otherwise, like an unbound port).
        for i in 0..self.nets.len() {
            let host = self.nets[i].host as fwd::IfIndex;
            while let Some(d) = local::recv(host, NTP_PORT) {
                let rx = timer::uptime().as_nanos() as u64;
                let to = from_of(&d.ends);
                let me = match d.ends {
                    local::Ends::V4(e) if !e.dst.is_broadcast() && !e.dst.is_multicast() => IpAddr::V4(e.dst),
                    local::Ends::V6(e) if !e.dst.is_multicast() => IpAddr::V6(e.dst),
                    _ => continue,
                };
                let reply = self.ntp.as_mut().and_then(|n| n.answer(&d.payload, rx));
                if let (Some(r), Some(e)) = (reply, ends(me, NTP_PORT, to)) {
                    local::send(sh, host, &e, fwd::udp::TTL, &r);
                }
            }
        }
        // DNS from WireGuard's peers, answered as the tunnel.
        if let Some(t) = &self.tunnel {
            let host = t.host;
            while let Some(d) = local::recv(host as fwd::IfIndex, DNS_PORT) {
                let from = from_of(&d.ends);
                let view = self.tunnel.as_ref().map_or(TUNNEL_VIEW, |t| t.view_of(from.ip()));
                // A peer's query to an outside server (a redirect).
                let asked = match d.ends {
                    local::Ends::V4(e) if !e.dst.is_broadcast() && !e.dst.is_multicast() => Some(IpAddr::V4(e.dst)),
                    local::Ends::V6(e) if !e.dst.is_multicast() => Some(IpAddr::V6(e.dst)),
                    _ => None,
                }
                .filter(|&a| !hosts[host].is_ours(a));
                let actions = self.dns_query(sh, from, false, asked, view, &d.payload);
                self.send_dns(hosts, sh, actions);
            }
            let queries = match self.tunnel_tcp.as_mut() {
                Some(l) => l.recv(&mut hosts[host].tcp, now_ms()),
                None => Vec::new(),
            };
            for (client, local, q) in queries {
                let view = self.tunnel.as_ref().map_or(TUNNEL_VIEW, |t| t.view_of(client.ip()));
                let actions = self.dns_query(sh, client, true, Some(local), view, &q);
                self.send_dns(hosts, sh, actions);
            }
        }
        // DNS: upstream responses. Over TLS only from the TLS connections:
        // a UDP datagram is never an answer then (no query went out by UDP,
        // so one with a pending ID is spoofed).
        let answers = self.upstream.as_mut().map(|up| up.recv(now_ms())).unwrap_or_default();
        for (ep, data) in answers {
            let from = ep.ip();
            if self.tls || ep.port() != self.udp_port(from) {
                continue;
            }
            let actions = self.dns.handle_upstream(now_ms(), from, &data);
            self.send_dns(hosts, sh, actions);
        }
        let wan_changed = self.wan_changed;
        if wan_changed {
            // The connections first: the resolver asks again at once.
            if let Some(dot) = self.dot.as_mut() {
                dot.wan_changed(&mut hosts[0]);
            }
            let actions = self.dns.upstreams_reset(now_ms());
            self.send_dns(hosts, sh, actions);
        }
        if let Some(dot) = self.dot.as_mut() {
            let events = dot.step(&mut hosts[0]);
            for (from, answer) in events.answers {
                let actions = self.dns.handle_upstream_tcp(now_ms(), from, &answer);
                self.send_dns(hosts, sh, actions);
            }
            for (server, failed) in events.ended {
                let actions = self.dns.upstream_failed(now_ms(), server, failed);
                self.send_dns(hosts, sh, actions);
            }
        }
        self.wan_changed = false;
        // Truncated answers asked again over TCP.
        let mut failed = if wan_changed { self.up_tcp.wan_changed(&mut hosts[0]) } else { Vec::new() };
        let (answers, f) = self.up_tcp.step(&mut hosts[0]);
        failed.extend(f);
        for (from, answer) in answers {
            let actions = self.dns.handle_upstream_tcp(now_ms(), from, &answer);
            self.send_dns(hosts, sh, actions);
        }
        for (from, id) in failed {
            let actions = self.dns.upstream_tcp_failed(now_ms(), from, id);
            self.send_dns(hosts, sh, actions);
        }
        // SNTP: our own name lookups, then the protocol.
        let queries = self.ntp.as_mut().map(|n| n.lookups(now_ms())).unwrap_or_default();
        for q in queries {
            let actions = self.dns.handle_query_in(now_ms(), ntp::SELF_CLIENT, View::ROUTER, &q);
            self.send_dns(hosts, sh, actions);
        }
        if let Some(n) = self.ntp.as_mut() {
            n.step(sh);
        }
        // Blocklists: a download, a merge, in bounded steps.
        if wan_changed {
            self.blocklists.wan_changed(&mut hosts[0]);
            self.unifi.firmware.wan_changed(&mut hosts[0]);
        }
        if let Some(set) = self.blocklists.step(&mut hosts[0]) {
            self.dns.set_block(set);
        }
        for q in self.blocklists.lookups() {
            let actions = self.dns.handle_query_in(now_ms(), blocklist::SELF_CLIENT, View::ROUTER, &q);
            self.send_dns(hosts, sh, actions);
        }
        // The list of UniFi firmware, when no blocklist is being fetched.
        self.unifi.firmware.step(&mut hosts[0], self.blocklists.line_free());
        for q in self.unifi.firmware.lookups() {
            let actions = self.dns.handle_query_in(now_ms(), unifi_firmware::SELF_CLIENT, View::ROUTER, &q);
            self.send_dns(hosts, sh, actions);
        }

        // DNS: retries / timeouts.
        let actions = self.dns.poll(now_ms());
        self.send_dns(hosts, sh, actions);
        // Queries queued above go out with the next poll of the WAN.
        if let Some(dot) = self.dot.as_mut() {
            dot.flush(&mut hosts[0]);
        }

        for net in &mut self.nets {
            if let Some(l) = net.dns_tcp.as_mut() {
                l.step(&mut hosts[net.host].tcp, now_ms());
            }
        }
        if let (Some(t), Some(l)) = (&self.tunnel, self.tunnel_tcp.as_mut()) {
            l.step(&mut hosts[t.host].tcp, now_ms());
        }

        let nets = &self.nets;
        let lease = |mac: [u8; 6], network: &str| {
            let server = nets.iter().find(|n| n.cfg.name == network)?.dhcp.as_ref()?;
            server.leases().find(|l| l.mac == mac && l.state == dhcp::LeaseState::Bound).map(|l| l.ip)
        };
        self.unifi.step(hosts, sh, &lease);
        let replies = self.mdns.step(sh);
        self.send_dns(hosts, sh, proxy_actions(replies));
    }

    /// A DNS query from a client of `view`: the discovery proxy's if it
    /// takes it (docs/mdns.md §9), else the resolver's. `asked`: over UDP
    /// the address a datagram was sent to if not the router's own there (a
    /// redirect to the router): the answers go out from it; over TCP the
    /// connection's local address, always: the answers find it by both
    /// ends.
    fn dns_query(&mut self, sh: &Shared, client: SocketAddr, tcp: bool, asked: Option<IpAddr>, view: View, query: &[u8]) -> Vec<Action> {
        if let Some(replies) = self.mdns.dns_query(sh, client, tcp, view.0, query) {
            // Held answers come later from the router's own address: the
            // discovery proxy's domain is not a redirected client's.
            let mut out = proxy_actions(replies);
            for a in &mut out {
                if let Action::Reply { from, .. } = a {
                    *from = asked;
                }
            }
            return out;
        }
        match (tcp, asked) {
            (true, Some(ip)) => self.dns.handle_query_tcp_on(now_ms(), client, ip, view, query),
            (true, None) => self.dns.handle_query_tcp(now_ms(), client, view, query),
            (false, Some(ip)) => self.dns.handle_query_asked(now_ms(), client, ip, view, query),
            (false, None) => self.dns.handle_query_in(now_ms(), client, view, query),
        }
    }

    /// The discovery proxy's counters (`None` without `[[mdns.proxy]]`).
    pub fn mdns_proxy_status(&self) -> Option<proto_mdns::ProxyStats> {
        self.mdns.proxy_status()
    }

    /// IPv6 per network: (name, router ULA, RAs sent, solicitations seen).
    pub fn ipv6_status(&self) -> Vec<(&str, Option<core::net::Ipv6Addr>, u64, u64)> {
        self.nets
            .iter()
            .map(|n| (n.cfg.name.as_str(), n.cfg.ula, n.ra.as_ref().map_or(0, |r| r.sent), n.ra.as_ref().map_or(0, |r| r.solicits)))
            .collect()
    }

    /// Truncated upstream answers asked again over TCP (`net::dns_up_tcp`).
    pub fn up_tcp_counters(&self) -> crate::net::dns_up_tcp::Counters {
        self.up_tcp.n
    }

    /// DNS over TCP: connections accepted since boot, open now, aborted
    /// to keep a slot listening.
    pub fn dns_tcp_status(&self) -> (u64, usize, u64) {
        let open = self
            .nets
            .iter()
            .filter_map(|n| n.dns_tcp.as_ref())
            .chain(self.tunnel_tcp.as_ref())
            .map(dns_tcp::Listener::open_conns)
            .sum();
        (dns_tcp::accepted(), open, dns_tcp::evicted())
    }

    /// Work that should not wait for a packet or a timer (a blocklist
    /// download or merge cut at its step budget): yield and step again.
    pub fn busy(&self) -> bool {
        self.blocklists.busy() || self.unifi.firmware.busy()
    }

    /// `dns block test`: the set's verdict for `name` on network `net` (by
    /// name, `wireguard` for the peers; `None`: the first network), with
    /// the network's name. The local zone and special-use names, which
    /// come first in the resolver, are not looked at. Blocked only for
    /// where its CNAME leads: with that target (known from the cache).
    pub fn block_test(
        &self,
        name: &str,
        net: Option<&str>,
    ) -> Result<(String, proto_dns::block::Verdict, Option<String>), String> {
        let cfg = config::get();
        let (bit, label) = match net {
            Some(n) => (cfg.view_index(n).ok_or_else(|| alloc::format!("no network \"{n}\""))?, String::from(n)),
            None => (0, cfg.networks.first().map(|n| n.name.clone()).ok_or_else(|| String::from("no networks"))?),
        };
        let (v, cname) = self.dns.block_test(name, View::network(bit));
        Ok((label, v, cname))
    }

    /// The blocklists' state (`/api/status`, CLI).
    /// The saved blocklist set, at boot (`datapart`): loaded, and the set
    /// built at once when small. What happened, for the log.
    pub fn blocklist_load(&mut self, payload: &[u8]) -> String {
        let note = self.blocklists.load(payload, &config::dns());
        if let Some(set) = self.blocklists.try_build_at_once() {
            self.dns.set_block(set);
        }
        self.blocklists.stored = Some(note.clone());
        note
    }

    /// The blocklist set to save, when one is due.
    pub fn blocklist_save(&mut self) -> Option<Vec<u8>> {
        self.blocklists.take_save()
    }

    /// Save the set at the next chance (a data partition just appeared).
    pub fn blocklist_save_soon(&mut self) {
        self.blocklists.save_soon();
    }

    /// What saving it did (for the status).
    pub fn blocklist_saved(&mut self, note: String) {
        self.blocklists.stored = Some(note);
    }

    pub fn blocklists(&self) -> &Blocklists {
        &self.blocklists
    }

    /// When `step` must run again even without traffic.
    pub fn next_deadline(&self) -> timer::Instant {
        let ms_now = now_ms();
        let dns_in = self.dns.next_deadline().map(|d| d.saturating_sub(ms_now));
        let expire_in = self.next_expire.saturating_sub(now_secs()) * 1000;
        let mut wait_ms = dns_in.map_or(expire_in, |d| d.min(expire_in));
        if let Some(at) = self.ntp.as_ref().and_then(Ntp::next_deadline_ms) {
            wait_ms = wait_ms.min(at.saturating_sub(ms_now));
        }
        if let Some(at) = self.nets.iter().filter_map(|n| n.dns_tcp.as_ref()).chain(self.tunnel_tcp.as_ref()).filter_map(dns_tcp::Listener::next_deadline).min() {
            wait_ms = wait_ms.min(at.saturating_sub(ms_now));
        }
        if self.probe_every > 0 {
            wait_ms = wait_ms.min(self.next_probe.saturating_sub(ms_now));
        }
        if self.mdns.wants_soon() {
            wait_ms = wait_ms.min(MDNS_RECHECK_MS);
        }
        if let Some(at) = self.mdns.next_deadline_ms() {
            wait_ms = wait_ms.min(at.saturating_sub(ms_now));
        }
        if let Some(at) = self.unifi.next_deadline_ms() {
            wait_ms = wait_ms.min(at.saturating_sub(ms_now));
        }
        if let Some(at) = self.unifi.firmware.next_deadline(self.blocklists.line_free()) {
            wait_ms = wait_ms.min(at.saturating_duration_since(timer::Instant::now()).as_millis() as u64);
        }
        if let Some(at) = self.blocklists.next_deadline() {
            wait_ms = wait_ms.min(at.saturating_duration_since(timer::Instant::now()).as_millis() as u64);
        }
        if let Some(at) = self.up_tcp.next_deadline() {
            wait_ms = wait_ms.min(at.saturating_duration_since(timer::Instant::now()).as_millis() as u64);
        }
        if let Some(at) = self.dot.as_ref().and_then(Dot::next_deadline) {
            wait_ms = wait_ms.min(at.saturating_duration_since(timer::Instant::now()).as_millis() as u64);
        }
        let ras = self.nets.iter().filter_map(|n| n.ra.as_ref()).chain(self.retiring.iter().map(|(_, ra)| ra));
        if let Some(at) = ras.filter_map(Advertiser::next_deadline).min() {
            wait_ms = wait_ms.min(at.saturating_sub(ms_now));
        }
        let mut wait = core::time::Duration::from_millis(wait_ms);
        // The RTC's reads and writes are timed to the microsecond.
        if let Some(at) = self.ntp.as_ref().and_then(Ntp::rtc_deadline_ns) {
            let now = timer::uptime().as_nanos() as u64;
            wait = wait.min(core::time::Duration::from_nanos(at.saturating_sub(now)));
        }
        timer::Instant::now().checked_add(wait).expect("deadline overflow")
    }
}
