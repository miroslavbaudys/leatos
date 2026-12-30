//! WireGuard in the kernel (docs/wireguard.md §2–§4): the tunnel's link
//! `wg0` (`LinkKind::Tunnel`, `Shared::tunnel`) on UDP on the WAN.
//!
//! - **Receive** ([`rx`], the task receiving on the WAN, before the
//!   forwarder): IPv4/UDP to the WAN address and the listen port is taken
//!   out of the normal path. Transport messages are decrypted in place
//!   (`proto_wg::Keyring::open`: replay window, key confirmation), the
//!   inner source checked against the peer's `allowed_ips`, and the inner
//!   packet goes on as RX on the tunnel's link with a made-up Ethernet
//!   header (through the forwarder, its shards and the WAN ingress stage,
//!   charged at the outer length). Handshake messages go to the services
//!   task ([`WgShared::hs_rx`], bounded); anything else is dropped.
//! - **Send** ([`tx_peer`] when a packet is routed to the tunnel, then
//!   [`seal`] when the WAN's qdisc releases it): the peer by cryptokey
//!   routing, the packet queued in plaintext in the WAN qdisc (CAKE sees the
//!   inner flows, §3) with its peer in `PacketMeta::wg_peer`, encrypted,
//!   counter assigned and the outer IPv4/UDP put on when it leaves.
//! - **Control** ([`Wg`], the services task): mac1 / cookies, handshakes
//!   (both roles), timers, keepalives, key installation, roaming, the
//!   handshake messages sent from the listen port (`net::local::send`).
//!
//! DNS for the peers: UDP and TCP :53 on the tunnel's link, their names
//! with A and AAAA (`net::services`, view `WG_VIEW`). A peer's subnets
//! outside the tunnel's are routed to it by the forwarder (site-to-site,
//! docs/wireguard-site.md). Not yet (docs/wireguard.md §10): an IPv6 outer
//! header.

use crate::net::packet::PacketBuf;
use crate::net::shared::{Shared, WG_HS_MAX, WgShared};
use crate::println;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};
use core::sync::atomic::Ordering::Relaxed;
use fwd::wire::{ETH_HDR, ETHERTYPE_IPV4, ETHERTYPE_IPV6};
use proto_wg::{wire, Error};

/// The source MAC of the Ethernet header put on decrypted packets (only
/// the forwarder sees it).
const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x77, 0x68];
/// IPv4 + UDP + WireGuard header + tag: what an inner packet gains.
pub const OVERHEAD: u32 = 20 + 8 + wire::TRANSPORT_OVERHEAD as u32;

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

/// The length of the IPv4 header at `at`, as it says.
fn header4(b: &[u8], at: usize) -> usize {
    usize::from(b[at] & 0x0f) * 4
}

/// What [`rx`] did with a WAN frame.
pub enum Rx {
    /// Not WireGuard: on through the normal path.
    Pass(PacketBuf),
    /// A decrypted packet for the tunnel's link (Ethernet header + IP);
    /// `extra` = what the outer frame was longer (shaper accounting);
    /// `slot` = the peer's.
    Inner { pkt: PacketBuf, extra: u32, slot: u8 },
    /// Taken (a handshake message, a keepalive) or dropped (counted).
    Done,
}

/// A frame from the WAN (Ethernet, after VLAN and PPPoE): WireGuard's?
pub fn rx(wg: &WgShared, pkt: PacketBuf, now_ns: u64) -> Rx {
    let port = wg.listen_port.load(Relaxed);
    let wan = wg.wan_addr.load(Relaxed);
    let d = pkt.data();
    // A few compares for every WAN frame: IPv4, UDP, a first fragment or
    // whole, to the WAN address and the listen port.
    if port == 0
        || wan == 0
        || d.len() < ETH_HDR + 28
        || be16(d, 12) != ETHERTYPE_IPV4
        || d[ETH_HDR] >> 4 != 4
        || d[ETH_HDR + 9] != fwd::wire::PROTO_UDP
        || be16(d, ETH_HDR + 6) & 0x1fff != 0
        || d[ETH_HDR + 16..ETH_HDR + 20] != wan.to_be_bytes()
    {
        return Rx::Pass(pkt);
    }
    let ihl = usize::from(d[ETH_HDR] & 0x0f) * 4;
    let udp = ETH_HDR + ihl;
    if ihl < 20 || d.len() < udp + 8 || be16(d, udp + 2) != port {
        return Rx::Pass(pkt);
    }
    // Not reassembled: the peer's MTU has to fit the path (docs/wireguard.md
    // §11). Counted once per message, by the fragment with the ports.
    if be16(d, ETH_HDR + 6) & 0x2000 != 0 {
        wg.rx_fragments.fetch_add(1, Relaxed);
        return Rx::Done;
    }
    let total = usize::from(be16(d, ETH_HDR + 2));
    let ulen = usize::from(be16(d, udp + 4));
    if ulen < 8 || udp + ulen > ETH_HDR + total || ETH_HDR + total > d.len() {
        wg.rx_bad.fetch_add(1, Relaxed);
        return Rx::Done;
    }
    let src = Ipv4Addr::new(d[ETH_HDR + 12], d[ETH_HDR + 13], d[ETH_HDR + 14], d[ETH_HDR + 15]);
    let sport = be16(d, udp);
    let outer_tos = d[ETH_HDR + 1];
    let (start, end) = (udp + 8, udp + ulen);
    match wire::classify(&d[start..end]) {
        None => {
            wg.rx_bad.fetch_add(1, Relaxed);
            Rx::Done
        }
        Some(wire::Kind::Transport) => transport(wg, pkt, (start, end), (src, sport), outer_tos, now_ns),
        Some(_) => {
            let mut q = wg.hs_rx.lock();
            if q.len() < WG_HS_MAX {
                q.push_back(pkt);
                drop(q);
                wg.kick.signal();
            } else {
                wg.hs_dropped.fetch_add(1, Relaxed);
            }
            Rx::Done
        }
    }
}

fn transport(wg: &WgShared, mut pkt: PacketBuf, (start, end): (usize, usize), from: (Ipv4Addr, u16), outer_tos: u8, now_ns: u64) -> Rx {
    let outer_len = pkt.len();
    let index = u32::from_le_bytes(pkt.data()[start + 4..start + 8].try_into().expect("4"));
    let Some(p) = wg.peers.get((index & 0xff) as usize).filter(|p| p.active.load(Relaxed)) else {
        wg.rx_unknown.fetch_add(1, Relaxed);
        return Rx::Done;
    };
    let slot = (index & 0xff) as u8;
    let (res, confirmed) = {
        let mut ring = p.ring.lock();
        let had_next = ring.has_next();
        let r = ring.open(&mut pkt.data_mut()[start..end], now_ns);
        (r, had_next && !ring.has_next())
    };
    let opened = match res {
        Ok((o, _)) => o,
        Err(e) => {
            match e {
                Error::Replay => &wg.rx_replay,
                Error::Decrypt => &wg.rx_decrypt,
                _ => &wg.rx_unknown,
            }
            .fetch_add(1, Relaxed);
            return Rx::Done;
        }
    };
    // Authenticated: the peer's endpoint is where it came from (roaming).
    if p.endpoint() != Some(from) {
        p.set_endpoint(from.0, from.1);
    }
    if confirmed {
        p.flag(&p.confirmed, wg.kick);
    }
    if opened.rekey {
        p.flag(&p.want_handshake, wg.kick);
    }
    p.flag(&p.rx_any, wg.kick);
    p.rx_bytes.fetch_add(outer_len as u64, Relaxed);
    let (a, b) = (start + opened.data.start, start + opened.data.end);
    if a == b {
        return Rx::Done; // a keepalive
    }
    p.flag(&p.rx_data, wg.kick);
    // The inner packet's own length (the rest is padding), its source.
    let d = pkt.data();
    let (len, ethertype, src) = match d[a] >> 4 {
        // The header whole: `ecn_decap` sums it.
        4 if b - a >= 20 && header4(d, a) >= 20 && usize::from(be16(d, a + 2)) >= header4(d, a) => (
            usize::from(be16(d, a + 2)),
            ETHERTYPE_IPV4,
            IpAddr::from(<[u8; 4]>::try_from(&d[a + 12..a + 16]).expect("4")),
        ),
        6 if b - a >= 40 => (
            40 + usize::from(be16(d, a + 4)),
            ETHERTYPE_IPV6,
            IpAddr::from(<[u8; 16]>::try_from(&d[a + 8..a + 24]).expect("16")),
        ),
        _ => (0, 0, IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
    };
    if len == 0 || a + len > b {
        wg.rx_bad.fetch_add(1, Relaxed);
        return Rx::Done;
    }
    if wg.allowed.lock().lookup(src) != Some(&slot) {
        wg.rx_src.fetch_add(1, Relaxed);
        return Rx::Done;
    }
    ecn_decap(&mut pkt.data_mut()[a..a + len], outer_tos);
    // Ethernet header in front of the inner packet, the rest cut off.
    pkt.pull_front(a - ETH_HDR);
    pkt.set_len(ETH_HDR + len);
    let h = pkt.data_mut();
    h[..6].copy_from_slice(&crate::net::shared::TUNNEL_MAC);
    h[6..12].copy_from_slice(&PEER_MAC);
    h[12..14].copy_from_slice(&ethertype.to_be_bytes());
    Rx::Inner {
        extra: (outer_len - pkt.len()) as u32,
        pkt,
        slot,
    }
}

/// RFC 6040 (normal mode): congestion marked on the outer header is
/// carried to an ECN-capable inner packet.
fn ecn_decap(ip: &mut [u8], outer_tos: u8) {
    if outer_tos & 3 != 3 {
        return;
    }
    match ip[0] >> 4 {
        4 if ip[1] & 3 != 0 => {
            ip[1] |= 3;
            ip[10..12].fill(0);
            let c = fwd::wire::checksum(&ip[..usize::from(ip[0] & 0x0f) * 4]);
            ip[10..12].copy_from_slice(&c.to_be_bytes());
        }
        6 if (ip[1] >> 4) & 3 != 0 => ip[1] |= 0x30,
        _ => {}
    }
}

/// A packet routed to the tunnel (Ethernet header + IP): its peer slot
/// and endpoint, or `None` (dropped, counted; a missing key asks for a
/// handshake).
pub fn tx_peer(wg: &WgShared, frame: &[u8], now_ns: u64) -> Option<(u8, (Ipv4Addr, u16))> {
    let dst = match fwd::wire::ethertype(frame) {
        Some(ETHERTYPE_IPV4) if frame.len() >= ETH_HDR + 20 => {
            IpAddr::from(<[u8; 4]>::try_from(&frame[ETH_HDR + 16..ETH_HDR + 20]).ok()?)
        }
        Some(ETHERTYPE_IPV6) if frame.len() >= ETH_HDR + 40 => {
            IpAddr::from(<[u8; 16]>::try_from(&frame[ETH_HDR + 24..ETH_HDR + 40]).ok()?)
        }
        _ => return None,
    };
    let Some(&slot) = wg.allowed.lock().lookup(dst) else {
        wg.tx_no_peer.fetch_add(1, Relaxed);
        return None;
    };
    let p = &wg.peers[usize::from(slot)];
    if !p.active.load(Relaxed) {
        wg.tx_no_peer.fetch_add(1, Relaxed);
        return None;
    }
    // A key past its time stays in the ring for minutes: not one to use.
    let has_key = p.ring.lock().usable(now_ns);
    if !has_key {
        wg.tx_no_key.fetch_add(1, Relaxed);
        p.flag(&p.want_handshake, wg.kick);
        return None;
    }
    let Some(ep) = p.endpoint() else {
        wg.tx_no_endpoint.fetch_add(1, Relaxed);
        return None;
    };
    Some((slot, ep))
}

/// The outer packet's next hop on the WAN: the endpoint itself if it is
/// on the WAN's subnet, else the gateway (PPPoE: ignored, the AC).
pub fn outer_hop(wg: &WgShared, endpoint: Ipv4Addr) -> Option<Ipv4Addr> {
    let wan = wg.wan_addr.load(Relaxed);
    let prefix = wg.wan_prefix.load(Relaxed);
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix.min(32)) };
    if wan != 0 && prefix > 0 && u32::from(endpoint) & mask == wan & mask {
        return Some(endpoint);
    }
    let gw = wg.wan_gw.load(Relaxed);
    (gw != 0).then(|| Ipv4Addr::from(gw))
}

/// Encrypt a packet for the tunnel as the WAN qdisc releases it: the
/// Ethernet header (resolved to the WAN's next hop) stays, the inner
/// packet is sealed in place (counter assigned now: monotonic in send
/// order), outer IPv4 + UDP from the listen port to the endpoint. False:
/// drop it (no key or endpoint any more).
pub fn seal(wg: &WgShared, p: &mut PacketBuf, now_ns: u64) -> bool {
    let slot = usize::from(p.meta.wg_peer - 1);
    p.meta.wg_peer = 0;
    let (Some(peer), Some(wan)) = (wg.peers.get(slot), wg.wan()) else { return false };
    let Some((ep, eport)) = peer.endpoint() else { return false };
    if p.len() < ETH_HDR {
        return false;
    }
    let mut eth = [0u8; ETH_HDR];
    eth.copy_from_slice(&p.data()[..ETH_HDR]);
    let inner = p.len() - ETH_HDR;
    // DSCP and ECN of the inner packet for the outer one (RFC 6040: CE
    // becomes ECT(0) outside).
    let d = p.data();
    let tos = match (inner, d.get(ETH_HDR).map(|b| b >> 4)) {
        (1.., Some(4)) => d[ETH_HDR + 1],
        (2.., Some(6)) => (d[ETH_HDR] << 4) | (d[ETH_HDR + 1] >> 4),
        _ => 0,
    };
    let tos = if tos & 3 == 3 { tos & !3 | 2 } else { tos };
    p.pull_front(ETH_HDR);
    p.push_front(wire::TRANSPORT_HEADER_LEN);
    let mtu = usize::from(wg.mtu.load(Relaxed));
    let sealed = peer.ring.lock().seal(p.data_with_tailroom_mut(), inner, mtu, now_ns);
    let s = match sealed {
        Ok(s) => s,
        // The key went while the packet waited, or a keepalive found none.
        Err(Error::Expired | Error::Exhausted | Error::NoKey) => {
            wg.tx_no_key.fetch_add(1, Relaxed);
            peer.flag(&peer.want_handshake, wg.kick);
            return false;
        }
        Err(_) => return false,
    };
    p.set_len(s.len);
    let udp_len = (8 + s.len) as u16;
    let total = 20 + udp_len;
    let port = wg.listen_port.load(Relaxed);
    let h = p.push_front(28);
    h.fill(0);
    h[0] = 0x45;
    h[1] = tos;
    h[2..4].copy_from_slice(&total.to_be_bytes());
    // DF clear, as Linux's WireGuard: a smaller MTU on the way fragments
    // the outer datagram, so it needs its own identification (RFC 6864;
    // with 0 for all, fragments of different packets would be joined).
    let id = if crate::net::local::IP_IDS_ON.load(Relaxed) {
        crate::net::local::IP_IDS.next(wan, ep, fwd::wire::PROTO_UDP)
    } else {
        0
    };
    h[4..6].copy_from_slice(&id.to_be_bytes());
    h[8] = 64;
    h[9] = fwd::wire::PROTO_UDP;
    h[12..16].copy_from_slice(&wan.octets());
    h[16..20].copy_from_slice(&ep.octets());
    let c = fwd::wire::checksum(&h[..20]);
    h[10..12].copy_from_slice(&c.to_be_bytes());
    h[20..22].copy_from_slice(&port.to_be_bytes());
    h[22..24].copy_from_slice(&eport.to_be_bytes());
    h[24..26].copy_from_slice(&udp_len.to_be_bytes());
    // UDP checksum 0: allowed for IPv4, and the AEAD covers the payload.
    let e = p.push_front(ETH_HDR);
    e[..12].copy_from_slice(&eth[..12]);
    e[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    peer.tx_bytes.fetch_add(p.len() as u64, Relaxed);
    peer.flag(&peer.tx_any, wg.kick);
    if inner > 0 {
        peer.flag(&peer.tx_data, wg.kick);
    }
    if s.rekey {
        peer.flag(&peer.want_handshake, wg.kick);
    }
    true
}

// ---- the services task -------------------------------------------------------

/// Randomness from `kernel/src/entropy.rs`.
struct KernelRng;

impl proto_wg::Rng for KernelRng {
    fn fill(&mut self, out: &mut [u8]) {
        crate::entropy::with(|p| p.fill(out));
    }
}

fn now_ns() -> u64 {
    crate::net::datapath::now_ns()
}

/// A random local index carrying the peer's slot in its low byte (the
/// datapath finds the slot without a table).
fn new_index(slot: u8) -> u32 {
    (crate::entropy::u64() as u32 & !0xff) | u32::from(slot)
}

struct PeerCtl {
    name: String,
    /// As configured (a change restarts the session).
    psk: Option<[u8; 32]>,
    keepalive: u16,
    peer: proto_wg::Peer,
    /// The endpoint as a host name, resolved by the router.
    by_name: Option<NameEndpoint>,
    /// A handshake was wanted before the wall clock was known: start it
    /// once it is (unless the peer started a session meanwhile).
    awaits_clock: bool,
}

/// A peer's endpoint given as a host name (docs/wireguard-site.md §6):
/// looked up through the router's own resolver (`LanServices`, as from
/// [`SELF_CLIENT`]) at configure, again after the answer's TTL (kept to
/// [`NAME_TTL_MIN_MS`]–[`NAME_TTL_MAX_MS`]), after [`NAME_RETRY_MS`] when
/// it failed, and early (at most every [`NAME_RETRY_FAILING_MS`]) while
/// handshakes go unanswered: the other site's address changed. A new
/// address replaces the endpoint; the same one leaves an endpoint the
/// peer roamed to.
struct NameEndpoint {
    name: String,
    port: u16,
    addr: Option<Ipv4Addr>,
    /// The id of the lookup in flight.
    lookup: Option<u16>,
    /// When to look it up next / when it was last asked (ms).
    next_ms: u64,
    asked_ms: u64,
    /// "Cannot resolve" logged once per failure run.
    warned: bool,
}

impl NameEndpoint {
    fn new(name: &str, port: u16) -> Self {
        NameEndpoint { name: name.into(), port, addr: None, lookup: None, next_ms: 0, asked_ms: 0, warned: false }
    }
}

/// The "client" address the tunnel's name lookups carry inside the
/// resolver (`ntp::SELF_CLIENT` is :1, `blocklist::SELF_CLIENT` :2).
pub const SELF_CLIENT: core::net::SocketAddr =
    core::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3);
const NAME_RETRY_MS: u64 = 10_000;
const NAME_RETRY_FAILING_MS: u64 = 30_000;
const NAME_TTL_MIN_MS: u64 = 60_000;
const NAME_TTL_MAX_MS: u64 = 3_600_000;

/// The configured endpoint: an IPv4 address to set now, or a name to
/// resolve (IPv6 endpoints: no IPv6 outer header yet).
fn endpoint_of(p: &crate::config::WgPeer) -> (Option<(Ipv4Addr, u16)>, Option<NameEndpoint>) {
    match &p.endpoint {
        Some(crate::config::schema::WgEndpoint::Addr(core::net::SocketAddr::V4(e))) => (Some((*e.ip(), e.port())), None),
        Some(crate::config::schema::WgEndpoint::Name(n, port)) => (None, Some(NameEndpoint::new(n, *port))),
        _ => (None, None),
    }
}

/// A freed peer slot is not given to a new peer for this long: packets
/// queued for the tunnel carry their slot and are sealed only as they
/// leave the WAN queue (`proto_wg::slots`).
const SLOT_HOLD_NS: u64 = 10_000_000_000;

/// The uplink (or a VPN server's peer) without a session tries again this often (the wall clock
/// may have come; the peer may be back).
const UPLINK_RETRY_NS: u64 = 5_000_000_000;

/// End a slot's session: inactive (the datapath drops what still names
/// it), keys and endpoint gone, its events cleared.
fn end_session(p: &crate::net::shared::WgPeerSlot) {
    p.active.store(false, Relaxed);
    p.ring.lock().clear();
    p.endpoint.store(0, Relaxed);
    for f in [&p.rx_data, &p.rx_any, &p.tx_data, &p.tx_any, &p.confirmed, &p.want_handshake] {
        f.store(false, Relaxed);
    }
}

/// WireGuard's control plane (in `svc`).
pub struct Wg {
    cfg: Option<crate::config::Wireguard>,
    id: Option<proto_wg::Identity>,
    checker: Option<proto_wg::cookie::Checker>,
    /// Handshake messages per source while under load, and until when that
    /// lasts (ns).
    limiter: proto_wg::limit::Limiter,
    load_until: u64,
    /// Per slot (as `WgShared::peers`): its peer, if any.
    peers: Vec<Option<PeerCtl>>,
    /// Per slot: when it was last freed (ns, 0 = never used).
    free_since: Vec<u64>,
    /// `configure` ran once.
    started: bool,
    /// When [`STATUS`] was last written (ns).
    status_at: u64,
    /// Handshake messages handled / answered with a cookie (status).
    pub handshakes: u64,
    pub cookies: u64,
    /// Dropped by `limiter`.
    pub limited: u64,
    warned_clock: bool,
    /// The next id for a name lookup.
    next_lookup_id: u16,
}

impl Wg {
    pub fn new() -> Self {
        Wg {
            cfg: None,
            id: None,
            checker: None,
            limiter: Default::default(),
            load_until: 0,
            peers: Vec::new(),
            free_since: Vec::new(),
            started: false,
            status_at: 0,
            handshakes: 0,
            cookies: 0,
            limited: 0,
            warned_clock: false,
            next_lookup_id: (crate::entropy::u64() as u16) | 1,
        }
    }

    /// Follow the config (boot, a saved config). A new private key or
    /// listen port restarts every session; otherwise a peer keeps its
    /// slot and session while its public key stays (`proto_wg::slots`):
    /// its name, allowed IPs, zone, keepalive and endpoint change in place,
    /// a new pre-shared key restarts only its session, a removed peer's
    /// ends, and the tunnel's address, zone or MTU touch no session.
    pub fn configure(&mut self, sh: &Shared) {
        let cfg = crate::config::wireguard();
        if cfg.is_none() {
            sh.wg.uplink.store(0, Relaxed);
            sh.wg.clients.store(0, Relaxed);
        }
        if self.started && cfg == self.cfg {
            return;
        }
        let wg = &sh.wg;
        let now = now_ns();
        let restart = !self.started
            || match (&cfg, &self.cfg) {
                (Some(a), Some(b)) => a.private_key != b.private_key || a.listen_port != b.listen_port,
                _ => true,
            };
        self.started = true;
        if self.peers.len() != wg.peers.len() {
            self.peers.resize_with(wg.peers.len(), || None);
            self.free_since.resize(wg.peers.len(), 0);
        }
        // What a peer made anew below must still know: its newest initiation
        // (`Peer::last_timestamp`).
        let answered: Vec<_> = self.peers.iter().flatten().filter_map(|p| Some((p.peer.public_key(), p.peer.last_timestamp()?))).collect();
        if restart {
            wg.listen_port.store(0, Relaxed);
            for s in 0..wg.peers.len() {
                if self.peers[s].take().is_some() {
                    self.free_since[s] = now;
                }
                end_session(&wg.peers[s]);
            }
            wg.hs_rx.lock().clear();
            self.id = None;
            self.checker = None;
        }
        // `/api/status` shows the change at the next step, not a second later.
        self.status_at = 0;
        let old_cfg = core::mem::replace(&mut self.cfg, cfg.clone());
        let Some(c) = cfg else {
            *wg.allowed.lock() = Default::default();
            *STATUS.lock() = String::from("null");
            LINES.lock().clear();
            return;
        };
        let id = match self.id.take() {
            Some(id) => id,
            None => proto_wg::Identity::new(c.private_key),
        };
        let old: Vec<Option<[u8; 32]>> = self.peers.iter().map(|p| p.as_ref().map(|p| p.peer.public_key())).collect();
        let keys: Vec<[u8; 32]> = c.peers.iter().map(|p| p.public_key).collect();
        let plan = proto_wg::slots::plan(&old, &self.free_since, &keys, now, SLOT_HOLD_NS);
        // Removed peers first: their sessions end, their prefixes go below.
        for &s in &plan.freed {
            self.peers[s] = None;
            self.free_since[s] = now;
            end_session(&wg.peers[s]);
        }
        let mut allowed = proto_wg::allowed_ips::AllowedIps::default();
        let (mut added, mut reset) = (0, 0);
        for (i, p) in c.peers.iter().enumerate() {
            let Some(s) = plan.slot_of[i] else { continue };
            for net in &p.allowed {
                let (a, l) = match net {
                    config::schema::AnyNet::V4(n) => (IpAddr::V4(n.0.addr), n.0.prefix),
                    config::schema::AnyNet::V6(n) => (IpAddr::V6(n.addr), n.prefix),
                };
                allowed.insert(a, l, s as u8);
            }
            // The uplink carries the internet: every IPv4 address no other
            // peer's longer prefix claims (docs/wireguard-uplink.md).
            if p.uplink {
                allowed.insert(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0, s as u8);
            }
        }
        let up = c.peers.iter().zip(&plan.slot_of).find(|(p, _)| p.uplink).and_then(|(_, s)| *s);
        wg.uplink.store(up.map_or(0, |s| s as u8 + 1), Relaxed);
        // VPN servers the router is a client of (docs/wireguard-client.md).
        let clients = c.peers.iter().zip(&plan.slot_of).filter(|(p, _)| p.address.is_some()).filter_map(|(_, s)| *s);
        let clients = clients.fold(0u32, |m, s| m | 1 << s);
        wg.clients.store(clients, Relaxed);
        // The new table before any new slot is active: no packet reaches a
        // slot by an old prefix.
        *wg.allowed.lock() = allowed;
        for (i, p) in c.peers.iter().enumerate() {
            let Some(s) = plan.slot_of[i] else { continue };
            let slot = &wg.peers[s];
            let was = plan.kept[i].then(|| self.peers[s].as_mut()).flatten();
            match was {
                Some(ctl) if ctl.psk == p.psk => {
                    // Kept: name, keepalive and endpoint in place.
                    ctl.name.clone_from(&p.name);
                    if ctl.keepalive != p.keepalive {
                        ctl.keepalive = p.keepalive;
                        ctl.peer.timers.set_persistent_keepalive(p.keepalive, now);
                    }
                    let before = old_cfg.as_ref().and_then(|o| o.peers.iter().find(|q| q.public_key == p.public_key)).and_then(|q| q.endpoint.clone());
                    if p.endpoint != before {
                        let (addr, name) = endpoint_of(p);
                        if let Some((a, port)) = addr {
                            slot.set_endpoint(a, port);
                        }
                        ctl.by_name = name;
                    }
                }
                _ => {
                    // New, or a new pre-shared key: a fresh session.
                    if plan.kept[i] {
                        reset += 1;
                    } else {
                        added += 1;
                    }
                    end_session(slot);
                    slot.rx_bytes.store(0, Relaxed);
                    slot.tx_bytes.store(0, Relaxed);
                    let (addr, by_name) = endpoint_of(p);
                    if let Some((a, port)) = addr {
                        slot.set_endpoint(a, port);
                    }
                    self.peers[s] = Some(PeerCtl {
                        name: p.name.clone(),
                        psk: p.psk,
                        keepalive: p.keepalive,
                        peer: proto_wg::Peer::new(&id, p.public_key, p.psk, p.keepalive, crate::entropy::u64())
                            .with_last_timestamp(answered.iter().find(|a| a.0 == p.public_key).map(|a| a.1)),
                        by_name,
                        awaits_clock: false,
                    });
                    // The first keepalive, from now: it connects the peer.
                    if let Some(ctl) = self.peers[s].as_mut().filter(|c| c.keepalive > 0) {
                        ctl.peer.timers.set_persistent_keepalive(p.keepalive, now);
                    }
                    slot.active.store(true, Relaxed);
                }
            }
        }
        // The uplink starts its session now, not at the first packet: the
        // networks have no internet without it (needs the wall clock). A
        // VPN server's too: ready, and its state shows whether it works.
        for s in (0..wg.peers.len()).filter(|&s| up == Some(s) || clients >> s & 1 == 1) {
            if !wg.peers[s].ring.lock().usable(now) {
                wg.peers[s].want_handshake.store(true, Relaxed);
            }
        }
        if restart {
            println!(
                "  wireguard       : listening on udp {}, {} peer(s), {}/{} on wg0, public key {}",
                c.listen_port,
                c.peers.len(),
                c.addr,
                c.prefix,
                config::schema::WgKey(id.public_key())
            );
            self.checker = Some(proto_wg::cookie::Checker::new(&id));
            wg.listen_port.store(c.listen_port, Relaxed);
        } else {
            println!(
                "  wireguard       : {} peer(s): {added} added, {} removed, {reset} restarted (new pre-shared key), {} kept their sessions",
                c.peers.len(),
                plan.freed.len(),
                plan.kept.iter().filter(|&&k| k).count() - reset
            );
        }
        self.id = Some(id);
    }

    /// Handshake messages, the datapath's events, timers; [`status`] at
    /// most once a second. Returns the next deadline (ns of uptime).
    pub fn step(&mut self, sh: &Shared) -> Option<u64> {
        let next = self.step_inner(sh);
        let now = now_ns();
        if self.cfg.is_some() && now.saturating_sub(self.status_at) >= 1_000_000_000 {
            self.status_at = now;
            *STATUS.lock() = self.status_json(sh);
            *LINES.lock() = self.status_text(sh);
        }
        next
    }

    fn step_inner(&mut self, sh: &Shared) -> Option<u64> {
        let (Some(id), Some(checker), Some(cfg)) = (&self.id, &mut self.checker, &self.cfg) else {
            return None;
        };
        let wg = &sh.wg;
        let now = now_ns();
        let mut rng = KernelRng;
        let port = cfg.listen_port;
        // Under load (a backlog of handshakes): mac2 required, so a flood
        // from forged addresses costs one cookie reply each, no X25519, and
        // from a real one only `limit`'s rate of it. For a second after: a
        // flood handled quickly leaves short backlogs.
        let backlog = wg.hs_rx.lock().len();
        if backlog > WG_HS_MAX / 4 {
            self.load_until = now + 1_000_000_000;
        }
        let under_load = now < self.load_until;
        for _ in 0..backlog {
            let Some(pkt) = wg.hs_rx.lock().pop_front() else { break };
            let Some(dg) = fwd::udp::parse4(pkt.data()) else { continue };
            let from = (dg.ends.src, dg.ends.sport);
            let msg = &pkt.data()[dg.payload.0..dg.payload.1];
            let mut src = [0u8; 6];
            src[..4].copy_from_slice(&from.0.octets());
            src[4..].copy_from_slice(&from.1.to_be_bytes());
            self.handshakes += 1;
            let kind = wire::classify(msg);
            if matches!(kind, Some(wire::Kind::Initiation | wire::Kind::Response)) {
                match checker.check(msg, &src, now, under_load) {
                    Ok(()) if under_load && !self.limiter.allow(from.0, now) => {
                        self.limited += 1;
                        continue;
                    }
                    Ok(()) => {}
                    Err(Error::NeedCookie) => {
                        let reply = checker.reply(msg, &src, now, &mut rng);
                        self.cookies += 1;
                        send_udp(sh, port, from, &reply);
                        continue;
                    }
                    Err(_) => continue,
                }
            }
            match kind {
                Some(wire::Kind::Initiation) => {
                    let Ok(init) = proto_wg::noise::open_initiation(id, msg) else { continue };
                    let Some(slot) = self
                        .peers
                        .iter()
                        .position(|p| p.as_ref().is_some_and(|p| &p.peer.public_key() == init.remote_public()))
                    else {
                        continue;
                    };
                    let ctl = self.peers[slot].as_mut().expect("found");
                    let mut resp = [0u8; wire::RESPONSE_LEN];
                    let Ok((kp, _)) = ctl.peer.respond(init, new_index(slot as u8), now, &mut rng, &mut resp) else {
                        continue;
                    };
                    let p = &wg.peers[slot];
                    p.set_endpoint(from.0, from.1);
                    p.ring.lock().install(kp);
                    send_udp(sh, port, from, &resp);
                }
                Some(wire::Kind::Response) => {
                    let Some(r) = wire::receiver(msg) else { continue };
                    let slot = (r & 0xff) as usize;
                    let Some(ctl) = self.peers.get_mut(slot).and_then(Option::as_mut) else { continue };
                    let Ok(kp) = ctl.peer.consume_response(id, msg, now) else { continue };
                    let p = &wg.peers[slot];
                    p.set_endpoint(from.0, from.1);
                    p.ring.lock().install(kp);
                    // Confirm the session for the responder at once.
                    send_keepalive(sh, slot as u8);
                }
                Some(wire::Kind::CookieReply) => {
                    let Some(r) = wire::receiver(msg) else { continue };
                    if let Some(ctl) = self.peers.get_mut((r & 0xff) as usize).and_then(Option::as_mut) {
                        let _ = ctl.peer.consume_cookie_reply(msg, now);
                    }
                }
                _ => {}
            }
        }
        // The datapath's events, then the timers.
        let mut next: Option<u64> = None;
        for slot in 0..self.peers.len() {
            let Some(ctl) = self.peers[slot].as_mut() else { continue };
            let p = &wg.peers[slot];
            let take = |f: &core::sync::atomic::AtomicBool| f.swap(false, Relaxed);
            if take(&p.confirmed) {
                ctl.peer.on_session_confirmed(now);
            }
            let (rd, ra) = (take(&p.rx_data), take(&p.rx_any));
            if rd || ra {
                ctl.peer.on_received(rd, now);
            }
            let (td, ta) = (take(&p.tx_data), take(&p.tx_any));
            if td || ta {
                ctl.peer.on_sent(td, now);
            }
            let mut initiate = take(&p.want_handshake).then_some(false);
            while let Some((a, _)) = ctl.peer.poll(now) {
                match a {
                    proto_wg::timers::Action::SendInitiation { retry } => initiate = Some(retry),
                    proto_wg::timers::Action::SendKeepalive => send_keepalive(sh, slot as u8),
                    proto_wg::timers::Action::ZeroKeys => {
                        p.ring.lock().clear();
                    }
                    proto_wg::timers::Action::GiveUp => {}
                }
            }
            if ctl.awaits_clock && crate::wallclock::synced_now().is_some() {
                ctl.awaits_clock = false;
                if !p.ring.lock().usable(now) {
                    initiate = initiate.or(Some(false));
                }
            }
            // The uplink keeps trying while it has no session (the networks
            // have no internet without it), and so does a VPN server's: also once the wall clock comes,
            // and after the timers gave up. At most one initiation per
            // REKEY_TIMEOUT (`Peer::initiate`'s rate limit).
            let kept_up = usize::from(sh.wg.uplink.load(Relaxed)) == slot + 1 || sh.wg.clients.load(Relaxed) >> slot & 1 == 1;
            let down = kept_up && ctl.peer.pending_index().is_none() && !p.ring.lock().usable(now);
            if down {
                initiate = initiate.or(Some(false));
            }
            // Handshakes unanswered, or none possible yet: a name endpoint
            // is looked up again soon (the other site's address changed).
            if let (Some(retry), Some(n)) = (initiate, self.peers[slot].as_mut().and_then(|c| c.by_name.as_mut())) {
                let ms = now / 1_000_000;
                if (retry || p.endpoint().is_none()) && n.lookup.is_none() && ms.saturating_sub(n.asked_ms) >= NAME_RETRY_FAILING_MS {
                    n.next_ms = n.next_ms.min(ms);
                }
            }
            if let (Some(retry), Some(ep)) = (initiate, p.endpoint()) {
                self.initiate(sh, slot, retry, ep, now);
            }
            if let Some(d) = self.peers[slot].as_ref().and_then(|c| c.peer.next_deadline()) {
                next = Some(next.map_or(d, |n| n.min(d)));
            }
            if down {
                let d = now + UPLINK_RETRY_NS;
                next = Some(next.map_or(d, |n| n.min(d)));
            }
        }
        next
    }

    fn initiate(&mut self, sh: &Shared, slot: usize, retry: bool, ep: (Ipv4Addr, u16), now: u64) {
        let (Some(id), Some(cfg)) = (&self.id, &self.cfg) else { return };
        // The timestamp must grow across reboots: the wall clock, or none
        // (the peer initiates; it will). Not the RTC's held time: were it
        // ahead, the peer would refuse the right time after it.
        let Some(t) = crate::wallclock::synced_now() else {
            if !self.warned_clock {
                self.warned_clock = true;
                println!("  wireguard       : no wall clock yet: the router starts no handshake until NTP sets it (peers may)");
            }
            if let Some(ctl) = self.peers.get_mut(slot).and_then(Option::as_mut) {
                ctl.awaits_clock = true;
            }
            return;
        };
        let ts = proto_wg::Tai64n::from_unix(t.secs().max(0) as u64, t.0.rem_euclid(1_000_000_000) as u32);
        let Some(ctl) = self.peers.get_mut(slot).and_then(Option::as_mut) else { return };
        let mut msg = [0u8; wire::INITIATION_LEN];
        if ctl
            .peer
            .initiate(id, new_index(slot as u8), &ts, retry, now, &mut KernelRng, &mut msg)
            .is_ok()
        {
            send_udp(sh, cfg.listen_port, ep, &msg);
        }
    }

    /// The peers' slots in config order (slots follow public keys, not
    /// the order).
    fn in_config_order(&self) -> Vec<usize> {
        let Some(cfg) = &self.cfg else { return Vec::new() };
        cfg.peers
            .iter()
            .filter_map(|p| self.peers.iter().position(|c| c.as_ref().is_some_and(|c| c.peer.public_key() == p.public_key)))
            .collect()
    }

    /// For the CLI's `status`: the tunnel, then one line per peer.
    fn status_text(&self, sh: &Shared) -> Vec<String> {
        let (Some(cfg), Some(id)) = (&self.cfg, &self.id) else { return Vec::new() };
        let wg = &sh.wg;
        let now = now_ns();
        let mut out = alloc::vec![alloc::format!(
            "wg0      : udp {}, {}/{}, public key {}, {} peer(s), {} handshake message(s), {} cookie(s)",
            cfg.listen_port,
            cfg.addr,
            cfg.prefix,
            config::schema::WgKey(id.public_key()),
            cfg.peers.len(),
            self.handshakes,
            self.cookies
        )];
        let fragments = wg.rx_fragments.load(Relaxed);
        if fragments > 0 {
            out.push(alloc::format!(
                "  {fragments} fragmented message(s) dropped: a peer's MTU is too large for the path to here"
            ));
        }
        for i in self.in_config_order() {
            let Some(c) = &self.peers[i] else { continue };
            let p = &wg.peers[i];
            out.push(alloc::format!(
                "  peer {:<10}: {}, {}, rx {} / tx {} bytes",
                c.name,
                p.endpoint().map_or(String::from("no endpoint"), |(a, port)| alloc::format!("at {a}:{port}"))
                    + &c.by_name.as_ref().map_or(String::new(), |n| alloc::format!(" ({}:{})", n.name, n.port)),
                c.peer
                    .last_handshake()
                    .map_or(String::from("no handshake"), |t| alloc::format!("handshake {} s ago", now.saturating_sub(t) / 1_000_000_000)),
                p.rx_bytes.load(Relaxed),
                p.tx_bytes.load(Relaxed)
            ));
        }
        out
    }

    /// DNS queries for endpoints given as names, due now (`svc` hands them
    /// to the resolver as from [`SELF_CLIENT`]).
    pub fn lookups(&mut self, now_ms: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for c in self.peers.iter_mut().flatten() {
            let Some(n) = c.by_name.as_mut() else { continue };
            // A lookup still out at its deadline is replaced (its answer
            // would be ignored: unknown id).
            if now_ms < n.next_ms {
                continue;
            }
            let id = self.next_lookup_id;
            self.next_lookup_id = self.next_lookup_id.wrapping_add(1).max(1);
            n.lookup = Some(id);
            n.asked_ms = now_ms;
            n.next_ms = now_ms + NAME_RETRY_MS;
            out.push(proto_dns::wire::build_query(id, &n.name, proto_dns::wire::TYPE_A));
        }
        out
    }

    /// When the next name lookup is due (ms), for the caller's wakeup.
    pub fn next_lookup_ms(&self) -> Option<u64> {
        self.peers.iter().flatten().filter_map(|c| c.by_name.as_ref()).map(|n| n.next_ms).min()
    }

    /// The resolver's answer to one of [`Wg::lookups`]: a new address
    /// (`proto_wg::endpoint::pick`) becomes the peer's endpoint and starts
    /// a handshake: the server there has no session of ours.
    pub fn dns_answer(&mut self, sh: &Shared, data: &[u8], now_ms: u64) {
        use proto_dns::wire as dns;
        let Ok(h) = dns::Header::parse(data) else { return };
        let Some((slot, c)) = self
            .peers
            .iter_mut()
            .enumerate()
            .find_map(|(i, c)| Some((i, c.as_mut().filter(|c| c.by_name.as_ref().is_some_and(|n| n.lookup == Some(h.id)))?)))
        else {
            return;
        };
        let Some(n) = c.by_name.as_mut() else { return };
        n.lookup = None;
        let recs = dns::records(data).unwrap_or_default();
        let p = &sh.wg.peers[slot];
        let connected = p.ring.lock().usable(now_ns());
        let addr = proto_wg::endpoint::pick(n.addr, &dns::answer_ipv4s(data, &recs), connected);
        let Some(a) = addr.filter(|_| h.rcode() == dns::RCODE_NOERROR) else {
            if !n.warned {
                println!("  wireguard       : peer {}: cannot resolve {} (rcode {}), trying again", c.name, n.name, h.rcode());
                n.warned = true;
            }
            return;
        };
        n.warned = false;
        let ttl = recs.iter().filter(|r| r.section == 0 && r.rtype == dns::TYPE_A).map(|r| r.ttl).min().unwrap_or(0);
        n.next_ms = now_ms + (u64::from(ttl) * 1000).clamp(NAME_TTL_MIN_MS, NAME_TTL_MAX_MS);
        if n.addr == Some(a) {
            return;
        }
        n.addr = Some(a);
        p.set_endpoint(a, n.port);
        println!("  wireguard       : peer {}: {} is {a}", c.name, n.name);
        p.flag(&p.want_handshake, sh.wg.kick);
        self.status_at = 0;
    }

    /// For `/api/status`: per peer (name, endpoint, last handshake age in
    /// s, rx, tx bytes), and the counters.
    pub fn status_json(&self, sh: &Shared) -> String {
        let wg = &sh.wg;
        let now = now_ns();
        let peers: Vec<String> = self
            .in_config_order()
            .into_iter()
            .filter_map(|i| Some((i, self.peers[i].as_ref()?)))
            .map(|(i, c)| {
                let p = &wg.peers[i];
                alloc::format!(
                    "{{\"name\":{},\"endpoint\":{},\"endpoint_name\":{},\"handshake_s\":{},\"rx_bytes\":{},\"tx_bytes\":{},\"session\":{},\"uplink\":{}}}",
                    proto_http::json_str(&c.name),
                    p.endpoint().map_or(String::from("null"), |(a, port)| alloc::format!("\"{a}:{port}\"")),
                    c.by_name.as_ref().map_or(String::from("null"), |n| proto_http::json_str(&alloc::format!("{}:{}", n.name, n.port))),
                    c.peer.last_handshake().map_or(String::from("null"), |t| alloc::format!("{}", now.saturating_sub(t) / 1_000_000_000)),
                    p.rx_bytes.load(Relaxed),
                    p.tx_bytes.load(Relaxed),
                    p.ring.lock().usable(now),
                    usize::from(wg.uplink.load(Relaxed)) == i + 1
                )
            })
            .collect();
        let n = |a: &core::sync::atomic::AtomicU64| a.load(Relaxed);
        let (key, addr) = match (&self.id, &self.cfg) {
            (Some(id), Some(c)) => (
                alloc::format!("\"{}\"", config::schema::WgKey(id.public_key())),
                alloc::format!("\"{}/{}\"", c.addr, c.prefix),
            ),
            _ => (String::from("null"), String::from("null")),
        };
        alloc::format!(
            "{{\"on\":{},\"port\":{},\"public_key\":{key},\"address\":{addr},\"mtu\":{},\"peers\":[{}],\"handshakes\":{},\"cookies\":{},\"bad\":{},\"src\":{},\"replay\":{},\"decrypt\":{},\"unknown\":{},\"hs_dropped\":{},\"hs_limited\":{},\"fragments\":{},\"no_peer\":{},\"no_key\":{},\"no_endpoint\":{},\"tunnel_drops\":{}}}",
            wg.on(),
            wg.listen_port.load(Relaxed),
            wg.mtu.load(Relaxed),
            peers.join(","),
            self.handshakes,
            self.cookies,
            n(&wg.rx_bad),
            n(&wg.rx_src),
            n(&wg.rx_replay),
            n(&wg.rx_decrypt),
            n(&wg.rx_unknown),
            n(&wg.hs_dropped),
            self.limited,
            n(&wg.rx_fragments),
            n(&wg.tx_no_peer),
            n(&wg.tx_no_key),
            n(&wg.tx_no_endpoint),
            crate::net::datapath::TUNNEL_DROPS.load(Relaxed)
        )
    }
}

impl Default for Wg {
    fn default() -> Self {
        Self::new()
    }
}

/// `/api/status` `wg` (null without `[wireguard]`), refreshed by the
/// services task.
static STATUS: spin::Mutex<String> = spin::Mutex::new(String::new());

/// The CLI's lines (empty without `[wireguard]`).
static LINES: spin::Mutex<Vec<String>> = spin::Mutex::new(Vec::new());

pub fn status_lines() -> Vec<String> {
    LINES.lock().clone()
}

pub fn status() -> String {
    let s = STATUS.lock();
    if s.is_empty() { String::from("null") } else { s.clone() }
}

/// A handshake message from the listen port on the WAN.
fn send_udp(sh: &Shared, port: u16, to: (Ipv4Addr, u16), payload: &[u8]) {
    let Some(src) = sh.wg.wan() else { return };
    let e = crate::net::local::Ends::V4(fwd::udp::Ends { src, dst: to.0, sport: port, dport: to.1 });
    crate::net::local::send(sh, crate::net::datapath::WAN, &e, fwd::udp::TTL, payload);
}

/// A keepalive (an empty transport message) to the peer in `slot`,
/// sealed in order with its data as the WAN qdisc releases it.
fn send_keepalive(sh: &Shared, slot: u8) {
    let Some(dp) = crate::net::stack::datapath() else { return };
    let Some(mut pkt) = PacketBuf::alloc() else { return };
    pkt.set_len(ETH_HDR);
    let d = pkt.data_mut();
    d.fill(0);
    d[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    dp.send_tunnel(Some(slot), pkt);
    let _ = sh;
}

use crate::config;
