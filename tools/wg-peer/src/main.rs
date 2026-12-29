//! WireGuard peers for scripts/wg-test.sh, which do what Linux's never do: on the
//! raw WAN and LAN links of a router in QEMU (`QEMU_NET=lab`: UDP datagrams, one
//! frame each; the router's ports, this side has the next ones).
//!
//! wg-peer config PART                the router's config.toml for a part
//! wg-peer PART WAN_PORT LAN_PORT     run it: a `[PASS]` / `[FAIL]` line per check
//!
//! PART: `packets` (DNS for a host behind a peer, fragments, a handshake flood, a malformed inner packet) or
//! `timers` (expired keys, persistent keepalive, a name with several addresses;
//! 4 minutes, as WireGuard's timers are) or `shaping` (the rate of small packets). The WAN is 203.0.113.0/24: every address
//! but the router's .2 is here (ARP, NTP and DNS too). The keys are fixed: test
//! keys only.

use fwd::wire::checksum;
use proto_wg::noise::{self, Identity};
use proto_wg::session::{self, Keyring};
use proto_wg::wire::{self, Kind};
use proto_wg::{Peer, Tai64n};
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const ROUTER: [u8; 4] = [203, 0, 113, 2];
const ROUTER_WAN: [u8; 6] = [0x52, 0x54, 0, 0, 0, 1];
const ROUTER_LAN: [u8; 6] = [0x52, 0x54, 0, 0, 0, 2];
const MAC: [u8; 6] = [2, 0, 0, 0, 0, 0x0a];
const LAN_HOST: [u8; 4] = [192, 168, 1, 50];
const PORT: u16 = 51820;
const MTU: usize = 1420;
/// Both shapers' rate in part `shaping`, kbit/s: what an emulated CPU (a
/// slow `WG_TEST_FLOOD`) can encrypt, too.
fn shaped() -> u32 {
    if flood_rate() < 10_000 { 1_000 } else { 5_000 }
}
/// Handshakes per second the flood sends (`WG_TEST_FLOOD`).
fn flood_rate() -> u64 {
    std::env::var("WG_TEST_FLOOD").ok().and_then(|v| v.parse().ok()).unwrap_or(30_000)
}

fn wan(host: u8) -> [u8; 4] {
    [203, 0, 113, host]
}

fn rng(out: &mut [u8]) {
    use std::io::Read;
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(out)).expect("/dev/urandom");
}

fn ip4(src: [u8; 4], dst: [u8; 4], proto: u8, tos: u8, body: &[u8]) -> Vec<u8> {
    let mut h = vec![0x45, tos, 0, 0, 0, 7, 0, 0, 64, proto, 0, 0];
    h[2..4].copy_from_slice(&((20 + body.len()) as u16).to_be_bytes());
    h.extend(src);
    h.extend(dst);
    let c = checksum(&h);
    h[10..12].copy_from_slice(&c.to_be_bytes());
    h.extend(body);
    h
}

fn udp(sport: u16, dport: u16, data: &[u8]) -> Vec<u8> {
    let mut u = Vec::from(sport.to_be_bytes());
    u.extend(dport.to_be_bytes());
    u.extend(((8 + data.len()) as u16).to_be_bytes());
    u.extend([0, 0]);
    u.extend(data);
    u
}

fn echo(src: [u8; 4], dst: [u8; 4], seq: u16, len: usize) -> Vec<u8> {
    let mut e = vec![8, 0, 0, 0, 0, 77];
    e.extend(seq.to_be_bytes());
    e.resize(8 + len, 0x55);
    let c = checksum(&e);
    e[2..4].copy_from_slice(&c.to_be_bytes());
    ip4(src, dst, 1, 0, &e)
}

/// A WireGuard message from the router, and the address it went to.
struct Msg {
    to: u8,
    data: Vec<u8>,
}

struct Net {
    wan: UdpSocket,
    wan_to: String,
    lan: UdpSocket,
    lan_to: String,
    /// The addresses of `vpn.example`, and how often it was asked for.
    name: Vec<u8>,
    asked: usize,
}

fn frame(dst: [u8; 6], ethertype: u16, body: &[u8]) -> Vec<u8> {
    let mut f = Vec::from(dst);
    f.extend(MAC);
    f.extend(ethertype.to_be_bytes());
    f.extend(body);
    f.resize(f.len().max(60), 0);
    f
}

impl Net {
    fn new(wan: u16, lan: u16) -> Self {
        let bind = |p: u16| {
            let s = UdpSocket::bind(("127.0.0.1", p + 1)).expect("the link's port");
            s.set_nonblocking(true).expect("nonblocking");
            s
        };
        Net {
            wan: bind(wan),
            wan_to: format!("127.0.0.1:{wan}"),
            lan: bind(lan),
            lan_to: format!("127.0.0.1:{lan}"),
            name: vec![7, 8],
            asked: 0,
        }
    }

    /// A WireGuard message from `host`, whole or in two fragments.
    fn send(&self, host: u8, tos: u8, msg: &[u8], fragments: bool) {
        let u = udp(PORT, PORT, msg);
        if !fragments {
            let _ = self.wan.send_to(&frame(ROUTER_WAN, 0x0800, &ip4(wan(host), ROUTER, 17, tos, &u)), &self.wan_to);
            return;
        }
        let cut = u.len() / 2 / 8 * 8;
        for (at, part) in [(0, &u[..cut]), (cut, &u[cut..])] {
            let mut p = ip4(wan(host), ROUTER, 17, tos, part);
            let more = if at == 0 { 0x2000 } else { 0 };
            p[6..8].copy_from_slice(&((at / 8) as u16 | more).to_be_bytes());
            p[10..12].fill(0);
            let c = checksum(&p[..20]);
            p[10..12].copy_from_slice(&c.to_be_bytes());
            let _ = self.wan.send_to(&frame(ROUTER_WAN, 0x0800, &p), &self.wan_to);
        }
    }

    fn lan_ping(&self, to: [u8; 4], seq: u16) {
        let _ = self.lan.send_to(&frame(ROUTER_LAN, 0x0800, &echo(LAN_HOST, to, seq, 32)), &self.lan_to);
    }

    fn arp(s: &UdpSocket, to: &str, f: &[u8], ours: impl Fn(&[u8]) -> bool) {
        if f.len() >= 42 && f[20..22] == [0, 1] && ours(&f[38..42]) {
            let mut a = Vec::from(&f[14..20]);
            a.extend([0, 2]);
            a.extend(MAC);
            a.extend(&f[38..42]);
            a.extend(&f[22..32]);
            let _ = s.send_to(&frame(f[6..12].try_into().expect("6"), 0x0806, &a), to);
        }
    }

    /// The next WireGuard message within `wait`; ARP, NTP and DNS are
    /// answered on the way.
    fn recv(&mut self, wait: Duration) -> Option<Msg> {
        let end = Instant::now() + wait;
        let mut b = [0u8; 2048];
        loop {
            let mut idle = true;
            if let Ok((n, _)) = self.lan.recv_from(&mut b) {
                idle = false;
                if n >= 42 && b[12..14] == [8, 6] {
                    Self::arp(&self.lan, &self.lan_to, &b[..n], |a| a == LAN_HOST);
                }
            }
            if let Ok((n, _)) = self.wan.recv_from(&mut b) {
                idle = false;
                if n >= 42 && b[12..14] == [8, 6] {
                    Self::arp(&self.wan, &self.wan_to, &b[..n], |a| a[..3] == ROUTER[..3] && a != ROUTER);
                } else if n >= 42 && b[12..14] == [8, 0] && b[14] == 0x45 && b[23] == 17 {
                    let sport = u16::from_be_bytes([b[34], b[35]]);
                    let len = usize::from(u16::from_be_bytes([b[38], b[39]]));
                    let Some(data) = b[..n].get(42..34 + len).map(Vec::from) else { continue };
                    let host = b[33];
                    match u16::from_be_bytes([b[36], b[37]]) {
                        PORT => return Some(Msg { to: host, data }),
                        123 if data.len() >= 48 => self.reply(host, 123, sport, &ntp(&data)),
                        53 => {
                            if let Some(r) = self.dns(&data) {
                                self.reply(host, 53, sport, &r);
                            }
                        }
                        _ => {}
                    }
                }
            }
            if Instant::now() >= end {
                return None;
            }
            if idle {
                std::thread::sleep(Duration::from_micros(200));
            }
        }
    }

    /// Packets of [`shaping`] (`inner` bytes) that wait on the WAN (`up`,
    /// encrypted) or the LAN; ARP is answered.
    fn count(&mut self, up: bool, inner: usize) -> u64 {
        let (mut n, mut b) = (0, [0u8; 2048]);
        while let Ok((len, _)) = self.lan.recv_from(&mut b) {
            Self::arp(&self.lan, &self.lan_to, &b[..len], |a| a == LAN_HOST);
            n += u64::from(!up && len == 14 + inner && b[12..14] == [8, 0] && b[23] == 17);
        }
        while let Ok((len, _)) = self.wan.recv_from(&mut b) {
            Self::arp(&self.wan, &self.wan_to, &b[..len], |a| a[..3] == ROUTER[..3] && a != ROUTER);
            n += u64::from(up && len == 14 + 28 + session::sealed_len(inner, MTU) && b[12..14] == [8, 0]);
        }
        n
    }

    fn reply(&self, host: u8, sport: u16, dport: u16, data: &[u8]) {
        let _ = self.wan.send_to(&frame(ROUTER_WAN, 0x0800, &ip4(wan(host), ROUTER, 17, 0, &udp(sport, dport, data))), &self.wan_to);
    }

    /// `vpn.example` has [`Net::name`]'s addresses in that order, nothing else exists.
    fn dns(&mut self, q: &[u8]) -> Option<Vec<u8>> {
        let mut at = 12;
        while *q.get(at)? != 0 {
            at += 1 + usize::from(q[at]);
        }
        let question = q.get(12..at + 5)?;
        let ours = question[..at - 11].eq_ignore_ascii_case(b"\x03vpn\x07example\0") && question[at - 11..at - 9] == [0, 1];
        let n = if ours { self.name.len() as u8 } else { 0 };
        self.asked += usize::from(ours);
        let mut r = Vec::from(&q[..2]);
        r.extend([0x81, 0x80, 0, 1, 0, n, 0, 0, 0, 0]);
        r.extend(question);
        for &h in self.name.iter().take(usize::from(n)) {
            r.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4]);
            r.extend(wan(h));
        }
        Some(r)
    }
}

fn ntp(q: &[u8]) -> [u8; 48] {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock");
    let secs = (t.as_secs() + 2_208_988_800) as u32;
    let mut stamp = [0u8; 8];
    stamp[..4].copy_from_slice(&secs.to_be_bytes());
    stamp[4..].copy_from_slice(&(((u64::from(t.subsec_nanos())) << 32) / 1_000_000_000).to_be_bytes()[4..]);
    let mut r = [0u8; 48];
    r[0] = 0x24; // no warning, version 4, server
    r[1] = 1;
    r[2] = 6;
    r[3] = 0xec;
    r[12..16].copy_from_slice(b"LAB\0");
    r[16..24].copy_from_slice(&stamp);
    r[24..32].copy_from_slice(&q[40..48]);
    r[32..40].copy_from_slice(&stamp);
    r[40..48].copy_from_slice(&stamp);
    r
}

struct Clock(Instant);

impl Clock {
    fn now(&self) -> u64 {
        self.0.elapsed().as_nanos() as u64 + 1
    }
}

fn stamp() -> Tai64n {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock");
    Tai64n::from_unix(t.as_secs(), t.subsec_nanos())
}

fn private(who: u8) -> [u8; 32] {
    [who; 32]
}

/// One peer at 203.0.113.`host`, 10.99.0.`who` in the tunnel.
struct Side {
    id: Identity,
    peer: Peer,
    ring: Keyring,
    who: u8,
    host: u8,
    index: u32,
}

impl Side {
    fn new(who: u8, host: u8) -> Self {
        let id = Identity::new(private(who));
        let router = Identity::new(private(1)).public_key();
        Side {
            peer: Peer::new(&id, router, None, 0, 1),
            id,
            ring: Keyring::default(),
            who,
            host,
            index: u32::from(who) << 8,
        }
    }

    fn initiation(&mut self, c: &Clock) -> [u8; wire::INITIATION_LEN] {
        let mut m = [0u8; wire::INITIATION_LEN];
        self.index += 1;
        self.peer
            .initiate(&self.id, self.index, &stamp(), true, c.now(), &mut rng, &mut m)
            .expect("initiate");
        m
    }

    fn data(&mut self, inner: &[u8], c: &Clock) -> Vec<u8> {
        let mut b = vec![0u8; session::sealed_len(inner.len(), MTU)];
        b[16..16 + inner.len()].copy_from_slice(inner);
        let s = self.ring.seal(&mut b, inner.len(), MTU, c.now()).expect("seal");
        b.truncate(s.len);
        b
    }

    /// A handshake begun here, confirmed with a keepalive.
    fn connect(&mut self, net: &mut Net, c: &Clock) -> bool {
        for _ in 0..40 {
            let m = self.initiation(c);
            net.send(self.host, 0, &m, false);
            let end = Instant::now() + Duration::from_millis(500);
            while let Some(m) = net.recv(end.saturating_duration_since(Instant::now())) {
                match wire::classify(&m.data) {
                    Some(Kind::Response) if m.to == self.host => {
                        if let Ok(k) = self.peer.consume_response(&self.id, &m.data, c.now()) {
                            self.ring.install(k);
                            let k = self.data(&[], c);
                            net.send(self.host, 0, &k, false);
                            return true;
                        }
                    }
                    Some(Kind::CookieReply) if m.to == self.host => {
                        let _ = self.peer.consume_cookie_reply(&m.data, c.now());
                    }
                    _ => {}
                }
            }
        }
        false
    }

    /// Answer the router's initiation, if `m` is one for this peer.
    fn answer(&mut self, net: &Net, m: &Msg, c: &Clock) -> bool {
        if wire::classify(&m.data) != Some(Kind::Initiation) {
            return false;
        }
        let Ok(init) = noise::open_initiation(&self.id, &m.data) else { return false };
        let mut r = [0u8; wire::RESPONSE_LEN];
        self.index += 1;
        let Ok((k, _)) = self.peer.respond(init, self.index, c.now(), &mut rng, &mut r) else { return false };
        self.ring.install(k);
        net.send(m.to, 0, &r, false);
        true
    }

    /// The inner packet of a transport message for this peer.
    fn open(&mut self, m: &mut Msg, c: &Clock) -> Option<Vec<u8>> {
        let (o, _) = self.ring.open(&mut m.data, c.now()).ok()?;
        Some(m.data[o.data].to_vec())
    }

    /// Does the router answer `src`'s question for `router.home.arpa`, from
    /// the address asked?
    fn asks(&mut self, src: [u8; 4], net: &mut Net, c: &Clock) -> bool {
        let to = [10, 99, 0, 1];
        let q = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x06router\x04home\x04arpa\0\0\x01\0\x01";
        let m = self.data(&ip4(src, to, 17, 0, &udp(40_053, 53, q)), c);
        net.send(self.host, 0, &m, false);
        let end = Instant::now() + Duration::from_secs(2);
        while let Some(mut m) = net.recv(end.saturating_duration_since(Instant::now())) {
            if self.open(&mut m, c).is_some_and(|p| {
                // Without the tunnel's padding.
                let p = &p[..p.len().min(usize::from(p.get(3).copied().unwrap_or(0)))];
                p.len() > 32 && p[9] == 17 && p[12..16] == to && p[16..20] == src && p[28..30] == q[..2] && p.ends_with(&to)
            }) {
                return true;
            }
        }
        false
    }

    /// Does the router answer a ping in the tunnel?
    fn ping(&mut self, net: &mut Net, c: &Clock, seq: u16, len: usize, fragments: bool) -> bool {
        let e = echo([10, 99, 0, self.who], [10, 99, 0, 1], seq, len);
        let m = self.data(&e, c);
        net.send(self.host, 0, &m, fragments);
        let end = Instant::now() + Duration::from_secs(1);
        while let Some(mut m) = net.recv(end.saturating_duration_since(Instant::now())) {
            if self.open(&mut m, c).is_some_and(|p| p.len() >= 28 && p[20] == 0 && p[26..28] == seq.to_be_bytes()) {
                return true;
            }
        }
        false
    }
}

struct Report(bool);

impl Report {
    fn check(&mut self, name: &str, ok: bool) {
        println!("  [{}] {name}", if ok { "PASS" } else { "FAIL" });
        self.0 &= ok;
    }

    fn need(&self, name: &str, ok: bool) {
        if !ok {
            println!("INVALID: {name}");
            std::process::exit(3);
        }
    }
}

fn packets(net: &mut Net, c: &Clock, r: &mut Report) {
    let mut a = Side::new(2, 3);
    r.need("no session", a.connect(net, c));
    r.need("no ping through the tunnel", a.ping(net, c, 1, 1000, false));

    println!("== DNS over UDP at the router's tunnel address");
    r.need("no answer for the peer itself", a.asks([10, 99, 0, 2], net, c));
    r.check("a host behind the peer gets its answer", a.asks([192, 168, 50, 10], net, c));

    println!("== fragments");
    println!("        a fragmented datagram is {}", if a.ping(net, c, 2, 1000, true) { "answered" } else { "lost" });

    let flood = flood_rate();
    println!("== a handshake flood from one address ({flood}/s, valid cookie, unknown key)");
    let quiet = handshakes(&mut a, net, c);
    r.need("handshakes without the flood", quiet.0 == quiet.1);
    // Load first, for a cookie.
    let mut f = Side::new(9, 10);
    let mut m = f.initiation(c);
    let mut cookie = false;
    for _ in 0..50 {
        for _ in 0..200 {
            net.send(f.host, 0, &m, false);
        }
        while let Some(x) = net.recv(Duration::from_millis(5)) {
            cookie |= x.to == f.host && f.peer.consume_cookie_reply(&x.data, c.now()).is_ok();
        }
        if cookie {
            break;
        }
    }
    r.need("no cookie reply under load", cookie);
    m = f.initiation(c); // with mac2 now
    let (stop, sent) = (AtomicBool::new(false), AtomicU64::new(0));
    let (sock, to) = (net.wan.try_clone().expect("clone"), net.wan_to.clone());
    let wire = frame(ROUTER_WAN, 0x0800, &ip4(wan(f.host), ROUTER, 17, 0, &udp(PORT, PORT, &m)));
    let (got, secs) = std::thread::scope(|s| {
        s.spawn(|| {
            let t = Instant::now();
            while !stop.load(Relaxed) {
                if sent.load(Relaxed) > t.elapsed().as_micros() as u64 * flood / 1_000_000 {
                    std::thread::sleep(Duration::from_micros(100));
                } else if sock.send_to(&wire, &to).is_ok() {
                    sent.fetch_add(1, Relaxed);
                }
            }
        });
        let t = Instant::now();
        std::thread::sleep(Duration::from_millis(300));
        let got = handshakes(&mut a, net, c);
        stop.store(true, Relaxed);
        (got, t.elapsed().as_secs_f64())
    });
    let rate = sent.load(Relaxed) as f64 / secs;
    println!("        {rate:.0}/s sent; {} of {} handshakes of another peer answered", got.0, got.1);
    r.need("no flood", rate > flood as f64 / 2.0);
    r.check("another peer's handshakes are answered during it", got.0 * 10 >= got.1 * 8);
    std::thread::sleep(Duration::from_millis(500));

    println!("== a malformed inner packet, congestion marked outside");
    r.need("no session", a.connect(net, c));
    for (what, first, len) in [("header length 60 of 20 bytes", 0x4f, 20), ("total length 1", 0x45, 1), ("header length 0", 0x40, 20)] {
        let mut p = echo([10, 99, 0, 2], [10, 99, 0, 1], 9, 4);
        (p[0], p[1], p[3]) = (first, 1, len);
        let m = a.data(&p, c);
        net.send(a.host, 3, &m, false);
        let ok = a.ping(net, c, 3, 32, false);
        r.check(&format!("the router survives one with {what}"), ok);
        if !ok {
            break;
        }
    }
}

/// The tunnel's packets cost the WAN their outer frame: 5,150 packets/s with 96 bytes of inner
/// packet are 7 Mbit/s of WAN frames (170 bytes), but only 4.5 as inner ones (110), so a shaper
/// of 5 Mbit/s that charges those lets all of them through.
fn shaping(net: &mut Net, c: &Clock, r: &mut Report) {
    let shaped = shaped();
    let pps = u64::from(shaped) * 103 / 100;
    const INNER: usize = 96;
    const OUTER: usize = 170;
    const SECS: u64 = 4;
    let mut a = Side::new(2, 3);
    r.need("no session", a.connect(net, c));
    r.need("no ping through the tunnel", a.ping(net, c, 1, 32, false));
    let data = [0u8; INNER - 28];
    for up in [true, false] {
        println!("== {} through the tunnel", if up { "an upload" } else { "a download" });
        let (peer, u) = ([10, 99, 0, 2], udp(20_000, 9, &data));
        let p = if up { ip4(LAN_HOST, peer, 17, 0, &u) } else { ip4(peer, LAN_HOST, 17, 0, &u) };
        let (t, mut sent, mut got) = (Instant::now(), 0u64, 0u64);
        // Counted from 1 s on, past the burst.
        let mut from = None;
        while t.elapsed() < Duration::from_secs(SECS) {
            while sent < t.elapsed().as_micros() as u64 * pps / 1_000_000 {
                if up {
                    let _ = net.lan.send_to(&frame(ROUTER_LAN, 0x0800, &p), &net.lan_to);
                } else {
                    let m = a.data(&p, c);
                    net.send(a.host, 0, &m, false);
                }
                sent += 1;
            }
            got += net.count(up, INNER);
            if from.is_none() && t.elapsed() > Duration::from_secs(1) {
                from = Some((Instant::now(), got));
            }
        }
        let (since, before) = from.expect("over 1 s");
        let kbit = |n: u64, s: f64| (n as f64 * OUTER as f64 * 8.0 / 1000.0 / s) as u32;
        let (offered, carried) = (kbit(sent, SECS as f64), kbit(got - before, since.elapsed().as_secs_f64()));
        println!("        {offered} kbit/s of WAN frames offered, {carried} passed, {shaped} allowed");
        r.need("too few packets sent or passed", offered > shaped * 5 / 4 && carried > shaped / 2);
        r.check("the shaper counts the tunnel's own bytes", carried <= shaped * 21 / 20);
    }
}

/// 25 handshakes, one each 100 ms: answered, tried. A cookie is used for the next.
fn handshakes(a: &mut Side, net: &mut Net, c: &Clock) -> (u32, u32) {
    while net.recv(Duration::ZERO).is_some() {}
    let mut ok = 0;
    for _ in 0..25 {
        let m = a.initiation(c);
        net.send(a.host, 0, &m, false);
        let end = Instant::now() + Duration::from_millis(100);
        let mut answered = false;
        while let Some(m) = net.recv(end.saturating_duration_since(Instant::now())) {
            if m.to != a.host {
                continue;
            }
            match wire::classify(&m.data) {
                Some(Kind::CookieReply) => {
                    if a.peer.consume_cookie_reply(&m.data, c.now()).is_ok() {
                        let again = a.initiation(c);
                        net.send(a.host, 0, &again, false);
                    }
                }
                Some(Kind::Response) => answered |= a.peer.consume_response(&a.id, &m.data, c.now()).is_ok(),
                _ => {}
            }
        }
        ok += u32::from(answered);
    }
    (ok, 25)
}

fn timers(net: &mut Net, c: &Clock, r: &mut Report) {
    let (mut idle, mut nat, mut named) = (Side::new(3, 5), Side::new(4, 6), Side::new(5, 7));
    let t0 = Instant::now();
    let at = |s: u64| t0 + Duration::from_secs(s);
    // The peer with a keepalive and an endpoint, and the one with a name:
    // the router begins.
    let (mut nat_up, mut named_up) = (None, None);
    while Instant::now() < at(40) && (nat_up.is_none() || named_up.is_none()) {
        let Some(m) = net.recv(Duration::from_millis(200)) else { continue };
        if nat.answer(net, &m, c) {
            nat_up = Some(t0.elapsed());
        } else if named.answer(net, &m, c) {
            named_up = Some(t0.elapsed());
        }
    }
    r.check("a peer with a keepalive is connected without traffic", nat_up.is_some());
    r.need("no handshake with the peer by name", named_up.is_some());
    // The router as responder: it does not renew the keys by itself.
    r.need("no session (idle)", idle.connect(net, c));
    r.need("no session (keepalive)", nat.connect(net, c));
    let up = Instant::now();
    net.name = vec![8, 7];
    let mut asked = net.asked;

    // Events of the timeline, in order.
    let (mut keepalives, mut rotated, mut moved) = (0, None, None);
    let mut change_at = None;
    let (mut idle_init, mut idle_ping, mut nat_init) = (false, false, None);
    let mut next_ping = up + Duration::from_secs(185);
    while up.elapsed() < Duration::from_secs(240) {
        // After the rotated answer: where do the tunnel's packets go?
        if rotated.is_none() && change_at.is_none() && net.asked > asked {
            change_at = Some(Instant::now() + Duration::from_secs(1));
        }
        if change_at.is_some_and(|t| Instant::now() >= t) && rotated.is_none() {
            net.lan_ping([10, 99, 0, named.who], 1);
            change_at = Some(Instant::now() + Duration::from_secs(1));
        }
        if up.elapsed() > Duration::from_secs(185) && !idle_ping && Instant::now() >= next_ping {
            net.lan_ping([10, 99, 0, idle.who], 1);
            next_ping = Instant::now() + Duration::from_secs(1);
        }
        if idle_ping && nat_init.is_some() && moved.is_some() {
            break;
        }
        let Some(mut m) = net.recv(Duration::from_millis(100)) else { continue };
        if named.open(&mut m, c).is_some_and(|p| !p.is_empty()) && rotated.is_none() {
            rotated = Some(m.to);
            asked = net.asked;
            net.name = vec![9];
            // Heard again: the session goes on.
            let k = named.data(&[], c);
            net.send(m.to, 0, &k, false);
        } else if nat.open(&mut m, c).is_some() {
            keepalives += 1;
        } else if idle.open(&mut m, c).is_some_and(|p| !p.is_empty()) {
            idle_ping = true;
        } else if m.to == nat.host && nat.answer(net, &m, c) {
            nat_init.get_or_insert(up.elapsed().as_secs());
        } else if m.to == idle.host && idle.answer(net, &m, c) {
            idle_init = true;
        } else if m.to == 9 && named.answer(net, &m, c) {
            moved.get_or_insert(up.elapsed().as_secs());
        }
    }
    println!("== a name with several addresses");
    r.need("the name was not looked up again", rotated.is_some());
    r.check("the same addresses in another order change nothing", rotated == Some(7));
    r.need("nor a third time", net.asked > asked);
    r.check("a handshake with the new address when the old one is gone", moved.is_some());
    println!("== a key older than 180 s");
    r.check("a packet for the peer starts a handshake", idle_init);
    r.check("and the next ones arrive", idle_ping);
    println!("== persistent keepalive, the peer silent");
    println!("        {keepalives} keepalives, a handshake after {nat_init:?} s");
    r.need("no keepalives", keepalives >= 5);
    r.check("a handshake once the key has expired", nat_init.is_some_and(|t| (180..=230).contains(&t)));
}

fn router_config(part: &str) {
    let key = config::WgKey(private(1));
    println!("version = 2\n\n[wan]\nmode = \"static\"\n[wan.static]\nipv4 = \"203.0.113.2/24\"\ngateway = \"203.0.113.1\"\n");
    println!("[[network]]\nname = \"lan\"\nipv4 = \"192.168.1.1/24\"\n\n[time]\nntp_servers = [\"203.0.113.1\"]\n");
    if part == "shaping" {
        let kbit = shaped();
        println!("[shaping]\nup_kbit = {kbit}\ndown_kbit = {kbit}\n");
    }
    println!("[dns]\nupstreams = [\"203.0.113.1\"]\n\n[wireguard]\nprivate_key = \"{key}\"\naddress = \"10.99.0.1/24\"\n");
    let peer = |who: u8, extra: &str| {
        let public = config::WgKey(noise::public_key(&private(who)));
        // Peer 2 is a site: hosts behind it.
        let site = if who == 2 { ", \"192.168.50.0/24\"" } else { "" };
        println!("[[wireguard.peer]]\nname = \"p{who}\"\npublic_key = \"{public}\"\nallowed_ips = [\"10.99.0.{who}\"{site}]\n{extra}");
    };
    if part != "timers" {
        peer(2, "");
    } else {
        peer(3, "");
        peer(4, "endpoint = \"203.0.113.6:51820\"\nkeepalive = 25\n");
        peer(5, "endpoint = \"vpn.example:51820\"\n");
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (part, w, l) = match args[..] {
        ["config", part @ ("packets" | "timers" | "shaping")] => return router_config(part),
        [part @ ("packets" | "timers" | "shaping"), w, l] => (part, w.parse().expect("port"), l.parse().expect("port")),
        _ => {
            eprintln!("usage: wg-peer config PART | wg-peer PART WAN_PORT LAN_PORT (PART: packets, timers, shaping)");
            std::process::exit(2);
        }
    };
    let (mut net, c, mut r) = (Net::new(w, l), Clock(Instant::now()), Report(true));
    match part {
        "packets" => packets(&mut net, &c, &mut r),
        "shaping" => shaping(&mut net, &c, &mut r),
        _ => timers(&mut net, &c, &mut r),
    }
    std::process::exit(i32::from(!r.0));
}
