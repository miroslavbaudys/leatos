//! SNTP client glue (`proto_sntp`): sets `crate::wallclock`.
//!
//! - Servers: `time.ntp_servers` (boot argument `ntp=a,b`). Names are
//!   resolved through the router's own DNS forwarder (`LanServices`
//!   hands our queries to its resolver as if from a client, with the
//!   [`SELF_CLIENT`] address, and routes the answers back here), so they
//!   share its cache, upstreams and port rules. IPv4 literals need no
//!   lookup.
//! - Transport: one UDP socket on the WAN interface, bound at a random port
//!   in 60000–60999 (router-local, never mistaken for NAT or a port
//!   forward; the forwarder lets replies in only to bound client ports,
//!   `shared::CLIENT_PORTS`; DNS upstream queries use 61000–65535).
//! - Starts once the WAN has a lease (DNS upstreams known).
//! - Drives `wallclock::RtcSync` (keeps the battery-backed RTC aligned
//!   with the wall clock), from boot on, WAN or not.
//! - [`Ntp::answer`]: the NTP server for the networks (`time.serve`;
//!   `LanServices` receives on UDP 123): from the disciplined clock, once
//!   synced (`proto_sntp::server`). The receive timestamp is taken when
//!   `svc` reads the request, so time spent queued toward `svc` counts
//!   as network delay (half of it as offset error). Before the first
//!   sync it serves the RTC's time while `wallclock` holds it.

use crate::{config, println, timer, wallclock};
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use proto_dns::wire;
use proto_sntp::packet::{LEN, PORT};
use proto_sntp::{Client, Correction, Sample, server};

/// The "client" address our own DNS lookups carry inside the resolver.
pub const SELF_CLIENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1);
/// Retry an unresolved name after this long; re-resolve resolved ones
/// after [`RESOLVE_EVERY_MS`] (pool names rotate).
const RETRY_RESOLVE_MS: u64 = 30_000;
const RESOLVE_EVERY_MS: u64 = 3_600_000;
/// Nobody answers: names are looked up again this long after the last time
/// (their servers may have moved).
const RESOLVE_LOST_MS: u64 = 300_000;
/// Requests lost in a row that count as nobody answering.
const LOST_MANY: u64 = 8;
/// Addresses used of one name.
const MAX_ADDRS: usize = 8;
/// Rate changes the log reports (ppb).
const LOG_FREQ_PPB: u64 = 5_000;

struct Server {
    name: String,
    /// All its addresses: when one is dead the client asks the next.
    addrs: Vec<IpAddr>,
    /// The id of our lookup in flight, if any.
    lookup: Option<u16>,
    next_lookup_ms: u64,
    resolved_ms: u64,
}

pub struct Ntp {
    servers: Vec<Server>,
    client: Client<IpAddr>,
    /// The client port on the WAN (`net::local`, `CLIENT_PORTS`).
    port: u16,
    wan_up: bool,
    next_id: u16,
    synced_once: bool,
    /// The rate last logged (ppb).
    freq_logged: i64,
    /// NTP requests answered, and ignored (not synced, serving off, not a
    /// client request).
    served: u64,
    ignored: u64,
    /// The client's (received, lost) counts at the last answer.
    answered: (u64, u64),
    rtc: wallclock::RtcSync,
}

/// What the status page shows.
pub struct Status {
    pub servers: Vec<String>,
    pub server: Option<IpAddr>,
    pub synced: Option<Sample>,
    pub interval_s: u64,
    /// The counter's rate error (ppb).
    pub freq_ppb: i64,
    /// Steady samples skipped for their delay.
    pub skipped: u64,
    /// LAN NTP requests answered and ignored.
    pub served: u64,
    pub ignored: u64,
}

fn now_ns() -> u64 {
    timer::uptime().as_nanos() as u64
}

fn servers_from_config() -> Vec<Server> {
    config::ntp_servers()
        .into_iter()
        .map(|name| Server {
            addrs: name.parse().ok().into_iter().collect(),
            name,
            lookup: None,
            next_lookup_ms: 0,
            resolved_ms: 0,
        })
        .collect()
}

impl Ntp {
    pub fn new() -> Self {
        // 60000–60999: router-local, apart from the DNS upstream ports;
        // on the WAN through the router's own UDP (`net::local`).
        let port = 60_000 + (crate::entropy::u64() % 1_000) as u16;
        crate::net::local::bind(crate::net::datapath::WAN, port);
        crate::net::shared::CLIENT_PORTS.open(port);
        let servers = servers_from_config();
        if servers.is_empty() {
            println!("  ntp             : off (no servers)");
        }
        Ntp {
            servers,
            client: Client::new(crate::entropy::u64),
            port,
            wan_up: false,
            next_id: (timer::ticks() as u16) | 1,
            synced_once: false,
            freq_logged: 0,
            served: 0,
            ignored: 0,
            answered: (0, 0),
            rtc: wallclock::RtcSync::new(),
        }
    }

    /// The config changed: new server list, start over (the clock keeps
    /// its value until the next sync, and the networks are served from it).
    pub fn reconfigure(&mut self) {
        let names: Vec<String> = config::ntp_servers();
        if names.iter().eq(self.servers.iter().map(|s| &s.name)) {
            return;
        }
        self.servers = servers_from_config();
        self.client.set_servers(&[]);
        self.client.restart(now_ns());
        self.answered = (0, 0);
        println!("  ntp             : servers [{}]", names.join(", "));
    }

    /// The WAN lease came or went.
    pub fn set_wan(&mut self, up: bool) {
        if up && !self.wan_up {
            println!(
                "  ntp             : asking [{}]",
                self.servers
                    .iter()
                    .map(|s| s.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        self.wan_up = up;
        if !up {
            self.client.set_servers(&[]);
        }
    }

    /// DNS queries to hand to the resolver now (as from [`SELF_CLIENT`]).
    pub fn lookups(&mut self, now_ms: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if !self.wan_up {
            return out;
        }
        for i in 0..self.servers.len() {
            let s = &self.servers[i];
            // A lookup still in flight at its deadline is given up on and
            // replaced (the reply would be ignored: unknown id).
            if now_ms < s.next_lookup_ms || s.name.parse::<IpAddr>().is_ok() {
                continue;
            }
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1).max(1);
            let s = &mut self.servers[i];
            s.lookup = Some(id);
            s.next_lookup_ms = now_ms + RETRY_RESOLVE_MS;
            out.push(wire::build_query(id, &s.name, wire::TYPE_A));
        }
        out
    }

    /// The resolver's answer to one of our lookups.
    pub fn dns_answer(&mut self, data: &[u8], now_ms: u64) {
        let Ok(h) = wire::Header::parse(data) else { return };
        let Some(s) = self.servers.iter_mut().find(|s| s.lookup == Some(h.id)) else {
            return;
        };
        s.lookup = None;
        let recs = wire::records(data).unwrap_or_default();
        let addrs: Vec<IpAddr> = wire::answer_ipv4s(data, &recs).into_iter().take(MAX_ADDRS).map(IpAddr::V4).collect();
        if h.rcode() == wire::RCODE_NOERROR && !addrs.is_empty() {
            // The same ones in another order (round robin) are no news.
            if s.addrs.len() != addrs.len() || addrs.iter().any(|a| !s.addrs.contains(a)) {
                let list: Vec<String> = addrs.iter().map(|a| alloc::format!("{a}")).collect();
                println!("  ntp             : {} is {}", s.name, list.join(", "));
                s.addrs = addrs;
            }
            s.resolved_ms = now_ms;
            s.next_lookup_ms = now_ms + RESOLVE_EVERY_MS;
        } else if s.addrs.is_empty() {
            println!("  ntp             : cannot resolve {} (rcode {})", s.name, h.rcode());
        }
    }

    /// Receive replies, send due requests, apply new estimates.
    pub fn step(&mut self, sh: &crate::net::shared::Shared) {
        use crate::net::datapath::WAN;
        use crate::net::local::{self, Ends};
        self.rtc.poll();
        if !self.wan_up {
            // Late replies: left there they would keep `svc` awake.
            while local::recv(WAN, self.port).is_some() {}
            return;
        }
        let mut addrs: Vec<IpAddr> = Vec::new();
        for a in self.servers.iter().flat_map(|s| &s.addrs) {
            if !addrs.contains(a) {
                addrs.push(*a);
            }
        }
        self.client.set_servers(&addrs);
        while let Some(d) = local::recv(WAN, self.port) {
            let from = match d.ends {
                Ends::V4(e) => IpAddr::V4(e.src),
                Ends::V6(e) => IpAddr::V6(e.src),
            };
            if d.ends.sport() == PORT {
                self.client.handle(from, &d.payload, now_ns());
            }
        }
        while let Some(req) = self.client.poll(now_ns()) {
            // From the WAN's address toward the server (none: not yet).
            let e = match (local::source(WAN, req.server), req.server) {
                (Some(IpAddr::V4(src)), IpAddr::V4(dst)) => Ends::V4(fwd::udp::Ends { src, dst, sport: self.port, dport: PORT }),
                (Some(IpAddr::V6(src)), IpAddr::V6(dst)) => Ends::V6(fwd::udp::Ends6 { src, dst, sport: self.port, dport: PORT }),
                _ => continue,
            };
            local::send(sh, WAN, &e, fwd::udp::TTL, &req.data[..LEN]);
        }
        let st = self.client.status();
        if st.received != self.answered.0 {
            self.answered = (st.received, st.lost);
        } else if st.lost - self.answered.1 >= LOST_MANY {
            self.answered.1 = st.lost;
            for s in self.servers.iter_mut().filter(|s| s.lookup.is_none()) {
                s.next_lookup_ms = s.next_lookup_ms.min(s.resolved_ms + RESOLVE_LOST_MS);
            }
        }
        if let Some(s) = self.client.take_update() {
            let Some(clock) = self.client.clock() else { return };
            wallclock::set(clock);
            self.rtc.synced(s.stratum);
            let st = self.client.status();
            let stepped = match st.correction {
                Some(Correction::Step(d)) if self.synced_once => Some(d),
                _ => None,
            };
            if !self.synced_once || stepped.is_some() {
                println!(
                    "  ntp             : synced to {} stratum {}, delay {} ms{}: {}",
                    st.server.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                    s.stratum,
                    s.delay / 1_000_000,
                    stepped.map(|d| alloc::format!(", stepped {} ms", d / 1_000_000)).unwrap_or_default(),
                    wallclock::now().map(|t| alloc::format!("{t}")).unwrap_or_default()
                );
            }
            // The rate: when first known, then when it moved.
            if st.freq_ppb.abs_diff(self.freq_logged) >= LOG_FREQ_PPB {
                self.freq_logged = st.freq_ppb;
                let slew = match st.correction {
                    Some(Correction::Slew(d)) => alloc::format!(", slewing {} µs", d / 1000),
                    _ => alloc::string::String::new(),
                };
                println!("  ntp             : counter rate {} ppm{slew}", wallclock::fmt_ppb(st.freq_ppb));
            }
            self.synced_once = true;
        }
    }

    /// When [`Self::step`] or [`Self::lookups`] must run next (ms of uptime).
    pub fn next_deadline_ms(&self) -> Option<u64> {
        if !self.wan_up {
            return None;
        }
        let client = self.client.next_deadline().map(|ns| ns.div_ceil(1_000_000));
        let lookup = self
            .servers
            .iter()
            .filter(|s| s.name.parse::<IpAddr>().is_err())
            .map(|s| s.next_lookup_ms)
            .min();
        match (client, lookup) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// The reply to a LAN client's NTP request read at monotonic `rx`, if
    /// we serve and are synced.
    pub fn answer(&mut self, req: &[u8], rx: u64) -> Option<[u8; LEN]> {
        let reply = self.reply(req, rx);
        match reply {
            Some(_) => self.served += 1,
            None => self.ignored += 1,
        }
        reply
    }

    fn reply(&self, req: &[u8], rx: u64) -> Option<[u8; LEN]> {
        if !config::ntp_serve() {
            return None;
        }
        // `last`, not the status: new servers in the config do not make the
        // time unknown until they answer.
        let (src, clock) = match (self.client.last(), self.client.clock()) {
            (Some((sample, upstream)), Some(clock)) => (server::Source::new(&sample, &clock, server::ref_id(upstream), rx), clock),
            // Not synced yet: the RTC's time, if held (`wallclock::RtcSync`).
            _ => {
                let (m, clock) = (wallclock::holding()?, wallclock::clock()?);
                (server::Source::from_rtc(m.verified.saturating_mul(1_000_000_000), m.stratum, m.coarse, clock.unix_at(rx))?, clock)
            }
        };
        let rx_unix = clock.unix_at(rx);
        server::answer(req, &src, rx_unix, clock.unix_at(now_ns()).max(rx_unix))
    }

    /// When the RTC's next read or write is due (uptime ns): to the
    /// microsecond, unlike [`Self::next_deadline_ms`].
    pub fn rtc_deadline_ns(&self) -> Option<u64> {
        self.rtc.next_deadline_ns()
    }

    pub fn status(&self) -> Status {
        let st = self.client.status();
        Status {
            servers: self.servers.iter().map(|s| s.name.clone()).collect(),
            server: st.server,
            synced: st.synced,
            interval_s: st.interval / 1_000_000_000,
            freq_ppb: st.freq_ppb,
            skipped: st.skipped,
            served: self.served,
            ignored: self.ignored,
        }
    }
}

