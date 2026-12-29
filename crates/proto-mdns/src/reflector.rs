//! The filtered reflector (docs/mdns.md §3).
//!
//! A [`Rule`] makes the services of one network (`from`) discoverable on
//! others (`to`): queries for them go `to` → `from`, answers and
//! announcements `from` → `to`. Each copy is rebuilt with only the
//! questions and records the rules allow:
//! - names under an allowed service type (`<instance>._ipp._tcp.local`,
//!   `_ipp._tcp.local`, subtypes);
//! - names of hosts learned from allowed SRV records (their A/AAAA/NSEC),
//!   per source network and service type, for 75 min. A host is a name in
//!   `.local` without a service label, and good for those types only;
//! - PTR records that lead to an allowed service and SRV records that lead
//!   to a host; no other record that points somewhere (CNAME);
//! - never link-local addresses (169.254/16, fe80::/10);
//! - never a host name in use on the target network (an address said for it
//!   there in the last 75 min, no goodbye since): a device must not take
//!   over the `.local` name of a host on another network. A name not heard
//!   there since the start is not known.
//!
//! Questions lose the QU bit (answers come back by multicast, so they can
//! be reflected), queries lose their authority section (probes become plain
//! questions: a name in use on the other network is still defended) and
//! additional records. Received messages are dropped when they come from a
//! port other than 5353 (legacy unicast, not handled), from outside the
//! network's subnet (IPv6: link-local or the network's /64s) or from the
//! router itself, when the source network is over its rate, and when they
//! equal a message sent within the last second (another reflector echoing
//! ours). Each copy goes out in the family its message came in on
//! ([`Output::v6`]: to ff02::fb instead of 224.0.0.251).

use alloc::vec::Vec;
use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::shared::{Bucket, is_host_name, is_host_type, is_own_nsec, make_room};
use crate::wire::{
    CLASS_IN, CLASS_TOP_BIT, Message, Name, PORT, Rdata, Record, TYPE_A, TYPE_AAAA, TYPE_ANY, TYPE_NSEC, TYPE_PTR, TYPE_SRV,
    nsec_bitmap, nsec_types,
};

/// Index of a network in [`Config::nets`].
pub type NetId = usize;

/// Messages per second a network may send through the reflector, and the
/// burst it may use up at once (a device joining announces many services).
pub const RATE_PER_SEC: u64 = 50;
pub const BURST: u64 = 100;
/// A received message equal to one sent within this window is an echo.
pub const DUP_WINDOW_MS: u64 = 1000;
/// Learned host names (all networks).
pub const MAX_HOSTS: usize = 128;
/// Of them at most this many from one device.
const MAX_HOSTS_FROM_ONE: usize = 64;
/// Host names remembered as in use on the target networks ([`Taken`]).
const MAX_TAKEN: usize = 256;
/// A goodbye (RFC 6762 §10.1) takes effect after a second.
const GOODBYE_MS: u64 = 1000;
/// Largest message sent: one unfragmented IPv4 UDP datagram at MTU 1500.
pub const MAX_OUTPUT: usize = 1472;
/// The same over IPv6 (40 bytes of header instead of 20).
pub const MAX_OUTPUT_V6: usize = 1452;
/// How long a learned host stays after its last SRV or address answer:
/// the 75 min of a service's PTR and TXT (RFC 6762 §10), not the SRV's own
/// TTL (often 120 s). A client holding the service asks for the host's
/// address long after the SRV went by (Safari waited on a robot's name).
const HOST_SECS: u64 = 4500;
const MAX_RECENT: usize = 64;
/// Distinct service types across all rules (one bit each); more are ignored.
pub const MAX_SERVICES: usize = 128;

/// A DNS-SD service type such as `_ipp._tcp`, stored lowercase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceType {
    service: Vec<u8>,
    proto: Vec<u8>,
}

impl ServiceType {
    /// `_name._tcp` or `_name._udp`; the name is 1–15 letters, digits and
    /// hyphens (RFC 6335 §5.1).
    pub fn parse(s: &str) -> Option<Self> {
        let (service, proto) = s.split_once('.')?;
        let name = service.strip_prefix('_')?;
        let ok = (1..=15).contains(&name.len())
            && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            && name.bytes().any(|c| c.is_ascii_alphabetic())
            && !name.starts_with('-')
            && !name.ends_with('-');
        let proto = proto.to_ascii_lowercase();
        (ok && (proto == "_tcp" || proto == "_udp"))
            .then(|| Self { service: service.to_ascii_lowercase().into_bytes(), proto: proto.into_bytes() })
    }

    /// Whether `name` is this type or below it, in `.local`.
    pub(crate) fn covers(&self, name: &crate::wire::Name) -> bool {
        name.ends_with_ignore_case(&[&self.service, &self.proto, b"local"])
    }
}

impl fmt::Display for ServiceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn s(b: &[u8]) -> &str {
            core::str::from_utf8(b).unwrap_or("?")
        }
        write!(f, "{}.{}", s(&self.service), s(&self.proto))
    }
}

/// The router's address on a network and the network's prefix length;
/// with IPv6, its addresses there (link-local, unique local, global: the
/// last two name the network's /64s).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Net {
    pub addr: Ipv4Addr,
    pub prefix_len: u8,
    pub addrs6: [Option<Ipv6Addr>; 3],
}

impl Net {
    /// An IPv4-only network.
    pub const fn v4(addr: Ipv4Addr, prefix_len: u8) -> Self {
        Net { addr, prefix_len, addrs6: [None; 3] }
    }

    pub(crate) fn contains(&self, a: IpAddr) -> bool {
        match a {
            IpAddr::V4(a) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.prefix_len.min(32))).unwrap_or(0);
                u32::from(a) & mask == u32::from(self.addr) & mask
            }
            // On the link (link-local) or in one of the network's /64s.
            IpAddr::V6(a) => {
                a.segments()[0] & 0xffc0 == 0xfe80
                    || self.addrs6[1..].iter().flatten().any(|&p| u128::from(p) >> 64 == u128::from(a) >> 64)
            }
        }
    }

    /// Whether `other` is the same IPv4 subnet: the same devices.
    pub(crate) fn same_subnet(&self, other: &Net) -> bool {
        self.prefix_len == other.prefix_len && self.contains(IpAddr::V4(other.addr))
    }

    pub(crate) fn is_mine(&self, a: IpAddr) -> bool {
        match a {
            IpAddr::V4(a) => a == self.addr,
            IpAddr::V6(a) => self.addrs6.contains(&Some(a)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// The network the services are on.
    pub from: NetId,
    /// The networks they become discoverable on.
    pub to: Vec<NetId>,
    pub services: Vec<ServiceType>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// Indexed by [`NetId`]; `None` = not taking part (no address yet).
    pub nets: Vec<Option<Net>>,
    pub rules: Vec<Rule>,
}

/// Counters per network.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Messages received on this network.
    pub received: u64,
    /// Messages sent on this network (reflected from others).
    pub sent: u64,
    /// Received, but nothing in it was allowed anywhere.
    pub filtered: u64,
    /// Received, equal to a message sent within [`DUP_WINDOW_MS`].
    pub duplicate: u64,
    pub rate_limited: u64,
    pub malformed: u64,
    /// From a port other than 5353, outside the subnet, or the router.
    pub foreign: u64,
    /// A rebuilt copy for another network larger than [`MAX_OUTPUT`].
    pub oversize: u64,
    /// A / AAAA records with an address outside this network (or none),
    /// left out of every copy.
    pub foreign_addresses: u64,
}

/// A message to send to `224.0.0.251:5353` on `net` (`v6`: to
/// `[ff02::fb]:5353`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    pub net: NetId,
    pub msg: Vec<u8>,
    pub v6: bool,
}

#[derive(Clone, Debug)]
struct Host {
    net: NetId,
    service: usize,
    name: crate::wire::Name,
    /// The device that said so first.
    by: IpAddr,
    expires_ms: u64,
}

/// A host name in use on a network services are reflected to: some device
/// there said an address for it.
#[derive(Clone, Debug)]
struct Taken {
    net: NetId,
    name: Name,
    by: IpAddr,
    expires_ms: u64,
}

pub struct Reflector {
    cfg: Config,
    /// Every service type of the rules, deduplicated; hosts refer to it.
    services: Vec<ServiceType>,
    stats: Vec<Stats>,
    buckets: Vec<Bucket>,
    hosts: Vec<Host>,
    taken: Vec<Taken>,
    /// Hashes of recently sent messages, with when.
    recent: Vec<(u64, u64)>,
}

impl Reflector {
    pub fn new(cfg: Config) -> Self {
        let mut r = Self {
            cfg: Config::default(),
            services: Vec::new(),
            stats: Vec::new(),
            buckets: Vec::new(),
            hosts: Vec::new(),
            taken: Vec::new(),
            recent: Vec::new(),
        };
        r.reconfigure(cfg);
        r
    }

    /// New rules or addresses, the networks being the same by index (else
    /// start with a new one). Counters stay, and so does what was learned
    /// where it still applies: a network's hosts while its IPv4 subnet is
    /// the same and a rule names their service. (Forgotten at every saved
    /// config, a host would be unreachable until its next announcement.)
    pub fn reconfigure(&mut self, cfg: Config) {
        let n = cfg.nets.len();
        self.stats.resize(n, Stats::default());
        self.buckets.resize(n, Bucket::full(BURST, 0));
        let old = core::mem::take(&mut self.services);
        for s in cfg.rules.iter().flat_map(|r| &r.services) {
            if !self.services.contains(s) && self.services.len() < MAX_SERVICES {
                self.services.push(s.clone());
            }
        }
        let nets = &self.cfg.nets;
        let same = |k: NetId| match (nets.get(k), cfg.nets.get(k)) {
            (Some(Some(a)), Some(Some(b))) => a.same_subnet(b),
            _ => false,
        };
        let services = &self.services;
        self.hosts.retain_mut(|h| {
            let s = &old[h.service];
            let named = cfg.rules.iter().any(|r| r.from == h.net && r.services.contains(s));
            let at = services.iter().position(|x| x == s);
            h.service = at.unwrap_or(0);
            same(h.net) && named && at.is_some()
        });
        self.taken.retain(|t| same(t.net) && cfg.rules.iter().any(|r| r.to.contains(&t.net)));
        self.cfg = cfg;
    }

    pub fn stats(&self, net: NetId) -> Stats {
        self.stats.get(net).copied().unwrap_or_default()
    }

    /// Whether any rule involves `net` (the caller joins 224.0.0.251 there).
    pub fn takes_part(&self, net: NetId) -> bool {
        self.cfg.rules.iter().any(|r| r.from == net || r.to.contains(&net))
    }

    /// One message received on `from` from `src`. Returns the copies to send.
    pub fn handle(&mut self, now_ms: u64, from: NetId, src: impl Into<SocketAddr>, msg: &[u8]) -> Vec<Output> {
        let src: SocketAddr = src.into();
        let v6 = src.is_ipv6();
        let Some(Some(net)) = self.cfg.nets.get(from).copied() else {
            return Vec::new();
        };
        self.stats[from].received += 1;
        let own = self.cfg.nets.iter().flatten().any(|n| n.is_mine(src.ip()));
        if src.port() != PORT || own || !net.contains(src.ip()) {
            self.stats[from].foreign += 1;
            return Vec::new();
        }
        if !self.buckets[from].take(now_ms, RATE_PER_SEC, BURST) {
            self.stats[from].rate_limited += 1;
            return Vec::new();
        }
        self.recent.retain(|&(_, t)| now_ms.saturating_sub(t) < DUP_WINDOW_MS);
        let hash = fnv1a(msg) ^ u64::from(v6);
        if self.recent.iter().any(|&(h, _)| h == hash) {
            self.stats[from].duplicate += 1;
            return Vec::new();
        }
        let m = match Message::parse(msg) {
            Ok(m) if m.opcode() == 0 && m.rcode() == 0 => m,
            _ => {
                self.stats[from].malformed += 1;
                return Vec::new();
            }
        };
        self.hosts.retain(|h| h.expires_ms > now_ms);
        self.taken.retain(|t| t.expires_ms > now_ms);
        let copies = if m.is_response() { self.responses(now_ms, from, src.ip(), &m) } else { self.queries(from, &m) };

        let mut out = Vec::new();
        for (net, copy) in copies {
            match copy.to_bytes() {
                Ok(b) if b.len() <= if v6 { MAX_OUTPUT_V6 } else { MAX_OUTPUT } => {
                    self.remember_sent(now_ms, fnv1a(&b) ^ u64::from(v6));
                    self.stats[net].sent += 1;
                    out.push(Output { net, msg: b, v6 });
                }
                _ => self.stats[from].oversize += 1,
            }
        }
        if out.is_empty() {
            self.stats[from].filtered += 1;
        }
        out
    }

    fn remember_sent(&mut self, now_ms: u64, hash: u64) {
        if self.recent.len() >= MAX_RECENT {
            self.recent.remove(0);
        }
        self.recent.push((hash, now_ms));
    }

    /// Indices into `self.services` a rule `from` → `to` allows, as a mask.
    fn allowed(&self, from: NetId, to: NetId) -> u128 {
        let mut mask = 0;
        for r in self.cfg.rules.iter().filter(|r| r.from == from && r.to.contains(&to)) {
            for s in &r.services {
                if let Some(i) = self.services.iter().position(|x| x == s) {
                    mask |= 1u128 << i;
                }
            }
        }
        mask
    }

    /// The networks other than `net` that exist, ascending.
    fn others(&self, net: NetId) -> impl Iterator<Item = NetId> + '_ {
        (0..self.cfg.nets.len()).filter(move |&n| n != net && self.cfg.nets[n].is_some())
    }

    /// Whether a name falls under the services in `mask`, or (for a
    /// question or record of a host's types) is a host learned on `net`
    /// from one of them, whose name nobody on `to` uses.
    fn name_allowed(&self, name: &Name, rtype: u16, net: NetId, to: NetId, mask: u128) -> bool {
        let svc = |i: usize| mask & (1u128 << i) != 0;
        self.service_allowed(name, mask)
            || ((is_host_type(rtype) || rtype == TYPE_ANY)
                && self.hosts.iter().any(|h| h.net == net && svc(h.service) && h.name.eq_ignore_case(name))
                && !self.is_taken(name, to))
    }

    fn service_allowed(&self, name: &Name, mask: u128) -> bool {
        self.services.iter().enumerate().any(|(i, s)| mask & (1u128 << i) != 0 && s.covers(name))
    }

    fn is_taken(&self, name: &Name, to: NetId) -> bool {
        self.taken.iter().any(|t| t.net == to && t.name.eq_ignore_case(name))
    }

    /// A record about `net`'s services may go into a copy to (or from) the
    /// clients on `to`: its name is allowed, it leads nowhere else, and an
    /// address is one in `net` (not link-local).
    fn record_allowed(&self, r: &Record, net: NetId, to: NetId, mask: u128) -> bool {
        !r.is_link_local_address()
            && self.address_in(r, net)
            && self.name_allowed(&r.name, r.rtype, net, to, mask)
            && self.leads_inside(r, to, mask)
    }

    /// Whether what a record points at is one of the source network's: a
    /// PTR an allowed service, an SRV a host in `.local` whose name is not
    /// one on `to`. Other types that point somewhere (CNAME) have no use
    /// here.
    fn leads_inside(&self, r: &Record, to: NetId, mask: u128) -> bool {
        match (r.rtype, &r.rdata.name) {
            (_, None) => true,
            (TYPE_PTR, Some(t)) => self.service_allowed(t, mask),
            (TYPE_SRV, Some(t)) => is_host_name(t) && !self.is_taken(t, to),
            _ => is_own_nsec(r),
        }
    }

    /// Whether an A / AAAA record's address lies in `net` (true for other
    /// types): a device on one network must not point the clients on
    /// another at a host somewhere else, such as one on their own network.
    fn address_in(&self, r: &Record, net: NetId) -> bool {
        if !matches!(r.rtype, TYPE_A | TYPE_AAAA) {
            return true;
        }
        let Some(Some(n)) = self.cfg.nets.get(net) else { return false };
        r.address().is_some_and(|ip| n.contains(ip))
    }

    /// Answers and announcements from `from` to the networks its rules
    /// reach.
    fn responses(&mut self, now_ms: u64, from: NetId, by: IpAddr, m: &Message) -> Vec<(NetId, Message)> {
        self.note_names(now_ms, from, by, m);
        // Learn SRV targets first, so the A records in the same message pass.
        let expires_ms = now_ms + HOST_SECS * 1000;
        for r in m.answers.iter().chain(&m.additional).filter(|r| r.rtype == TYPE_SRV && r.ttl > 0) {
            let Some(target) = r.rdata.name.as_ref().filter(|t| is_host_name(t)) else { continue };
            for (i, s) in self.services.iter().enumerate() {
                let reachable = self.cfg.rules.iter().any(|x| x.from == from && x.services.contains(s));
                if reachable && s.covers(&r.name) {
                    learn(&mut self.hosts, Host { net: from, service: i, name: target.clone(), by, expires_ms });
                }
            }
        }
        // A learned host answering with its own address is still in use.
        for r in m.answers.iter().chain(&m.additional) {
            if matches!(r.rtype, TYPE_A | TYPE_AAAA) && r.ttl > 0 && !r.is_link_local_address() && self.address_in(r, from) {
                for h in self.hosts.iter_mut().filter(|h| h.net == from && h.name.eq_ignore_case(&r.name)) {
                    h.expires_ms = h.expires_ms.max(expires_ms);
                }
            }
        }
        // Addresses outside `from` that a rule would otherwise reflect.
        let foreign = m
            .answers
            .iter()
            .chain(&m.additional)
            .filter(|r| !r.is_link_local_address() && !self.address_in(r, from))
            .filter(|r| self.others(from).any(|to| self.name_allowed(&r.name, r.rtype, from, to, self.allowed(from, to))))
            .count();
        self.stats[from].foreign_addresses += foreign as u64;
        let mut out = Vec::new();
        for to in self.others(from) {
            let mask = self.allowed(from, to);
            if mask == 0 {
                continue;
            }
            let keep = |rs: &[Record]| -> Vec<Record> {
                rs.iter().filter(|r| self.record_allowed(r, from, to, mask)).cloned().collect()
            };
            let mut answers = keep(&m.answers);
            let mut additional = keep(&m.additional);
            self.negate(m, (from, to), by.is_ipv4(), mask, &mut answers, &mut additional);
            if answers.is_empty() {
                continue;
            }
            out.push((to, Message { id: m.id, flags: m.flags, answers, additional, ..Default::default() }));
        }
        out
    }

    /// Remember which host names are in use on `net`, if services are
    /// reflected to it; a goodbye frees one (a device that moves).
    fn note_names(&mut self, now_ms: u64, net: NetId, by: IpAddr, m: &Message) {
        if !self.cfg.rules.iter().any(|r| r.to.contains(&net)) {
            return;
        }
        let records = || m.answers.iter().chain(&m.additional).filter(|r| matches!(r.rtype, TYPE_A | TYPE_AAAA));
        for r in records().filter(|r| r.ttl == 0) {
            for t in self.taken.iter_mut().filter(|t| t.net == net && t.name.eq_ignore_case(&r.name)) {
                t.expires_ms = t.expires_ms.min(now_ms + GOODBYE_MS);
            }
        }
        let expires_ms = now_ms + HOST_SECS * 1000;
        for r in records().filter(|r| r.ttl > 0 && is_host_name(&r.name)) {
            if !r.is_link_local_address() && !self.address_in(r, net) {
                continue;
            }
            if let Some(t) = self.taken.iter_mut().find(|t| t.net == net && t.name.eq_ignore_case(&r.name)) {
                t.expires_ms = expires_ms;
                continue;
            }
            make_room(&mut self.taken, MAX_TAKEN, MAX_TAKEN / 4, by, |t| (t.by, t.expires_ms));
            self.taken.push(Taken { net, name: r.name.clone(), by, expires_ms });
        }
    }

    /// Negative answers (RFC 6762 §6.1) for allowed names whose A or AAAA
    /// records were all left out of a copy (link-local, or outside `from`):
    /// an NSEC listing the address types still there says the others do not
    /// exist, so a client stops waiting for them (macOS waits 5 s for an
    /// AAAA nobody answers). A device's own NSEC for the name is replaced:
    /// its types without the ones left out. The NSEC goes into the answers
    /// when a record left out was an answer, else into the additional
    /// records; its TTL is the lowest of theirs. Goodbyes (TTL 0) are not
    /// negated. The list names A, unless its A records were the ones left
    /// out, or the device's own NSEC does not and it did not speak IPv4
    /// (`sender_v4`).
    fn negate(
        &self,
        m: &Message,
        (from, to): (NetId, NetId),
        sender_v4: bool,
        mask: u128,
        answers: &mut Vec<Record>,
        additional: &mut Vec<Record>,
    ) {
        let all = || m.answers.iter().map(|r| (true, r)).chain(m.additional.iter().map(|r| (false, r)));
        let left_out = |r: &Record| {
            matches!(r.rtype, TYPE_A | TYPE_AAAA)
                && r.ttl > 0
                && self.name_allowed(&r.name, r.rtype, from, to, mask)
                && !self.record_allowed(r, from, to, mask)
        };
        let mut names: Vec<&Name> = Vec::new();
        for (_, r) in all() {
            if left_out(r) && !names.iter().any(|n| n.eq_ignore_case(&r.name)) {
                names.push(&r.name);
            }
        }
        for name in names {
            let has = |rs: &[Record], t: u16| rs.iter().any(|r| r.rtype == t && r.name.eq_ignore_case(name));
            let kept = |t: u16| has(answers, t) || has(additional, t);
            let (mut gone, mut ttl, mut in_answers) = (Vec::new(), u32::MAX, false);
            for (ans, r) in all().filter(|(_, r)| r.name.eq_ignore_case(name) && left_out(r) && !kept(r.rtype)) {
                if !gone.contains(&r.rtype) {
                    gone.push(r.rtype);
                }
                ttl = ttl.min(r.ttl);
                in_answers |= ans;
            }
            if gone.is_empty() {
                continue;
            }
            let mut types: Vec<u16> = [TYPE_A, TYPE_AAAA].into_iter().filter(|&t| kept(t)).collect();
            in_answers |= has(answers, TYPE_NSEC);
            let own_list = kept(TYPE_NSEC);
            for list in [&mut *answers, &mut *additional] {
                list.retain(|r| {
                    let own = r.rtype == TYPE_NSEC && r.name.eq_ignore_case(name);
                    if own {
                        types.extend(nsec_types(&r.rdata.post));
                    }
                    !own
                });
            }
            // A device answering over IPv4 from inside `from` has an A
            // record even when this message holds none (an answer to an
            // AAAA question): an NSEC without A would deny it, and a client
            // would drop the A it has (Safari waited on such a name). Over
            // IPv6 it may well have one: only its own NSEC can deny it.
            if sender_v4 || !own_list {
                types.push(TYPE_A);
            }
            types.retain(|t| !gone.contains(t));
            types.sort_unstable();
            types.dedup();
            let rdata = Rdata { pre: Vec::new(), name: Some(name.clone()), post: nsec_bitmap(&types) };
            let nsec = Record { name: name.clone(), rtype: TYPE_NSEC, rclass: CLASS_IN | CLASS_TOP_BIT, ttl, rdata };
            if in_answers { answers.push(nsec) } else { additional.push(nsec) }
        }
    }

    /// Queries from `from` to the networks whose services it may discover.
    fn queries(&self, from: NetId, m: &Message) -> Vec<(NetId, Message)> {
        let mut out = Vec::new();
        for to in self.others(from) {
            let mask = self.allowed(to, from);
            if mask == 0 {
                continue;
            }
            let questions: Vec<_> = m
                .questions
                .iter()
                .filter(|q| self.name_allowed(&q.name, q.qtype, to, from, mask))
                .map(|q| {
                    let mut q = q.clone();
                    q.qclass &= !CLASS_TOP_BIT;
                    q
                })
                .collect();
            if questions.is_empty() {
                continue;
            }
            // Known answers (RFC 6762 §7.1) about the services there.
            let answers = m.answers.iter().filter(|r| self.record_allowed(r, to, from, mask)).cloned().collect();
            out.push((to, Message { id: m.id, flags: m.flags, questions, answers, ..Default::default() }));
        }
        out
    }
}

/// Add or refresh a learned host. When the device has too many, or all
/// have, the one expiring first goes.
fn learn(hosts: &mut Vec<Host>, h: Host) {
    if let Some(e) = hosts.iter_mut().find(|e| e.net == h.net && e.service == h.service && e.name.eq_ignore_case(&h.name)) {
        e.expires_ms = e.expires_ms.max(h.expires_ms);
        return;
    }
    make_room(hosts, MAX_HOSTS, MAX_HOSTS_FROM_ONE, h.by, |x| (x.by, x.expires_ms));
    hosts.push(h);
}

fn fnv1a(b: &[u8]) -> u64 {
    b.iter().fold(0xcbf2_9ce4_8422_2325, |h, &c| (h ^ u64::from(c)).wrapping_mul(0x0000_0100_0000_01b3))
}
