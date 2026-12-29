//! Discovery proxy (docs/mdns.md §9; a subset of RFC 8766): DNS-SD over
//! the router's unicast DNS, answered from what mDNS says on another
//! network.
//!
//! A [`ProxyRule`] makes the services of one network (`from`) browsable in
//! a DNS domain (`domain`, say `iot.home.arpa`) by the DNS views in `to`
//! (networks, the WireGuard tunnel). A query for
//! `_hap._tcp.iot.home.arpa` PTR from one of them is the mDNS question
//! `_hap._tcp.local` PTR on `from`; names in the answers move from `.local`
//! to the domain (`Lamp._hap._tcp.iot.home.arpa`, SRV target
//! `lamp.iot.home.arpa`). Only names under the rule's service types and
//! hosts learned from their SRV records are answered; everything else is
//! left to the resolver ([`Proxy::dns_query`] returns `None`), and so is a
//! host name the router's own zone knows ([`Known`]: a DHCP client, a
//! reservation): a device's mDNS must not take such a name over.
//!
//! - **Cache**: responses heard on `from` (announcements, answers to
//!   anyone) are kept per record for their TTL (RFC 6762 §10), with the
//!   cache-flush bit (§10.2: other records of the name and type older than
//!   1 s expire in 1 s) and goodbyes (TTL 0: gone in 1 s). Bounded
//!   ([`MAX_RECORDS`]); link-local addresses are never kept, nor addresses
//!   outside `from` ([`ProxyStats::foreign_addresses`]): a device there
//!   must not point the clients in `to` at a host somewhere else. For the
//!   same reason a PTR must lead to one of the rule's services and an SRV
//!   to a host in `.local` (CNAME: never). One device holds at most half
//!   of the cache, and its network is heard at most [`RATE_PER_SEC`]
//!   times a second ([`BURST`] at once).
//! - **Asking**: a question with nothing cached is asked on `from` (no
//!   known answers, so every responder answers) and the client is held
//!   until the answers settle ([`GATHER_MS`] after the first) or for
//!   [`HOLD_MS`]. A cached answer goes out at once; the question is asked
//!   again in the background at most every [`REQUERY_MS`]. A client may
//!   cause [`ASK_PER_SEC`] questions a second ([`ASK_BURST`] at once), all
//!   together [`ASK_ALL_PER_SEC`]; beyond that the cache alone answers.
//! - **Negative answers**: a host that says it has no A or no AAAA (NSEC),
//!   or answers with link-local or foreign addresses alone, has none for
//!   the clients: they get that at once instead of waiting. Other types of
//!   a host's name (HTTPS) are never asked.
//! - **Freshness**: answers carry at most [`MAX_TTL`] seconds (RFC 8766
//!   §5.5.1), so clients ask again and see changes. A record that two
//!   background questions in a row got no answer for is dropped (passive
//!   observation of failures, RFC 6762 §10.5): a device that left without
//!   a goodbye disappears within about [`REQUERY_MS`] × 2 of browsing.
//! - **Browse domains** (RFC 6763 §11): `b`, `db` and `lb._dns-sd._udp.`
//!   under each name in [`ProxyConfig::browse`] (local domains, reverse
//!   zones of the router's subnets) list the domains the asking view may
//!   browse, so clients (macOS, iOS) find them without configuration.
//!   `_services._dns-sd._udp.<domain>` lists the rule's service types that
//!   have instances.
//!
//! Not done: DNS Push (RFC 8765), registration domains, legacy unicast on
//! the mDNS side, AAAA rewriting (addresses in `from` pass as they are).

use alloc::vec;
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};

use crate::reflector::{BURST, Net, NetId, RATE_PER_SEC, ServiceType};
use crate::shared::{Bucket, is_host_name, is_host_type, make_room};
use crate::wire::{
    CLASS_IN, CLASS_TOP_BIT, FLAG_AA, FLAG_QR, FLAG_RA, FLAG_RD, FLAG_TC, Message, Name, PORT, Question, Rdata, Record,
    TYPE_A, TYPE_AAAA, TYPE_ANY, TYPE_NSEC, TYPE_OPT, TYPE_PTR, TYPE_SOA, TYPE_SRV, TYPE_TXT, nsec_types,
};

/// Records kept (all networks); when full, the device holding most loses
/// the one expiring first.
pub const MAX_RECORDS: usize = 512;
/// Of them at most this many from one device.
const MAX_RECORDS_FROM_ONE: usize = MAX_RECORDS / 2;
/// The longest a record stays without being heard again, whatever its TTL
/// says: RFC 6762 §10's 75 min.
const MAX_RECORD_SECS: u32 = 4500;
/// Host names learned from SRV records (all networks).
pub const MAX_PROXY_HOSTS: usize = 128;
/// Clients waiting for mDNS answers; more are answered from the cache at
/// once.
pub const MAX_HELD: usize = 64;
/// Of them at most this many questions of one client.
const MAX_HELD_FROM_ONE: usize = 32;
/// Questions one client may cause on the networks per second, and at once.
pub const ASK_PER_SEC: u64 = 10;
pub const ASK_BURST: u64 = 50;
/// All clients together.
const ASK_ALL_PER_SEC: u64 = 40;
const ASK_ALL_BURST: u64 = 200;
/// Clients whose questions are counted (the one idle longest goes).
const MAX_ASKERS: usize = 32;
/// "This host has no A / no AAAA" remembered.
const MAX_ABSENT: usize = 2 * MAX_PROXY_HOSTS;
/// Questions asked on the networks that are remembered (for
/// [`REQUERY_MS`] and the failure check).
pub const MAX_QUESTIONS: usize = 256;
/// TTL of every answer (RFC 8766 §5.5.1: clients ask again soon).
pub const MAX_TTL: u32 = 10;
/// How long a client with nothing cached waits for mDNS answers.
pub const HOLD_MS: u64 = 1000;
/// After the first answer, how long more answers may come (other
/// responders answer shared records within 20–120 ms, RFC 6762 §6).
pub const GATHER_MS: u64 = 150;
/// A question is asked on the network at most this often.
pub const REQUERY_MS: u64 = 10_000;
/// How long after a background question a record must have been heard.
pub const POOF_MS: u64 = 1000;
/// Unanswered background questions in a row that drop a record.
const POOF_MISSES: u8 = 2;
/// RFC 6762 §10.2 / §10.1: one second.
const FLUSH_MS: u64 = 1000;
/// How long a learned host stays after its last SRV or address answer:
/// the 75 min of a service's PTR and TXT (RFC 6762 §10), not the SRV's own
/// TTL (often 120 s), so a client holding the service can still resolve it.
const HOST_SECS: u64 = 4500;
/// Answer sizes: a datagram without EDNS, the most over UDP (fits every
/// link, also over IPv6 and in a tunnel; as the resolver), over TCP.
const MIN_UDP: usize = 512;
const MAX_UDP: usize = 1232;
const MAX_TCP: usize = 65_535;
/// The UDP size announced in our OPT records (DNS flag day 2020).
const EDNS_SIZE: u16 = 1232;

/// Whether the router's zone knows a (host) name in a rule's domain, for
/// the view asking.
pub type Known<'a> = &'a dyn Fn(&Name, u32) -> bool;

/// Services of one network, browsable by some DNS views in a domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyRule {
    /// The network the services are on.
    pub from: NetId,
    /// The DNS views that may browse them: bit `k` = view `k` (the
    /// caller's numbering: networks, the tunnel).
    pub to: u32,
    pub services: Vec<ServiceType>,
    /// The domain `.local` becomes (`iot.home.arpa`).
    pub domain: Name,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProxyConfig {
    /// Indexed by [`NetId`], as for the reflector.
    pub nets: Vec<Option<Net>>,
    pub rules: Vec<ProxyRule>,
    /// Parents of the browse-domain names (`lb._dns-sd._udp.<parent>`):
    /// local domains and `in-addr.arpa` names of the router's subnets.
    pub browse: Vec<Name>,
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProxyStats {
    /// DNS questions the proxy took (browse names included).
    pub queries: u64,
    /// Answered with records.
    pub answered: u64,
    /// Answered without (no data).
    pub no_data: u64,
    /// Clients that waited for mDNS answers.
    pub held: u64,
    /// Questions asked on the networks.
    pub mdns_queries: u64,
    /// Records dropped because the network stopped answering for them.
    pub purged: u64,
    /// Answers too large for the client's datagram (sent with TC).
    pub truncated: u64,
    /// A / AAAA records heard with an address outside the network they
    /// came from (or none), not kept.
    pub foreign_addresses: u64,
    /// mDNS answers not looked at: their network was over its rate.
    pub rate_limited: u64,
    /// Records kept now.
    pub records: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyAction {
    /// The DNS answer for client `to` (over its TCP connection if `tcp`),
    /// who asked `from` as `view` ([`Proxy::dns_query_asked`]).
    Reply { to: SocketAddr, tcp: bool, data: Vec<u8>, from: Option<IpAddr>, view: u32 },
    /// Send `msg` to `224.0.0.251:5353` on `net`, from port 5353.
    Query { net: NetId, msg: Vec<u8> },
}

struct Entry {
    net: NetId,
    /// Without the cache-flush bit.
    rec: Record,
    /// The device that said so first.
    by: IpAddr,
    received_ms: u64,
    expires_ms: u64,
    /// Background questions in a row that it was not heard after.
    misses: u8,
}

struct Host {
    net: NetId,
    /// Index into `Proxy::services`.
    service: usize,
    name: Name,
    by: IpAddr,
    expires_ms: u64,
}

/// A host without an address of a type (A or AAAA), by its own word.
struct Absent {
    net: NetId,
    name: Name,
    rtype: u16,
    expires_ms: u64,
}

/// A question asked on a network.
struct Asked {
    net: NetId,
    name: Name,
    qtype: u16,
    sent_ms: u64,
    /// Check at `sent_ms + POOF_MS` that the cached answers were heard.
    check: bool,
}

/// How to answer one client.
#[derive(Clone)]
struct Client {
    to: SocketAddr,
    tcp: bool,
    from: Option<IpAddr>,
    view: u32,
    id: u16,
    rd: u16,
    question: Question,
    edns: bool,
    limit: usize,
}

/// A client waiting for mDNS answers to `name` (`.local`) on `net`.
struct Held {
    client: Client,
    net: NetId,
    name: Name,
    mask: u128,
    domain: Name,
    deadline_ms: u64,
    first_answer_ms: Option<u64>,
}

pub struct Proxy {
    cfg: ProxyConfig,
    /// Every service type of the rules, deduplicated (bit `i` of a mask).
    services: Vec<ServiceType>,
    entries: Vec<Entry>,
    hosts: Vec<Host>,
    absent: Vec<Absent>,
    asked: Vec<Asked>,
    held: Vec<Held>,
    /// Per network: answers it may still send.
    heard: Vec<Bucket>,
    /// Per client: questions it may still cause; all together.
    askers: Vec<(IpAddr, Bucket)>,
    asks: Bucket,
    stats: ProxyStats,
}

fn is_label(l: &[u8], s: &[u8]) -> bool {
    l.eq_ignore_ascii_case(s)
}

/// `name` with its last labels (`domain`) replaced by `to`.
fn rebase(name: &Name, domain: &[Vec<u8>], to: &[Vec<u8>]) -> Option<Name> {
    let l = name.labels();
    let keep = l.len().checked_sub(domain.len())?;
    if !l[keep..].iter().zip(domain).all(|(a, b)| a.eq_ignore_ascii_case(b)) {
        return None;
    }
    Name::new(l[..keep].iter().chain(to).cloned().collect()).ok()
}

fn local() -> Vec<Vec<u8>> {
    vec![b"local".to_vec()]
}

impl Proxy {
    pub fn new(cfg: ProxyConfig) -> Self {
        let mut p = Self {
            cfg: ProxyConfig::default(),
            services: Vec::new(),
            entries: Vec::new(),
            hosts: Vec::new(),
            absent: Vec::new(),
            asked: Vec::new(),
            held: Vec::new(),
            heard: Vec::new(),
            askers: Vec::new(),
            asks: Bucket::full(ASK_ALL_BURST, 0),
            stats: ProxyStats::default(),
        };
        p.reconfigure(cfg);
        p
    }

    /// New rules or addresses, the networks being the same by index (else
    /// start with a new one). Counters stay, and so does what was learned
    /// where it still applies: a network's records and hosts while its
    /// IPv4 subnet is the same, a rule names their service and an address
    /// is still inside. Clients that wait go on waiting while the rules
    /// are the same, else they are not answered (they ask again).
    pub fn reconfigure(&mut self, cfg: ProxyConfig) {
        let old_services = core::mem::take(&mut self.services);
        for s in cfg.rules.iter().flat_map(|r| &r.services) {
            if !self.services.contains(s) && self.services.len() < 128 {
                self.services.push(s.clone());
            }
        }
        self.heard.resize(cfg.nets.len(), Bucket::full(BURST, 0));
        let old = core::mem::replace(&mut self.cfg, cfg);
        let nets = &self.cfg.nets;
        let same = |k: NetId| match (old.nets.get(k), nets.get(k)) {
            (Some(Some(a)), Some(Some(b))) => a.same_subnet(b),
            _ => false,
        };
        let (rules, services) = (&self.cfg.rules, &self.services);
        self.hosts.retain_mut(|h| {
            let s = &old_services[h.service];
            let named = rules.iter().any(|r| r.from == h.net && r.services.contains(s));
            let at = services.iter().position(|x| x == s);
            h.service = at.unwrap_or(0);
            same(h.net) && named && at.is_some()
        });
        let mut entries = core::mem::take(&mut self.entries);
        entries.retain(|e| {
            let inside = !matches!(e.rec.rtype, TYPE_A | TYPE_AAAA)
                || nets.get(e.net).copied().flatten().is_some_and(|n| e.rec.address().is_some_and(|ip| n.contains(ip)));
            same(e.net) && inside && self.keeps(&e.rec, e.net, self.net_mask(e.net))
        });
        self.entries = entries;
        let mut absent = core::mem::take(&mut self.absent);
        absent.retain(|a| same(a.net) && self.is_host(&a.name, a.net, self.net_mask(a.net)));
        self.absent = absent;
        self.asked.retain(|a| same(a.net) && rules.iter().any(|r| r.from == a.net));
        self.held.retain(|h| same(h.net) && old.rules == *rules);
    }

    pub fn stats(&self) -> ProxyStats {
        ProxyStats { records: self.entries.len() as u64, ..self.stats }
    }

    /// Whether some rule's services are on `net` (the caller listens to
    /// mDNS there).
    pub fn takes_part(&self, net: NetId) -> bool {
        self.cfg.rules.iter().any(|r| r.from == net)
    }

    fn mask_of<'a>(&self, rules: impl Iterator<Item = &'a ProxyRule>) -> u128 {
        let mut mask = 0;
        for s in rules.flat_map(|r| &r.services) {
            if let Some(i) = self.services.iter().position(|x| x == s) {
                mask |= 1u128 << i;
            }
        }
        mask
    }

    /// The services of all rules whose services are on `net`.
    fn net_mask(&self, net: NetId) -> u128 {
        self.mask_of(self.cfg.rules.iter().filter(|r| r.from == net))
    }

    /// Whether `name` (`.local`) is under a service in `mask`.
    fn in_service(&self, name: &Name, mask: u128) -> bool {
        self.services.iter().enumerate().any(|(i, s)| mask & (1u128 << i) != 0 && s.covers(name))
    }

    /// Whether `name` is a host learned on `net` from a service in `mask`.
    fn is_host(&self, name: &Name, net: NetId, mask: u128) -> bool {
        self.hosts.iter().any(|h| h.net == net && mask & (1u128 << h.service) != 0 && h.name.eq_ignore_case(name))
    }

    /// Whether a record heard on `net` is one of the services in `mask` or
    /// of their hosts, and what it points at too (a PTR a service, an SRV a
    /// host, nothing else).
    fn keeps(&self, r: &Record, net: NetId, mask: u128) -> bool {
        (self.in_service(&r.name, mask) || (is_host_type(r.rtype) && self.is_host(&r.name, net, mask)))
            && match (r.rtype, &r.rdata.name) {
                (_, None) => true,
                (TYPE_PTR, Some(t)) => self.in_service(t, mask),
                (TYPE_SRV, Some(t)) => is_host_name(t),
                _ => false,
            }
    }

    fn expire(&mut self, now_ms: u64) {
        self.entries.retain(|e| e.expires_ms > now_ms);
        self.hosts.retain(|h| h.expires_ms > now_ms);
        self.absent.retain(|a| a.expires_ms > now_ms);
        self.asked.retain(|a| a.check || now_ms.saturating_sub(a.sent_ms) < REQUERY_MS);
    }

    /// An mDNS message received on `from` from `src`: responses fill the
    /// cache (queries and the router's own messages teach nothing).
    pub fn observe(&mut self, now_ms: u64, from: NetId, src: impl Into<SocketAddr>, msg: &[u8]) {
        let src: SocketAddr = src.into();
        let Some(Some(net)) = self.cfg.nets.get(from).copied() else {
            return;
        };
        let own = self.cfg.nets.iter().flatten().any(|n| n.is_mine(src.ip()));
        if !self.takes_part(from) || src.port() != PORT || own || !net.contains(src.ip()) {
            return;
        }
        // Questions teach nothing (QR, the first bit of the flags).
        if msg.get(2).is_none_or(|b| b & 0x80 == 0) {
            return;
        }
        if !self.heard[from].take(now_ms, RATE_PER_SEC, BURST) {
            self.stats.rate_limited += 1;
            return;
        }
        let Ok(m) = Message::parse(msg) else { return };
        if !m.is_response() || m.opcode() != 0 || m.rcode() != 0 {
            return;
        }
        self.expire(now_ms);
        let mask = self.net_mask(from);
        // SRV targets first, so the addresses in the same message are kept.
        let expires_ms = now_ms + HOST_SECS * 1000;
        for r in m.answers.iter().chain(&m.additional).filter(|r| r.rtype == TYPE_SRV && r.ttl > 0) {
            let Some(target) = r.rdata.name.as_ref().filter(|t| is_host_name(t)) else { continue };
            for i in 0..self.services.len() {
                if mask & (1u128 << i) != 0 && self.services[i].covers(&r.name) {
                    self.learn(Host { net: from, service: i, name: target.clone(), by: src.ip(), expires_ms });
                }
            }
        }
        // A learned host answering with its own address is still in use.
        for r in m.answers.iter().chain(&m.additional) {
            if matches!(r.rtype, TYPE_A | TYPE_AAAA)
                && r.ttl > 0
                && !r.is_link_local_address()
                && r.address().is_some_and(|ip| net.contains(ip))
            {
                for h in self.hosts.iter_mut().filter(|h| h.net == from && h.name.eq_ignore_case(&r.name)) {
                    h.expires_ms = h.expires_ms.max(expires_ms);
                }
            }
        }
        // Hosts that have no A or no AAAA, as far as this message says.
        let mut absent: Vec<(&Name, u16, u32)> = Vec::new();
        for r in m.answers.iter().chain(&m.additional) {
            if r.rtype == TYPE_NSEC && r.ttl > 0 {
                let has = nsec_types(&r.rdata.post);
                // A device that speaks IPv4 has an A, whatever it says.
                let none = [TYPE_A, TYPE_AAAA].into_iter().filter(|t| !has.contains(t) && !(*t == TYPE_A && src.is_ipv4()));
                absent.extend(none.map(|t| (&r.name, t, r.ttl)));
            }
            if matches!(r.rtype, TYPE_NSEC | TYPE_OPT) || !self.keeps(r, from, mask) {
                continue;
            }
            // An address outside `from` would send the clients in `to`
            // somewhere else (a host on their own network): dropped, and
            // so is an A / AAAA record that does not hold an address.
            if matches!(r.rtype, TYPE_A | TYPE_AAAA)
                && (r.is_link_local_address() || !r.address().is_some_and(|ip| net.contains(ip)))
            {
                if !r.is_link_local_address() {
                    self.stats.foreign_addresses += 1;
                }
                if r.ttl > 0 {
                    absent.push((&r.name, r.rtype, r.ttl));
                }
                continue;
            }
            self.store(now_ms, from, src.ip(), r);
            for h in self.held.iter_mut().filter(|h| h.net == from && h.name.eq_ignore_case(&r.name)) {
                let q = h.client.question.qtype;
                if r.ttl > 0 && (q == TYPE_ANY || q == r.rtype) {
                    h.first_answer_ms.get_or_insert(now_ms);
                }
            }
        }
        for (name, rtype, ttl) in absent {
            self.note_absent(now_ms, from, name, rtype, ttl, mask);
        }
    }

    /// The host `name` said it has no address of type `rtype` (or only one
    /// that is no use to the clients): those waiting for it are answered.
    fn note_absent(&mut self, now_ms: u64, net: NetId, name: &Name, rtype: u16, ttl: u32, mask: u128) {
        if !self.is_host(name, net, mask) || self.cached(now_ms, net, name, rtype).next().is_some() {
            return;
        }
        for h in self.held.iter_mut().filter(|h| h.net == net && h.client.question.qtype == rtype && h.name.eq_ignore_case(name)) {
            h.deadline_ms = now_ms;
        }
        self.absent.retain(|a| !(a.net == net && a.rtype == rtype && a.name.eq_ignore_case(name)));
        if self.absent.len() >= MAX_ABSENT {
            self.absent.remove(0);
        }
        let expires_ms = now_ms + u64::from(ttl.min(MAX_RECORD_SECS)) * 1000;
        self.absent.push(Absent { net, name: name.clone(), rtype, expires_ms });
    }

    fn learn(&mut self, h: Host) {
        if let Some(e) = self
            .hosts
            .iter_mut()
            .find(|e| e.net == h.net && e.service == h.service && e.name.eq_ignore_case(&h.name))
        {
            e.expires_ms = e.expires_ms.max(h.expires_ms);
            return;
        }
        make_room(&mut self.hosts, MAX_PROXY_HOSTS, MAX_PROXY_HOSTS / 2, h.by, |x| (x.by, x.expires_ms));
        self.hosts.push(h);
    }

    /// One record heard on `net` (RFC 6762 §10).
    fn store(&mut self, now_ms: u64, net: NetId, by: IpAddr, r: &Record) {
        let mut rec = r.clone();
        rec.rclass &= !CLASS_TOP_BIT;
        let same_set = |e: &Entry| e.net == net && e.rec.rtype == rec.rtype && e.rec.name.eq_ignore_case(&rec.name);
        if rec.ttl == 0 {
            // Goodbye: gone in a second.
            for e in self.entries.iter_mut().filter(|e| same_set(e) && e.rec.rdata == rec.rdata) {
                e.expires_ms = e.expires_ms.min(now_ms + FLUSH_MS);
            }
            return;
        }
        if r.rclass & CLASS_TOP_BIT != 0 {
            // Cache flush: the others of the set older than a second go.
            for e in self.entries.iter_mut().filter(|e| same_set(e) && e.rec.rdata != rec.rdata) {
                if e.received_ms + FLUSH_MS <= now_ms {
                    e.expires_ms = e.expires_ms.min(now_ms + FLUSH_MS);
                }
            }
        }
        let expires_ms = now_ms + u64::from(rec.ttl.min(MAX_RECORD_SECS)) * 1000;
        self.absent.retain(|a| !(a.net == net && a.rtype == rec.rtype && a.name.eq_ignore_case(&rec.name)));
        if let Some(e) = self.entries.iter_mut().find(|e| same_set(e) && e.rec.rdata == rec.rdata) {
            *e = Entry { net, rec, by: e.by, received_ms: now_ms, expires_ms, misses: 0 };
            return;
        }
        make_room(&mut self.entries, MAX_RECORDS, MAX_RECORDS_FROM_ONE, by, |e| (e.by, e.expires_ms));
        self.entries.push(Entry { net, rec, by, received_ms: now_ms, expires_ms, misses: 0 });
    }

    /// Records of `name` (`.local`) on `net` of type `qtype` with at least
    /// a second left.
    fn cached(&self, now_ms: u64, net: NetId, name: &Name, qtype: u16) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(move |e| {
            e.net == net
                && e.expires_ms > now_ms + 1000
                && (qtype == TYPE_ANY || e.rec.rtype == qtype)
                && e.rec.name.eq_ignore_case(name)
        })
    }

    /// A unicast DNS query from `to` (`tcp`: over a TCP connection) asked
    /// as `view` (one bit). `None`: not a name the proxy answers for that
    /// view; give it to the resolver.
    pub fn dns_query(&mut self, now_ms: u64, to: SocketAddr, tcp: bool, view: u32, msg: &[u8]) -> Option<Vec<ProxyAction>> {
        self.dns_query_asked(now_ms, to, tcp, None, view, &|_, _| false, msg)
    }

    /// [`Self::dns_query`] sent to the address `from`: its answers, now or
    /// later, say so. A host name `known` to the router's zone is the
    /// resolver's.
    #[allow(clippy::too_many_arguments)]
    pub fn dns_query_asked(
        &mut self,
        now_ms: u64,
        to: SocketAddr,
        tcp: bool,
        from: Option<IpAddr>,
        view: u32,
        known: Known,
        msg: &[u8],
    ) -> Option<Vec<ProxyAction>> {
        // Most queries: no rule for the view, not even parsed.
        if !self.cfg.rules.iter().any(|r| r.to & view != 0) {
            return None;
        }
        let m = Message::parse(msg).ok()?;
        if m.is_response() || m.opcode() != 0 || m.questions.len() != 1 || m.questions[0].qclass != CLASS_IN {
            return None;
        }
        let q = &m.questions[0];
        let opt = m.additional.iter().find(|r| r.rtype == TYPE_OPT && r.name.labels().is_empty());
        let limit = if tcp { MAX_TCP } else { opt.map_or(MIN_UDP, |o| usize::from(o.rclass).clamp(MIN_UDP, MAX_UDP)) };
        let client = Client {
            to,
            tcp,
            from,
            view,
            id: m.id,
            rd: m.flags & FLAG_RD,
            question: q.clone(),
            edns: opt.is_some(),
            limit,
        };
        self.expire(now_ms);

        // Browse domains: `b`, `db`, `lb._dns-sd._udp.<parent>`.
        let l = q.name.labels();
        if l.len() > 3
            && [&b"b"[..], b"db", b"lb"].iter().any(|s| is_label(&l[0], s))
            && is_label(&l[1], b"_dns-sd")
            && is_label(&l[2], b"_udp")
            && let Ok(parent) = Name::new(l[3..].to_vec())
            && self.cfg.browse.iter().any(|b| b.eq_ignore_case(&parent))
        {
            self.stats.queries += 1;
            let mut domains: Vec<&Name> = Vec::new();
            for r in self.cfg.rules.iter().filter(|r| r.to & view != 0) {
                if !domains.iter().any(|d| d.eq_ignore_case(&r.domain)) {
                    domains.push(&r.domain);
                }
            }
            let answers = if matches!(q.qtype, TYPE_PTR | TYPE_ANY) {
                domains.iter().map(|d| ptr(&q.name, (*d).clone())).collect()
            } else {
                Vec::new()
            };
            let soa = parent.clone();
            return Some(vec![self.reply(&client, answers, Vec::new(), &soa)]);
        }

        // A name under a rule's domain (the longest that matches).
        let rule = self
            .cfg
            .rules
            .iter()
            .filter(|r| r.to & view != 0 && l.len() > r.domain.labels().len())
            .filter(|r| rebase(&q.name, r.domain.labels(), r.domain.labels()).is_some())
            .max_by_key(|r| r.domain.labels().len())?;
        let (from, domain) = (rule.from, rule.domain.clone());
        let mask = self.mask_of(
            self.cfg.rules.iter().filter(|r| r.to & view != 0 && r.from == from && r.domain.eq_ignore_case(&domain)),
        );
        let name = rebase(&q.name, domain.labels(), &local())?;

        // `_services._dns-sd._udp`: the rule's service types with instances.
        if name.labels().len() == 4
            && is_label(&name.labels()[0], b"_services")
            && is_label(&name.labels()[1], b"_dns-sd")
            && is_label(&name.labels()[2], b"_udp")
        {
            self.stats.queries += 1;
            let mut answers = Vec::new();
            let mut out = Vec::new();
            for i in (0..self.services.len()).filter(|&i| mask & (1u128 << i) != 0) {
                let Ok(browse) = Name::from_dotted(&alloc::format!("{}.local", self.services[i])) else { continue };
                if self.cached(now_ms, from, &browse, TYPE_PTR).next().is_some() {
                    if let Some(t) = rebase(&browse, &local(), domain.labels())
                        && matches!(q.qtype, TYPE_PTR | TYPE_ANY)
                    {
                        answers.push(ptr(&q.name, t));
                    }
                } else if let Some(a) = self.ask(now_ms, to.ip(), from, &browse, TYPE_PTR, false) {
                    out.push(a);
                }
            }
            out.insert(0, self.reply(&client, answers, Vec::new(), &domain));
            return Some(out);
        }
        let service = self.in_service(&name, mask);
        if !service && (!self.is_host(&name, from, mask) || known(&q.name, view)) {
            return None;
        }
        self.stats.queries += 1;
        let qtype = q.qtype;
        if !service && !matches!(qtype, TYPE_A | TYPE_AAAA | TYPE_ANY) {
            // A host has addresses only: no data, not worth a question.
            return Some(vec![self.reply(&client, Vec::new(), Vec::new(), &domain)]);
        }
        let absent = self.absent.iter().any(|a| a.net == from && a.rtype == qtype && a.name.eq_ignore_case(&name));
        if absent || self.cached(now_ms, from, &name, qtype).next().is_some() {
            let reply = self.answer(now_ms, &client, from, &name, mask, &domain, known);
            let mut out = vec![reply];
            out.extend(self.ask(now_ms, to.ip(), from, &name, qtype, true));
            return Some(out);
        }
        // Nothing cached: ask (unless asked moments ago) and wait.
        let mut out: Vec<ProxyAction> = self.ask(now_ms, to.ip(), from, &name, qtype, false).into_iter().collect();
        let sent_ms = self
            .asked
            .iter()
            .find(|a| a.net == from && a.qtype == qtype && a.name.eq_ignore_case(&name))
            .map_or(0, |a| a.sent_ms);
        let waiting = self.held.iter().filter(|h| h.client.to.ip() == to.ip()).count();
        if now_ms >= sent_ms + HOLD_MS || self.held.len() >= MAX_HELD || waiting >= MAX_HELD_FROM_ONE {
            out.push(self.answer(now_ms, &client, from, &name, mask, &domain, known));
            return Some(out);
        }
        self.stats.held += 1;
        self.held.push(Held { client, net: from, name, mask, domain, deadline_ms: sent_ms + HOLD_MS, first_answer_ms: None });
        Some(out)
    }

    /// Ask `name` `qtype` on `net` for `client` unless it was asked within
    /// [`REQUERY_MS`] or the client caused too many; `check`: then verify
    /// the cached answers were heard again (POOF).
    fn ask(&mut self, now_ms: u64, client: IpAddr, net: NetId, name: &Name, qtype: u16, check: bool) -> Option<ProxyAction> {
        let same = |a: &Asked| a.net == net && a.qtype == qtype && a.name.eq_ignore_case(name);
        if self.asked.iter().any(|a| same(a) && now_ms.saturating_sub(a.sent_ms) < REQUERY_MS) {
            return None;
        }
        if !self.may_ask(now_ms, client) {
            return None;
        }
        self.asked.retain(|a| !same(a));
        if self.asked.len() >= MAX_QUESTIONS {
            let i = (0..self.asked.len()).min_by_key(|&i| self.asked[i].sent_ms)?;
            self.asked.remove(i);
        }
        self.asked.push(Asked { net, name: name.clone(), qtype, sent_ms: now_ms, check });
        let q = Message {
            questions: vec![Question { name: name.clone(), qtype, qclass: CLASS_IN }],
            ..Default::default()
        };
        let msg = q.to_bytes().ok()?;
        self.stats.mdns_queries += 1;
        Some(ProxyAction::Query { net, msg })
    }

    /// Whether `client` may cause one more question on a network.
    fn may_ask(&mut self, now_ms: u64, client: IpAddr) -> bool {
        let i = match self.askers.iter().position(|(a, _)| *a == client) {
            Some(i) => i,
            None => {
                if self.askers.len() >= MAX_ASKERS
                    && let Some(i) = (0..self.askers.len()).min_by_key(|&i| self.askers[i].1.last_ms)
                {
                    self.askers.swap_remove(i);
                }
                self.askers.push((client, Bucket::full(ASK_BURST, now_ms)));
                self.askers.len() - 1
            }
        };
        self.askers[i].1.ready(now_ms, ASK_PER_SEC, ASK_BURST)
            && self.asks.take(now_ms, ASK_ALL_PER_SEC, ASK_ALL_BURST)
            && self.askers[i].1.take(now_ms, ASK_PER_SEC, ASK_BURST)
    }

    /// The answer to `client` from the cache: the records of `name`, plus
    /// for PTR answers the instances' SRV / TXT, and for SRV records their
    /// targets' addresses (not under a name `known` to the zone: the client
    /// asks for that one, and the resolver answers).
    #[allow(clippy::too_many_arguments)]
    fn answer(&mut self, now_ms: u64, client: &Client, net: NetId, name: &Name, mask: u128, domain: &Name, known: Known) -> ProxyAction {
        let qtype = client.question.qtype;
        let pick = |e: &Entry| -> Option<Record> {
            if !self.keeps(&e.rec, net, mask) {
                return None;
            }
            let mut r = e.rec.clone();
            r.name = rebase(&r.name, &local(), domain.labels())?;
            if let Some(n) = &r.rdata.name
                && let Some(m) = rebase(n, &local(), domain.labels())
            {
                r.rdata.name = Some(m);
            }
            r.rclass = CLASS_IN;
            r.ttl = (((e.expires_ms - now_ms) / 1000) as u32).min(MAX_TTL);
            Some(r)
        };
        // Indices into `entries`: the answers, then the extra records.
        let idx = |name: &Name, t: u16| -> Vec<usize> {
            let live = |e: &Entry| e.net == net && e.expires_ms > now_ms + 1000 && (t == TYPE_ANY || e.rec.rtype == t);
            (0..self.entries.len()).filter(|&i| live(&self.entries[i]) && self.entries[i].rec.name.eq_ignore_case(name)).collect()
        };
        let answers = idx(name, qtype);
        let mut extra: Vec<usize> = Vec::new();
        let add = |v: Vec<usize>, extra: &mut Vec<usize>| {
            for i in v {
                if !answers.contains(&i) && !extra.contains(&i) {
                    extra.push(i);
                }
            }
        };
        for &i in &answers {
            let e = &self.entries[i];
            if e.rec.rtype == TYPE_PTR
                && let Some(inst) = &e.rec.rdata.name
            {
                add(idx(inst, TYPE_SRV), &mut extra);
                add(idx(inst, TYPE_TXT), &mut extra);
            }
        }
        let mut targets: Vec<Name> = Vec::new();
        for &i in answers.iter().chain(&extra) {
            let e = &self.entries[i];
            if e.rec.rtype == TYPE_SRV
                && let Some(t) = &e.rec.rdata.name
                && !targets.iter().any(|x| x.eq_ignore_case(t))
            {
                targets.push(t.clone());
            }
        }
        for t in &targets {
            if rebase(t, &local(), domain.labels()).is_none_or(|n| known(&n, client.view)) {
                continue;
            }
            add(idx(t, TYPE_A), &mut extra);
            add(idx(t, TYPE_AAAA), &mut extra);
        }
        let a: Vec<Record> = answers.iter().filter_map(|&i| pick(&self.entries[i])).collect();
        let x: Vec<Record> = extra.iter().filter_map(|&i| pick(&self.entries[i])).collect();
        self.reply(client, a, x, domain)
    }

    /// The DNS message for `client`: no data carries a SOA for `zone`
    /// (negative caching for [`MAX_TTL`]). Too large for its datagram: as
    /// many of the additional records as fit, whole sets, without TC (the
    /// client asks for what it misses, RFC 2181 §9); the answers alone too
    /// large: TC and nothing but the question.
    fn reply(&mut self, client: &Client, answers: Vec<Record>, additional: Vec<Record>, zone: &Name) -> ProxyAction {
        if answers.is_empty() {
            self.stats.no_data += 1;
        } else {
            self.stats.answered += 1;
        }
        let authority = if answers.is_empty() { vec![soa(zone)] } else { Vec::new() };
        let opt = client.edns.then(|| Record {
            name: Name::default(),
            rtype: TYPE_OPT,
            rclass: EDNS_SIZE,
            ttl: 0,
            rdata: Rdata::raw(&[]),
        });
        let build = |answers: &[Record], authority: &[Record], extra: &[Record], tc: u16| Message {
            id: client.id,
            flags: FLAG_QR | FLAG_AA | FLAG_RA | client.rd | tc,
            questions: vec![client.question.clone()],
            answers: answers.to_vec(),
            authority: authority.to_vec(),
            additional: extra.iter().chain(&opt).cloned().collect(),
        };
        let fit = |keep: usize| {
            let d = build(&answers, &authority, &additional[..keep], 0).to_bytes_unicast().ok()?;
            (d.len() <= client.limit).then_some(d)
        };
        let data = fit(additional.len()).or_else(|| {
            // The most that fits: between `lo` (does) and `hi` (does not).
            let mut best = fit(0)?;
            let (mut lo, mut hi) = (0, additional.len());
            while lo + 1 < hi {
                let mid = (lo + hi) / 2;
                match fit(mid) {
                    Some(d) => (best, lo) = (d, mid),
                    None => hi = mid,
                }
            }
            let set = |i: usize| (additional[i].rtype, &additional[i].name);
            let mut whole = lo;
            while whole > 0 && set(whole - 1) == set(whole) {
                whole -= 1;
            }
            if whole < lo { fit(whole) } else { Some(best) }
        });
        let data = data.unwrap_or_else(|| {
            self.stats.truncated += 1;
            build(&[], &[], &[], FLAG_TC).to_bytes_unicast().unwrap_or_default()
        });
        ProxyAction::Reply { to: client.to, tcp: client.tcp, data, from: client.from, view: client.view }
    }

    /// Timers: answer waiting clients whose answers settled or whose time
    /// is up; drop records a background question got no answer for.
    pub fn poll(&mut self, now_ms: u64) -> Vec<ProxyAction> {
        self.poll_with(now_ms, &|_, _| false)
    }

    /// [`Self::poll`] with the names `known` to the router's zone.
    pub fn poll_with(&mut self, now_ms: u64, known: Known) -> Vec<ProxyAction> {
        let mut purged = 0;
        for a in self.asked.iter_mut().filter(|a| a.check && now_ms >= a.sent_ms + POOF_MS) {
            a.check = false;
            for e in self.entries.iter_mut().filter(|e| {
                e.net == a.net && (a.qtype == TYPE_ANY || e.rec.rtype == a.qtype) && e.rec.name.eq_ignore_case(&a.name)
            }) {
                if e.received_ms < a.sent_ms {
                    e.misses += 1;
                    if e.misses >= POOF_MISSES && e.expires_ms > now_ms {
                        e.expires_ms = now_ms;
                        purged += 1;
                    }
                }
            }
        }
        self.stats.purged += purged;
        self.expire(now_ms);
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.held.len() {
            let h = &self.held[i];
            let settled = h.first_answer_ms.is_some_and(|t| now_ms >= t + GATHER_MS);
            if !settled && now_ms < h.deadline_ms {
                i += 1;
                continue;
            }
            let h = self.held.swap_remove(i);
            out.push(self.answer(now_ms, &h.client, h.net, &h.name, h.mask, &h.domain, known));
        }
        out
    }

    /// When [`Self::poll`] must run next.
    pub fn next_deadline(&self) -> Option<u64> {
        let held = self.held.iter().map(|h| h.first_answer_ms.map_or(h.deadline_ms, |t| (t + GATHER_MS).min(h.deadline_ms)));
        let checks = self.asked.iter().filter(|a| a.check).map(|a| a.sent_ms + POOF_MS);
        held.chain(checks).min()
    }
}

/// A PTR record `name` → `target`.
fn ptr(name: &Name, target: Name) -> Record {
    Record {
        name: name.clone(),
        rtype: TYPE_PTR,
        rclass: CLASS_IN,
        ttl: MAX_TTL,
        rdata: Rdata { pre: Vec::new(), name: Some(target), post: Vec::new() },
    }
}

/// The SOA of a negative answer: no real server, as for the zones RFC 6303
/// serves locally (`localhost. nobody.invalid.`), minimum [`MAX_TTL`].
fn soa(zone: &Name) -> Record {
    let mut post = Vec::with_capacity(36);
    for l in [&b"nobody"[..], b"invalid"] {
        post.push(l.len() as u8);
        post.extend_from_slice(l);
    }
    post.push(0);
    for v in [1u32, 3600, 1200, 604_800, MAX_TTL] {
        post.extend_from_slice(&v.to_be_bytes());
    }
    Record {
        name: zone.clone(),
        rtype: TYPE_SOA,
        rclass: CLASS_IN,
        ttl: MAX_TTL,
        rdata: Rdata { pre: Vec::new(), name: Name::new(vec![b"localhost".to_vec()]).ok(), post },
    }
}
