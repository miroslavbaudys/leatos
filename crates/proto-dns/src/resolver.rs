//! The DNS forwarder: local zone → special-use names → blocked names →
//! cache → upstream, sans-IO.
//!
//! - **Queries** from LAN clients: [`Resolver::handle_query`] (datagrams),
//!   [`Resolver::handle_query_tcp`] (one message from a TCP connection).
//! - **Responses** from upstream servers: [`Resolver::handle_upstream`].
//! - **Timers**: call [`Resolver::poll`] at [`Resolver::next_deadline`].
//!
//! Every call returns [`Action`]s: datagrams to send to a client or an
//! upstream server. Upstream queries get a fresh random transaction ID;
//! responses are accepted only from the server that was asked and only if
//! the question matches. Identical in-flight questions are merged (one
//! upstream query, many waiters). Pending queries are bounded.
//!
//! DNSSEC is passed through, not validated: queries keep their DO bit and
//! CD flag upstream, answers keep their RRSIGs and AD flag. Merging and the
//! cache are per question *and* those flags ([`Key`]), so a validating
//! client never gets an answer fetched without DNSSEC records, and a
//! client without CD never one that failed validation upstream.
//!
//! Prefetch ([`Config::prefetch`]): a cache hit close to expiry
//! ([`crate::cache`]) is answered from the cache and the entry renewed by
//! an upstream query without waiters, at most one per question and on at
//! most a quarter of [`Config::max_pending`], so client queries always find
//! room. A client asking once the entry has expired joins the renewal.
//! A failed renewal changes nothing: the old entry expires as it would
//! have.
//!
//! Serve-stale (RFC 8767, [`Config::max_stale_secs`]): an expired entry is
//! kept that long. A client asking for it is forwarded as usual, but gets
//! the stale answer (TTL 30 s) if the upstream has not answered within
//! [`STALE_CLIENT_TIMEOUT_MS`] (the resolution goes on and refreshes the
//! cache), when it fails (every try timed out, or SERVFAIL/REFUSED from
//! upstream), or at once when there is no upstream to ask (WAN down) or no
//! room for a pending query. After a failure the name is answered stale
//! without asking for 30 s (failure recheck timer). Answers we refuse
//! ourselves (rebind protection) are never replaced by stale data.
//!
//! Special-use names ([`crate::special`], [`Config::special_use`]):
//! `localhost`, `onion`, `invalid`, `test`, `local`, private reverse names
//! and the like are answered here and never forwarded.
//!
//! Blocked names ([`crate::block`], [`Resolver::set_block`],
//! docs/dns-blocklists.md §4): after the local zone and special-use names,
//! so a list never breaks the LAN; never for [`View::ROUTER`] (the router's
//! own lookups). Answered `0.0.0.0` / `::` for A / AAAA and no data for
//! other types (HTTPS / SVCB included), or NXDOMAIN with
//! [`Config::block_nxdomain`], TTL [`block::TTL`], EDE Blocked (15); never
//! cached or forwarded. (Firefox's DoH canary `use-application-dns.net`
//! is NXDOMAIN for everyone already: [`crate::special`].)
//!
//! Negative local answers (NXDOMAIN, no data; local zone and special-use
//! names) carry a SOA for their zone (RFC 2308 §3), so clients may cache
//! them for [`LOCAL_TTL`].
//!
//! Failure cache (RFC 9520, [`Config::fail_cache`]): a question whose
//! resolution failed (every try timed out, or SERVFAIL / REFUSED from
//! upstream) and has no stale answer gets SERVFAIL at once, without asking,
//! for [`FAIL_FIRST_MS`], doubling with each failure in a row up to
//! [`FAIL_MAX_MS`]; an answer clears it. At most [`MAX_FAILURES`]
//! questions (the soonest to expire make room).
//!
//! Extended DNS Errors (RFC 8914), to clients that sent EDNS: Stale Answer
//! (3) / Stale NXDOMAIN Answer (19) on stale answers, No Reachable
//! Authority (22) on our SERVFAIL when no upstream answered or there is
//! none, Cached Error (13) from the failure cache, Blocked (15) on
//! rebind-protection refusals and blocked names. Errors from the
//! upstream go to the client as they came (with its own EDE, if any).
//!
//! Sizes: an answer to a UDP client is cut to what it takes (512 bytes
//! without EDNS, else its EDNS size up to [`MAX_UDP_REPLY`]) with TC set,
//! so it asks again over TCP (RFC 7766), where it gets up to
//! [`MAX_TCP_REPLY`]. Upstream queries always announce EDNS with 1232
//! bytes (DNS flag day 2020), whatever the client sent, so the cache gets
//! whole answers up to that size for TCP clients too; a client that sent
//! no EDNS gets its answers without an OPT record (RFC 6891 §7).
//!
//! Known gap: an upstream answer larger than 1232 bytes comes back
//! truncated over UDP (it is not cached, and TCP clients get it truncated
//! too): the forwarder does not ask the upstream again over TCP. Over TLS
//! (`dns.tls`) there is no such limit.
//!
//! Known gap: one fixed upstream source port (chosen by the caller), so
//! spoofing resistance relies on the 16-bit ID only. Per-query source ports
//! are planned.

use crate::block::{self, BlockSet, Verdict};
use crate::cache::{Cache, Key};
use crate::special;
use crate::wire::{self, Rdata};
use crate::zone::{Lookup, View, Zone};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// TTL for answers from the local zone.
pub const LOCAL_TTL: u32 = 60;

/// Largest answer to a client: one datagram on a 1500-byte link (IP and
/// UDP headers off). Larger ones (an EDNS client's, or anything from a
/// TCP/TLS upstream) are cut to the question with TC set
/// ([`wire::fit`]).
pub const MAX_UDP_REPLY: usize = 1472;

/// Largest answer to a TCP client: what the two-byte length prefix allows
/// (RFC 1035 §4.2.2).
pub const MAX_TCP_REPLY: usize = 65_535;

/// A client whose question has a stale answer to fall back on waits at
/// most this long for the upstream (RFC 8767 §5, client response timer:
/// 1.8 s).
pub const STALE_CLIENT_TIMEOUT_MS: u64 = 1800;

/// A failed question is answered SERVFAIL without asking for this long
/// (RFC 9520 §3.2: at least 1 s), …
pub const FAIL_FIRST_MS: u64 = 5_000;
/// … doubling with each failure in a row up to this (RFC 9520: at most
/// 5 minutes).
pub const FAIL_MAX_MS: u64 = 300_000;
/// Failed questions remembered at most.
pub const MAX_FAILURES: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Send `data` to the LAN client `to`: over its TCP connection (`tcp`,
    /// framed by the caller) or as a datagram, from `from` if set (the
    /// server the client asked, [`Resolver::handle_query_asked`]; else the
    /// caller's own address).
    Reply { to: SocketAddr, data: Vec<u8>, tcp: bool, from: Option<IpAddr> },
    /// Send `data` to upstream server `server`, port 53.
    Upstream { server: IpAddr, data: Vec<u8> },
    /// Send `data` to `server` again over TCP (RFC 7766 §5: its UDP answer
    /// came back truncated): the answer goes to
    /// [`Resolver::handle_upstream_tcp`], a failed connection to
    /// [`Resolver::upstream_tcp_failed`].
    UpstreamTcp { server: IpAddr, data: Vec<u8> },
}

#[derive(Clone, Debug)]
pub struct Config {
    pub cache_entries: usize,
    /// Drop upstream answers that point public names at private addresses.
    pub rebind_protection: bool,
    pub timeout_ms: u64,
    /// Total attempts per query (rotating through upstreams).
    pub max_tries: u8,
    /// Bound on concurrently pending upstream queries.
    pub max_pending: usize,
    /// Renew popular cache entries shortly before they expire.
    pub prefetch: bool,
    /// Keep expired entries this long to answer stale when the upstream
    /// fails or is slow (RFC 8767); 0 = off.
    pub max_stale_secs: u32,
    /// Answer special-use names ourselves ([`crate::special`]) instead of
    /// forwarding them.
    pub special_use: bool,
    /// Cache resolution failures (RFC 9520).
    pub fail_cache: bool,
    /// Ask again over TCP when a UDP answer comes back truncated.
    pub tcp_retry: bool,
    /// How long the TCP retry may take (connect + answer) before the
    /// truncated answer is given instead.
    pub tcp_timeout_ms: u64,
    /// Blocked names get NXDOMAIN instead of `0.0.0.0` / `::` / no data.
    pub block_nxdomain: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            cache_entries: 4096,
            rebind_protection: true,
            timeout_ms: 1500,
            max_tries: 3,
            max_pending: 256,
            prefetch: true,
            max_stale_secs: 86_400,
            special_use: true,
            fail_cache: true,
            tcp_retry: true,
            tcp_timeout_ms: 3000,
            block_nxdomain: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub queries: u64,
    pub local_answers: u64,
    pub cache_hits: u64,
    pub forwarded: u64,
    pub merged: u64,
    pub timeouts: u64,
    pub servfails: u64,
    pub rebind_blocked: u64,
    pub ignored_responses: u64,
    /// Renewals sent ([`Config::prefetch`]); not counted in `forwarded`.
    pub prefetches: u64,
    /// Renewals that timed out or got an answer that is not cached.
    pub prefetch_failed: u64,
    /// Stale answers given (RFC 8767).
    pub stale_answers: u64,
    /// Local names withheld from the asking network (answered NXDOMAIN;
    /// also counted in `local_answers`).
    pub hidden: u64,
    /// Queries that came over TCP (also counted in `queries`).
    pub tcp_queries: u64,
    /// Special-use names answered without asking upstream
    /// ([`crate::special`]; also counted in `local_answers`).
    pub special: u64,
    /// SERVFAILs from the failure cache (RFC 9520; also counted in
    /// `servfails`).
    pub cached_failures: u64,
    /// Truncated UDP answers asked again over TCP.
    pub tcp_retries: u64,
    /// … answered whole over TCP.
    pub tcp_answers: u64,
    /// … whose TCP retry failed or timed out: the truncated answer given.
    pub tcp_fallbacks: u64,
    /// Upstream answers whose EDNS Padding was removed (DNS over TLS).
    pub unpadded: u64,
    /// Queries for blocked names ([`Resolver::set_block`]; per source in
    /// [`Resolver::block_hits`], per view in [`Resolver::blocked_views`]).
    pub blocked: u64,
    /// … an allow entry let through.
    pub block_allowed: u64,
}

/// An Extended DNS Error (RFC 8914): INFO-CODE and EXTRA-TEXT.
type Ede = (u16, &'static str);

const EDE_NO_UPSTREAM_ANSWERED: Ede = (wire::EDE_NO_REACHABLE_AUTHORITY, "no upstream server answered");
const EDE_NO_UPSTREAM: Ede = (wire::EDE_NO_REACHABLE_AUTHORITY, "no upstream server");
const EDE_CACHED_FAILURE: Ede = (wire::EDE_CACHED_ERROR, "resolution failed moments ago");
const EDE_REBIND: Ede = (wire::EDE_BLOCKED, "rebind protection: a private address for a public name");
const EDE_BLOCKLIST: Ede = (wire::EDE_BLOCKED, "blocked by the router's DNS filter");

/// The EDE of a stale answer `data`.
fn stale_ede(data: &[u8]) -> Ede {
    match wire::Header::parse(data).map(|h| h.rcode()) {
        Ok(wire::RCODE_NXDOMAIN) => (wire::EDE_STALE_NXDOMAIN, ""),
        _ => (wire::EDE_STALE_ANSWER, ""),
    }
}

/// `data` for a client: with `ede` if it sent EDNS, without an OPT record
/// if it did not (RFC 6891 §7: upstream queries always carry one), cut to
/// `limit`.
fn for_client(mut data: Vec<u8>, edns: bool, dnssec_ok: bool, ede: Option<Ede>, limit: usize) -> Vec<u8> {
    if !edns {
        wire::strip_opt(&mut data);
    } else if let Some((code, text)) = ede {
        wire::add_ede(&mut data, code, text, dnssec_ok);
    }
    wire::fit(&data, limit)
}

/// A client waiting for an upstream answer.
struct Waiter {
    to: SocketAddr,
    /// It asked over TCP.
    tcp: bool,
    /// The address it asked, if not the caller's own (a redirect).
    from: Option<IpAddr>,
    /// Its query ID.
    id: u16,
    /// Its query had EDNS (so the answer may carry an EDE).
    edns: bool,
    /// The largest answer it takes.
    limit: usize,
    /// When it gets the stale answer instead, if there is one.
    stale_at: Option<u64>,
}

/// A question whose resolution failed (RFC 9520).
struct Failure {
    /// SERVFAIL without asking until then.
    until_ms: u64,
    /// The last hold time: the next failure in a row doubles it.
    hold_ms: u64,
}

struct Pending {
    /// The question and the client's DNSSEC flags: queries are merged and
    /// answers cached per key.
    key: Key,
    /// The upstream query (with our ID).
    query: Vec<u8>,
    waiters: Vec<Waiter>,
    sent_ms: u64,
    tries: u8,
    upstream: usize,
    /// A renewal of a cache entry (clients may have joined since).
    prefetch: bool,
    /// Asked again over TCP: the truncated UDP answer, given if TCP fails.
    truncated: Option<Vec<u8>>,
}

pub struct Resolver {
    cfg: Config,
    zone: Zone,
    cache: Cache,
    upstreams: Vec<IpAddr>,
    pending: BTreeMap<u16, Pending>,
    by_question: BTreeMap<Key, u16>,
    rng: u32,
    pub stats: Stats,
    /// Queries answered per `[[dns.host]]` entry (index; A or other types,
    /// not PTR), like a firewall rule's hits.
    pub host_hits: Vec<u64>,
    /// [`Resolver::set_forwarded_reverse`].
    forwarded_reverse: Vec<(Ipv4Addr, u8)>,
    /// The failure cache (RFC 9520).
    failures: BTreeMap<Key, Failure>,
    /// Names to block ([`Resolver::set_block`]).
    block: Option<BlockSet>,
    /// Blocked queries per source of the [`BlockSet`].
    pub block_hits: Vec<u64>,
    /// Blocked queries per view bit (network index; the WireGuard
    /// tunnel's bit).
    pub blocked_views: [u64; 32],
}

/// The owner of the SOA in a negative local answer for `name`: its local
/// domain, the special-use zone or private reverse zone it is in, else
/// (an override, a reverse name of a public subnet) its parent for
/// NXDOMAIN, itself for no data.
fn soa_owner<'a>(zone: &'a Zone, name: &'a str, nxdomain: bool) -> &'a str {
    if let Some(d) = zone.domain_of(name) {
        return d;
    }
    if let Some(a) = special::apex(name) {
        return a;
    }
    match name.split_once('.') {
        Some((_, parent)) if nxdomain => parent,
        None if nxdomain => "",
        _ => name,
    }
}

/// RFC 1918, loopback, link-local, "this network".
fn is_private(a: Ipv4Addr) -> bool {
    let o = a.octets();
    a.is_private() || a.is_loopback() || a.is_link_local() || o[0] == 0
}

/// Loopback, unspecified, link-local `fe80::/10`, unique local `fc00::/7`,
/// and IPv4-mapped (`::ffff:a.b.c.d`) private addresses.
fn is_private6(a: Ipv6Addr) -> bool {
    let s = a.segments();
    a.is_loopback()
        || a.is_unspecified()
        || s[0] & 0xffc0 == 0xfe80
        || s[0] & 0xfe00 == 0xfc00
        || a.to_ipv4_mapped().is_some_and(is_private)
}

impl Resolver {
    /// `seed` initialises the transaction-ID generator (use a hardware
    /// counter or RNG; never 0).
    pub fn new(cfg: Config, zone: Zone, seed: u32) -> Self {
        let mut cache = Cache::new(cfg.cache_entries);
        cache.set_max_stale_secs(cfg.max_stale_secs);
        Self {
            cfg,
            zone,
            cache,
            upstreams: Vec::new(),
            pending: BTreeMap::new(),
            by_question: BTreeMap::new(),
            rng: seed | 1,
            stats: Stats::default(),
            host_hits: Vec::new(),
            forwarded_reverse: Vec::new(),
            failures: BTreeMap::new(),
            block: None,
            block_hits: Vec::new(),
            blocked_views: [0; 32],
        }
    }

    /// Names to block from now on (`None`: nothing). Hits per source stay
    /// with their index (source 0 = the config's own entries).
    pub fn set_block(&mut self, set: Option<BlockSet>) {
        self.block_hits.resize(set.as_ref().map_or(0, |s| s.source_stats().len()), 0);
        self.block = set;
    }

    pub fn block(&self) -> Option<&BlockSet> {
        self.block.as_ref()
    }

    /// New settings without a restart: the cache keeps what fits the new
    /// size; pending queries continue.
    pub fn reconfigure(&mut self, cfg: Config) {
        self.cache.set_max_entries(cfg.cache_entries);
        self.cache.set_max_stale_secs(cfg.max_stale_secs);
        self.cfg = cfg;
    }

    pub fn zone_mut(&mut self) -> &mut Zone {
        &mut self.zone
    }

    pub fn set_upstreams<A: Copy + Into<IpAddr>>(&mut self, servers: &[A]) {
        self.upstreams = servers.iter().map(|&a| a.into()).collect();
    }

    /// Subnets whose reverse names go upstream although they are private
    /// ([`crate::special`]): the WAN's own subnet, whose names the router
    /// upstream knows.
    pub fn set_forwarded_reverse(&mut self, subnets: &[(Ipv4Addr, u8)]) {
        self.forwarded_reverse = subnets.to_vec();
    }

    pub fn upstreams(&self) -> &[IpAddr] {
        &self.upstreams
    }

    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    /// How full the cache is at `now_ms`: live, stale and expired entries,
    /// the limit, bytes and evictions (O(n): for status pages).
    pub fn cache_fill(&self, now_ms: u64) -> crate::cache::Fill {
        self.cache.fill(now_ms)
    }

    fn next_id(&mut self) -> u16 {
        loop {
            self.rng ^= self.rng << 13;
            self.rng ^= self.rng >> 17;
            self.rng ^= self.rng << 5;
            let id = (self.rng >> 8) as u16;
            if !self.pending.contains_key(&id) {
                return id;
            }
        }
    }

    /// The answer to `q` if it is blocked for `view`.
    #[allow(clippy::too_many_arguments)]
    fn blocked(
        &mut self,
        to: SocketAddr,
        tcp: bool,
        view: View,
        query: &[u8],
        q_end: usize,
        q: &wire::Question,
        limit: usize,
    ) -> Option<Action> {
        match self.block.as_ref()?.check(&q.name, view) {
            Verdict::Pass => return None,
            Verdict::Allowed => {
                self.stats.block_allowed += 1;
                return None;
            }
            Verdict::Blocked(m) => {
                self.stats.blocked += 1;
                if let Some(h) = self.block_hits.get_mut(m.source) {
                    *h += 1;
                }
                if view.0.count_ones() == 1 {
                    self.blocked_views[view.0.trailing_zeros() as usize] += 1;
                }
            }
        }
        let nxdomain = self.cfg.block_nxdomain;
        let answers: Vec<(Rdata, u32)> = match q.qtype {
            _ if nxdomain => Vec::new(),
            wire::TYPE_A => alloc::vec![(Rdata::A(Ipv4Addr::UNSPECIFIED), block::TTL)],
            wire::TYPE_AAAA => alloc::vec![(Rdata::Aaaa(Ipv6Addr::UNSPECIFIED), block::TTL)],
            _ => Vec::new(),
        };
        let rcode = if nxdomain { wire::RCODE_NXDOMAIN } else { wire::RCODE_NOERROR };
        let mut data = wire::build_response(query, q_end, rcode, &answers, false);
        if answers.is_empty() {
            wire::add_soa(&mut data, soa_owner(&self.zone, &q.name, nxdomain), block::TTL);
        }
        let data = for_client(data, wire::has_edns(query), wire::dnssec_ok(query), Some(EDE_BLOCKLIST), limit);
        Some(Action::Reply { to, data, tcp, from: None })
    }

    fn reply_error(&mut self, to: SocketAddr, tcp: bool, query: &[u8], rcode: u8) -> Vec<Action> {
        if rcode == wire::RCODE_SERVFAIL {
            self.stats.servfails += 1;
        }
        wire::error_response(query, rcode)
            .map(|data| Action::Reply { to, data, tcp, from: None })
            .into_iter()
            .collect()
    }

    /// A stale answer (already with the client's ID) to `w`, marked as
    /// such (EDE 3 or 19) for EDNS clients.
    fn reply_stale(&mut self, w: &Waiter, data: Vec<u8>, dnssec_ok: bool) -> Action {
        self.stats.stale_answers += 1;
        let ede = stale_ede(&data);
        Action::Reply {
            to: w.to,
            data: for_client(data, w.edns, dnssec_ok, Some(ede), w.limit),
            tcp: w.tcp,
            from: w.from,
        }
    }

    /// A query datagram, answered as if every network asked
    /// ([`View::ALL`]): tests and callers without views. The router's
    /// services use [`Self::handle_query_in`].
    pub fn handle_query(&mut self, now_ms: u64, client: SocketAddr, query: &[u8]) -> Vec<Action> {
        self.handle_query_in(now_ms, client, View::ALL, query)
    }

    /// A query datagram from a client of the network(s) `view`: the local
    /// zone answers what that network may see (docs/dns-views.md); a name
    /// it may not see is NXDOMAIN ([`Stats::hidden`]). Cache and upstream
    /// do not depend on the view (local answers are never cached).
    pub fn handle_query_in(&mut self, now_ms: u64, client: SocketAddr, view: View, query: &[u8]) -> Vec<Action> {
        self.query(now_ms, client, false, None, view, query)
    }

    /// [`Self::handle_query_in`] for a datagram the client sent to another
    /// server, `asked` (a redirect to the router, docs/config-v2.md): every
    /// answer to it, now or later, carries `from: Some(asked)`, so it goes
    /// back as if that server sent it.
    pub fn handle_query_asked(
        &mut self,
        now_ms: u64,
        client: SocketAddr,
        asked: IpAddr,
        view: View,
        query: &[u8],
    ) -> Vec<Action> {
        self.query(now_ms, client, false, Some(asked), view, query)
    }

    /// [`Self::handle_query_in`] for one query from a TCP connection (the
    /// message without its length prefix): its answers are not cut to a
    /// datagram ([`MAX_TCP_REPLY`]) and go back with `tcp` set.
    pub fn handle_query_tcp(&mut self, now_ms: u64, client: SocketAddr, view: View, query: &[u8]) -> Vec<Action> {
        self.stats.tcp_queries += 1;
        self.query(now_ms, client, true, None, view, query)
    }

    /// [`Self::handle_query_tcp`] for a connection to `local` (the router's
    /// address, or an outside server's for a redirect to the router):
    /// every answer carries `from: Some(local)`, so the caller finds the
    /// connection by both ends (one client port may hold two).
    pub fn handle_query_tcp_on(
        &mut self,
        now_ms: u64,
        client: SocketAddr,
        local: IpAddr,
        view: View,
        query: &[u8],
    ) -> Vec<Action> {
        self.stats.tcp_queries += 1;
        self.query(now_ms, client, true, Some(local), view, query)
    }

    fn query(&mut self, now_ms: u64, client: SocketAddr, tcp: bool, asked: Option<IpAddr>, view: View, query: &[u8]) -> Vec<Action> {
        let mut out = self.query_inner(now_ms, client, tcp, asked, view, query);
        // Answers now go to this client only (others' come later, from
        // their waiters).
        if asked.is_some() {
            for a in &mut out {
                if let Action::Reply { to, from, .. } = a
                    && *to == client
                {
                    *from = asked;
                }
            }
        }
        out
    }

    fn query_inner(&mut self, now_ms: u64, client: SocketAddr, tcp: bool, asked: Option<IpAddr>, view: View, query: &[u8]) -> Vec<Action> {
        let Ok(h) = wire::Header::parse(query) else {
            return Vec::new();
        };
        if h.is_response() {
            return Vec::new();
        }
        self.stats.queries += 1;
        if h.opcode() != 0 {
            return self.reply_error(client, tcp, query, wire::RCODE_NOTIMP);
        }
        let (q, q_end) = match wire::parse_query(query) {
            Ok((_, q, end)) => (q, end),
            Err(_) => return self.reply_error(client, tcp, query, wire::RCODE_FORMERR),
        };
        if q.qclass != wire::CLASS_IN {
            return self.reply_error(client, tcp, query, wire::RCODE_REFUSED);
        }

        // 1. Local zone (authoritative, never forwarded).
        let (found, host) = self.zone.lookup_host(&q.name, q.qtype, view);
        if let Some(i) = host.map(usize::from) {
            if self.host_hits.len() <= i {
                self.host_hits.resize(i + 1, 0);
            }
            self.host_hits[i] += 1;
        }
        // 2. Special-use names (never forwarded either).
        let found = match found {
            Lookup::NotLocal if self.cfg.special_use => {
                let s = special::lookup(&q.name, q.qtype, &self.forwarded_reverse);
                if !matches!(s, Lookup::NotLocal) {
                    self.stats.special += 1;
                }
                s
            }
            f => f,
        };
        let local = match found {
            Lookup::A(ips) => Some((
                wire::RCODE_NOERROR,
                ips.into_iter().map(|a| (Rdata::A(a), LOCAL_TTL)).collect(),
            )),
            Lookup::Aaaa(ips) => Some((
                wire::RCODE_NOERROR,
                ips.into_iter().map(|a| (Rdata::Aaaa(a), LOCAL_TTL)).collect(),
            )),
            Lookup::Ptr(names) => Some((
                wire::RCODE_NOERROR,
                names
                    .into_iter()
                    .map(|n| (Rdata::Ptr(n), LOCAL_TTL))
                    .collect(),
            )),
            Lookup::NoData => Some((wire::RCODE_NOERROR, Vec::new())),
            Lookup::NxDomain => Some((wire::RCODE_NXDOMAIN, Vec::new())),
            Lookup::Hidden => {
                self.stats.hidden += 1;
                Some((wire::RCODE_NXDOMAIN, Vec::new()))
            }
            Lookup::NotLocal => None,
        };
        let limit = if tcp { MAX_TCP_REPLY } else { wire::udp_limit(query, MAX_UDP_REPLY) };
        if local.is_none()
            && view != View::ROUTER
            && let Some(reply) = self.blocked(client, tcp, view, query, q_end, &q, limit)
        {
            return alloc::vec![reply];
        }
        if let Some((rcode, answers)) = local {
            self.stats.local_answers += 1;
            let mut data = wire::build_response(query, q_end, rcode, &answers, true);
            if answers.is_empty() {
                let owner = soa_owner(&self.zone, &q.name, rcode == wire::RCODE_NXDOMAIN);
                wire::add_soa(&mut data, owner, LOCAL_TTL);
            }
            let data = wire::fit(&data, limit);
            return alloc::vec![Action::Reply { to: client, data, tcp, from: None }];
        }

        // 3. Cache, per question and DNSSEC flags.
        let key = Key::of(query, q);
        let edns = wire::has_edns(query);
        let waiter = Waiter {
            to: client,
            tcp,
            from: asked,
            id: h.id,
            edns,
            limit,
            stale_at: None,
        };
        if let Some(hit) = self.cache.get(now_ms, &key, h.id) {
            self.stats.cache_hits += 1;
            let data = for_client(hit.data, edns, key.dnssec_ok, None, limit);
            let mut out = alloc::vec![Action::Reply { to: client, data, tcp, from: None }];
            if let Some(query) = hit.refresh {
                out.extend(self.prefetch(now_ms, key, query));
            }
            return out;
        }

        // 4. Stale, at once: the last refresh failed moments ago, or there
        // is nobody to ask.
        let stale = self.cache.stale(now_ms, &key, h.id);
        if let Some(data) = &stale
            && (self.cache.failed_recently(now_ms, &key) || self.upstreams.is_empty())
        {
            let dnssec_ok = key.dnssec_ok;
            return alloc::vec![self.reply_stale(&waiter, data.clone(), dnssec_ok)];
        }
        let waiter = Waiter {
            stale_at: stale.is_some().then_some(now_ms + STALE_CLIENT_TIMEOUT_MS),
            ..waiter
        };

        // 5. Upstream (merge identical in-flight questions with the same
        // DNSSEC flags).
        if let Some(id) = self.by_question.get(&key)
            && let Some(p) = self.pending.get_mut(id)
        {
            p.waiters.push(waiter);
            self.stats.merged += 1;
            return Vec::new();
        }
        if self.cfg.fail_cache
            && stale.is_none()
            && self.failures.get(&key).is_some_and(|f| now_ms < f.until_ms)
            && let Some(data) = wire::error_response(query, wire::RCODE_SERVFAIL)
        {
            self.stats.cached_failures += 1;
            self.stats.servfails += 1;
            let data = for_client(data, edns, key.dnssec_ok, Some(EDE_CACHED_FAILURE), limit);
            return alloc::vec![Action::Reply { to: client, data, tcp, from: None }];
        }
        if self.upstreams.is_empty() || self.pending.len() >= self.cfg.max_pending {
            let dnssec_ok = key.dnssec_ok;
            if let Some(data) = stale {
                return alloc::vec![self.reply_stale(&waiter, data, dnssec_ok)];
            }
            if !self.upstreams.is_empty() {
                return self.reply_error(client, tcp, query, wire::RCODE_SERVFAIL);
            }
            self.stats.servfails += 1;
            let Some(data) = wire::error_response(query, wire::RCODE_SERVFAIL) else {
                return Vec::new();
            };
            let data = for_client(data, edns, dnssec_ok, Some(EDE_NO_UPSTREAM), limit);
            return alloc::vec![Action::Reply { to: client, data, tcp, from: None }];
        }
        let id = self.next_id();
        // Whole answers up to 1232 bytes, whatever the client takes (it
        // may ask again over TCP).
        let mut up = wire::with_edns_size(query);
        wire::set_id(&mut up, id);
        let server = self.upstreams[0];
        self.by_question.insert(key.clone(), id);
        self.pending.insert(
            id,
            Pending {
                key,
                query: up.clone(),
                waiters: alloc::vec![waiter],
                sent_ms: now_ms,
                tries: 1,
                upstream: 0,
                prefetch: false,
                truncated: None,
            },
        );
        self.stats.forwarded += 1;
        alloc::vec![Action::Upstream { server, data: up }]
    }

    /// Renew the cache entry for `q` with its upstream `query`, unless
    /// switched off, already under way, or the pending queries are a
    /// quarter full.
    fn prefetch(&mut self, now_ms: u64, key: Key, mut query: Vec<u8>) -> Option<Action> {
        let busy = self.pending.values().filter(|p| p.prefetch).count();
        if !self.cfg.prefetch
            || self.upstreams.is_empty()
            || self.by_question.contains_key(&key)
            || busy >= (self.cfg.max_pending / 4).max(1)
            || self.pending.len() >= self.cfg.max_pending
        {
            return None;
        }
        let id = self.next_id();
        wire::set_id(&mut query, id);
        let server = self.upstreams[0];
        self.by_question.insert(key.clone(), id);
        self.pending.insert(
            id,
            Pending {
                key,
                query: query.clone(),
                waiters: Vec::new(),
                sent_ms: now_ms,
                tries: 1,
                upstream: 0,
                prefetch: true,
                truncated: None,
            },
        );
        self.stats.prefetches += 1;
        Some(Action::Upstream { server, data: query })
    }

    /// A response datagram from upstream server `from` (source port 53).
    /// A truncated one is asked again over TCP ([`Action::UpstreamTcp`],
    /// with [`Config::tcp_retry`]).
    pub fn handle_upstream(&mut self, now_ms: u64, from: impl Into<IpAddr>, response: &[u8]) -> Vec<Action> {
        self.upstream_answer(now_ms, from.into(), response, false)
    }

    /// An answer that came over a stream (TCP after a truncated UDP
    /// answer, or DNS over TLS): taken as it is, never asked again.
    pub fn handle_upstream_tcp(&mut self, now_ms: u64, from: impl Into<IpAddr>, response: &[u8]) -> Vec<Action> {
        self.upstream_answer(now_ms, from.into(), response, true)
    }

    /// The TCP retry of query `id` to `server` failed (refused, reset,
    /// closed without an answer): its clients get the truncated answer.
    pub fn upstream_tcp_failed(&mut self, now_ms: u64, server: IpAddr, id: u16) -> Vec<Action> {
        let ours = self.pending.get(&id).is_some_and(|p| {
            p.truncated.is_some() && self.upstreams.get(p.upstream) == Some(&server)
        });
        if !ours {
            return Vec::new();
        }
        let p = self.pending.remove(&id).expect("checked above");
        self.by_question.remove(&p.key);
        self.give_truncated(now_ms, p)
    }

    /// A TCP retry that failed: the truncated answer to every client, not
    /// cached (RFC 7766 §5 leaves the client to ask over TCP itself, and a
    /// truncated answer must not stand in for the whole one later).
    fn give_truncated(&mut self, _now_ms: u64, p: Pending) -> Vec<Action> {
        self.stats.tcp_fallbacks += 1;
        if p.prefetch {
            self.stats.prefetch_failed += 1;
        }
        let data = p.truncated.unwrap_or_default();
        let dnssec_ok = p.key.dnssec_ok;
        p.waiters
            .into_iter()
            .map(|w| {
                let mut d = data.clone();
                wire::set_id(&mut d, w.id);
                Action::Reply { to: w.to, data: for_client(d, w.edns, dnssec_ok, None, w.limit), tcp: w.tcp, from: w.from }
            })
            .collect()
    }

    fn upstream_answer(&mut self, now_ms: u64, from: IpAddr, response: &[u8], stream: bool) -> Vec<Action> {
        let Ok(h) = wire::Header::parse(response) else {
            return Vec::new();
        };
        let Some(p) = self.pending.get(&h.id) else {
            self.stats.ignored_responses += 1;
            return Vec::new();
        };
        // Anti-spoofing: right server, right question; once asked over
        // TCP, only the TCP answer counts.
        let asked = self.upstreams.get(p.upstream).copied();
        let matches = wire::parse_query(response).is_ok_and(|(_, q, _)| q == p.key.question);
        let retrying = p.truncated.is_some();
        if !h.is_response() || asked != Some(from) || !matches || (retrying && !stream) {
            self.stats.ignored_responses += 1;
            return Vec::new();
        }
        if !stream && self.cfg.tcp_retry && wire::is_truncated(response) {
            let p = self.pending.get_mut(&h.id).expect("checked above");
            p.truncated = Some(response.to_vec());
            p.sent_ms = now_ms;
            self.stats.tcp_retries += 1;
            return alloc::vec![Action::UpstreamTcp { server: from, data: p.query.clone() }];
        }
        if retrying {
            self.stats.tcp_answers += 1;
        }
        // Padding is for the encrypted hop (DNS over TLS): not cached, not
        // passed on (RFC 7830 §5, RFC 8467).
        let mut padless = response.to_vec();
        if wire::strip_padding(&mut padless) {
            self.stats.unpadded += 1;
        }
        let response = &padless[..];
        let p = self.pending.remove(&h.id).expect("checked above");
        self.by_question.remove(&p.key);
        if matches!(h.rcode(), wire::RCODE_NOERROR | wire::RCODE_NXDOMAIN) {
            self.failures.remove(&p.key);
        }

        if !matches!(h.rcode(), wire::RCODE_NOERROR | wire::RCODE_NXDOMAIN) {
            // The upstream failed (SERVFAIL, REFUSED, …): not cached; stale
            // answers where there are any, else its answer.
            if p.prefetch {
                self.stats.prefetch_failed += 1;
            }
            let as_sent = |q: &[u8]| {
                let mut d = response.to_vec();
                wire::set_id(&mut d, wire::Header::parse(q).map_or(0, |h| h.id));
                (d, None)
            };
            return self.failed(now_ms, p, as_sent);
        }
        let mut data = response.to_vec();
        let mut ede = None;
        let in_local_domain = self.zone.is_local_name(&p.key.question.name);
        if self.cfg.rebind_protection && !in_local_domain {
            let recs = wire::records(response).unwrap_or_default();
            if wire::answer_ipv4s(response, &recs).into_iter().any(is_private)
                || wire::answer_ipv6s(response, &recs).into_iter().any(is_private6)
            {
                self.stats.rebind_blocked += 1;
                data = wire::error_response(&p.query, wire::RCODE_REFUSED).unwrap_or_default();
                ede = Some(EDE_REBIND);
            } else {
                self.cache.insert(now_ms, p.key.clone(), response, &p.query);
            }
        } else {
            self.cache.insert(now_ms, p.key.clone(), response, &p.query);
        }

        let dnssec_ok = p.key.dnssec_ok;
        p.waiters
            .into_iter()
            .map(|w| {
                let mut d = data.clone();
                wire::set_id(&mut d, w.id);
                Action::Reply {
                    to: w.to,
                    data: for_client(d, w.edns, dnssec_ok, ede, w.limit),
                    tcp: w.tcp,
                    from: w.from,
                }
            })
            .collect()
    }

    /// `p`'s resolution failed: each waiter gets the stale answer if there
    /// is one, else `error(query with its ID)` (an answer and its EDE);
    /// the stale entry is then answered without asking for a while.
    fn failed(&mut self, now_ms: u64, p: Pending, error: impl Fn(&[u8]) -> (Vec<u8>, Option<Ede>)) -> Vec<Action> {
        self.cache.mark_failed(now_ms, &p.key);
        // A renewal nobody waited for leaves its (valid) entry alone.
        if self.cfg.fail_cache && (!p.prefetch || !p.waiters.is_empty()) {
            self.note_failure(now_ms, &p.key);
        }
        let dnssec_ok = p.key.dnssec_ok;
        let mut out = Vec::new();
        for w in p.waiters {
            if let Some(data) = self.cache.stale(now_ms, &p.key, w.id) {
                out.push(self.reply_stale(&w, data, dnssec_ok));
            } else {
                let mut q = p.query.clone();
                wire::set_id(&mut q, w.id);
                let (data, ede) = error(&q);
                if wire::Header::parse(&data).is_ok_and(|h| h.rcode() == wire::RCODE_SERVFAIL) {
                    self.stats.servfails += 1;
                }
                if !data.is_empty() {
                    out.push(Action::Reply {
                        to: w.to,
                        data: for_client(data, w.edns, dnssec_ok, ede, w.limit),
                        tcp: w.tcp,
                        from: w.from,
                    });
                }
            }
        }
        out
    }

    /// Remember that `key` failed (RFC 9520): hold it [`FAIL_FIRST_MS`], or
    /// twice as long as last time if it failed in a row (the last hold
    /// ended less than [`FAIL_MAX_MS`] ago).
    fn note_failure(&mut self, now_ms: u64, key: &Key) {
        let hold_ms = match self.failures.get(key) {
            Some(f) if now_ms < f.until_ms + FAIL_MAX_MS => (f.hold_ms * 2).min(FAIL_MAX_MS),
            _ => FAIL_FIRST_MS,
        };
        if !self.failures.contains_key(key) && self.failures.len() >= MAX_FAILURES {
            let soonest = self.failures.iter().min_by_key(|(_, f)| f.until_ms).map(|(k, _)| k.clone());
            if let Some(k) = soonest {
                self.failures.remove(&k);
            }
        }
        self.failures.insert(key.clone(), Failure { until_ms: now_ms + hold_ms, hold_ms });
    }

    /// Stale answers to clients that waited long enough, then retry or fail
    /// timed-out queries.
    pub fn poll(&mut self, now_ms: u64) -> Vec<Action> {
        let mut out = Vec::new();
        // Client response timer: the stale answer now, the resolution goes
        // on (and refreshes the cache when it succeeds).
        let (cache, stats) = (&self.cache, &mut self.stats);
        for p in self.pending.values_mut() {
            p.waiters.retain_mut(|w| {
                if w.stale_at.is_none_or(|t| t > now_ms) {
                    return true;
                }
                w.stale_at = None;
                let Some(data) = cache.stale(now_ms, &p.key, w.id) else {
                    return true; // gone meanwhile: wait for the upstream
                };
                stats.stale_answers += 1;
                let ede = stale_ede(&data);
                out.push(Action::Reply {
                    to: w.to,
                    data: for_client(data, w.edns, p.key.dnssec_ok, Some(ede), w.limit),
                    tcp: w.tcp,
                    from: w.from,
                });
                false
            });
        }

        // TCP retries that took too long: the truncated answer.
        let slow: Vec<u16> = self
            .pending
            .iter()
            .filter(|(_, p)| p.truncated.is_some() && p.sent_ms + self.cfg.tcp_timeout_ms <= now_ms)
            .map(|(&id, _)| id)
            .collect();
        for id in slow {
            if let Some(p) = self.pending.remove(&id) {
                self.by_question.remove(&p.key);
                out.extend(self.give_truncated(now_ms, p));
            }
        }

        let timeout = self.cfg.timeout_ms;
        let due: Vec<u16> = self
            .pending
            .iter()
            .filter(|(_, p)| p.truncated.is_none() && p.sent_ms + timeout <= now_ms)
            .map(|(&id, _)| id)
            .collect();
        for id in due {
            // A query nobody waits for any more (a renewal, or its clients
            // got stale answers) is not a client's timeout.
            if self.pending.get(&id).is_some_and(|p| !p.waiters.is_empty()) {
                self.stats.timeouts += 1;
            }
            let retry = self
                .pending
                .get(&id)
                .is_some_and(|p| p.tries < self.cfg.max_tries)
                && !self.upstreams.is_empty();
            if retry {
                let n = self.upstreams.len();
                let p = self.pending.get_mut(&id).expect("due id");
                p.tries += 1;
                p.upstream = (p.upstream + 1) % n;
                p.sent_ms = now_ms;
                out.push(Action::Upstream {
                    server: self.upstreams[p.upstream],
                    data: p.query.clone(),
                });
            } else if let Some(p) = self.pending.remove(&id) {
                self.by_question.remove(&p.key);
                if p.prefetch {
                    self.stats.prefetch_failed += 1;
                }
                let servfail = |q: &[u8]| {
                    let d = wire::error_response(q, wire::RCODE_SERVFAIL).unwrap_or_default();
                    (d, Some(EDE_NO_UPSTREAM_ANSWERED))
                };
                out.extend(self.failed(now_ms, p, servfail));
            }
        }
        out
    }

    /// When [`Self::poll`] next needs to run, if anything is pending.
    pub fn next_deadline(&self) -> Option<u64> {
        self.pending
            .values()
            .flat_map(|p| {
                let stale = p.waiters.iter().filter_map(|w| w.stale_at);
                let t = if p.truncated.is_some() { self.cfg.tcp_timeout_ms } else { self.cfg.timeout_ms };
                core::iter::once(p.sent_ms + t).chain(stale)
            })
            .min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{
        RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL, TYPE_A, TYPE_PTR, build_query,
    };
    use crate::zone::Source;
    use alloc::vec;
    use core::net::SocketAddrV4;

    const UP1: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);
    const UP2: Ipv4Addr = Ipv4Addr::new(9, 9, 9, 9);

    fn client(port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 100), port))
    }

    fn resolver() -> Resolver {
        let mut z = Zone::new(
            "lan",
            Ipv4Addr::new(192, 168, 1, 1),
            (Ipv4Addr::new(192, 168, 1, 0), 24),
        );
        z.add("nas", Ipv4Addr::new(192, 168, 1, 10), Source::Static);
        let mut r = Resolver::new(Config::default(), z, 0xdead_beef);
        r.set_upstreams(&[UP1, UP2]);
        r
    }

    fn reply(actions: &[Action]) -> (&SocketAddr, &[u8]) {
        match actions {
            [Action::Reply { to, data, .. }] => (to, data),
            other => panic!("expected one reply, got {other:?}"),
        }
    }

    fn upstream(actions: &[Action]) -> (IpAddr, Vec<u8>) {
        match actions {
            [Action::Upstream { server, data }] => (*server, data.clone()),
            other => panic!("expected one upstream query, got {other:?}"),
        }
    }

    /// Fake upstream answer to `q` with one A record.
    fn answer(q: &[u8], ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
        let (_, _, end) = wire::parse_query(q).unwrap();
        wire::build_response(q, end, RCODE_NOERROR, &[(Rdata::A(ip), ttl)], false)
    }

    fn rcode(data: &[u8]) -> u8 {
        wire::Header::parse(data).unwrap().rcode()
    }

    /// The upstream's UDP answer to `q`, cut with TC set (only the
    /// question left), and the whole answer.
    fn truncated_and_whole(q: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let whole = answer(q, Ipv4Addr::new(93, 184, 216, 34), 300);
        let cut = wire::fit(&whole, whole.len() - 1);
        assert!(wire::is_truncated(&cut) && !wire::is_truncated(&whole));
        (cut, whole)
    }

    fn upstream_tcp(actions: &[Action]) -> (IpAddr, Vec<u8>) {
        match actions {
            [Action::UpstreamTcp { server, data }] => (*server, data.clone()),
            other => panic!("expected one TCP retry, got {other:?}"),
        }
    }

    #[test]
    fn padding_from_upstream_is_neither_passed_on_nor_cached() {
        let mut r = resolver();
        let q = wire::with_edns_size(&build_query(0x1111, "example.com", TYPE_A));
        let (_, up) = upstream(&r.handle_query(0, client(5), &q));
        let whole = wire::with_edns_size(&answer(&up, Ipv4Addr::new(93, 184, 216, 34), 300));
        let padded = wire::pad(&whole, 468);
        assert_eq!(padded.len(), 468);
        let acts = r.handle_upstream_tcp(10, UP1, &padded);
        let (_, d) = reply(&acts);
        assert_eq!(d.len(), whole.len(), "the client's answer without the padding");
        assert!(wire::has_edns(d));
        let acts = r.handle_query(20, client(6), &q);
        let (_, d) = reply(&acts);
        assert_eq!(d.len(), whole.len(), "cached without it");
        assert_eq!(r.stats.unpadded, 1);
    }

    #[test]
    fn a_truncated_udp_answer_is_asked_again_over_tcp_and_cached_whole() {
        let mut r = resolver();
        let q = build_query(0x1111, "big.example.com", TYPE_A);
        let (_, up) = upstream(&r.handle_query(0, client(5), &q));
        let (cut, whole) = truncated_and_whole(&up);
        // The same query to the same server, over TCP; nobody answered yet.
        let (server, again) = upstream_tcp(&r.handle_upstream(10, UP1, &cut));
        assert_eq!((server, &again), (IpAddr::V4(UP1), &up));
        // A client asking meanwhile joins it.
        assert!(r.handle_query(20, client(6), &build_query(0x2222, "big.example.com", TYPE_A)).is_empty());
        // A UDP answer now (a duplicate, or spoofed) does not count.
        assert!(r.handle_upstream(30, UP1, &whole).is_empty());
        let a = r.handle_upstream_tcp(40, UP1, &whole);
        assert_eq!(a.len(), 2);
        for act in &a {
            let Action::Reply { data, .. } = act else { panic!("{act:?}") };
            assert!(!wire::is_truncated(data));
            assert_eq!(wire::records(data).unwrap().len(), 1);
        }
        // Cached whole: the next client gets it without asking.
        let acts = r.handle_query(50, client(7), &q);
        let (_, d) = reply(&acts);
        assert!(!wire::is_truncated(d));
        assert_eq!((r.stats.tcp_retries, r.stats.tcp_answers, r.stats.tcp_fallbacks), (1, 1, 0));
    }

    #[test]
    fn a_failed_tcp_retry_gives_the_truncated_answer_uncached() {
        let mut r = resolver();
        let q = build_query(0x1111, "big.example.com", TYPE_A);
        let (_, up) = upstream(&r.handle_query(0, client(5), &q));
        let id = wire::Header::parse(&up).unwrap().id;
        let (cut, _) = truncated_and_whole(&up);
        upstream_tcp(&r.handle_upstream(10, UP1, &cut));
        // Another server's failure, or another ID's, changes nothing.
        assert!(r.upstream_tcp_failed(20, IpAddr::V4(UP2), id).is_empty());
        assert!(r.upstream_tcp_failed(20, IpAddr::V4(UP1), id.wrapping_add(1)).is_empty());
        let acts = r.upstream_tcp_failed(30, IpAddr::V4(UP1), id);
        let (to, d) = reply(&acts);
        assert_eq!(*to, client(5));
        assert!(wire::is_truncated(d));
        assert_eq!(wire::Header::parse(d).unwrap().id, 0x1111);
        // Not cached: the next client is asked about upstream again.
        upstream(&r.handle_query(40, client(6), &q));
        assert_eq!(r.stats.tcp_fallbacks, 1);
    }

    #[test]
    fn a_slow_tcp_retry_gives_the_truncated_answer_and_no_udp_retry() {
        let mut r = resolver();
        let q = build_query(0x1111, "big.example.com", TYPE_A);
        let (_, up) = upstream(&r.handle_query(0, client(5), &q));
        let (cut, _) = truncated_and_whole(&up);
        upstream_tcp(&r.handle_upstream(10, UP1, &cut));
        // Past the UDP timeout, before the TCP one: nothing (no retry to UP2).
        assert_eq!(r.next_deadline(), Some(10 + Config::default().tcp_timeout_ms));
        assert!(r.poll(10 + Config::default().timeout_ms).is_empty());
        let acts = r.poll(10 + Config::default().tcp_timeout_ms);
        let (_, d) = reply(&acts);
        assert!(wire::is_truncated(d));
        assert_eq!((r.stats.timeouts, r.stats.tcp_fallbacks), (0, 1));
        assert!(r.next_deadline().is_none());
    }

    #[test]
    fn without_tcp_retry_or_over_a_stream_a_truncated_answer_is_final() {
        // `tcp_retry` off: as before, the truncated answer goes out.
        let mut r = resolver();
        r.reconfigure(Config { tcp_retry: false, ..Config::default() });
        let q = build_query(0x1111, "big.example.com", TYPE_A);
        let (_, up) = upstream(&r.handle_query(0, client(5), &q));
        let (cut, _) = truncated_and_whole(&up);
        let acts = r.handle_upstream(10, UP1, &cut);
        let (_, d) = reply(&acts);
        assert!(wire::is_truncated(d));
        // Over a stream (TCP, TLS) nothing is asked again either.
        let mut r = resolver();
        let (_, up) = upstream(&r.handle_query(0, client(5), &q));
        let (cut, _) = truncated_and_whole(&up);
        let acts = r.handle_upstream_tcp(10, UP1, &cut);
        let (_, d) = reply(&acts);
        assert!(wire::is_truncated(d));
        assert_eq!(r.stats.tcp_retries, 0);
    }

    #[test]
    fn local_names_are_answered_and_never_forwarded() {
        let mut r = resolver();
        let a = r.handle_query(0, client(1), &build_query(1, "NAS.lan", TYPE_A));
        let (_, d) = reply(&a);
        let recs = wire::records(d).unwrap();
        assert_eq!(
            wire::answer_ipv4s(d, &recs),
            vec![Ipv4Addr::new(192, 168, 1, 10)]
        );
        let a = r.handle_query(0, client(1), &build_query(2, "nope.lan", TYPE_A));
        assert_eq!(rcode(reply(&a).1), RCODE_NXDOMAIN);
        let a = r.handle_query(
            0,
            client(1),
            &build_query(3, "10.1.168.192.in-addr.arpa", TYPE_PTR),
        );
        assert_eq!(wire::Header::parse(reply(&a).1).unwrap().ancount, 1);
        assert_eq!(r.stats.forwarded, 0);
    }

    #[test]
    fn forward_rewrites_id_and_caches_with_aged_ttl() {
        let mut r = resolver();
        let q = build_query(0x1111, "example.com", TYPE_A);
        let (server, up) = upstream(&r.handle_query(0, client(5), &q));
        assert_eq!(server, UP1);
        let up_id = wire::Header::parse(&up).unwrap().id;
        assert_ne!(up_id, 0x1111);

        let a = r.handle_upstream(10, UP1, &answer(&up, Ipv4Addr::new(93, 184, 216, 34), 300));
        let (to, d) = reply(&a);
        assert_eq!(
            (*to, wire::Header::parse(d).unwrap().id),
            (client(5), 0x1111)
        );

        // Cache hit 100 s later: no upstream traffic, TTL aged.
        let a = r.handle_query(
            100_010,
            client(6),
            &build_query(0x2222, "EXAMPLE.com", TYPE_A),
        );
        let (_, d) = reply(&a);
        assert_eq!(wire::Header::parse(d).unwrap().id, 0x2222);
        assert_eq!(wire::records(d).unwrap()[0].ttl, 200);
        assert_eq!(r.stats.cache_hits, 1);
        // Expired after the TTL.
        assert!(matches!(
            &r.handle_query(301_000, client(6), &q)[..],
            [Action::Upstream { .. }]
        ));
    }

    #[test]
    fn an_ipv6_upstream_takes_over_after_a_timeout() {
        let mut r = resolver();
        let v6: Ipv6Addr = "2a03:ab00:10::131".parse().unwrap();
        r.set_upstreams(&[IpAddr::V4(UP1), IpAddr::V6(v6)]);
        let (server, _) = upstream(&r.handle_query(0, client(5), &build_query(7, "example.com", TYPE_A)));
        assert_eq!(server, UP1);
        let mut retry = None;
        for t in (100..20_000).step_by(100) {
            if let [Action::Upstream { server, data }] = &r.poll(t)[..] {
                retry = Some((*server, data.clone()));
                break;
            }
        }
        let (server, up) = retry.expect("retried");
        assert_eq!(server, IpAddr::V6(v6));
        // Only the server asked may answer.
        assert!(r.handle_upstream(20_000, UP1, &answer(&up, Ipv4Addr::new(93, 184, 216, 34), 300)).is_empty());
        let a = r.handle_upstream(20_000, v6, &answer(&up, Ipv4Addr::new(93, 184, 216, 34), 300));
        assert_eq!(reply(&a).0, &client(5));
    }

    #[test]
    fn identical_inflight_questions_are_merged() {
        let mut r = resolver();
        let (_, up) = upstream(&r.handle_query(0, client(1), &build_query(1, "a.com", TYPE_A)));
        assert!(
            r.handle_query(0, client(2), &build_query(2, "a.com", TYPE_A))
                .is_empty()
        );
        let a = r.handle_upstream(5, UP1, &answer(&up, Ipv4Addr::new(1, 1, 1, 1), 60));
        assert_eq!(a.len(), 2);
        assert_eq!(r.stats.merged, 1);
    }

    #[test]
    fn redirected_queries_are_answered_from_the_server_asked() {
        let mut r = resolver();
        let google = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let from = |a: &Action| match a {
            Action::Reply { to, from, .. } => (*to, *from),
            other => panic!("{other:?}"),
        };
        // At once: local, error, and (later) cached answers.
        let a = r.handle_query_asked(0, client(1), google, View::ALL, &build_query(1, "nas.lan", TYPE_A));
        assert_eq!(from(&a[0]), (client(1), Some(google)));
        let a = r.handle_query_asked(0, client(1), google, View::ALL, &[0u8; 5]);
        assert!(a.is_empty(), "garbage: no answer");
        // Merged with a client that asked the router: each its own source.
        let (_, up) = upstream(&r.handle_query_asked(0, client(1), google, View::ALL, &build_query(2, "a.com", TYPE_A)));
        assert!(r.handle_query(0, client(2), &build_query(3, "a.com", TYPE_A)).is_empty());
        let a = r.handle_upstream(5, UP1, &answer(&up, Ipv4Addr::new(1, 1, 1, 1), 60));
        assert_eq!(a.iter().map(from).collect::<Vec<_>>(), [(client(1), Some(google)), (client(2), None)]);
        let a = r.handle_query_asked(10, client(3), google, View::ALL, &build_query(4, "a.com", TYPE_A));
        assert_eq!(from(&a[0]), (client(3), Some(google)), "cache hit");
        // Timed out: the SERVFAIL comes from the server asked too.
        let (_, _) = upstream(&r.handle_query_asked(20, client(4), google, View::ALL, &build_query(5, "b.com", TYPE_A)));
        let fails: Vec<_> = (100..60_000).step_by(100).flat_map(|t| r.poll(t)).filter(|a| matches!(a, Action::Reply { .. })).collect();
        assert_eq!(fails.iter().map(from).collect::<Vec<_>>(), [(client(4), Some(google))]);
    }

    #[test]
    fn tcp_answers_name_the_connection_they_belong_to() {
        // One client port, two connections: to the router and, redirected,
        // to 8.8.8.8; the same question merges upstream. Each answer
        // carries its connection's local address, whole (TCP), with its ID.
        let mut r = resolver();
        let router = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let google = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let (_, up) = upstream(&r.handle_query_tcp_on(0, client(7), router, View::ALL, &build_query(1, "c.com", TYPE_A)));
        assert!(r.handle_query_tcp_on(0, client(7), google, View::ALL, &build_query(2, "c.com", TYPE_A)).is_empty());
        let a = r.handle_upstream(5, UP1, &answer(&up, Ipv4Addr::new(1, 2, 3, 4), 60));
        let got: Vec<_> = a
            .iter()
            .map(|a| match a {
                Action::Reply { to, from, tcp, data } => (*to, *from, *tcp, wire::Header::parse(data).unwrap().id),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(got, [(client(7), Some(router), true, 1), (client(7), Some(google), true, 2)]);
        // At once (local name, cache hit) too.
        let a = r.handle_query_tcp_on(6, client(7), google, View::ALL, &build_query(3, "nas.lan", TYPE_A));
        assert!(matches!(&a[..], [Action::Reply { from: Some(f), tcp: true, .. }] if *f == google));
        let a = r.handle_query_tcp_on(6, client(7), router, View::ALL, &build_query(4, "c.com", TYPE_A));
        assert!(matches!(&a[..], [Action::Reply { from: Some(f), tcp: true, .. }] if *f == router));
        assert_eq!(r.stats.tcp_queries, 4);
    }

    #[test]
    fn spoofed_or_mismatched_responses_are_ignored() {
        let mut r = resolver();
        let (_, up) = upstream(&r.handle_query(0, client(1), &build_query(1, "bank.com", TYPE_A)));
        let good = answer(&up, Ipv4Addr::new(1, 2, 3, 4), 60);
        assert!(
            r.handle_upstream(1, Ipv4Addr::new(6, 6, 6, 6), &good)
                .is_empty(),
            "wrong server"
        );
        let mut other = build_query(wire::Header::parse(&up).unwrap().id, "evil.com", TYPE_A);
        other = answer(&other, Ipv4Addr::new(6, 6, 6, 6), 60);
        assert!(
            r.handle_upstream(1, UP1, &other).is_empty(),
            "wrong question"
        );
        assert_eq!(r.stats.ignored_responses, 2);
        assert_eq!(r.handle_upstream(2, UP1, &good).len(), 1);
    }

    #[test]
    fn special_use_names_are_answered_and_never_forwarded() {
        use crate::wire::TYPE_AAAA;
        let mut r = resolver();
        let a = r.handle_query(0, client(1), &build_query(1, "LocalHost", TYPE_A));
        let (_, d) = reply(&a);
        let recs = wire::records(d).unwrap();
        assert_eq!(wire::answer_ipv4s(d, &recs), vec![Ipv4Addr::LOCALHOST]);
        let a = r.handle_query(0, client(1), &build_query(2, "app.localhost", TYPE_AAAA));
        let (_, d) = reply(&a);
        let recs = wire::records(d).unwrap();
        assert_eq!(wire::answer_ipv6s(d, &recs), vec![Ipv6Addr::LOCALHOST]);
        for (id, name, qtype) in [
            (3, "facebookcorewwwi.onion", TYPE_A),
            (4, "wpad", TYPE_A),
            (5, "1.0.31.172.in-addr.arpa", TYPE_PTR),
            (6, "x.invalid", TYPE_AAAA),
        ] {
            let a = r.handle_query(0, client(1), &build_query(id, name, qtype));
            let (_, d) = reply(&a);
            assert_eq!((rcode(d), wire::Header::parse(d).unwrap().id), (RCODE_NXDOMAIN, id), "{name}");
        }
        assert_eq!((r.stats.special, r.stats.local_answers, r.stats.forwarded), (6, 6, 0));
        // The local zone comes first: the router's own subnet keeps its PTR.
        let a = r.handle_query(0, client(1), &build_query(7, "10.1.168.192.in-addr.arpa", TYPE_PTR));
        assert_eq!(rcode(reply(&a).1), RCODE_NOERROR);
        assert_eq!(r.stats.special, 6);
        // The WAN's subnet goes upstream.
        r.set_forwarded_reverse(&[(Ipv4Addr::new(10, 0, 2, 15), 24)]);
        upstream(&r.handle_query(0, client(1), &build_query(8, "3.2.0.10.in-addr.arpa", TYPE_PTR)));
        // Switched off: forwarded as before.
        r.reconfigure(Config { special_use: false, ..Config::default() });
        upstream(&r.handle_query(0, client(1), &build_query(9, "facebookcorewwwi.onion", TYPE_A)));
        assert_eq!((r.stats.special, r.stats.forwarded), (6, 2));
    }

    #[test]
    fn timeout_rotates_upstreams_then_servfails() {
        let mut r = resolver();
        r.handle_query(0, client(1), &build_query(7, "slow.com", TYPE_A));
        assert_eq!(r.next_deadline(), Some(1500));
        assert!(r.poll(1499).is_empty());
        assert_eq!(upstream(&r.poll(1500)).0, UP2);
        assert_eq!(upstream(&r.poll(3000)).0, UP1);
        let a = r.poll(4500);
        let (_, d) = reply(&a);
        assert_eq!(
            (rcode(d), wire::Header::parse(d).unwrap().id),
            (RCODE_SERVFAIL, 7)
        );
        assert_eq!(r.next_deadline(), None);
    }

    #[test]
    fn reconfigure_resizes_the_cache_and_switches_rebind_protection() {
        let mut r = resolver();
        for (i, name) in ["a.com", "b.com", "c.com"].iter().enumerate() {
            let (_, up) = upstream(&r.handle_query(0, client(1), &build_query(1, name, TYPE_A)));
            // Shorter TTL = expires sooner = evicted first.
            r.handle_upstream(
                1,
                UP1,
                &answer(&up, Ipv4Addr::new(93, 0, 0, 1), 100 + i as u32),
            );
        }
        assert_eq!(r.cache_len(), 3);
        r.reconfigure(Config {
            cache_entries: 1,
            rebind_protection: false,
            ..Default::default()
        });
        assert_eq!(r.cache_len(), 1);
        // c.com (longest TTL) is the one kept: answered from the cache.
        let a = r.handle_query(2, client(2), &build_query(9, "c.com", TYPE_A));
        assert_eq!(wire::Header::parse(reply(&a).1).unwrap().id, 9);
        // Rebind protection off: a private answer passes.
        let (_, up) = upstream(&r.handle_query(3, client(1), &build_query(1, "intra.com", TYPE_A)));
        let a = r.handle_upstream(4, UP1, &answer(&up, Ipv4Addr::new(192, 168, 1, 5), 60));
        assert_eq!(rcode(reply(&a).1), RCODE_NOERROR);
    }

    #[test]
    fn rebind_protection_blocks_private_answers_for_public_names() {
        let mut r = resolver();
        let (_, up) =
            upstream(&r.handle_query(0, client(1), &build_query(1, "attacker.com", TYPE_A)));
        let a = r.handle_upstream(1, UP1, &answer(&up, Ipv4Addr::new(192, 168, 1, 1), 60));
        assert_eq!(rcode(reply(&a).1), RCODE_REFUSED);
        assert_eq!((r.stats.rebind_blocked, r.cache_len()), (1, 0));
    }

    #[test]
    fn router_aaaa_is_answered_locally() {
        use crate::wire::TYPE_AAAA;
        let mut r = resolver();
        let ula: Ipv6Addr = "fd12:3456:789a::1".parse().unwrap();
        r.zone.add_router6("lan", ula);
        let a = r.handle_query(0, client(1), &build_query(1, "router.lan", TYPE_AAAA));
        let (_, d) = reply(&a);
        let recs = wire::records(d).unwrap();
        assert_eq!(wire::answer_ipv6s(d, &recs), vec![ula]);
        assert_eq!(r.stats.forwarded, 0);
    }

    #[test]
    fn rebind_protection_blocks_private_aaaa_answers() {
        use crate::wire::TYPE_AAAA;
        let answer6 = |q: &[u8], ip: Ipv6Addr| {
            let (_, _, end) = wire::parse_query(q).unwrap();
            wire::build_response(q, end, RCODE_NOERROR, &[(Rdata::Aaaa(ip), 60)], false)
        };
        let blocked = [
            "::1",
            "::",
            "fe80::1",
            "febf::1",
            "fd12:3456:789a::1",
            "fc00::1",
            "::ffff:192.168.1.1",
            "::ffff:127.0.0.1",
        ];
        for (i, ip) in blocked.iter().enumerate() {
            let mut r = resolver();
            let q = build_query(1, "attacker.com", TYPE_AAAA);
            let (_, up) = upstream(&r.handle_query(0, client(1), &q));
            let a = r.handle_upstream(1, UP1, &answer6(&up, ip.parse().unwrap()));
            assert_eq!(rcode(reply(&a).1), RCODE_REFUSED, "{ip}");
            assert_eq!((r.stats.rebind_blocked, r.cache_len()), (1, 0), "{ip} ({i})");
        }
        for ip in ["2001:db8::1", "2a00:1450:4014::200e", "fec0::1", "::ffff:8.8.8.8"] {
            let mut r = resolver();
            let q = build_query(1, "example.com", TYPE_AAAA);
            let (_, up) = upstream(&r.handle_query(0, client(1), &q));
            let a = r.handle_upstream(1, UP1, &answer6(&up, ip.parse().unwrap()));
            assert_eq!(rcode(reply(&a).1), RCODE_NOERROR, "{ip}");
            assert_eq!((r.stats.rebind_blocked, r.cache_len()), (0, 1), "{ip}");
        }
    }

    #[test]
    fn no_upstream_or_too_many_pending_gives_servfail() {
        let mut r = resolver();
        r.set_upstreams::<Ipv4Addr>(&[]);
        let a = r.handle_query(0, client(1), &build_query(1, "x.com", TYPE_A));
        assert_eq!(rcode(reply(&a).1), RCODE_SERVFAIL);

        let mut r = Resolver::new(
            Config {
                max_pending: 2,
                ..Default::default()
            },
            Zone::new(
                "lan",
                Ipv4Addr::new(192, 168, 1, 1),
                (Ipv4Addr::new(192, 168, 1, 0), 24),
            ),
            7,
        );
        r.set_upstreams(&[UP1]);
        r.handle_query(0, client(1), &build_query(1, "a.com", TYPE_A));
        r.handle_query(0, client(1), &build_query(2, "b.com", TYPE_A));
        let a = r.handle_query(0, client(1), &build_query(3, "c.com", TYPE_A));
        assert_eq!(rcode(reply(&a).1), RCODE_SERVFAIL);
    }

    #[test]
    fn negative_answers_are_cached() {
        let mut r = resolver();
        let (_, up) =
            upstream(&r.handle_query(0, client(1), &build_query(1, "missing.com", TYPE_A)));
        let (_, _, end) = wire::parse_query(&up).unwrap();
        let nx = wire::build_response(&up, end, RCODE_NXDOMAIN, &[], false);
        r.handle_upstream(1, UP1, &nx);
        let a = r.handle_query(2, client(1), &build_query(9, "missing.com", TYPE_A));
        assert_eq!(rcode(reply(&a).1), RCODE_NXDOMAIN);
        assert_eq!(r.stats.cache_hits, 1);
    }

    #[test]
    fn garbage_and_responses_from_clients_are_dropped() {
        let mut r = resolver();
        assert!(r.handle_query(0, client(1), b"x").is_empty());
        let q = build_query(1, "a.com", TYPE_A);
        assert!(
            r.handle_query(0, client(1), &answer(&q, Ipv4Addr::new(1, 1, 1, 1), 5))
                .is_empty()
        );
        let mut bad = q.clone();
        bad.truncate(15);
        assert_eq!(
            rcode(reply(&r.handle_query(0, client(1), &bad)).1),
            wire::RCODE_FORMERR
        );
    }

    #[test]
    fn big_answers_are_truncated_over_udp_and_whole_over_tcp() {
        let mut r = resolver();
        let q = build_query(7, "big.example", TYPE_A);
        // Upstream with EDNS 1232, although the client sent none.
        let (_, up) = upstream(&r.handle_query(0, client(1), &q));
        assert_eq!((wire::has_edns(&up), wire::udp_limit(&up, 4096), wire::dnssec_ok(&up)), (true, 1232, false));
        let (_, _, end) = wire::parse_query(&up).unwrap();
        let ips: Vec<_> = (0..40).map(|i| Ipv4Addr::new(93, 184, 216, i)).collect();
        let recs: Vec<_> = ips.iter().map(|&a| (Rdata::A(a), 300)).collect();
        let mut big = wire::build_response(&up, end, RCODE_NOERROR, &recs, false);
        assert!(wire::add_ede(&mut big, 0, "", false)); // the upstream's OPT record
        assert!(big.len() > 512 && big.len() < 1232);

        // The UDP client without EDNS: truncated (TC), no OPT record.
        let a = r.handle_upstream(10, UP1, &big);
        let [Action::Reply { to, data, tcp: false, .. }] = &a[..] else { panic!("{a:?}") };
        assert_eq!(to, &client(1));
        assert!(wire::is_truncated(data) && !wire::has_edns(data));
        assert_eq!(wire::Header::parse(data).unwrap().id, 7);

        // It asks again over TCP: the whole answer, from the cache.
        let a = r.handle_query_tcp(20, client(1), View::ALL, &q);
        let [Action::Reply { data, tcp: true, .. }] = &a[..] else { panic!("{a:?}") };
        assert!(!wire::is_truncated(data) && !wire::has_edns(data));
        assert_eq!(wire::answer_ipv4s(data, &wire::records(data).unwrap()), ips);
        assert_eq!((r.stats.tcp_queries, r.stats.queries, r.stats.cache_hits), (1, 2, 1));

        // An EDNS client over UDP gets it whole too, with its OPT record.
        let a = r.handle_query(30, client(2), &with_edns("big.example"));
        let (_, d) = reply(&a);
        assert!(!wire::is_truncated(d) && wire::has_edns(d));

        // A TCP client waiting for the upstream gets the whole answer.
        let q2 = build_query(8, "big2.example", TYPE_A);
        let (_, up) = upstream(&r.handle_query_tcp(40, client(3), View::ALL, &q2));
        let (_, _, end) = wire::parse_query(&up).unwrap();
        let a = r.handle_upstream(50, UP1, &wire::build_response(&up, end, RCODE_NOERROR, &recs, false));
        let [Action::Reply { data, tcp: true, .. }] = &a[..] else { panic!("{a:?}") };
        assert_eq!(wire::Header::parse(data).unwrap().ancount, 40);
    }

    /// Query `name` at t = 0 and answer it with TTL `ttl`.
    fn fill(r: &mut Resolver, q: &[u8], ttl: u32) {
        let (_, up) = upstream(&r.handle_query(0, client(1), q));
        let a = r.handle_upstream(0, UP1, &answer(&up, Ipv4Addr::new(1, 2, 3, 4), ttl));
        reply(&a);
    }

    #[test]
    fn cache_fill_splits_live_stale_and_expired() {
        use crate::cache::Fill;
        let mut r = resolver_with(Config {
            cache_entries: 3,
            max_stale_secs: 1000,
            ..Config::default()
        });
        assert_eq!(r.cache_fill(0), Fill { limit: 3, ..Fill::default() });
        fill(&mut r, &build_query(1, "a.example", TYPE_A), 100);
        fill(&mut r, &build_query(2, "b.example", TYPE_A), 2000);
        fill(&mut r, &build_query(3, "c.example", TYPE_A), 5000);
        let f = r.cache_fill(0);
        assert_eq!((f.live, f.stale, f.expired, f.total()), (3, 0, 0, 3));
        assert!(f.bytes > 3 * 2 * "a.example".len(), "{f:?}");
        // a expired at 100 s, its stale window ends at 1100 s.
        let f = r.cache_fill(100_000);
        assert_eq!((f.live, f.stale, f.expired), (2, 1, 0));
        let f = r.cache_fill(1_100_000);
        assert_eq!((f.live, f.stale, f.expired), (2, 0, 1));
        assert_eq!((f.evicted, f.evicted_live), (0, 0));
        // Full: a (dead) goes first, not counted as live.
        let (_, up) = upstream(&r.handle_query(1_100_000, client(1), &build_query(4, "d.example", TYPE_A)));
        r.handle_upstream(1_100_000, UP1, &answer(&up, Ipv4Addr::new(1, 2, 3, 4), 9000));
        let f = r.cache_fill(1_100_000);
        assert_eq!((f.live, f.expired, f.evicted, f.evicted_live), (3, 0, 1, 0));
        // Full of live entries: b goes before its TTL ran out.
        let (_, up) = upstream(&r.handle_query(1_100_000, client(1), &build_query(5, "e.example", TYPE_A)));
        r.handle_upstream(1_100_000, UP1, &answer(&up, Ipv4Addr::new(1, 2, 3, 4), 9000));
        let f = r.cache_fill(1_100_000);
        assert_eq!((f.live, f.evicted, f.evicted_live), (3, 2, 1));
        // The byte count follows a shrink to one entry.
        let before = f.bytes;
        r.reconfigure(Config { cache_entries: 1, max_stale_secs: 1000, ..Config::default() });
        let f = r.cache_fill(1_100_000);
        assert_eq!(f.total(), 1);
        assert!(f.bytes < before && f.bytes > 0, "{f:?}");
    }

    #[test]
    fn cache_bytes_return_to_zero_when_entries_go() {
        let mut r = resolver_with(Config { max_stale_secs: 0, ..Config::default() });
        let q = build_query(1, "gone.example", TYPE_A);
        fill(&mut r, &q, 10);
        assert!(r.cache_fill(0).bytes > 0);
        // Refilled: replaced, not counted twice.
        let one = r.cache_fill(0).bytes;
        let (_, up) = upstream(&r.handle_query(20_000, client(1), &q));
        r.handle_upstream(20_000, UP1, &answer(&up, Ipv4Addr::new(1, 2, 3, 4), 10));
        assert_eq!(r.cache_fill(20_000).bytes, one);
        // Expired with no stale window: a lookup removes it.
        r.handle_query(40_000, client(1), &q);
        let f = r.cache_fill(40_000);
        assert_eq!((f.total(), f.bytes), (0, 0));
    }

    fn with_edns(name: &str) -> Vec<u8> {
        let mut q = build_query(0x4242, name, TYPE_A);
        q[11] = 1; // ARCOUNT
        q.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]); // OPT, 1232
        q
    }

    /// Let every try of `name` time out (3 x 1.5 s from `t`): SERVFAIL.
    fn time_out(r: &mut Resolver, t: u64, id: u16, name: &str) {
        upstream(&r.handle_query(t, client(1), &build_query(id, name, TYPE_A)));
        upstream(&r.poll(t + 1500));
        upstream(&r.poll(t + 3000));
        assert_eq!(rcode(reply(&r.poll(t + 4500)).1), RCODE_SERVFAIL);
    }

    #[test]
    fn failures_are_cached_with_backoff() {
        let mut r = resolver();
        time_out(&mut r, 0, 1, "broken.com");
        // At once: SERVFAIL without asking, EDE 13 for an EDNS client.
        let a = r.handle_query(4600, client(1), &build_query(2, "broken.com", TYPE_A));
        assert_eq!((rcode(reply(&a).1), wire::Header::parse(reply(&a).1).unwrap().id), (RCODE_SERVFAIL, 2));
        let a = r.handle_query(4700, client(1), &with_edns("broken.com"));
        assert_eq!(wire::ede_codes(reply(&a).1), vec![wire::EDE_CACHED_ERROR]);
        assert_eq!((r.stats.cached_failures, r.stats.forwarded), (2, 1));
        // Other names are not affected.
        let (_, up) = upstream(&r.handle_query(4700, client(1), &build_query(3, "fine.com", TYPE_A)));
        r.handle_upstream(4710, UP1, &answer(&up, Ipv4Addr::new(93, 0, 0, 3), 300));
        // 5 s later it is asked again; failing again holds it 10 s.
        time_out(&mut r, 9500, 4, "broken.com");
        let a = r.handle_query(9500 + 4500 + 9_999, client(1), &build_query(5, "broken.com", TYPE_A));
        assert_eq!(rcode(reply(&a).1), RCODE_SERVFAIL);
        assert_eq!(r.stats.cached_failures, 3);
        // An answer clears it.
        let (_, up) = upstream(&r.handle_query(9500 + 4500 + 10_000, client(1), &build_query(6, "broken.com", TYPE_A)));
        r.handle_upstream(24_100, UP1, &answer(&up, Ipv4Addr::new(93, 0, 0, 7), 1));
        let t = 24_100 + 1001; // the answer's TTL ran out
        upstream(&r.handle_query(t, client(1), &build_query(7, "broken.com", TYPE_A)));
    }

    #[test]
    fn upstream_servfail_is_cached_and_the_cache_can_be_switched_off() {
        let mut r = resolver();
        let (_, up) = upstream(&r.handle_query(0, client(1), &build_query(1, "bad.com", TYPE_A)));
        let fail = wire::error_response(&up, RCODE_SERVFAIL).unwrap();
        assert_eq!(rcode(reply(&r.handle_upstream(10, UP1, &fail)).1), RCODE_SERVFAIL);
        let a = r.handle_query(20, client(1), &build_query(2, "bad.com", TYPE_A));
        assert_eq!(rcode(reply(&a).1), RCODE_SERVFAIL);
        assert_eq!(r.stats.cached_failures, 1);
        r.reconfigure(Config { fail_cache: false, ..Config::default() });
        upstream(&r.handle_query(30, client(1), &build_query(3, "bad.com", TYPE_A)));
        assert_eq!(r.stats.cached_failures, 1);
    }

    #[test]
    fn local_negative_answers_carry_their_zones_soa() {
        use crate::wire::TYPE_SOA;
        let mut r = resolver();
        r.zone_mut().add_override("pub.example.com", Ipv4Addr::new(192, 168, 1, 9), View::ALL);
        for (name, qtype, rc, owner) in [
            ("ghost.lan", TYPE_A, RCODE_NXDOMAIN, "lan"),
            ("nas.lan", wire::TYPE_AAAA, RCODE_NOERROR, "lan"),
            ("x.onion", TYPE_A, RCODE_NXDOMAIN, "onion"),
            ("wpad", TYPE_A, RCODE_NXDOMAIN, ""),
            ("1.0.31.172.in-addr.arpa", TYPE_PTR, RCODE_NXDOMAIN, "31.172.in-addr.arpa"),
            ("99.1.168.192.in-addr.arpa", TYPE_PTR, RCODE_NXDOMAIN, "168.192.in-addr.arpa"),
            ("pub.example.com", wire::TYPE_AAAA, RCODE_NOERROR, "pub.example.com"),
        ] {
            let q = build_query(1, name, qtype);
            let a = r.handle_query(0, client(1), &q);
            let (_, d) = reply(&a);
            let recs = wire::records(d).unwrap();
            assert_eq!(rcode(d), rc, "{name}");
            assert_eq!(recs.len(), 1, "{name}");
            assert_eq!((recs[0].section, recs[0].rtype, recs[0].ttl), (1, TYPE_SOA, LOCAL_TTL), "{name}");
            assert_eq!(wire::read_name(d, q.len()).unwrap().0, owner, "{name}");
        }
        // Answers with data have none.
        let a = r.handle_query(0, client(1), &build_query(2, "nas.lan", TYPE_A));
        assert_eq!(wire::Header::parse(reply(&a).1).unwrap().nscount, 0);
    }

    #[test]
    fn prefetch_renews_popular_entries_before_expiry() {
        let mut r = resolver();
        let q = with_edns("cdn.example");
        fill(&mut r, &q, 100);
        // Early in the TTL: from the cache only.
        reply(&r.handle_query(50_000, client(2), &q));
        // Last 10 %: answered from the cache and renewed, with the query
        // that filled the entry (EDNS kept), under a new ID.
        let a = r.handle_query(95_000, client(2), &q);
        let [Action::Reply { to, .. }, Action::Upstream { server, data: up }] = &a[..] else {
            panic!("expected reply + renewal, got {a:?}");
        };
        assert_eq!((*to, *server), (client(2), IpAddr::V4(UP1)));
        assert_eq!(up[12..], q[12..], "same question and EDNS");
        assert_eq!(wire::udp_limit(up, 1472), 1232);
        // One renewal per question.
        reply(&r.handle_query(96_000, client(3), &q));
        assert_eq!((r.stats.prefetches, r.stats.forwarded, r.stats.cache_hits), (1, 1, 3));
        // The answer goes to nobody and renews the entry.
        let up = up.clone();
        assert!(r.handle_upstream(96_500, UP1, &answer(&up, Ipv4Addr::new(1, 2, 3, 5), 100)).is_empty());
        let a = r.handle_query(150_000, client(4), &q);
        let (_, d) = reply(&a);
        let recs = wire::records(d).unwrap();
        assert_eq!(recs[0].ttl, 47, "aged from the renewal at 96.5 s");
        assert_eq!(wire::answer_ipv4s(d, &recs), vec![Ipv4Addr::new(1, 2, 3, 5)]);
        assert_eq!((r.stats.forwarded, r.stats.prefetch_failed), (1, 0));
    }

    #[test]
    fn clients_join_a_renewal_once_the_entry_expired() {
        let mut r = resolver();
        let q = build_query(7, "short.example", TYPE_A);
        fill(&mut r, &q, 100);
        let a = r.handle_query(95_000, client(2), &q);
        let up = match &a[..] {
            [Action::Reply { .. }, Action::Upstream { data, .. }] => data.clone(),
            other => panic!("expected reply + renewal, got {other:?}"),
        };
        // Expired before the renewal returned: the client waits for it.
        assert!(r.handle_query(100_500, client(3), &q).is_empty());
        assert_eq!(r.stats.merged, 1);
        let a = r.handle_upstream(100_600, UP1, &answer(&up, Ipv4Addr::new(1, 2, 3, 4), 100));
        let (to, d) = reply(&a);
        assert_eq!((*to, wire::Header::parse(d).unwrap().id), (client(3), 7));
    }

    #[test]
    fn a_failed_renewal_changes_nothing() {
        let mut r = resolver();
        let q = build_query(7, "down.example", TYPE_A);
        fill(&mut r, &q, 100);
        let a = r.handle_query(95_000, client(2), &q);
        assert_eq!(a.len(), 2);
        // Every try times out: retried like a client query, then dropped
        // without replies and without counting as a client timeout.
        let mut t = 95_000;
        for server in [UP2, UP1] {
            t += 1500;
            assert_eq!(upstream(&r.poll(t)).0, server);
        }
        t += 1500;
        assert!(r.poll(t).is_empty());
        assert_eq!((r.stats.timeouts, r.stats.prefetch_failed), (0, 1));
        // The old entry still answers until it expires (and the next hit
        // tries a renewal again); once expired, a client query waits for
        // that renewal.
        let a = r.handle_query(99_900, client(2), &q);
        assert!(matches!(&a[..], [Action::Reply { .. }, Action::Upstream { .. }]));
        assert_eq!(r.stats.prefetches, 2);
        assert!(r.handle_query(100_000, client(2), &q).is_empty());
        assert_eq!(r.stats.merged, 1);
        // SERVFAIL from upstream: counted, not cached.
        let mut r = resolver();
        fill(&mut r, &q, 100);
        let a = r.handle_query(95_000, client(2), &q);
        let [_, Action::Upstream { data: up, .. }] = &a[..] else { panic!() };
        let (_, _, end) = wire::parse_query(up).unwrap();
        let fail = wire::build_response(up, end, RCODE_SERVFAIL, &[], false);
        assert!(r.handle_upstream(95_100, UP1, &fail).is_empty());
        assert_eq!(r.stats.prefetch_failed, 1);
        let a = r.handle_query(99_000, client(2), &q);
        let Action::Reply { data, .. } = &a[0] else { panic!("{a:?}") };
        assert_eq!(rcode(data), RCODE_NOERROR, "still the cached answer");
    }

    #[test]
    fn prefetch_skips_short_ttls_and_can_be_switched_off() {
        let mut r = resolver();
        let q = build_query(7, "tiny.example", TYPE_A);
        fill(&mut r, &q, 9);
        reply(&r.handle_query(8_500, client(2), &q));
        let mut r = Resolver::new(
            Config {
                prefetch: false,
                ..Config::default()
            },
            Zone::new("lan", Ipv4Addr::new(192, 168, 1, 1), (Ipv4Addr::new(192, 168, 1, 0), 24)),
            1,
        );
        r.set_upstreams(&[UP1]);
        fill(&mut r, &q, 100);
        reply(&r.handle_query(95_000, client(2), &q));
        assert_eq!(r.stats.prefetches, 0);
    }

    #[test]
    fn renewals_take_at_most_a_quarter_of_the_pending_slots() {
        let mut r = Resolver::new(
            Config {
                max_pending: 8,
                ..Config::default()
            },
            Zone::new("lan", Ipv4Addr::new(192, 168, 1, 1), (Ipv4Addr::new(192, 168, 1, 0), 24)),
            1,
        );
        r.set_upstreams(&[UP1]);
        let names = ["a.example", "b.example", "c.example"];
        for n in names {
            fill(&mut r, &build_query(1, n, TYPE_A), 100);
        }
        let sent: usize = names
            .iter()
            .map(|n| r.handle_query(95_000, client(2), &build_query(2, n, TYPE_A)).len() - 1)
            .sum();
        assert_eq!((sent, r.stats.prefetches), (2, 2));
        // Client queries still get the remaining slots.
        for i in 0..6 {
            let q = build_query(3, &alloc::format!("n{i}.example"), TYPE_A);
            upstream(&r.handle_query(95_000, client(2), &q));
        }
    }

    /// `name` with EDNS (1232 B) and the DO bit when `dnssec_ok`, CD set
    /// when `cd`.
    fn dnssec_query(id: u16, name: &str, dnssec_ok: bool, cd: bool) -> Vec<u8> {
        let mut q = build_query(id, name, TYPE_A);
        if cd {
            q[3] |= 0x10;
        }
        q[11] = 1; // ARCOUNT
        let flags = if dnssec_ok { 0x80 } else { 0 };
        q.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, flags, 0, 0, 0]);
        q
    }

    #[test]
    fn dnssec_flags_keep_queries_and_cache_entries_apart() {
        let mut r = resolver();
        let plain = dnssec_query(1, "signed.example", false, false);
        let dnssec = dnssec_query(2, "signed.example", true, false);
        let cd = dnssec_query(3, "signed.example", true, true);
        assert!(!wire::dnssec_ok(&plain) && wire::dnssec_ok(&dnssec));
        assert!(wire::Header::parse(&cd).unwrap().checking_disabled());
        // Three in-flight queries, not merged: the upstream answers each
        // differently (with and without RRSIGs, validated or not).
        let mut ups = Vec::new();
        for (i, q) in [&plain, &dnssec, &cd].into_iter().enumerate() {
            let (_, up) = upstream(&r.handle_query(0, client(i as u16), q));
            assert_eq!(wire::dnssec_ok(&up), wire::dnssec_ok(q), "DO kept upstream");
            assert_eq!(up[2..4], q[2..4], "flags (CD) kept upstream");
            ups.push(up);
        }
        assert_eq!((r.stats.forwarded, r.stats.merged), (3, 0));
        for (i, up) in ups.iter().enumerate() {
            reply(&r.handle_upstream(10, UP1, &answer(up, Ipv4Addr::new(93, 184, 216, i as u8), 300)));
        }
        // Each kind of client gets its own answer from the cache.
        for (i, q) in [&plain, &dnssec, &cd].into_iter().enumerate() {
            let a = r.handle_query(1000, client(9), q);
            let (_, d) = reply(&a);
            let recs = wire::records(d).unwrap();
            assert_eq!(wire::answer_ipv4s(d, &recs), vec![Ipv4Addr::new(93, 184, 216, i as u8)], "client kind {i}");
        }
        assert_eq!(r.stats.cache_hits, 3);
        // Same flags: merged as before.
        let other = dnssec_query(4, "other.example", true, false);
        upstream(&r.handle_query(0, client(1), &other));
        assert!(r.handle_query(0, client(2), &dnssec_query(5, "other.example", true, false)).is_empty());
        assert_eq!(r.stats.merged, 1);
    }

    use crate::cache::STALE_TTL;

    fn resolver_with(cfg: Config) -> Resolver {
        let z = Zone::new("lan", Ipv4Addr::new(192, 168, 1, 1), (Ipv4Addr::new(192, 168, 1, 0), 24));
        let mut r = Resolver::new(cfg, z, 0xdead_beef);
        r.set_upstreams(&[UP1, UP2]);
        r
    }

    fn ttls(d: &[u8]) -> Vec<u32> {
        wire::records(d).unwrap().iter().map(|r| r.ttl).collect()
    }

    #[test]
    fn stale_answer_when_the_upstream_is_slow_then_refreshed() {
        let mut r = resolver_with(Config {
            timeout_ms: 3000,
            ..Config::default()
        });
        let q = build_query(7, "slow.example", TYPE_A);
        fill(&mut r, &q, 100);
        // Expired: forwarded as usual, the client waits up to 1.8 s.
        let t = 100_000;
        let (_, up) = upstream(&r.handle_query(t, client(2), &q));
        assert_eq!(r.next_deadline(), Some(t + STALE_CLIENT_TIMEOUT_MS));
        // A second client joins later, with its own timer.
        assert!(r.handle_query(t + 1000, client(3), &build_query(8, "slow.example", TYPE_A)).is_empty());
        assert!(r.poll(t + 1799).is_empty());
        let a = r.poll(t + 1800);
        let (to, d) = reply(&a);
        assert_eq!((*to, wire::Header::parse(d).unwrap().id, rcode(d)), (client(2), 7, RCODE_NOERROR));
        assert_eq!(ttls(d), vec![STALE_TTL]);
        let a = r.poll(t + 2800);
        assert_eq!(reply(&a).0, &client(3));
        assert_eq!(r.stats.stale_answers, 2);
        // The upstream answers late: nobody waits any more, the cache is
        // fresh again.
        assert!(r.handle_upstream(t + 2900, UP1, &answer(&up, Ipv4Addr::new(1, 2, 3, 9), 100)).is_empty());
        let a = r.handle_query(t + 3000, client(4), &q);
        let (_, d) = reply(&a);
        assert_eq!(ttls(d), vec![100], "the fresh answer");
        assert_eq!(r.stats.timeouts, 0);
    }

    #[test]
    fn stale_answer_when_the_upstream_fails_then_no_recheck_for_30_s() {
        let mut r = resolver();
        let q = build_query(7, "broken.example", TYPE_A);
        fill(&mut r, &q, 100);
        let t = 200_000;
        let (_, up) = upstream(&r.handle_query(t, client(2), &q));
        let (_, _, end) = wire::parse_query(&up).unwrap();
        let fail = wire::build_response(&up, end, RCODE_SERVFAIL, &[], false);
        let a = r.handle_upstream(t + 50, UP1, &fail);
        let (_, d) = reply(&a);
        assert_eq!((rcode(d), ttls(d)), (RCODE_NOERROR, vec![STALE_TTL]));
        // Failure recheck timer: stale at once, nothing sent upstream.
        let a = r.handle_query(t + 29_000, client(3), &q);
        assert!(matches!(&a[..], [Action::Reply { .. }]));
        assert_eq!((r.stats.forwarded, r.stats.stale_answers), (2, 2));
        // Then asked again.
        assert!(matches!(&r.handle_query(t + 30_100, client(3), &q)[..], [Action::Upstream { .. }]));
    }

    #[test]
    fn stale_answer_when_every_try_times_out() {
        let mut r = resolver_with(Config {
            timeout_ms: 500,
            max_tries: 2,
            ..Config::default()
        });
        let q = build_query(7, "gone.example", TYPE_A);
        fill(&mut r, &q, 100);
        let t = 100_000;
        upstream(&r.handle_query(t, client(2), &q));
        upstream(&r.poll(t + 500));
        let a = r.poll(t + 1000);
        let (_, d) = reply(&a);
        assert_eq!((rcode(d), ttls(d)), (RCODE_NOERROR, vec![STALE_TTL]));
        assert_eq!((r.stats.servfails, r.stats.stale_answers), (0, 1));
    }

    #[test]
    fn stale_answer_at_once_without_upstreams_until_the_window_ends() {
        let mut r = resolver_with(Config {
            max_stale_secs: 3600,
            ..Config::default()
        });
        let q = build_query(7, "wan-down.example", TYPE_A);
        fill(&mut r, &q, 100);
        r.set_upstreams::<Ipv4Addr>(&[]);
        let a = r.handle_query(100_000, client(2), &q);
        let (_, d) = reply(&a);
        assert_eq!((rcode(d), ttls(d)), (RCODE_NOERROR, vec![STALE_TTL]));
        // Kept for 1 h after expiry, not longer.
        let a = r.handle_query(100_000 + 3_599_000, client(2), &q);
        assert_eq!(rcode(reply(&a).1), RCODE_NOERROR);
        let a = r.handle_query(100_000 + 3_600_000, client(2), &q);
        assert_eq!(rcode(reply(&a).1), RCODE_SERVFAIL);
        // Switched off: SERVFAIL as soon as the entry expired.
        let mut r = resolver_with(Config {
            max_stale_secs: 0,
            ..Config::default()
        });
        fill(&mut r, &q, 100);
        r.set_upstreams::<Ipv4Addr>(&[]);
        assert_eq!(rcode(reply(&r.handle_query(100_000, client(2), &q)).1), RCODE_SERVFAIL);
        assert_eq!(r.stats.stale_answers, 0);
    }

    #[test]
    fn stale_data_never_replaces_our_own_refusal() {
        let mut r = resolver();
        let q = build_query(7, "rebind.example", TYPE_A);
        fill(&mut r, &q, 100);
        let (_, up) = upstream(&r.handle_query(100_000, client(2), &q));
        // The name now points into the LAN: refused (rebind protection),
        // not answered with the old public address.
        let a = r.handle_upstream(100_050, UP1, &answer(&up, Ipv4Addr::new(192, 168, 1, 50), 100));
        assert_eq!(rcode(reply(&a).1), RCODE_REFUSED);
        assert_eq!(r.stats.stale_answers, 0);
    }

    #[test]
    fn extended_dns_errors_tell_edns_clients_why() {
        use crate::wire::{EDE_BLOCKED, EDE_NO_REACHABLE_AUTHORITY, EDE_STALE_ANSWER, EDE_STALE_NXDOMAIN, ede_codes, has_edns};
        let mut r = resolver();
        let edns = with_edns("ede.example");
        let plain = build_query(9, "ede.example", TYPE_A);
        fill(&mut r, &edns, 100);
        r.set_upstreams::<Ipv4Addr>(&[]);
        // Stale: EDE 3 for the EDNS client, no OPT at all for the other.
        let a = r.handle_query(100_000, client(2), &edns);
        let (_, d) = reply(&a);
        assert_eq!((rcode(d), ede_codes(d)), (RCODE_NOERROR, vec![EDE_STALE_ANSWER]));
        let a = r.handle_query(100_000, client(2), &plain);
        let (_, d) = reply(&a);
        assert!(!has_edns(d) && ede_codes(d).is_empty());
        // Stale NXDOMAIN: EDE 19.
        r.set_upstreams(&[UP1]);
        let nx = with_edns("gone.example");
        let (_, up) = upstream(&r.handle_query(0, client(1), &nx));
        let (_, _, end) = wire::parse_query(&up).unwrap();
        reply(&r.handle_upstream(0, UP1, &wire::build_response(&up, end, RCODE_NXDOMAIN, &[], false)));
        r.set_upstreams::<Ipv4Addr>(&[]);
        let a = r.handle_query(61_000, client(2), &nx);
        let (_, d) = reply(&a);
        assert_eq!((rcode(d), ede_codes(d)), (RCODE_NXDOMAIN, vec![EDE_STALE_NXDOMAIN]));
        // Nothing cached and nobody to ask: SERVFAIL with EDE 22.
        let a = r.handle_query(0, client(2), &with_edns("new.example"));
        let (_, d) = reply(&a);
        assert_eq!((rcode(d), ede_codes(d)), (RCODE_SERVFAIL, vec![EDE_NO_REACHABLE_AUTHORITY]));

        // Every try timed out: SERVFAIL with EDE 22 (EDNS clients only).
        let mut r = resolver();
        upstream(&r.handle_query(0, client(1), &with_edns("down.example")));
        assert!(r.handle_query(0, client(2), &build_query(3, "down.example", TYPE_A)).is_empty());
        upstream(&r.poll(1500));
        upstream(&r.poll(3000));
        let a = r.poll(4500);
        let [Action::Reply { data: d1, .. }, Action::Reply { data: d2, .. }] = &a[..] else { panic!("{a:?}") };
        assert_eq!((rcode(d1), ede_codes(d1)), (RCODE_SERVFAIL, vec![EDE_NO_REACHABLE_AUTHORITY]));
        assert_eq!((rcode(d2), has_edns(d2)), (RCODE_SERVFAIL, false));

        // Rebind protection: REFUSED with EDE 15.
        let mut r = resolver();
        let (_, up) = upstream(&r.handle_query(0, client(1), &with_edns("evil.example")));
        let a = r.handle_upstream(5, UP1, &answer(&up, Ipv4Addr::new(10, 1, 2, 3), 60));
        let (_, d) = reply(&a);
        assert_eq!((rcode(d), ede_codes(d)), (RCODE_REFUSED, vec![EDE_BLOCKED]));

        // An upstream's own error goes through as it came (its ID aside).
        let mut r = resolver();
        let (_, up) = upstream(&r.handle_query(0, client(1), &with_edns("fail.example")));
        let (_, _, end) = wire::parse_query(&up).unwrap();
        let mut fail = wire::build_response(&up, end, RCODE_SERVFAIL, &[], false);
        assert!(wire::add_ede(&mut fail, 23, "upstream says so", false));
        let a = r.handle_upstream(5, UP1, &fail);
        let (_, d) = reply(&a);
        assert_eq!((wire::Header::parse(d).unwrap().id, &d[2..]), (0x4242, &fail[2..]));
    }

    // ---- views (docs/dns-views.md) ----

    #[test]
    fn hidden_local_name_is_nxdomain_and_never_forwarded() {
        use crate::zone::View;
        let (lan, guest) = (View::network(0), View::network(1));
        let mut r = resolver();
        r.zone_mut()
            .add_in("lan", "laptop", Ipv4Addr::new(192, 168, 1, 100), Source::Dhcp, lan);
        let q = build_query(1, "laptop.lan", TYPE_A);
        let a = r.handle_query_in(0, client(1), lan, &q);
        assert_eq!(rcode(reply(&a).1), RCODE_NOERROR);
        assert_eq!(r.stats.hidden, 0);
        let a = r.handle_query_in(0, client(1), guest, &q);
        assert_eq!(rcode(reply(&a).1), RCODE_NXDOMAIN);
        let ptr = build_query(2, "100.1.168.192.in-addr.arpa", TYPE_PTR);
        let a = r.handle_query_in(0, client(1), guest, &ptr);
        assert_eq!(rcode(reply(&a).1), RCODE_NXDOMAIN);
        assert_eq!((r.stats.hidden, r.stats.forwarded), (2, 0));
        // Control: without views the guest would get it.
        let a = r.handle_query(0, client(1), &q);
        assert_eq!(rcode(reply(&a).1), RCODE_NOERROR);
    }

    #[test]
    fn dns_host_entries_count_their_hits() {
        use crate::wire::TYPE_AAAA;
        use crate::zone::View;
        let (lan, guest) = (View::network(0), View::network(1));
        let mut r = resolver();
        // Entry 0: split.lan for lan, entry 1: split.lan for guest, entry 2:
        // an override for lan; nas.lan is a reservation (no entry).
        r.zone_mut().add_host_in("lan", "split", Ipv4Addr::new(192, 168, 1, 50), lan, 0);
        r.zone_mut().add_host_in("lan", "split", Ipv4Addr::new(10, 20, 0, 50), guest, 1);
        r.zone_mut().add_host_override("files.example.com", Ipv4Addr::new(192, 168, 1, 200), lan, 2);
        let ask = |r: &mut Resolver, v: View, name: &str, qtype: u16| {
            r.handle_query_in(0, client(1), v, &build_query(1, name, qtype));
        };
        ask(&mut r, lan, "split.lan", TYPE_A);
        ask(&mut r, lan, "SPLIT.lan", TYPE_AAAA);
        ask(&mut r, guest, "split.lan", TYPE_A);
        ask(&mut r, lan, "files.example.com", TYPE_A);
        ask(&mut r, lan, "nas.lan", TYPE_A);
        ask(&mut r, lan, "50.1.168.192.in-addr.arpa", TYPE_PTR);
        assert_eq!(r.host_hits, [2, 1, 1]);
        // The guest asks the override's name upstream: not a hit.
        let a = r.handle_query_in(0, client(1), guest, &build_query(1, "files.example.com", TYPE_A));
        assert!(matches!(a.as_slice(), [Action::Upstream { .. }]));
        assert_eq!(r.host_hits, [2, 1, 1]);
    }

    #[test]
    fn override_answers_its_networks_and_others_go_upstream_with_rebind_protection() {
        use crate::wire::TYPE_AAAA;
        use crate::zone::View;
        let (lan, guest) = (View::network(0), View::network(1));
        let inside = Ipv4Addr::new(192, 168, 1, 200);
        let mut r = resolver();
        r.zone_mut().add_override("files.example.com", inside, lan);
        let q = build_query(1, "files.example.com", TYPE_A);
        let (_, d) = {
            let a = r.handle_query_in(0, client(1), lan, &q);
            let (to, d) = reply(&a);
            (*to, d.to_vec())
        };
        assert_eq!(wire::answer_ipv4s(&d, &wire::records(&d).unwrap()), vec![inside]);
        let a = r.handle_query_in(0, client(1), lan, &build_query(2, "files.example.com", TYPE_AAAA));
        let (_, d) = reply(&a);
        assert_eq!((rcode(d), wire::Header::parse(d).unwrap().ancount), (RCODE_NOERROR, 0));
        assert_eq!(r.stats.forwarded, 0);
        // The guest asks upstream; a private answer there is still refused.
        let (_, up) = upstream(&r.handle_query_in(0, client(2), guest, &q));
        let a = r.handle_upstream(1, UP1, &answer(&up, inside, 60));
        assert_eq!(rcode(reply(&a).1), RCODE_REFUSED);
        assert_eq!(r.stats.rebind_blocked, 1);
        // A public answer is cached, but never served to the LAN.
        let (_, up) = upstream(&r.handle_query_in(10, client(2), guest, &q));
        r.handle_upstream(11, UP1, &answer(&up, Ipv4Addr::new(93, 184, 216, 34), 300));
        let a = r.handle_query_in(20, client(1), lan, &q);
        let (_, d) = reply(&a);
        assert_eq!(wire::answer_ipv4s(d, &wire::records(d).unwrap()), vec![inside]);
        let a = r.handle_query_in(20, client(2), guest, &q);
        let (_, d) = reply(&a);
        assert_eq!(wire::answer_ipv4s(d, &wire::records(d).unwrap()), vec![Ipv4Addr::new(93, 184, 216, 34)]);
    }

    /// A resolver blocking `ads.example.com` (with subdomains) for network
    /// 0, allowing `ok.ads.example.com`; network 1 has no blocking.
    fn blocking() -> Resolver {
        use crate::block::{HashKey, ListBuilder};
        let key = HashKey::new([3; 16]);
        let mut b = ListBuilder::new(key, 100);
        b.add("ads.example.com", true, false).unwrap();
        b.add("ok.ads.example.com", true, true).unwrap();
        b.add("nas.lan", false, false).unwrap();
        let mut r = resolver();
        r.set_block(Some(BlockSet::new(key, vec![(View::network(0), b.finish().unwrap())])));
        r
    }

    #[test]
    fn blocked_names_get_null_answers_and_are_never_forwarded() {
        use crate::wire::{EDE_BLOCKED, TYPE_AAAA, ede_codes};
        let mut r = blocking();
        let lan = View::network(0);
        let a = r.handle_query_in(0, client(1), lan, &build_query(1, "x.ads.example.com", TYPE_A));
        let (_, d) = reply(&a);
        let recs = wire::records(d).unwrap();
        assert_eq!((rcode(d), wire::answer_ipv4s(d, &recs)), (RCODE_NOERROR, vec![Ipv4Addr::UNSPECIFIED]));
        assert_eq!(recs[0].ttl, block::TTL);
        let a = r.handle_query_in(0, client(1), lan, &build_query(2, "ads.example.com", TYPE_AAAA));
        let (_, d) = reply(&a);
        assert_eq!(wire::answer_ipv6s(d, &wire::records(d).unwrap()), vec![Ipv6Addr::UNSPECIFIED]);
        // HTTPS (65): no data, with a SOA; an EDNS client hears why.
        let mut q = with_edns("ads.example.com");
        let n = q.len();
        q[n - 14] = 65; // QTYPE's low byte, before QCLASS and the OPT record
        let a = r.handle_query_in(0, client(1), lan, &q);
        let (_, d) = reply(&a);
        let h = wire::Header::parse(d).unwrap();
        assert_eq!((h.rcode(), h.ancount, h.nscount), (RCODE_NOERROR, 0, 1));
        assert_eq!(ede_codes(d), vec![EDE_BLOCKED]);
        assert_eq!((r.stats.blocked, r.stats.forwarded, r.block_hits.clone()), (3, 0, vec![3]));
        assert_eq!(r.blocked_views[0], 3);
        // Not cached: nothing to count either.
        assert_eq!(r.cache_len(), 0);
    }

    #[test]
    fn blocking_spares_other_views_the_router_allowed_and_local_names() {
        let mut r = blocking();
        let q = build_query(1, "x.ads.example.com", TYPE_A);
        upstream(&r.handle_query_in(0, client(1), View::network(1), &q));
        upstream(&r.handle_query_in(0, client(2), View::ROUTER, &build_query(2, "ads.example.com", TYPE_A)));
        upstream(&r.handle_query_in(0, client(3), View::network(0), &build_query(3, "a.ok.ads.example.com", TYPE_A)));
        // A local name wins over an entry (the zone comes first).
        let a = r.handle_query_in(0, client(4), View::network(0), &build_query(4, "nas.lan", TYPE_A));
        let (_, d) = reply(&a);
        assert_eq!(wire::answer_ipv4s(d, &wire::records(d).unwrap()), vec![Ipv4Addr::new(192, 168, 1, 10)]);
        assert_eq!((r.stats.blocked, r.stats.block_allowed), (0, 1));
    }

    #[test]
    fn nxdomain_mode_and_blocking_off() {
        let mut r = blocking();
        r.reconfigure(Config { block_nxdomain: true, ..Config::default() });
        let lan = View::network(0);
        let a = r.handle_query_in(0, client(1), lan, &build_query(1, "ads.example.com", TYPE_A));
        let (_, d) = reply(&a);
        let h = wire::Header::parse(d).unwrap();
        assert_eq!((h.rcode(), h.ancount, h.nscount), (RCODE_NXDOMAIN, 0, 1));
        assert_eq!(r.stats.blocked, 1);
        // Blocking off: nothing is blocked.
        r.set_block(None);
        upstream(&r.handle_query_in(0, client(4), lan, &build_query(4, "ads.example.com", TYPE_A)));
        assert!(r.block_hits.is_empty());
    }
}
