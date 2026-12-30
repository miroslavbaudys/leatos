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
//! Several upstream servers ([`crate::upstream`], docs/dns-upstreams.md):
//! one is preferred. If it takes long, a second one is asked as well and
//! the first good answer counts; if its connection fails or it answers
//! SERVFAIL, REFUSED, … the next one is asked at once, and the first error
//! is the answer only if nobody does better. Servers that stop answering
//! are skipped for a while.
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
//! CNAME targets: an upstream answer whose CNAMEs lead to a blocked name is
//! answered the same way ([`BlockSet::check_cnames`]), so a tracker does not
//! get through under a name of the site itself. Checked per client when it
//! is answered (new, cached, stale, truncated or an error), not before
//! caching: the cache is shared by networks with different lists.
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
//! Answers are shared (merged questions, the cache), so a client's query
//! must not shape them: upstream goes a query of our own with its question
//! and DNSSEC flags only ([`wire::upstream_query`]), and each client gets
//! the answer with its own ID, RD bit and spelling ([`wire::answer_to`]).
//! An EDNS version other than 0 is answered BADVERS here.
//!
//! The caller picks the source port of upstream queries (a fresh random
//! one each: spoofing resistance beyond the 16-bit ID).

use crate::block::{self, BlockSet, Match, Verdict};
use crate::cache::{Cache, Key};
use crate::special;
use crate::upstream::{Order, ServerStatus, Servers};
use crate::wire::{self, Rdata};
use crate::zone::{Lookup, View, Zone};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// TTL for answers from the local zone.
pub const LOCAL_TTL: u32 = 60;

/// Largest answer to a UDP client: one datagram on every link, also over
/// IPv6 and through a tunnel (the 1280 bytes any IPv6 link takes, IP and
/// UDP headers off; the size agreed on for the DNS flag day 2020). Larger
/// ones (anything from a TCP/TLS upstream) are cut to the question with TC
/// set ([`wire::fit`]).
pub const MAX_UDP_REPLY: usize = 1232;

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

/// Clients waiting for one question at most, and of these from one address:
/// one that repeats a question nobody answers must not fill the memory.
/// The rest get SERVFAIL, as when too many questions are pending.
const MAX_WAITERS: usize = 128;
const MAX_WAITERS_PER_CLIENT: usize = 16;

/// A server not asked yet gets a question this long after the last one
/// was asked, if nobody has answered (the second server sooner,
/// [`Servers::hedge_ms`]).
const NEXT_SERVER_MS: u64 = 1_000;
/// Unanswered queries of settled questions remembered: this many, this long.
const MAX_LATE: usize = 64;
const LATE_MS: u64 = 5_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Send `data` to the LAN client `to`: over its TCP connection (`tcp`,
    /// framed by the caller) or as a datagram, from `from` if set (the
    /// address the client asked, [`Resolver::handle_query_asked`]; else the
    /// caller's own address). `view`: the one it asked as, so where the
    /// question came in (its address does not tell: a route may lead
    /// around another network, a link-local one is on every link).
    Reply { to: SocketAddr, data: Vec<u8>, tcp: bool, from: Option<IpAddr>, view: View },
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
    /// Queries sent per question at most (or one per upstream, if there are
    /// more).
    pub max_tries: u8,
    /// How the upstreams are used ([`crate::upstream`]).
    pub order: Order,
    /// Compare the upstreams' speed now and then, with copies of queries.
    pub measure: bool,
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
            order: Order::Adaptive,
            measure: true,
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
    /// Questions a second server was asked because the first was slow.
    pub hedged: u64,
    /// Questions passed on to another server because one failed (its
    /// connection, or SERVFAIL, REFUSED, …).
    pub failovers: u64,
    /// Copies of queries sent to compare the servers' speed.
    pub copies: u64,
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
    /// … of these, for a CNAME target in the answer.
    pub blocked_cname: u64,
    /// Queries for blocked names an allow entry let through.
    pub block_allowed: u64,
}

/// An Extended DNS Error (RFC 8914): INFO-CODE and EXTRA-TEXT.
type Ede = (u16, &'static str);

const EDE_NO_UPSTREAM_ANSWERED: Ede = (wire::EDE_NO_REACHABLE_AUTHORITY, "no upstream server answered");
const EDE_NO_UPSTREAM: Ede = (wire::EDE_NO_REACHABLE_AUTHORITY, "no upstream server");
const EDE_CACHED_FAILURE: Ede = (wire::EDE_CACHED_ERROR, "resolution failed moments ago");
const EDE_REBIND: Ede = (wire::EDE_BLOCKED, "rebind protection: a private address for a public name");
const EDE_BLOCKLIST: Ede = (wire::EDE_BLOCKED, "blocked by the router's DNS filter");

const EDE_BLOCKLIST_CNAME: Ede = (wire::EDE_BLOCKED, "blocked by the router's DNS filter: an alias of a blocked name");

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
#[derive(Clone)]
struct Waiter {
    to: SocketAddr,
    /// The network(s) it asked from: which lists apply to its answer.
    view: View,
    /// It asked over TCP.
    tcp: bool,
    /// The address it asked, if not the caller's own (a redirect).
    from: Option<IpAddr>,
    /// Its query's header and question ([`wire::answer_to`]).
    query: Vec<u8>,
    /// Its query had EDNS (so the answer may carry an EDE).
    edns: bool,
    /// The largest answer it takes.
    limit: usize,
    /// When it gets the stale answer instead, if there is one.
    stale_at: Option<u64>,
}

impl Waiter {
    /// `data`, an answer to its question, for this client: as an answer to
    /// its own query, with `ede`, cut to its size.
    fn reply(&self, mut data: Vec<u8>, dnssec_ok: bool, ede: Option<Ede>) -> Action {
        wire::answer_to(&mut data, &self.query);
        Action::Reply {
            to: self.to,
            data: for_client(data, self.edns, dnssec_ok, ede, self.limit),
            tcp: self.tcp,
            from: self.from,
            view: self.view,
        }
    }

    fn id(&self) -> u16 {
        wire::Header::parse(&self.query).map_or(0, |h| h.id)
    }

    /// The same query again (the client repeats it, unanswered).
    fn repeats(&self, w: &Waiter) -> bool {
        (self.to, self.tcp, self.from, self.id()) == (w.to, w.tcp, w.from, w.id())
    }
}

/// A question whose resolution failed (RFC 9520).
struct Failure {
    /// SERVFAIL without asking until then.
    until_ms: u64,
    /// The last hold time: the next failure in a row doubles it.
    hold_ms: u64,
}

/// One query sent to one server.
struct Ask {
    server: IpAddr,
    sent_ms: u64,
    /// Sent to compare the servers' speed: its answer counts only if the
    /// others are late or failed.
    copy: bool,
    /// It waited for a connection to open: its time says nothing.
    cold: bool,
    /// Failed, or answered with an error.
    done: bool,
}

struct Pending {
    /// The question and the client's DNSSEC flags: queries are merged and
    /// answers cached per key.
    key: Key,
    /// The upstream query (with our ID).
    query: Vec<u8>,
    waiters: Vec<Waiter>,
    /// Who was asked, in order.
    asks: Vec<Ask>,
    /// When [`Resolver::poll`] goes on: the next server, or giving up.
    next_ms: u64,
    /// A renewal of a cache entry (clients may have joined since).
    prefetch: bool,
    /// Asked again over TCP: the server, and its truncated UDP answer,
    /// given if TCP fails.
    truncated: Option<(IpAddr, Vec<u8>)>,
    /// The first error answer (SERVFAIL, …), given if nobody does better.
    error: Option<Vec<u8>>,
    /// The answer to a copy, for when the others are late or failed.
    spare: Option<Vec<u8>>,
    /// When it was first asked.
    since_ms: Option<u64>,
    /// No server could be reached at all (the WAN is down): `next_ms` is
    /// when to start over ([`Resolver::hold`]).
    held: bool,
}

impl Pending {
    fn new(key: Key, query: Vec<u8>, waiters: Vec<Waiter>, prefetch: bool) -> Self {
        Pending { key, query, waiters, asks: Vec::new(), next_ms: 0, prefetch, truncated: None, error: None, spare: None, since_ms: None, held: false }
    }

    /// Queries sent, without the copies.
    fn tries(&self) -> usize {
        self.asks.iter().filter(|a| !a.copy).count()
    }

    fn servers(&self) -> Vec<IpAddr> {
        self.asks.iter().filter(|a| !a.copy).map(|a| a.server).collect()
    }

    /// A query (no copy) may still be answered.
    fn waiting(&self) -> bool {
        self.asks.iter().any(|a| !a.copy && !a.done)
    }
}

/// A query still unanswered when its question was settled: a late answer
/// shows that the server is alive, and how fast it is.
struct Late {
    id: u16,
    server: IpAddr,
    sent_ms: u64,
    cold: bool,
}

pub struct Resolver {
    cfg: Config,
    zone: Zone,
    cache: Cache,
    servers: Servers,
    late: VecDeque<Late>,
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

/// An address rebind protection keeps from public names.
fn is_private_ip(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(a) => is_private(a),
        IpAddr::V6(a) => is_private6(a),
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
        let mut servers = Servers::default();
        servers.set_order(cfg.order);
        servers.set_measure(cfg.measure);
        Self {
            cfg,
            zone,
            cache,
            servers,
            late: VecDeque::new(),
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
    /// size (and rebind protection, if that is new); pending queries
    /// continue; names that failed are asked for again (the servers may be
    /// used in another way now).
    pub fn reconfigure(&mut self, cfg: Config) {
        if cfg.rebind_protection && !self.cfg.rebind_protection {
            let zone = &self.zone;
            self.cache.retain(|k, d| zone.is_local_name(&k.question.name) || !wire::answer_ips(d).into_iter().any(is_private_ip));
        }
        self.forget_failures();
        self.cache.set_max_entries(cfg.cache_entries);
        self.cache.set_max_stale_secs(cfg.max_stale_secs);
        self.servers.set_order(cfg.order);
        self.servers.set_measure(cfg.measure);
        self.cfg = cfg;
    }

    pub fn zone(&self) -> &Zone {
        &self.zone
    }

    pub fn zone_mut(&mut self) -> &mut Zone {
        &mut self.zone
    }

    /// The upstream servers, in order of preference. With another list,
    /// what failed before says nothing any more.
    pub fn set_upstreams<A: Copy + Into<IpAddr>>(&mut self, servers: &[A]) {
        let before = self.servers.ips().to_vec();
        self.servers.set(servers.iter().map(|&a| a.into()).collect());
        if self.servers.ips() != before {
            self.forget_failures();
        }
    }

    fn forget_failures(&mut self) {
        self.failures.clear();
        self.cache.clear_failed();
    }

    /// `data`, an upstream answer for `key`, points a public name at a
    /// private address: no client may get it ([`Config::rebind_protection`]).
    fn rebinds(&self, key: &Key, data: &[u8]) -> bool {
        self.cfg.rebind_protection
            && !self.zone.is_local_name(&key.question.name)
            && wire::answer_ips(data).into_iter().any(is_private_ip)
    }

    /// What everyone gets instead of an answer that [`Self::rebinds`].
    fn refuse_rebind(&mut self, p: &Pending) -> Vec<Action> {
        self.stats.rebind_blocked += 1;
        let data = wire::error_response(&p.query, wire::RCODE_REFUSED).unwrap_or_default();
        self.answer_all(p, &data, &[], Some(EDE_REBIND))
    }

    /// Subnets whose reverse names go upstream although they are private
    /// ([`crate::special`]): the WAN's own subnet, whose names the router
    /// upstream knows.
    pub fn set_forwarded_reverse(&mut self, subnets: &[(Ipv4Addr, u8)]) {
        self.forwarded_reverse = subnets.to_vec();
    }

    pub fn upstreams(&self) -> &[IpAddr] {
        self.servers.ips()
    }

    /// Per upstream server: preferred, down, response time, counters.
    pub fn server_status(&self, now_ms: u64) -> Vec<ServerStatus> {
        self.servers.status(now_ms)
    }

    /// Times another server became the preferred one.
    pub fn switches(&self) -> u64 {
        self.servers.switches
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
            if !self.pending.contains_key(&id) && !self.late.iter().any(|l| l.id == id) {
                return id;
            }
        }
    }

    /// The answer to `w`'s question `q` if its name is blocked.
    fn blocked(&mut self, w: &Waiter, query: &[u8], q_end: usize, q: &wire::Question) -> Option<Action> {
        if w.view == View::ROUTER {
            return None;
        }
        match self.block.as_ref()?.check(&q.name, w.view) {
            Verdict::Pass => None,
            Verdict::Allowed => {
                self.stats.block_allowed += 1;
                None
            }
            Verdict::Blocked(m) => Some(self.reply_blocked(w, query, q_end, q, m, EDE_BLOCKLIST)),
        }
    }

    /// The answer to `w` instead of an upstream one whose CNAMEs lead to
    /// `cnames`, if one of these is blocked. `query`: its query, or the
    /// upstream one for the same question.
    fn blocked_cname(&mut self, w: &Waiter, query: &[u8], cnames: &[String]) -> Option<Action> {
        if cnames.is_empty() || w.view == View::ROUTER {
            return None;
        }
        let set = self.block.as_ref()?;
        let (_, q, q_end) = wire::parse_query(query).ok()?;
        let (_, m) = set.check_cnames(&q.name, cnames, w.view)?;
        self.stats.blocked_cname += 1;
        Some(self.reply_blocked(w, query, q_end, &q, m, EDE_BLOCKLIST_CNAME))
    }

    /// The answer for a blocked name to `w`, counted for the entry `m`.
    fn reply_blocked(&mut self, w: &Waiter, query: &[u8], q_end: usize, q: &wire::Question, m: Match, ede: Ede) -> Action {
        self.stats.blocked += 1;
        if let Some(h) = self.block_hits.get_mut(m.source) {
            *h += 1;
        }
        if w.view.0.count_ones() == 1 {
            self.blocked_views[w.view.0.trailing_zeros() as usize] += 1;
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
        w.reply(data, wire::dnssec_ok(query), Some(ede))
    }

    /// Whether `name` is blocked for `view`, for the test on the web page
    /// and the CLI: by itself, or else by a CNAME target (then with it) in
    /// the answers the cache holds for it. Counts nothing, asks nobody.
    pub fn block_test(&self, name: &str, view: View) -> (Verdict, Option<String>) {
        let Some(set) = &self.block else { return (Verdict::Pass, None) };
        let v = set.check(name, view);
        if v != Verdict::Pass {
            return (v, None);
        }
        let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        match self.cache.cnames_of(&name).find_map(|c| set.check_cnames(&name, c, view)) {
            Some((target, m)) => (Verdict::Blocked(m), Some(target.into())),
            None => (v, None),
        }
    }

    fn reply_error(&mut self, to: SocketAddr, tcp: bool, query: &[u8], rcode: u8) -> Vec<Action> {
        if rcode == wire::RCODE_SERVFAIL {
            self.stats.servfails += 1;
        }
        wire::error_response(query, rcode)
            .map(|data| Action::Reply { to, data, tcp, from: None, view: View::NONE })
            .into_iter()
            .collect()
    }

    /// A stale answer (already with the client's ID) to `w`, marked as
    /// such (EDE 3 or 19) for EDNS clients. `query`: as for
    /// [`Self::blocked_cname`].
    fn reply_stale(&mut self, w: &Waiter, data: Vec<u8>, key: &Key, query: &[u8]) -> Action {
        let cnames = self.cache.cnames(key).to_vec();
        if let Some(reply) = self.blocked_cname(w, query, &cnames) {
            return reply;
        }
        self.stats.stale_answers += 1;
        let ede = stale_ede(&data);
        w.reply(data, key.dnssec_ok, Some(ede))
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

    /// [`Self::handle_query_in`] for a datagram the client sent to `asked`
    /// (one of the router's addresses, or another server's with a redirect
    /// to the router, docs/config-v2.md): every answer to it, now or later,
    /// carries `from: Some(asked)`; the client takes it from there only.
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
        for a in &mut out {
            if let Action::Reply { to, from, view: v, .. } = a
                && *to == client
            {
                (*from, *v) = (asked, view);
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
        if wire::edns_version(query).is_some_and(|v| v != 0) {
            let data = wire::badvers_response(query);
            return data.map(|data| Action::Reply { to: client, data, tcp, from: None, view }).into_iter().collect();
        }

        // 1. Local zone (authoritative, never forwarded).
        let (found, host) = self.zone.lookup_host(&q.name, q.qtype, view);
        if let Some(i) = host.map(usize::from) {
            if self.host_hits.len() <= i {
                self.host_hits.resize(i + 1, 0);
            }
            self.host_hits[i] += 1;
        }
        // The DS record of a local zone is its parent's, not ours.
        let ds_of_zone = q.qtype == wire::TYPE_DS
            && (self.zone.is_outer_domain(&q.name) || special::apex(&q.name) == Some(&q.name))
            && special::ds_from_parent(&q.name);
        // 2. Special-use names (never forwarded either).
        let found = match found {
            _ if ds_of_zone => Lookup::NotLocal,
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
        let edns = wire::has_edns(query);
        let waiter = Waiter {
            to: client,
            view,
            tcp,
            from: asked,
            query: query[..q_end].to_vec(),
            edns,
            limit,
            stale_at: None,
        };
        // 2b. Blocked names.
        if local.is_none()
            && let Some(reply) = self.blocked(&waiter, query, q_end, &q)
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
            return alloc::vec![Action::Reply { to: client, data, tcp, from: None, view }];
        }

        // 3. Cache, per question and DNSSEC flags.
        let key = Key::of(query, q);
        if let Some(hit) = self.cache.get(now_ms, &key, h.id) {
            self.stats.cache_hits += 1;
            let cnames = self.cache.cnames(&key).to_vec();
            let reply = self
                .blocked_cname(&waiter, query, &cnames)
                .unwrap_or_else(|| waiter.reply(hit.data, key.dnssec_ok, None));
            let mut out = alloc::vec![reply];
            if let Some(query) = hit.refresh {
                out.extend(self.prefetch(now_ms, key, query));
            }
            return out;
        }

        // 4. Stale, at once: the last refresh failed moments ago, or there
        // is nobody to ask.
        let stale = self.cache.stale(now_ms, &key, h.id);
        if let Some(data) = &stale
            && (self.cache.failed_recently(now_ms, &key) || self.servers.is_empty())
        {
            return alloc::vec![self.reply_stale(&waiter, data.clone(), &key, query)];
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
            if p.waiters.iter().any(|w| w.repeats(&waiter)) {
                return Vec::new(); // one answer will do
            }
            let same = p.waiters.iter().filter(|w| w.to.ip() == client.ip()).count();
            if p.waiters.len() >= MAX_WAITERS || same >= MAX_WAITERS_PER_CLIENT {
                return match stale {
                    Some(data) => alloc::vec![self.reply_stale(&waiter, data, &key, query)],
                    None => self.reply_error(client, tcp, query, wire::RCODE_SERVFAIL),
                };
            }
            p.waiters.push(waiter);
            self.stats.merged += 1;
            // Somebody waits for a renewal now: a second server earlier.
            let id = *id;
            self.schedule(now_ms, id);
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
            return alloc::vec![Action::Reply { to: client, data, tcp, from: None, view }];
        }
        if self.servers.is_empty() || self.pending.len() >= self.cfg.max_pending {
            let dnssec_ok = key.dnssec_ok;
            if let Some(data) = stale {
                return alloc::vec![self.reply_stale(&waiter, data, &key, query)];
            }
            if !self.servers.is_empty() {
                return self.reply_error(client, tcp, query, wire::RCODE_SERVFAIL);
            }
            self.stats.servfails += 1;
            let Some(data) = wire::error_response(query, wire::RCODE_SERVFAIL) else {
                return Vec::new();
            };
            let data = for_client(data, edns, dnssec_ok, Some(EDE_NO_UPSTREAM), limit);
            return alloc::vec![Action::Reply { to: client, data, tcp, from: None, view }];
        }
        let id = self.next_id();
        // Whole answers up to 1232 bytes, whatever the client takes (it
        // may ask again over TCP).
        let up = wire::upstream_query(query, q_end, id);
        self.by_question.insert(key.clone(), id);
        self.pending.insert(id, Pending::new(key, up, alloc::vec![waiter], false));
        self.stats.forwarded += 1;
        self.start(now_ms, id)
    }

    /// Renew the cache entry for `q` with its upstream `query`, unless
    /// switched off, already under way, or the pending queries are a
    /// quarter full.
    fn prefetch(&mut self, now_ms: u64, key: Key, mut query: Vec<u8>) -> Vec<Action> {
        let busy = self.pending.values().filter(|p| p.prefetch).count();
        if !self.cfg.prefetch
            || self.servers.is_empty()
            || self.by_question.contains_key(&key)
            || busy >= (self.cfg.max_pending / 4).max(1)
            || self.pending.len() >= self.cfg.max_pending
        {
            return Vec::new();
        }
        let id = self.next_id();
        wire::set_id(&mut query, id);
        self.by_question.insert(key.clone(), id);
        self.pending.insert(id, Pending::new(key, query, Vec::new(), true));
        self.stats.prefetches += 1;
        self.start(now_ms, id)
    }

    /// The first query for `id`, to the preferred server; now and then a
    /// copy to another one, to compare them.
    fn start(&mut self, now_ms: u64, id: u16) -> Vec<Action> {
        let Some(first) = self.servers.next(now_ms, &[], false) else {
            return Vec::new();
        };
        let mut out: Vec<Action> = self.ask(now_ms, id, first, false).into_iter().collect();
        if let Some(other) = self.servers.copy_to(now_ms, id, first) {
            self.stats.copies += 1;
            out.extend(self.ask(now_ms, id, other, true));
        }
        out
    }

    fn ask(&mut self, now_ms: u64, id: u16, server: IpAddr, copy: bool) -> Option<Action> {
        let p = self.pending.get_mut(&id)?;
        // Its copy is on the way already: that one counts now.
        if let Some(a) = p.asks.iter_mut().find(|a| !copy && a.copy && !a.done && a.server == server) {
            a.copy = false;
            self.schedule(now_ms, id);
            return None;
        }
        p.since_ms.get_or_insert(now_ms);
        p.asks.push(Ask { server, sent_ms: now_ms, copy, cold: false, done: false });
        let data = p.query.clone();
        self.servers.asked(now_ms, server);
        self.schedule(now_ms, id);
        Some(Action::Upstream { server, data })
    }

    /// Queries per question at most.
    fn max_asks(&self) -> usize {
        usize::from(self.cfg.max_tries).max(match self.cfg.order {
            Order::Fixed => 0,
            _ => self.servers.len().min(8),
        })
    }

    /// When `id` goes on without an answer: soon for a second server that
    /// is up ([`Servers::hedge_ms`]; not for a renewal nobody waits for),
    /// then [`NEXT_SERVER_MS`] per server not asked yet, else the timeout.
    /// Once asked again over TCP, that retry's own time counts.
    fn schedule(&mut self, now_ms: u64, id: u16) {
        let timeout = self.cfg.timeout_ms;
        let Some(p) = self.pending.get(&id).filter(|p| p.truncated.is_none()) else { return };
        let mut asks = p.asks.iter().filter(|a| !a.copy);
        let (Some(first), n) = (asks.next(), p.tries()) else { return };
        let last_ms = asks.map(|a| a.sent_ms).max().unwrap_or(first.sent_ms);
        let (first_ms, server) = (first.sent_ms, first.server);
        let next_ms = if self.cfg.order != Order::Adaptive || n >= self.max_asks() {
            last_ms + timeout
        } else if n == 1
            && !p.waiters.is_empty()
            && (p.spare.is_some() || self.servers.next(now_ms, &p.servers(), true).is_some())
        {
            first_ms + self.servers.hedge_ms(server).min(timeout)
        } else if self.servers.next(now_ms, &p.servers(), false).is_some() {
            last_ms + NEXT_SERVER_MS.min(timeout)
        } else {
            last_ms + timeout
        };
        if let Some(p) = self.pending.get_mut(&id) {
            p.next_ms = next_ms;
        }
    }

    /// The server to ask next for `id`: one not asked yet (those that are
    /// down last), else around the list again; `None`: enough asked.
    fn next_server(&mut self, now_ms: u64, id: u16) -> Option<IpAddr> {
        let p = self.pending.get(&id)?;
        let (asked, n) = (p.servers(), p.tries());
        if n >= self.max_asks() {
            return None;
        }
        self.servers.next(now_ms, &asked, false).or_else(|| {
            let ips = self.servers.ips();
            let last = asked.last().and_then(|l| ips.iter().position(|ip| ip == l));
            ips.get(last.map_or(0, |i| (i + 1) % ips.len().max(1))).copied()
        })
    }

    /// The caller could not send to `server`, or its connection failed
    /// (`down`), or the connection closed with queries unanswered (not
    /// `down`: the server may be fine, e.g. it closed an idle one). Those
    /// queries go to the next server at once; with a single server they
    /// are sent again (not `down`) or wait for their timeout.
    pub fn upstream_failed(&mut self, now_ms: u64, server: IpAddr, down: bool) -> Vec<Action> {
        if self.cfg.order == Order::Fixed {
            return Vec::new();
        }
        if down {
            self.servers.failed(now_ms, server);
        }
        self.late.retain(|l| l.server != server);
        self.move_on(now_ms, server, !down, true)
    }

    /// The last query to `server` could not be sent for want of an address
    /// of ours (the WAN is not up, or not for this IP version): the next
    /// server, or wait ([`Self::hold`]). Says nothing about the server, so
    /// nothing is counted.
    pub fn upstream_unsent(&mut self, now_ms: u64, server: IpAddr) -> Vec<Action> {
        self.servers.unsent(server);
        if self.cfg.order == Order::Fixed {
            return Vec::new();
        }
        self.move_on(now_ms, server, false, false)
    }

    /// The questions waiting for `server` only: to the next one (none
    /// left: to it `again`, or they wait). `count`: as failovers.
    fn move_on(&mut self, now_ms: u64, server: IpAddr, again: bool, count: bool) -> Vec<Action> {
        let mut out = Vec::new();
        let ids: Vec<u16> = self
            .pending
            .iter()
            .filter(|(_, p)| p.truncated.is_none() && p.asks.iter().any(|a| a.server == server && !a.done))
            .map(|(&id, _)| id)
            .collect();
        for id in ids {
            let Some(p) = self.pending.get_mut(&id) else { continue };
            for a in p.asks.iter_mut().filter(|a| a.server == server) {
                a.done = true;
            }
            if p.waiting() {
                continue;
            }
            if let Some(data) = p.spare.take() {
                out.extend(self.settle(now_ms, id, &data));
                continue;
            }
            let asked = p.servers();
            let next = match self.servers.next(now_ms, &asked, false) {
                Some(s) => Some(s),
                None if again => Some(server),
                None => None,
            };
            if asked.len() >= self.max_asks() {
                if !self.hold(now_ms, id) {
                    out.extend(self.give_up(now_ms, id));
                }
            } else if let Some(next) = next {
                self.stats.failovers += u64::from(count);
                out.extend(self.ask(now_ms, id, next, false));
            }
        }
        out
    }

    /// Queries to `server` wait for its connection to open (DNS over TLS):
    /// their times are not its speed.
    pub fn upstream_connecting(&mut self, server: IpAddr) {
        self.servers.connecting(server);
        for a in self.pending.values_mut().flat_map(|p| &mut p.asks).filter(|a| a.server == server) {
            a.cold = true;
        }
    }

    /// No server could be reached for `id`, e.g. the WAN is not up yet:
    /// wait instead of failing at once (clients remember a SERVFAIL), and
    /// start over after [`Config::timeout_ms`] or [`Self::upstreams_reset`],
    /// for as long as `max_tries` timeouts. `false`: give up now, as a
    /// server answered (with an error), nobody waits, or it took too long.
    fn hold(&mut self, now_ms: u64, id: u16) -> bool {
        let (timeout, tries) = (self.cfg.timeout_ms, u64::from(self.cfg.max_tries));
        let Some(p) = self.pending.get_mut(&id) else { return false };
        let end = p.since_ms.unwrap_or(now_ms) + timeout * tries;
        if p.error.is_some() || p.waiters.is_empty() || now_ms >= end {
            return false;
        }
        p.held = true;
        p.next_ms = (now_ms + timeout).min(end);
        true
    }

    /// Ask for `id` as if it were new.
    fn start_over(&mut self, now_ms: u64, id: u16) -> Vec<Action> {
        let Some(p) = self.pending.get_mut(&id) else { return Vec::new() };
        p.asks.clear();
        p.held = false;
        self.start(now_ms, id)
    }

    /// The WAN came or went: what failed before says nothing now, and
    /// queries on the way are lost: asked again.
    pub fn upstreams_reset(&mut self, now_ms: u64) -> Vec<Action> {
        self.servers.reset();
        self.late.clear();
        self.forget_failures();
        if self.cfg.order == Order::Fixed {
            return Vec::new();
        }
        let ids: Vec<u16> = self
            .pending
            .iter()
            .filter(|(_, p)| p.truncated.is_none() && p.spare.is_none())
            .map(|(&id, _)| id)
            .collect();
        ids.into_iter().flat_map(|id| self.start_over(now_ms, id)).collect()
    }

    /// `id` is settled: its unanswered queries are remembered for a while.
    fn take(&mut self, id: u16) -> Option<Pending> {
        let p = self.pending.remove(&id)?;
        self.by_question.remove(&p.key);
        for a in p.asks.iter().filter(|a| !a.done) {
            if self.late.len() >= MAX_LATE {
                self.late.pop_front();
            }
            self.late.push_back(Late { id, server: a.server, sent_ms: a.sent_ms, cold: a.cold });
        }
        Some(p)
    }

    /// Nobody answered `id` in time: the first error answer, else SERVFAIL
    /// (or stale answers).
    fn give_up(&mut self, now_ms: u64, id: u16) -> Vec<Action> {
        let Some(mut p) = self.take(id) else { return Vec::new() };
        if p.prefetch {
            self.stats.prefetch_failed += 1;
        }
        match p.error.take() {
            Some(e) => self.failed(now_ms, p, |q| {
                let mut d = e.clone();
                wire::set_id(&mut d, wire::Header::parse(q).map_or(0, |h| h.id));
                (d, None)
            }),
            None => self.failed(now_ms, p, |q| {
                let d = wire::error_response(q, wire::RCODE_SERVFAIL).unwrap_or_default();
                (d, Some(EDE_NO_UPSTREAM_ANSWERED))
            }),
        }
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
            p.truncated.as_ref().is_some_and(|(s, _)| *s == server)
        });
        if !ours {
            return Vec::new();
        }
        self.give_truncated(now_ms, id)
    }

    /// The TCP retry of query `id` to `server` is given up, and with it the
    /// truncated answer it was for (`dns.tls` was switched on, and both are
    /// plain DNS): asked again as if it were new.
    pub fn upstream_tcp_dropped(&mut self, now_ms: u64, server: IpAddr, id: u16) -> Vec<Action> {
        let Some(p) = self.pending.get_mut(&id).filter(|p| p.truncated.as_ref().is_some_and(|(s, _)| *s == server)) else {
            return Vec::new();
        };
        p.truncated = None;
        self.start_over(now_ms, id)
    }

    /// A TCP retry that failed: the truncated answer to every client, not
    /// cached (RFC 7766 §5 leaves the client to ask over TCP itself, and a
    /// truncated answer must not stand in for the whole one later).
    fn give_truncated(&mut self, _now_ms: u64, id: u16) -> Vec<Action> {
        let Some(p) = self.take(id) else { return Vec::new() };
        self.stats.tcp_fallbacks += 1;
        if p.prefetch {
            self.stats.prefetch_failed += 1;
        }
        let data = p.truncated.as_ref().map(|(_, d)| d.clone()).unwrap_or_default();
        if self.rebinds(&p.key, &data) {
            return self.refuse_rebind(&p);
        }
        let cnames = wire::answer_cnames(&data);
        self.answer_all(&p, &data, &cnames, None)
    }

    /// The upstream answer `data` to every client of `p`, or the blocked
    /// one to those for whom a name in `cnames` (its CNAME targets) is.
    fn answer_all(&mut self, p: &Pending, data: &[u8], cnames: &[String], ede: Option<Ede>) -> Vec<Action> {
        let mut out = Vec::with_capacity(p.waiters.len());
        for w in &p.waiters {
            let reply = self.blocked_cname(w, &p.query, cnames);
            out.push(reply.unwrap_or_else(|| w.reply(data.to_vec(), p.key.dnssec_ok, ede)));
        }
        out
    }

    fn upstream_answer(&mut self, now_ms: u64, from: IpAddr, response: &[u8], stream: bool) -> Vec<Action> {
        let Ok(h) = wire::Header::parse(response) else {
            return Vec::new();
        };
        let Some(p) = self.pending.get(&h.id) else {
            self.late_answer(now_ms, h, from);
            return Vec::new();
        };
        // Anti-spoofing: right server, right question; once asked over
        // TCP, only the TCP answer counts.
        let ask = p.asks.iter().position(|a| a.server == from && !a.done);
        let matches = wire::parse_query(response).is_ok_and(|(_, q, _)| q == p.key.question);
        let retrying = p.truncated.as_ref().map(|(s, _)| *s);
        let expected = match retrying {
            Some(s) => stream && s == from,
            None => ask.is_some(),
        };
        if !h.is_response() || !matches || !expected {
            self.stats.ignored_responses += 1;
            return Vec::new();
        }
        // An error that shows only in the OPT record is a plain SERVFAIL
        // from here on.
        let servfail = wire::has_extended_rcode(response)
            .then(|| wire::error_response(&p.query, wire::RCODE_SERVFAIL))
            .flatten();
        let response = servfail.as_deref().unwrap_or(response);
        let h = wire::Header::parse(response).unwrap_or(h);
        let error = !matches!(h.rcode(), wire::RCODE_NOERROR | wire::RCODE_NXDOMAIN);
        let Some(p) = self.pending.get_mut(&h.id) else { return Vec::new() };
        if retrying.is_some() {
            self.stats.tcp_answers += 1;
        } else if let Some(i) = ask {
            // Asked twice, it is unknown which query this answers.
            let once = p.asks.iter().filter(|a| a.server == from).count() == 1;
            let a = &mut p.asks[i];
            a.done = true;
            let rtt = (once && !a.cold && !error).then(|| now_ms.saturating_sub(a.sent_ms));
            let copy = a.copy;
            self.servers.answered(now_ms, from, h.id, rtt, h.rcode() == wire::RCODE_REFUSED);
            // A copy is for measuring: used later if the others are slow.
            if copy && (error || (p.waiting() && p.tries() == 1)) {
                if !error && (stream || !wire::is_truncated(response)) {
                    p.spare = Some(response.to_vec());
                    self.schedule(now_ms, h.id);
                }
                return Vec::new();
            }
        }
        if !stream && self.cfg.tcp_retry && wire::is_truncated(response) {
            p.truncated = Some((from, response.to_vec()));
            p.next_ms = now_ms + self.cfg.tcp_timeout_ms;
            self.stats.tcp_retries += 1;
            return alloc::vec![Action::UpstreamTcp { server: from, data: p.query.clone() }];
        }
        if error && self.cfg.order != Order::Fixed && retrying.is_none() {
            // SERVFAIL, REFUSED, …: another server may do better. This
            // answer is kept for when none does.
            let mut e = response.to_vec();
            wire::strip_padding(&mut e);
            p.error.get_or_insert(e);
            if p.waiting() {
                return Vec::new();
            }
            if let Some(data) = p.spare.take() {
                return self.settle(now_ms, h.id, &data);
            }
            let asked = p.servers();
            // A server that refuses does not serve us at all: then also one
            // that was down, it may be back.
            let up_only = h.rcode() != wire::RCODE_REFUSED;
            return match self.servers.next(now_ms, &asked, up_only) {
                Some(next) if asked.len() < self.max_asks() => {
                    self.stats.failovers += 1;
                    self.ask(now_ms, h.id, next, false).into_iter().collect()
                }
                _ => self.give_up(now_ms, h.id),
            };
        }
        self.settle(now_ms, h.id, response)
    }

    /// An answer to a question settled before: its server is alive.
    fn late_answer(&mut self, now_ms: u64, h: wire::Header, from: IpAddr) {
        self.late.retain(|l| now_ms < l.sent_ms + LATE_MS);
        match self.late.iter().position(|l| l.id == h.id && l.server == from && h.is_response()) {
            Some(i) => {
                let l = self.late.remove(i).expect("just found");
                let error = !matches!(h.rcode(), wire::RCODE_NOERROR | wire::RCODE_NXDOMAIN);
                let rtt = (!l.cold && !error).then(|| now_ms.saturating_sub(l.sent_ms));
                self.servers.answered(now_ms, from, h.id, rtt, h.rcode() == wire::RCODE_REFUSED);
            }
            None => self.stats.ignored_responses += 1,
        }
    }

    /// `response` is the answer to `id`: cache it, pass it on.
    fn settle(&mut self, now_ms: u64, id: u16, response: &[u8]) -> Vec<Action> {
        // Padding is for the encrypted hop (DNS over TLS): not cached, not
        // passed on (RFC 7830 §5, RFC 8467).
        let mut padless = response.to_vec();
        if wire::strip_padding(&mut padless) {
            self.stats.unpadded += 1;
        }
        let response = &padless[..];
        let Some(p) = self.take(id) else { return Vec::new() };
        let rcode = wire::Header::parse(response).map_or(wire::RCODE_SERVFAIL, |h| h.rcode());
        if !matches!(rcode, wire::RCODE_NOERROR | wire::RCODE_NXDOMAIN) {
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
        self.failures.remove(&p.key);
        if self.rebinds(&p.key, response) {
            return self.refuse_rebind(&p);
        }
        self.cache.insert(now_ms, p.key.clone(), response, &p.query);
        self.answer_all(&p, response, &wire::answer_cnames(response), None)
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
            if let Some(data) = self.cache.stale(now_ms, &p.key, w.id()) {
                out.push(self.reply_stale(&w, data, &p.key, &p.query));
            } else {
                let mut q = p.query.clone();
                wire::set_id(&mut q, w.id());
                let (mut data, mut ede) = error(&q);
                if self.rebinds(&p.key, &data) {
                    self.stats.rebind_blocked += 1;
                    let rcode = wire::Header::parse(&data).map_or(wire::RCODE_SERVFAIL, |h| h.rcode());
                    data = wire::error_response(&q, rcode).unwrap_or_default();
                    ede = Some(EDE_REBIND);
                }
                // An error may carry an answer all the same.
                if let Some(reply) = self.blocked_cname(&w, &p.query, &wire::answer_cnames(&data)) {
                    out.push(reply);
                    continue;
                }
                if wire::Header::parse(&data).is_ok_and(|h| h.rcode() == wire::RCODE_SERVFAIL) {
                    self.stats.servfails += 1;
                }
                if !data.is_empty() {
                    out.push(w.reply(data, dnssec_ok, ede));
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
        let cache = &self.cache;
        let mut stale = Vec::new();
        for p in self.pending.values_mut() {
            p.waiters.retain_mut(|w| {
                if w.stale_at.is_none_or(|t| t > now_ms) {
                    return true;
                }
                w.stale_at = None;
                let Some(data) = cache.stale(now_ms, &p.key, w.id()) else {
                    return true; // gone meanwhile: wait for the upstream
                };
                stale.push((w.clone(), data, p.key.clone(), p.query.clone()));
                false
            });
        }
        for (w, data, key, query) in stale {
            out.push(self.reply_stale(&w, data, &key, &query));
        }

        let due: Vec<u16> = self.pending.iter().filter(|(_, p)| p.next_ms <= now_ms).map(|(&id, _)| id).collect();
        for id in due {
            let Some(p) = self.pending.get_mut(&id) else { continue };
            // A TCP retry that took too long: the truncated answer.
            if p.truncated.is_some() {
                out.extend(self.give_truncated(now_ms, id));
                continue;
            }
            if p.held {
                let end = p.since_ms.unwrap_or(now_ms) + self.cfg.timeout_ms * u64::from(self.cfg.max_tries);
                if now_ms < end {
                    out.extend(self.start_over(now_ms, id));
                } else {
                    self.stats.timeouts += 1;
                    out.extend(self.give_up(now_ms, id));
                }
                continue;
            }
            // The preferred server is late, another answered already.
            if let Some(data) = p.spare.take() {
                self.stats.hedged += 1;
                out.extend(self.settle(now_ms, id, &data));
                continue;
            }
            let last_ms = p.asks.iter().filter(|a| !a.copy).map(|a| a.sent_ms).max().unwrap_or(0);
            let early = last_ms + self.cfg.timeout_ms.min(NEXT_SERVER_MS) > now_ms;
            if early {
                self.stats.hedged += 1;
            } else if !p.waiters.is_empty() {
                // A query nobody waits for any more (a renewal, or its
                // clients got stale answers) is not a client's timeout.
                self.stats.timeouts += 1;
            }
            match self.next_server(now_ms, id) {
                Some(next) => out.extend(self.ask(now_ms, id, next, false)),
                None => out.extend(self.give_up(now_ms, id)),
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
                core::iter::once(p.next_ms).chain(stale)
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

    /// Without copies to a second server, so a query is one action.
    fn no_copies() -> Config {
        Config { measure: false, ..Config::default() }
    }

    fn resolver() -> Resolver {
        let mut z = Zone::new(
            "lan",
            Ipv4Addr::new(192, 168, 1, 1),
            (Ipv4Addr::new(192, 168, 1, 0), 24),
        );
        z.add("nas", Ipv4Addr::new(192, 168, 1, 10), Source::Static);
        let mut r = Resolver::new(no_copies(), z, 0xdead_beef);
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
    fn a_dropped_tcp_retry_is_asked_again_without_the_truncated_answer() {
        let mut r = resolver();
        let (_, up) = upstream(&r.handle_query(0, client(1), &build_query(1, "big.com", TYPE_A)));
        let (cut, _) = truncated_and_whole(&up);
        upstream_tcp(&r.handle_upstream(1, UP1, &cut));
        let id = wire::Header::parse(&up).unwrap().id;
        assert!(r.upstream_tcp_dropped(2, Ipv4Addr::new(9, 9, 9, 9).into(), id).is_empty(), "another server's");
        let (_, again) = upstream(&r.upstream_tcp_dropped(2, UP1.into(), id));
        let (_, whole) = truncated_and_whole(&again);
        let a = r.handle_upstream_tcp(3, UP1, &whole);
        assert!(!wire::is_truncated(reply(&a).1));
        assert!(r.upstream_tcp_dropped(4, UP1.into(), id).is_empty());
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
        r.reconfigure(Config { tcp_retry: false, ..no_copies() });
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
        // Only a server that was asked may answer.
        assert!(r.handle_upstream(20_000, UP2, &answer(&up, Ipv4Addr::new(93, 184, 216, 34), 300)).is_empty());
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

    /// Every answer says as whom its question was asked, so on which link.
    #[test]
    fn answers_carry_the_view_asked_as() {
        let mut r = resolver();
        let router = IpAddr::V6("fe80::1".parse().unwrap());
        let (lan, iot) = (View::network(0), View::network(2));
        let of = |a: &[Action]| -> Vec<(SocketAddr, View)> {
            a.iter().filter_map(|a| if let Action::Reply { to, view, .. } = a { Some((*to, *view)) } else { None }).collect()
        };
        // At once: local, refused, not implemented.
        assert_eq!(of(&r.handle_query_asked(0, client(1), router, iot, &build_query(1, "nas.lan", TYPE_A))), [(client(1), iot)]);
        let mut q = build_query(1, "nas.lan", TYPE_A);
        q[2] |= 0x10;
        assert_eq!(of(&r.handle_query_in(0, client(1), iot, &q)), [(client(1), iot)]);
        // Later: two networks' clients wait for one answer.
        let (_, up) = upstream(&r.handle_query_in(0, client(1), lan, &build_query(2, "a.com", TYPE_A)));
        assert!(r.handle_query_in(0, client(2), iot, &build_query(3, "a.com", TYPE_A)).is_empty());
        let a = r.handle_upstream(5, UP1, &answer(&up, Ipv4Addr::new(1, 1, 1, 1), 60));
        assert_eq!(of(&a), [(client(1), lan), (client(2), iot)]);
        assert_eq!(of(&r.handle_query_in(10, client(3), iot, &build_query(4, "a.com", TYPE_A))), [(client(3), iot)], "cached");
        // Nobody answers: SERVFAIL.
        upstream(&r.handle_query_in(20, client(4), iot, &build_query(5, "b.com", TYPE_A)));
        let fails: Vec<_> = (100..60_000).step_by(100).flat_map(|t| of(&r.poll(t))).collect();
        assert_eq!(fails, [(client(4), iot)]);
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
                Action::Reply { to, from, tcp, data, .. } => (*to, *from, *tcp, wire::Header::parse(data).unwrap().id),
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
        r.reconfigure(Config { special_use: false, ..no_copies() });
        upstream(&r.handle_query(0, client(1), &build_query(9, "facebookcorewwwi.onion", TYPE_A)));
        assert_eq!((r.stats.special, r.stats.forwarded), (6, 2));
    }

    #[test]
    fn timeout_rotates_upstreams_then_servfails() {
        let mut r = resolver_with(Config { order: Order::Fixed, ..no_copies() });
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
            ..no_copies()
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
        r.reconfigure(Config { cache_entries: 1, max_stale_secs: 1000, ..no_copies() });
        let f = r.cache_fill(1_100_000);
        assert_eq!(f.total(), 1);
        assert!(f.bytes < before && f.bytes > 0, "{f:?}");
    }

    #[test]
    fn cache_bytes_return_to_zero_when_entries_go() {
        let mut r = resolver_with(Config { max_stale_secs: 0, ..no_copies() });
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
        r.set_upstreams(&[UP1]);
        let (_, up) = upstream(&r.handle_query(0, client(1), &build_query(1, "bad.com", TYPE_A)));
        let fail = wire::error_response(&up, RCODE_SERVFAIL).unwrap();
        assert_eq!(rcode(reply(&r.handle_upstream(10, UP1, &fail)).1), RCODE_SERVFAIL);
        let a = r.handle_query(20, client(1), &build_query(2, "bad.com", TYPE_A));
        assert_eq!(rcode(reply(&a).1), RCODE_SERVFAIL);
        assert_eq!(r.stats.cached_failures, 1);
        r.reconfigure(Config { fail_cache: false, ..no_copies() });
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
        r.set_upstreams(&[UP1]);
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
    fn a_renewal_whose_tcp_retry_fails_keeps_the_entry() {
        let mut r = resolver();
        let q = build_query(7, "big.example", TYPE_A);
        fill(&mut r, &q, 100);
        let a = r.handle_query(95_000, client(2), &q);
        let [Action::Reply { .. }, Action::Upstream { data: up, .. }] = &a[..] else { panic!("{a:?}") };
        let (cut, _) = truncated_and_whole(up);
        upstream_tcp(&r.handle_upstream(95_100, UP1, &cut));
        let id = wire::Header::parse(up).unwrap().id;
        assert!(r.upstream_tcp_failed(95_200, IpAddr::V4(UP1), id).is_empty(), "nobody waits for it");
        assert_eq!((r.stats.prefetch_failed, r.stats.tcp_fallbacks), (1, 1));
        let a = r.handle_query(96_000, client(2), &q);
        let Action::Reply { data, .. } = &a[0] else { panic!("{a:?}") };
        assert!(!wire::is_truncated(data) && !wire::records(data).unwrap().is_empty(), "the cached answer");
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
                ..no_copies()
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
                ..no_copies()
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
            ..no_copies()
        });
        r.set_upstreams(&[UP1]);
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
        r.set_upstreams(&[UP1]);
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
            ..no_copies()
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
            ..no_copies()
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
            ..no_copies()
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
        r.set_upstreams(&[UP1]);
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
        r.reconfigure(Config { block_nxdomain: true, ..no_copies() });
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

    /// An answer to `q`: CNAMEs to `targets`, then an address.
    fn cname_answer(q: &[u8], targets: &[&str], ttl: u32) -> Vec<u8> {
        let (_, _, end) = wire::parse_query(q).unwrap();
        let mut recs: Vec<(Rdata, u32)> = targets.iter().map(|t| (Rdata::Cname((*t).into()), ttl)).collect();
        recs.push((Rdata::A(Ipv4Addr::new(93, 1, 2, 3)), ttl));
        wire::build_response(q, end, RCODE_NOERROR, &recs, false)
    }

    /// The addresses in each reply, by client port.
    fn addresses(actions: &[Action]) -> Vec<(u16, Vec<Ipv4Addr>)> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::Reply { to, data, .. } => Some((to.port(), wire::answer_ipv4s(data, &wire::records(data).unwrap()))),
                _ => None,
            })
            .collect()
    }

    const REAL: Ipv4Addr = Ipv4Addr::new(93, 1, 2, 3);
    const NULL: Ipv4Addr = Ipv4Addr::UNSPECIFIED;

    #[test]
    fn a_cname_to_a_blocked_name_is_blocked_per_network_also_from_the_cache() {
        use crate::wire::{EDE_BLOCKED, ede_codes};
        let mut r = blocking();
        let (lan, other) = (View::network(0), View::network(1));
        // Two networks and the router wait for the same answer.
        let mut q = with_edns("metrics.shop.example");
        wire::set_id(&mut q, 1);
        let (up, uq) = upstream(&r.handle_query_in(0, client(1), lan, &q));
        assert!(r.handle_query_in(0, client(2), other, &build_query(2, "metrics.shop.example", TYPE_A)).is_empty());
        assert!(r.handle_query_in(0, client(3), View::ROUTER, &build_query(3, "metrics.shop.example", TYPE_A)).is_empty());
        // The second name of the chain is the blocked one.
        let a = r.handle_upstream(10, up, &cname_answer(&uq, &["edge.shop.example", "x.ads.example.com"], 300));
        let mut got = addresses(&a);
        got.sort();
        assert_eq!(got, vec![(client(1).port(), vec![NULL]), (client(2).port(), vec![REAL]), (client(3).port(), vec![REAL])]);
        let Some(Action::Reply { data, .. }) = a.iter().find(|a| matches!(a, Action::Reply { to, .. } if *to == client(1))) else { panic!() };
        assert_eq!(wire::Header::parse(data).unwrap().id, 1);
        assert_eq!(wire::records(data).unwrap()[0].ttl, block::TTL);
        assert_eq!(ede_codes(data), vec![EDE_BLOCKED]);
        // The cache holds the real answer: each network gets its own.
        let q = build_query(4, "metrics.shop.example", TYPE_A);
        assert_eq!(addresses(&r.handle_query_in(20, client(1), lan, &q)), vec![(client(1).port(), vec![NULL])]);
        assert_eq!(addresses(&r.handle_query_in(20, client(2), other, &q)), vec![(client(2).port(), vec![REAL])]);
        assert_eq!((r.stats.blocked, r.stats.blocked_cname, r.stats.cache_hits), (2, 2, 2));
        assert_eq!((r.block_hits.clone(), r.blocked_views[0], r.blocked_views[1]), (vec![2], 2, 0));
        // The test names the target, for the network with the list only.
        let (v, target) = r.block_test("Metrics.shop.example.", lan);
        assert!(matches!(v, Verdict::Blocked(m) if m.rule("x.ads.example.com") == "ads.example.com"), "{v:?}");
        assert_eq!(target.as_deref(), Some("x.ads.example.com"));
        assert_eq!(r.block_test("metrics.shop.example", other), (Verdict::Pass, None));
        assert_eq!(r.block_test("shop.example", lan), (Verdict::Pass, None));
        assert_eq!(r.stats.blocked, 2, "the test counts nothing");
        // Another set: at once, nothing to flush.
        r.set_block(None);
        assert_eq!(addresses(&r.handle_query_in(30, client(1), lan, &q)), vec![(client(1).port(), vec![REAL])]);
    }

    #[test]
    fn an_allowed_name_or_target_is_not_blocked_by_cname() {
        use crate::block::{HashKey, ListBuilder};
        let key = HashKey::new([3; 16]);
        let mut b = ListBuilder::new(key, 100);
        b.add("ads.example.com", true, false).unwrap();
        b.add("ok.ads.example.com", true, true).unwrap();
        b.add("shop.example", true, true).unwrap();
        let mut r = resolver();
        r.set_block(Some(BlockSet::new(key, vec![(View::network(0), b.finish().unwrap())])));
        for (i, (name, target)) in [("www.shop.example", "x.ads.example.com"), ("www.other.example", "ok.ads.example.com")].into_iter().enumerate() {
            let (up, uq) = upstream(&r.handle_query_in(0, client(1), View::network(0), &build_query(i as u16, name, TYPE_A)));
            assert_eq!(addresses(&r.handle_upstream(1, up, &cname_answer(&uq, &[target], 60))), vec![(client(1).port(), vec![REAL])]);
        }
        assert_eq!(r.stats.blocked, 0);
    }

    #[test]
    fn stale_and_truncated_answers_are_checked_for_cnames_too() {
        let lan = View::network(0);
        let set = |r: &mut Resolver| r.set_block(blocking().block.take());
        let q = build_query(1, "metrics.shop.example", TYPE_A);
        let blocked = vec![(client(1).port(), vec![NULL])];
        // Stale, by the client response timer and then at once.
        let mut r = resolver_with(Config { max_stale_secs: 3600, prefetch: false, ..no_copies() });
        set(&mut r);
        let (up, uq) = upstream(&r.handle_query_in(0, client(1), lan, &q));
        r.handle_upstream(1, up, &cname_answer(&uq, &["ads.example.com"], 10));
        upstream(&r.handle_query_in(20_000, client(1), lan, &q));
        assert_eq!(addresses(&r.poll(20_000 + STALE_CLIENT_TIMEOUT_MS)), blocked);
        let mut r2 = resolver_with(Config { max_stale_secs: 3600, prefetch: false, ..no_copies() });
        set(&mut r2);
        let (up, uq) = upstream(&r2.handle_query_in(0, client(1), lan, &q));
        r2.handle_upstream(1, up, &cname_answer(&uq, &["ads.example.com"], 10));
        r2.set_upstreams::<Ipv4Addr>(&[]);
        assert_eq!(addresses(&r2.handle_query_in(20_000, client(1), lan, &q)), blocked);
        assert_eq!(r2.stats.stale_answers, 0);
        // Truncated, and the TCP retry fails.
        let mut r = blocking();
        let (_, uq) = upstream(&r.handle_query_in(0, client(1), lan, &q));
        let mut d = cname_answer(&uq, &["ads.example.com"], 60);
        d[2] |= 0x02;
        let (server, _) = upstream_tcp(&r.handle_upstream(1, up, &d));
        let id = wire::Header::parse(&uq).unwrap().id;
        assert_eq!(addresses(&r.upstream_tcp_failed(2, server, id)), blocked);
        // An error that carries an answer all the same (found by fuzzing).
        let mut r = resolver_with(Config { order: Order::Fixed, ..no_copies() });
        set(&mut r);
        let (up, uq) = upstream(&r.handle_query_in(0, client(1), lan, &q));
        let mut d = cname_answer(&uq, &["ads.example.com"], 60);
        d[3] |= RCODE_SERVFAIL;
        assert_eq!(addresses(&r.handle_upstream(1, up, &d)), blocked);
    }

    /// A SERVFAIL (or other error) answer to `q`.
    fn error(q: &[u8], rcode: u8) -> Vec<u8> {
        let (_, _, end) = wire::parse_query(q).unwrap();
        wire::build_response(q, end, rcode, &[], false)
    }

    const IP: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
    const UP3: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);

    #[test]
    fn a_slow_server_gets_company_and_the_first_answer_counts() {
        let mut r = resolver();
        let (s, up) = upstream(&r.handle_query(0, client(1), &build_query(7, "a.com", TYPE_A)));
        assert_eq!((s, r.next_deadline()), (IpAddr::V4(UP1), Some(150)));
        assert!(r.poll(149).is_empty());
        let (s, again) = upstream(&r.poll(150));
        assert_eq!((s, &again), (IpAddr::V4(UP2), &up), "the same query");
        let a = r.handle_upstream(165, UP2, &answer(&up, IP, 60));
        assert_eq!(reply(&a).0, &client(1));
        // The first server's answer comes late: no second reply, but it is
        // alive.
        assert!(r.handle_upstream(400, UP1, &answer(&up, IP, 60)).is_empty());
        assert_eq!((r.stats.hedged, r.stats.timeouts, r.stats.ignored_responses), (1, 0, 0));
        let st = r.server_status(400);
        assert_eq!((st[0].answered, st[0].rtt_ms, st[0].preferred), (1, Some(400), true));
        // A forged late answer (nobody was asked) is ignored.
        assert!(r.handle_upstream(401, UP1, &answer(&up, IP, 60)).is_empty());
        assert_eq!(r.stats.ignored_responses, 1);
    }

    #[test]
    fn time_spent_opening_a_connection_is_not_the_servers_speed() {
        // DNS over TLS: the first query waits for the handshake.
        let mut r = resolver();
        let (_, up) = upstream(&r.handle_query(0, client(1), &build_query(1, "a.com", TYPE_A)));
        r.upstream_connecting(IpAddr::V4(UP1));
        assert_eq!(r.handle_upstream_tcp(140, UP1, &answer(&up, IP, 60)).len(), 1);
        let st = r.server_status(140);
        assert_eq!((st[0].answered, st[0].rtt_ms), (1, None));
        // With the connection open it is.
        let (_, up) = upstream(&r.handle_query(1000, client(1), &build_query(2, "b.com", TYPE_A)));
        r.handle_upstream_tcp(1020, UP1, &answer(&up, IP, 60));
        assert_eq!(r.server_status(1020)[0].rtt_ms, Some(20));
    }

    #[test]
    fn a_connection_that_opens_slowly_says_nothing_about_the_other_server() {
        let mut r = resolver();
        let (_, up) = upstream(&r.handle_query(0, client(1), &build_query(1, "a.com", TYPE_A)));
        assert_eq!(upstream(&r.poll(150)).0, IpAddr::V4(UP2));
        r.upstream_connecting(IpAddr::V4(UP1));
        assert_eq!(r.handle_upstream_tcp(165, UP2, &answer(&up, IP, 60)).len(), 1);
        // The first server's answer comes after the question is settled.
        assert!(r.handle_upstream_tcp(900, UP1, &answer(&up, IP, 60)).is_empty());
        let st = r.server_status(900);
        assert_eq!((st[0].answered, st[0].rtt_ms), (1, None));
        assert_eq!((st[1].answered, st[1].rtt_ms), (1, Some(15)));
    }

    #[test]
    fn in_fixed_order_an_error_is_the_answer() {
        let mut r = resolver();
        r.reconfigure(Config { order: Order::Fixed, ..no_copies() });
        let q = build_query(0x1234, "a.com", TYPE_A);
        let (_, up) = upstream(&r.handle_query(0, client(1), &q));
        let acts = r.handle_upstream(10, UP1, &error(&up, RCODE_REFUSED));
        let (to, d) = reply(&acts);
        let h = wire::Header::parse(d).unwrap();
        assert_eq!((*to, h.id, h.rcode()), (client(1), 0x1234, RCODE_REFUSED));
        assert_eq!((r.cache_len(), r.stats.failovers), (0, 0));
        // To a renewal: counted, the entry stays.
        let q = build_query(7, "cdn.example", TYPE_A);
        fill(&mut r, &q, 100);
        let a = r.handle_query(95_000, client(2), &q);
        let [Action::Reply { .. }, Action::Upstream { data: up, .. }] = &a[..] else { panic!("{a:?}") };
        assert!(r.handle_upstream(95_100, UP1, &error(up, RCODE_SERVFAIL)).is_empty());
        assert_eq!(r.stats.prefetch_failed, 1);
        let a = r.handle_query(96_000, client(2), &q);
        let Action::Reply { data, .. } = &a[0] else { panic!("{a:?}") };
        assert_eq!(rcode(data), RCODE_NOERROR);
    }

    #[test]
    fn a_dead_first_server_costs_a_few_queries_not_all() {
        let mut r = resolver();
        for i in 0..10u16 {
            let t = u64::from(i) * 2_000 % 18_001;
            let name = alloc::format!("n{i}.com");
            let (s, up) = upstream(&r.handle_query(t, client(1), &build_query(i, &name, TYPE_A)));
            let (s, t) = if s == UP1 { (upstream(&r.poll(t + 150)).0, t + 150) } else { (s, t) };
            assert_eq!(s, UP2);
            assert_eq!(r.handle_upstream(t + 10, UP2, &answer(&up, IP, 60)).len(), 1);
        }
        let st = r.server_status(18_000);
        assert_eq!((st[0].asked, st[1].asked, st[1].preferred), (3, 10, true), "{st:?}");
        assert_eq!((r.stats.hedged, r.stats.timeouts, r.switches()), (3, 0, 1));
    }

    #[test]
    fn a_failed_connection_moves_its_queries_at_once() {
        let mut r = resolver();
        let (_, a) = upstream(&r.handle_query(0, client(1), &build_query(1, "a.com", TYPE_A)));
        let (_, b) = upstream(&r.handle_query(0, client(2), &build_query(2, "b.com", TYPE_A)));
        let moved = r.upstream_failed(5, IpAddr::V4(UP1), true);
        assert!(matches!(&moved[..], [Action::Upstream { server: x, .. }, Action::Upstream { server: y, .. }] if *x == UP2 && *y == UP2), "{moved:?}");
        assert_eq!(r.handle_upstream(20, UP2, &answer(&a, IP, 60)).len(), 1);
        assert_eq!(r.handle_upstream(20, UP2, &answer(&b, IP, 60)).len(), 1);
        // Skipped from now on.
        assert_eq!(upstream(&r.handle_query(30, client(1), &build_query(3, "c.com", TYPE_A))).0, UP2);
        assert_eq!((r.stats.failovers, r.stats.timeouts), (2, 0));
    }

    #[test]
    fn a_closed_connection_repeats_the_query_even_with_one_server() {
        let mut r = resolver();
        r.set_upstreams(&[UP1]);
        let (_, q) = upstream(&r.handle_query(0, client(1), &build_query(1, "a.com", TYPE_A)));
        assert_eq!(upstream(&r.upstream_failed(5, IpAddr::V4(UP1), false)), (IpAddr::V4(UP1), q.clone()));
        assert_eq!(r.handle_upstream(20, UP1, &answer(&q, IP, 60)).len(), 1);
        // A connection that cannot be made: the retry waits its time, and
        // after the last one the client hears of it.
        let mut t = 1_000;
        upstream(&r.handle_query(t, client(1), &build_query(1, "b.com", TYPE_A)));
        for _ in 0..2 {
            assert!(r.upstream_failed(t, IpAddr::V4(UP1), true).is_empty());
            t += 1_500;
            assert!(r.poll(t - 1).is_empty());
            upstream(&r.poll(t));
        }
        assert!(r.upstream_failed(t, IpAddr::V4(UP1), true).is_empty());
        assert_eq!(rcode(reply(&r.poll(t + 1_500)).1), RCODE_SERVFAIL);
        assert_eq!(r.next_deadline(), None);
    }

    #[test]
    fn an_error_is_the_answer_only_if_every_server_gives_one() {
        let mut r = resolver();
        r.set_upstreams(&[UP1, UP2, UP3]);
        let (_, q) = upstream(&r.handle_query(0, client(1), &build_query(1, "a.com", TYPE_A)));
        assert_eq!(upstream(&r.handle_upstream(10, UP1, &error(&q, RCODE_SERVFAIL))).0, UP2);
        assert_eq!(upstream(&r.handle_upstream(20, UP2, &error(&q, RCODE_REFUSED))).0, UP3);
        assert_eq!(rcode(reply(&r.handle_upstream(30, UP3, &answer(&q, IP, 60))).1), RCODE_NOERROR);
        let (_, q) = upstream(&r.handle_query(40, client(1), &build_query(9, "b.com", TYPE_A)));
        upstream(&r.handle_upstream(50, UP1, &error(&q, RCODE_SERVFAIL)));
        upstream(&r.handle_upstream(60, UP2, &error(&q, RCODE_REFUSED)));
        let a = r.handle_upstream(70, UP3, &error(&q, RCODE_REFUSED));
        let (_, d) = reply(&a);
        assert_eq!((rcode(d), wire::Header::parse(d).unwrap().id), (RCODE_SERVFAIL, 9), "the first one");
        // An error while the other server still works on it: wait for that.
        let (_, q) = upstream(&r.handle_query(80, client(1), &build_query(2, "c.com", TYPE_A)));
        upstream(&r.poll(230));
        assert!(r.handle_upstream(240, UP1, &error(&q, RCODE_SERVFAIL)).is_empty());
        assert_eq!(rcode(reply(&r.handle_upstream(250, UP2, &answer(&q, IP, 60))).1), RCODE_NOERROR);
    }

    #[test]
    fn a_refusal_gives_a_server_that_was_down_another_chance() {
        let mut r = resolver();
        r.upstream_failed(0, IpAddr::V4(UP1), true);
        let (s, q) = upstream(&r.handle_query(10, client(1), &build_query(1, "a.com", TYPE_A)));
        assert_eq!(s, UP2);
        assert_eq!(upstream(&r.handle_upstream(20, UP2, &error(&q, RCODE_REFUSED))).0, UP1);
        assert_eq!(rcode(reply(&r.handle_upstream(30, UP1, &answer(&q, IP, 60))).1), RCODE_NOERROR);
        // SERVFAIL (the name is broken) does not wait for a dead server.
        r.upstream_failed(40, IpAddr::V4(UP1), true);
        let (_, q) = upstream(&r.handle_query(50, client(1), &build_query(1, "b.com", TYPE_A)));
        assert_eq!(rcode(reply(&r.handle_upstream(60, UP2, &error(&q, RCODE_SERVFAIL))).1), RCODE_SERVFAIL);
    }

    /// Every send fails at once, as without a WAN address.
    fn unsendable(r: &mut Resolver, now: u64, mut acts: Vec<Action>) -> Vec<Action> {
        for _ in 0..50 {
            let Some(i) = acts.iter().position(|a| matches!(a, Action::Upstream { .. })) else { return acts };
            let Action::Upstream { server, .. } = acts.remove(i) else { unreachable!() };
            acts.extend(r.upstream_unsent(now, server));
        }
        panic!("asks without end");
    }

    #[test]
    fn without_a_wan_queries_wait_and_go_out_when_it_is_up() {
        let mut r = resolver();
        let acts = r.handle_query(10, client(1), &build_query(1, "a.com", TYPE_A));
        assert!(unsendable(&mut r, 10, acts).is_empty(), "no error at once");
        assert!(r.server_status(10).iter().all(|s| s.asked == 0 && s.failures == 0), "not the servers' fault");
        assert_eq!((r.stats.failovers, r.switches()), (0, 0));
        let up = r.upstreams_reset(400);
        let (s, q) = upstream(&up);
        assert_eq!(s, UP1);
        assert_eq!(rcode(reply(&r.handle_upstream(410, UP1, &answer(&q, IP, 60))).1), RCODE_NOERROR);
    }

    #[test]
    fn no_address_for_one_ip_version_goes_to_the_next_server() {
        let mut r = resolver();
        let (s, _) = upstream(&r.handle_query(0, client(1), &build_query(1, "a.com", TYPE_A)));
        let (s2, q) = upstream(&r.upstream_unsent(0, s));
        assert_eq!((s, s2), (IpAddr::V4(UP1), IpAddr::V4(UP2)));
        assert_eq!(rcode(reply(&r.handle_upstream(9, UP2, &answer(&q, IP, 60))).1), RCODE_NOERROR);
        assert!(r.server_status(9)[0].preferred);
    }

    #[test]
    fn without_a_wan_the_wait_ends() {
        let mut r = resolver();
        let acts = r.handle_query(0, client(1), &build_query(1, "a.com", TYPE_A));
        assert!(unsendable(&mut r, 0, acts).is_empty());
        let end = Config::default().timeout_ms * u64::from(Config::default().max_tries);
        let mut now = 0;
        let answered = loop {
            now = r.next_deadline().expect("pending").max(now + 1);
            let acts = r.poll(now);
            let acts = unsendable(&mut r, now, acts);
            if !acts.is_empty() {
                break acts;
            }
            assert!(now <= end, "{now}");
        };
        assert_eq!(rcode(reply(&answered).1), RCODE_SERVFAIL);
        assert_eq!((now, r.pending.len()), (end, 0));
    }

    #[test]
    fn every_server_is_asked_before_giving_up() {
        let mut r = resolver();
        let ups = [UP1, UP2, UP3, Ipv4Addr::new(4, 4, 4, 4)];
        r.set_upstreams(&ups);
        let mut asked = vec![upstream(&r.handle_query(0, client(1), &build_query(1, "a.com", TYPE_A))).0];
        let mut t = 0;
        let servfail = loop {
            t = r.next_deadline().expect("pending").max(t);
            match &r.poll(t)[..] {
                [Action::Upstream { server, .. }] => asked.push(*server),
                a => break rcode(reply(a).1),
            }
        };
        assert_eq!((asked, servfail), (ups.map(IpAddr::V4).to_vec(), RCODE_SERVFAIL));
        assert_eq!(t, 150 + 1000 + 1000 + 1500);
    }

    #[test]
    fn strict_order_waits_for_the_first_server() {
        let mut r = resolver_with(Config { order: Order::Strict, ..Config::default() });
        let (s, _) = upstream(&r.handle_query(0, client(1), &build_query(1, "a.com", TYPE_A)));
        assert_eq!((s, r.next_deadline()), (IpAddr::V4(UP1), Some(1500)));
        assert_eq!(upstream(&r.poll(1500)).0, UP2);
        r.upstream_failed(1600, IpAddr::V4(UP1), true);
        assert_eq!(upstream(&r.handle_query(1700, client(1), &build_query(1, "b.com", TYPE_A))).0, UP2);
        assert_eq!(upstream(&r.handle_query(3700, client(1), &build_query(1, "c.com", TYPE_A))).0, UP1);
    }

    /// `n` questions, one a second from `t0`; the servers answer in order
    /// of `ms`. Returns the address each client got.
    fn ask_all(r: &mut Resolver, t0: u64, n: u64, ms: &[(Ipv4Addr, u64, Ipv4Addr)]) -> Vec<Ipv4Addr> {
        let mut got = Vec::new();
        for i in 0..n {
            let t = t0 + i * 1000;
            let acts = r.handle_query(t, client(1), &build_query(1, &alloc::format!("q{t}.com"), TYPE_A));
            let mut due: Vec<(u64, Ipv4Addr, Ipv4Addr, Vec<u8>)> = Vec::new();
            for a in acts {
                let Action::Upstream { server, data } = a else { panic!("{a:?}") };
                let &(s, rtt, ip) = ms.iter().find(|m| server == m.0).unwrap();
                due.push((t + rtt, s, ip, data));
            }
            due.sort();
            for (at, s, ip, q) in due {
                for a in r.poll(at).into_iter().chain(r.handle_upstream(at, s, &answer(&q, ip, 60))) {
                    if let Action::Reply { data, .. } = a {
                        got.extend(wire::answer_ipv4s(&data, &wire::records(&data).unwrap()));
                    }
                }
            }
        }
        got
    }

    #[test]
    fn a_clearly_faster_server_takes_over_and_copies_never_change_answers() {
        let mut r = resolver_with(Config::default());
        let (a, b) = (Ipv4Addr::new(93, 0, 0, 1), Ipv4Addr::new(93, 0, 0, 2));
        // Until the switch every client gets the preferred server's answer,
        // though the other one's comes first.
        let got = ask_all(&mut r, 0, 300, &[(UP1, 60, a), (UP2, 10, b)]);
        assert_eq!(got.len(), 300, "one answer each");
        let first_b = got.iter().position(|&x| x == b).expect("switched");
        assert!(got[..first_b].iter().all(|&x| x == a) && got[first_b..].iter().all(|&x| x == b));
        assert!(r.server_status(300_000)[1].preferred);
        assert_eq!((r.switches(), r.stats.hedged), (1, 0));
        assert!((8..=20).contains(&r.stats.copies), "{}", r.stats.copies);
        // About the same speed: no change.
        let mut r = resolver_with(Config::default());
        let got = ask_all(&mut r, 0, 1200, &[(UP1, 13, a), (UP2, 11, b)]);
        assert!(got.len() == 1200 && got.iter().all(|&x| x == a));
        assert!(r.stats.copies > 0);
    }

    #[test]
    fn a_copy_answers_when_the_preferred_server_is_late() {
        let mut r = resolver_with(Config::default());
        ask_all(&mut r, 0, 1, &[(UP1, 10, IP)]);
        let a = r.handle_query(61_000, client(1), &build_query(1, "x.com", TYPE_A));
        let [Action::Upstream { server, data: q }, Action::Upstream { server: other, .. }] = &a[..] else { panic!("{a:?}") };
        assert_eq!((*server, *other), (IpAddr::V4(UP1), IpAddr::V4(UP2)));
        assert!(r.handle_upstream(61_010, UP2, &answer(q, IP, 60)).is_empty(), "kept");
        assert_eq!(r.next_deadline(), Some(61_150));
        assert_eq!(reply(&r.poll(61_150)).0, &client(1));
        // The preferred server fails: the copy's answer at once.
        let a = r.handle_query(61_200, client(1), &build_query(1, "y.com", TYPE_A));
        let [Action::Upstream { data: q, .. }, Action::Upstream { .. }] = &a[..] else { panic!("{a:?}") };
        assert!(r.handle_upstream(61_210, UP2, &answer(q, IP, 60)).is_empty());
        assert_eq!(rcode(reply(&r.handle_upstream(61_220, UP1, &error(q, RCODE_SERVFAIL))).1), RCODE_NOERROR);
    }

    /// A record `owner` (raw labels) `rtype` `ttl` `rdata` at the end of
    /// `msg`, counted in `section` (0 answer, 1 authority, 2 additional).
    fn push_record(msg: &mut Vec<u8>, section: usize, owner: &[u8], rtype: u16, ttl: u32, rdata: &[u8]) {
        msg.extend_from_slice(owner);
        msg.extend_from_slice(&rtype.to_be_bytes());
        msg.extend_from_slice(&wire::CLASS_IN.to_be_bytes());
        msg.extend_from_slice(&ttl.to_be_bytes());
        msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        msg.extend_from_slice(rdata);
        let at = 6 + 2 * section;
        let n = u16::from_be_bytes([msg[at], msg[at + 1]]) + 1;
        msg[at..at + 2].copy_from_slice(&n.to_be_bytes());
    }

    /// `msg` holds the address `ip` anywhere, as raw bytes.
    fn carries(msg: &[u8], ip: Ipv4Addr) -> bool {
        msg.windows(4).any(|w| w == ip.octets())
    }

    const LAN_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 77);
    const PUBLIC_IP: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
    /// An EDNS query's OPT: 4096 bytes, `version`, no options.
    fn with_opt(q: &[u8], version: u8) -> Vec<u8> {
        let mut e = q.to_vec();
        e[11] = 1;
        e.extend_from_slice(&[0, 0, 41, 0x10, 0x00, 0, version, 0, 0, 0, 0]);
        e
    }

    #[test]
    fn rebind_protection_is_not_fooled_by_an_unreadable_record() {
        // An owner name we do not read, and a record cut off at the end.
        let odd: &[&[u8]] = &[b"\x01\xff\x00", b"\x03a.b\x00", b"\x01"];
        for (i, owner) in odd.iter().enumerate() {
            for first in [false, true] {
                let mut r = resolver();
                let q = build_query(1, "attacker.com", TYPE_A);
                let (_, up) = upstream(&r.handle_query(0, client(1), &q));
                let mut d = if first { answer(&up, PUBLIC_IP, 60) } else { answer(&up, LAN_IP, 60) };
                if first && i < 2 {
                    push_record(&mut d, 0, owner, wire::TYPE_A, 60, &PUBLIC_IP.octets());
                    push_record(&mut d, 0, &[0xc0, 12], wire::TYPE_A, 60, &LAN_IP.octets());
                } else if first {
                    continue;
                } else {
                    push_record(&mut d, 1, owner, 16, 60, b"\x00");
                }
                let a = r.handle_upstream(1, UP1, &d);
                assert!(!carries(reply(&a).1, LAN_IP), "owner {owner:?}, first {first}");
                assert_eq!(rcode(reply(&a).1), RCODE_REFUSED);
                assert_eq!((r.stats.rebind_blocked, r.cache_len()), (1, 0));
            }
        }
    }

    #[test]
    fn an_odd_owner_name_does_not_keep_an_answer_out_of_the_cache() {
        let mut r = resolver();
        let q = build_query(1, "example.com", TYPE_A);
        let (_, up) = upstream(&r.handle_query(0, client(1), &q));
        let mut d = answer(&up, PUBLIC_IP, 60);
        push_record(&mut d, 1, b"\x01\xff\x00", 16, 60, b"\x00");
        assert!(carries(reply(&r.handle_upstream(1, UP1, &d)).1, PUBLIC_IP));
        assert_eq!(r.cache_len(), 1);
    }

    #[test]
    fn truncated_and_error_answers_carry_no_private_address() {
        // The TCP retry fails: the truncated answer.
        let mut r = resolver();
        let q = build_query(1, "attacker.com", TYPE_A);
        let (_, up) = upstream(&r.handle_query(0, client(1), &q));
        let mut d = answer(&up, LAN_IP, 60);
        d[2] |= 0x02; // TC
        upstream_tcp(&r.handle_upstream(1, UP1, &d));
        let id = wire::Header::parse(&up).unwrap().id;
        let a = r.upstream_tcp_failed(2, IpAddr::V4(UP1), id);
        assert!(!carries(reply(&a).1, LAN_IP), "truncated");
        // SERVFAIL with an answer in it.
        let mut r = resolver();
        r.set_upstreams(&[UP1]);
        let (_, up) = upstream(&r.handle_query(0, client(1), &q));
        let mut d = answer(&up, LAN_IP, 60);
        d[3] = d[3] & 0xf0 | RCODE_SERVFAIL;
        let a = r.handle_upstream(1, UP1, &d);
        assert_eq!(rcode(reply(&a).1), RCODE_SERVFAIL);
        assert!(!carries(reply(&a).1, LAN_IP), "error");
    }

    #[test]
    fn rebind_protection_switched_on_applies_to_the_cache() {
        let mut r = resolver();
        r.reconfigure(Config { rebind_protection: false, ..no_copies() });
        for (name, ip) in [("intra.com", LAN_IP), ("example.com", PUBLIC_IP)] {
            let (_, up) = upstream(&r.handle_query(0, client(1), &build_query(1, name, TYPE_A)));
            r.handle_upstream(1, UP1, &answer(&up, ip, 3600));
        }
        r.reconfigure(no_copies());
        assert_eq!(r.cache_len(), 1, "the public one stays");
        assert!(carries(reply(&r.handle_query(2, client(1), &build_query(1, "example.com", TYPE_A))).1, PUBLIC_IP));
        upstream(&r.handle_query(2, client(1), &build_query(1, "intra.com", TYPE_A)));
    }

    #[test]
    fn a_flood_of_one_question_is_bounded() {
        let mut r = resolver();
        let q = |id| build_query(id, "example.com", TYPE_A);
        let (_, up) = upstream(&r.handle_query(0, client(1), &q(1)));
        // The same datagram again (a client's retransmission): one answer.
        for _ in 0..1000 {
            assert!(r.handle_query(1, client(1), &q(1)).is_empty());
        }
        // One client with ever new IDs, then many clients.
        for id in 2..10_000 {
            r.handle_query(1, client(id), &q(id));
        }
        let other = |i: u32| SocketAddr::new(Ipv4Addr::from(0xc0a8_0200 + i).into(), 5353);
        assert!(r.handle_query(2, other(0), &q(1)).is_empty(), "another client still joins");
        for i in 1..10_000 {
            r.handle_query(2, other(i), &q(1));
        }
        let a = r.handle_upstream(10, UP1, &answer(&up, PUBLIC_IP, 60));
        assert!(a.len() <= 256, "{} waiters", a.len());
        let to = |c: SocketAddr| a.iter().filter(|a| matches!(a, Action::Reply { to, .. } if *to == c)).count();
        assert_eq!((to(client(1)), to(other(0))), (1, 1));
    }

    #[test]
    fn a_second_query_does_not_cut_a_tcp_retry_short() {
        let mut r = resolver();
        let q = build_query(0x1111, "big.example.com", TYPE_A);
        let (_, up) = upstream(&r.handle_query(0, client(5), &q));
        let (cut, whole) = truncated_and_whole(&up);
        upstream_tcp(&r.handle_upstream(20, UP1, &cut));
        assert!(r.handle_query(1000, client(6), &q).is_empty());
        assert_eq!(r.next_deadline(), Some(20 + Config::default().tcp_timeout_ms));
        assert!(r.poll(2000).is_empty());
        assert_eq!(r.handle_upstream_tcp(2500, UP1, &whole).len(), 2);
    }

    #[test]
    fn an_odd_query_does_not_decide_what_others_get() {
        // EDNS version 1: BADVERS from us (RFC 6891 §6.1.3), never asked.
        let mut r = resolver();
        let q = build_query(1, "example.com", TYPE_A);
        let a = r.handle_query(0, client(1), &with_opt(&q, 1));
        let (_, d) = reply(&a);
        let recs = wire::records(d).unwrap();
        assert_eq!((rcode(d), recs.len(), d[recs[0].ttl_offset], d[recs[0].ttl_offset + 1]), (0, 1, 1, 0));
        // No recursion desired, options, other records: asked upstream as
        // any client's query is.
        let (_, plain) = upstream(&resolver().handle_query(0, client(1), &q));
        let mut norec = q.clone();
        norec[2] &= !0x01;
        let mut ecs = with_opt(&q, 0);
        let n = ecs.len();
        ecs[n - 1] = 11;
        ecs.extend_from_slice(&[0, 8, 0, 7, 0, 1, 24, 0, 198, 51, 100]); // Client Subnet
        let mut extra = with_opt(&q, 0);
        push_record(&mut extra, 2, b"\x01x\x00", 16, 0, b"\x01y");
        for (what, q) in [("RD=0", &norec), ("client subnet", &ecs), ("a record after the OPT", &extra)] {
            let (_, up) = upstream(&resolver().handle_query(0, client(1), q));
            assert_eq!(up, plain, "{what}");
        }
        // The answer has the client's own RD.
        let mut r = resolver();
        let (_, up) = upstream(&r.handle_query(0, client(1), &norec));
        let a = r.handle_upstream(1, UP1, &answer(&up, PUBLIC_IP, 60));
        assert!(!wire::Header::parse(reply(&a).1).unwrap().recursion_desired());
        // DO and CD still go up.
        let mut dnssec = with_opt(&q, 0);
        let n = dnssec.len();
        dnssec[n - 4] = 0x80;
        dnssec[3] |= 0x10;
        let (_, up) = upstream(&resolver().handle_query(0, client(1), &dnssec));
        assert!(wire::dnssec_ok(&up) && wire::Header::parse(&up).unwrap().checking_disabled());
    }

    #[test]
    fn an_extended_error_is_no_empty_answer() {
        let mut r = resolver();
        r.set_upstreams(&[UP1]);
        let q = build_query(1, "example.com", TYPE_A);
        let (_, up) = upstream(&r.handle_query(0, client(1), &q));
        let (_, _, end) = wire::parse_query(&up).unwrap();
        let mut d = wire::build_response(&up, end, RCODE_NOERROR, &[], false);
        d[11] = 1;
        d.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 1, 0, 0, 0, 0, 0]); // BADVERS
        let a = r.handle_upstream(1, UP1, &d);
        assert_eq!((rcode(reply(&a).1), r.cache_len()), (RCODE_SERVFAIL, 0));
    }

    #[test]
    fn udp_answers_fit_every_link() {
        // 1280 (the least IPv6 allows, a tunnel) - 40 - 8.
        let mut r = resolver();
        let q = with_opt(&build_query(1, "big.example.com", 16), 0);
        let (_, up) = upstream(&r.handle_query(0, client(1), &q));
        let (_, _, end) = wire::parse_query(&up).unwrap();
        let mut d = wire::build_response(&up, end, RCODE_NOERROR, &[], false);
        push_record(&mut d, 0, &[0xc0, 12], 16, 300, &[0; 1250]);
        let a = r.handle_upstream_tcp(1, UP1, &d);
        let (_, d) = reply(&a);
        assert!(d.len() <= 1232 && wire::is_truncated(d), "{} bytes", d.len());
        let a = r.handle_query_tcp(2, client(1), View::ALL, &q);
        assert!(reply(&a).1.len() > 1250, "whole over TCP");
    }

    #[test]
    fn answers_keep_the_letter_case_of_the_question() {
        let mut r = resolver();
        let q = |name: &str| build_query(1, name, TYPE_A);
        let spelled = |d: &[u8], name: &str| d[wire::HEADER_LEN..].starts_with(&q(name)[wire::HEADER_LEN..]);
        let (_, up) = upstream(&r.handle_query(0, client(1), &q("www.example.com")));
        assert!(r.handle_query(0, client(2), &q("wWw.ExAmple.com")).is_empty());
        let a = r.handle_upstream(1, UP1, &answer(&up, PUBLIC_IP, 60));
        let Action::Reply { data, .. } = &a[1] else { panic!() };
        assert!(spelled(data, "wWw.ExAmple.com"), "merged");
        let a = r.handle_query(2, client(3), &q("WWW.example.COM"));
        assert!(spelled(reply(&a).1, "WWW.example.COM"), "cached");
        r.set_upstreams::<Ipv4Addr>(&[]);
        let a = r.handle_query(100_000, client(3), &q("www.EXAMPLE.com"));
        assert_eq!(r.stats.stale_answers, 1);
        assert!(spelled(reply(&a).1, "www.EXAMPLE.com"), "stale");
        r.set_upstreams(&[UP1]);
        let (_, up) = upstream(&r.handle_query(0, client(1), &q("a.example")));
        assert!(r.handle_query(0, client(2), &q("A.example")).is_empty());
        let mut d = answer(&up, PUBLIC_IP, 60);
        d[3] = d[3] & 0xf0 | RCODE_SERVFAIL;
        let a = r.handle_upstream(1, UP1, &d);
        let Action::Reply { data, .. } = &a[1] else { panic!() };
        assert!(spelled(data, "A.example"), "error");
    }

    #[test]
    fn new_upstreams_start_without_old_failures() {
        let q = build_query(1, "example.com", TYPE_A);
        let failed = || {
            let mut r = resolver();
            r.set_upstreams(&[UP1]);
            // An answer that goes stale, and a name that never had one.
            let (_, up) = upstream(&r.handle_query(0, client(1), &build_query(1, "old.com", TYPE_A)));
            r.handle_upstream(1, UP1, &answer(&up, PUBLIC_IP, 60));
            for name in ["old.com", "example.com"] {
                let (_, up) = upstream(&r.handle_query(70_000, client(1), &build_query(1, name, TYPE_A)));
                let e = wire::error_response(&up, RCODE_SERVFAIL).unwrap();
                reply(&r.handle_upstream(70_001, UP1, &e));
            }
            reply(&r.handle_query(70_002, client(1), &q)); // held
            r
        };
        let mut r = failed();
        r.set_upstreams(&[UP2]);
        upstream(&r.handle_query(70_003, client(1), &q));
        upstream(&r.handle_query(70_003, client(1), &build_query(1, "old.com", TYPE_A)));
        // The same address, another port or TLS: only the settings change.
        let mut r = failed();
        r.reconfigure(no_copies());
        upstream(&r.handle_query(70_003, client(1), &q));
        let mut r = failed();
        r.upstreams_reset(70_003);
        upstream(&r.handle_query(70_004, client(1), &build_query(1, "old.com", TYPE_A)));
        // The same list again (a WAN lease renewed) forgets nothing.
        let mut r = failed();
        r.set_upstreams(&[UP1]);
        reply(&r.handle_query(70_003, client(1), &q));
    }

    #[test]
    fn ds_of_a_local_zone_comes_from_its_parent() {
        const DS: u16 = 43;
        let mut z = Zone::new("home.arpa", Ipv4Addr::new(192, 168, 1, 1), (Ipv4Addr::new(192, 168, 1, 0), 24));
        z.add_domain("iot.home.arpa", Ipv4Addr::new(192, 168, 2, 1));
        let mut r = Resolver::new(no_copies(), z, 0xdead_beef);
        r.set_upstreams(&[UP1]);
        for name in ["home.arpa", "168.192.in-addr.arpa", "10.in-addr.arpa", "d.f.ip6.arpa"] {
            upstream(&r.handle_query(0, client(1), &build_query(1, name, DS)));
        }
        for name in ["iot.home.arpa", "nas.home.arpa", "1.168.192.in-addr.arpa", "onion", "x.onion", "local", "resolver.arpa"] {
            reply(&r.handle_query(0, client(1), &build_query(1, name, DS)));
        }
        reply(&r.handle_query(0, client(1), &build_query(1, "home.arpa", TYPE_A)));
    }

    #[test]
    fn no_such_record_behind_a_cname_is_kept_as_long_as_the_shorter_of_the_two() {
        use crate::wire::TYPE_AAAA;
        let soa = |ttl: u32, minimum: u32| {
            let mut d = alloc::vec![0, 0];
            for v in [1, 3600, 1200, 604_800, minimum] {
                d.extend_from_slice(&u32::to_be_bytes(v));
            }
            (ttl, d)
        };
        // (CNAME TTL, SOA (TTL, MINIMUM), rcode, kept for s)
        for (cname, neg, rc, secs) in [
            (86_400, Some(soa(60, 900)), RCODE_NOERROR, 60),
            (86_400, Some(soa(900, 60)), RCODE_NOERROR, 60),
            (30, Some(soa(900, 900)), RCODE_NOERROR, 30),
            (86_400, None, RCODE_NOERROR, 60),
            (30, Some(soa(900, 900)), RCODE_NXDOMAIN, 30),
            (0, Some(soa(120, 900)), RCODE_NXDOMAIN, 0),
        ] {
            let mut r = resolver();
            r.reconfigure(Config { max_stale_secs: 0, prefetch: false, ..no_copies() });
            let q = build_query(1, "www.example.com", TYPE_AAAA);
            let (_, up) = upstream(&r.handle_query(0, client(1), &q));
            let (_, _, end) = wire::parse_query(&up).unwrap();
            let mut d = wire::build_response(&up, end, rc, &[(Rdata::Cname("cdn.example.net".into()), cname)], false);
            if let Some((ttl, data)) = &neg {
                push_record(&mut d, 1, b"\x00", wire::TYPE_SOA, *ttl, data);
            }
            r.handle_upstream(0, UP1, &d);
            if secs > 0 {
                reply(&r.handle_query(secs * 1000 - 1, client(1), &q));
            }
            upstream(&r.handle_query(secs * 1000, client(1), &q));
        }
        // An answer of the asked type at the end: its own time.
        let mut r = resolver();
        r.reconfigure(Config { prefetch: false, ..no_copies() });
        let q = build_query(1, "www.example.com", TYPE_A);
        let (_, up) = upstream(&r.handle_query(0, client(1), &q));
        let (_, _, end) = wire::parse_query(&up).unwrap();
        let recs = [(Rdata::Cname("cdn.example.net".into()), 900), (Rdata::A(PUBLIC_IP), 600)];
        r.handle_upstream(0, UP1, &wire::build_response(&up, end, RCODE_NOERROR, &recs, false));
        reply(&r.handle_query(599_000, client(1), &q));
    }
}
