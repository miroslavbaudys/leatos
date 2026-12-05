//! DNS blocklists fetched over HTTPS (docs/dns-blocklists.md §5), in the
//! services task: the config's own `[dns.block]` names (source 0) and the
//! `[[dns.blocklist]]` URLs (sources 1–15), merged into the resolver's
//! `BlockSet`.
//!
//! One download at a time, list after list: the host name through the
//! router's own resolver ([`SELF_CLIENT`], `View::ROUTER`, so no list can
//! block it), TCP from the WAN on a random router-local port (61000–64999,
//! open in `shared::TCP_CLIENT_PORTS` while it lasts), TLS with DoT's
//! rules (`proto_dot::Stream`: Mozilla's roots and `dns.tls_ca`, the
//! clock rules before SNTP), HTTP/1.1 (`proto_http::client`: conditional
//! GET, up to [`MAX_REDIRECTS`] HTTPS redirects, at most [`MAX_BODY`]).
//! The body is parsed as it streams in (`block::ListBuilder` sorts every
//! 8k entries), so no list is ever held as text.
//!
//! **Bounded steps.** The executor is cooperative: a long poll delays
//! everything on its core (the datapath too, with one core). Each call of
//! [`Blocklists::step`] stops after [`STEP_BUDGET`]; with more to do,
//! [`Blocklists::busy`] makes the services task yield and come back. The
//! merge into a new set runs in the same steps (`block::SetBuilder`),
//! then replaces the old set in one assignment; the longest step is in
//! the status.
//!
//! Fail-open: until a list loads, its names resolve. A failed or refused
//! download keeps the list's last entries; retries after 5, 15 and 60
//! minutes, then at the next refresh (`refresh_hours`, ±10 %).
//!
//! **Saved set** (docs/data-partition.md §6): with a data partition, the
//! lists, their validators and the hash key are saved after a round of
//! downloads that changed a list ([`Blocklists::take_save`], written by
//! `svc` through `datapart`), and loaded at boot ([`Blocklists::load`]):
//! blocking works before the WAN is up, and the first fetch is a
//! conditional GET. The key then stays the saved one (random when the
//! set was first saved), as the saved entries are hashed with it.

use crate::config::Dns as DnsConfig;
use crate::net::shared::TCP_CLIENT_PORTS;
use crate::net::svc::HostIf;
use crate::{println, timer};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;
use proto_dns::block::{self, BlockSet, HashKey, List, ListBuilder, SetBuilder, Verdict};
use proto_dns::wire;
use proto_dns::zone::View;
use proto_dot::{ServerName, State as TlsState, Stream};
use proto_http::client::{Event, Head, Response, Url};
use proto_tcp::{Handle as SocketHandle, Socket, State as TcpState};

/// The "client" the router's own lookups come from: `send_dns` hands the
/// resolver's answers to it back here (SNTP's is port 1).
pub const SELF_CLIENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2);

/// Work per [`Blocklists::step`] at most (reading, parsing, merging).
const STEP_BUDGET: Duration = Duration::from_micros(500);
/// Name lookup.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
/// TCP connect, TLS handshake and the response head.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// One download, whole.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);
/// After a failure: retries, then the next refresh.
const RETRIES: [Duration; 3] = [Duration::from_secs(5 * 60), Duration::from_secs(15 * 60), Duration::from_secs(60 * 60)];
const MAX_REDIRECTS: u8 = 3;
/// A list's body at most (bytes on the wire, no compression).
pub const MAX_BODY: u64 = 32 << 20;
/// A closed socket is removed after this at the latest.
const LINGER: Duration = Duration::from_secs(5);
/// TCP windows: the receive buffer is the window, so it sets the rate.
const RX_BUF: usize = 64 * 1024;
const TX_BUF: usize = 4 * 1024;
const PORT_BASE: u16 = 61_000;
const PORT_SPAN: u16 = 4_000;
/// Bytes read from TCP at a time (then parsed before the next).
const READ: usize = 4096;
/// A build this small runs at once (well under a step).
const BUILD_AT_ONCE: usize = 4096;
/// Entries merged between two checks of the clock.
const MERGE_BATCH: usize = 512;

/// "Fetch every list now", from the web interface or the CLI.
static UPDATE: AtomicBool = AtomicBool::new(false);

/// Ask for every list to be fetched again (taken by the next step).
pub fn request_update() {
    UPDATE.store(true, Ordering::Relaxed);
}

/// Every network and the WireGuard peers, never the router's own lookups.
pub const EVERYONE: View = View(!View::ROUTER.0);

fn later(from: timer::Instant, d: Duration) -> timer::Instant {
    from.checked_add(d).unwrap_or(from)
}

/// A list's state, for the status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Not fetched yet (no WAN, or its turn has not come).
    Waiting,
    Fetching,
    Loaded,
    /// The last refresh got 304: the entries are current.
    NotModified,
    /// The last attempt failed (the entries of an earlier success stay).
    Failed(String),
    /// The entries came from the saved set at boot; not fetched since.
    Stored,
}

/// One `[[dns.blocklist]]`.
pub struct Source {
    pub url: String,
    pub view: View,
    /// The last good entries.
    list: Option<Arc<List>>,
    /// When they were downloaded (Unix seconds, 0 = unknown), for the
    /// saved set.
    fetched_unix: i64,
    etag: Option<String>,
    last_modified: Option<String>,
    pub phase: Phase,
    /// Failures in a row.
    failures: usize,
    next_at: Option<timer::Instant>,
    pub last_ok: Option<timer::Instant>,
    /// Body bytes of the last download that had one.
    pub bytes: u64,
    pub downloads: u64,
    pub not_modified: u64,
    pub failed: u64,
}

impl Source {
    /// The list's entries (block and allow) and what it held.
    pub fn list(&self) -> Option<&List> {
        self.list.as_deref()
    }

    /// When it is fetched next (`None`: waits for the WAN).
    pub fn next_at(&self) -> Option<timer::Instant> {
        self.next_at
    }
}

enum Step {
    /// Waiting for the resolver (`id`; AAAA after an A without address).
    Resolve { id: u16, v6: bool },
    Transfer(Box<Transfer>),
}

struct Transfer {
    sock: SocketHandle,
    port: u16,
    tls: Stream,
    resp: Response,
    head: Option<Head>,
    /// The body's entries so far (200 only).
    list: Option<ListBuilder>,
    error: Option<String>,
    done: bool,
}

struct Fetch {
    src: usize,
    url: Url,
    redirects: u8,
    step: Step,
    started: timer::Instant,
    /// The current step's deadline (resolve, connect + head).
    until: timer::Instant,
}

enum Outcome {
    Loaded(List, Option<String>, Option<String>, u64),
    NotModified,
    Redirect(String),
    Failed(String),
}

pub struct Blocklists {
    key: HashKey,
    tls: Result<proto_dot::Config, String>,
    /// `[dns.block]`'s own names (source 0; `None`: there are none).
    own: Option<Arc<List>>,
    pub sources: Vec<Source>,
    refresh: Duration,
    wan_up: bool,
    fetch: Option<Fetch>,
    /// Lookups for the resolver to take.
    queries: Vec<Vec<u8>>,
    next_id: u16,
    build: Option<(SetBuilder, timer::Instant, u32)>,
    /// The lists changed since the last build began.
    dirty: bool,
    /// More to do right away (data waiting, a build running).
    more: bool,
    closing: Vec<(SocketHandle, u16, timer::Instant)>,
    /// The longest step since boot, and the last build: (time, steps).
    pub longest_step: Duration,
    /// Its parts: download (TCP, TLS, HTTP, parsing, a list's end) and
    /// build (merging into a set), each the longest since boot.
    pub longest_fetch: Duration,
    pub longest_build: Duration,
    pub last_build: Option<(Duration, u32)>,
    /// A download changed a list since the set was last saved.
    save_due: bool,
    /// The saved set: what loading at boot or the last save did.
    pub stored: Option<String>,
}

fn own_list(d: &DnsConfig, key: HashKey) -> Option<Arc<List>> {
    if d.block_deny.is_empty() && d.block_allow.is_empty() {
        return None;
    }
    let mut own = ListBuilder::new(key, block::MAX_ENTRIES);
    for (names, allow) in [(&d.block_deny, false), (&d.block_allow, true)] {
        for n in names {
            // Validated names, far below the limit: nothing to report.
            let _ = own.add(n, true, allow);
        }
    }
    own.finish().ok().map(Arc::new)
}

fn source(url: &str, view: View) -> Source {
    Source {
        url: url.into(),
        view,
        list: None,
        fetched_unix: 0,
        etag: None,
        last_modified: None,
        phase: Phase::Waiting,
        failures: 0,
        next_at: None,
        last_ok: None,
        bytes: 0,
        downloads: 0,
        not_modified: 0,
        failed: 0,
    }
}

fn free_port() -> u16 {
    loop {
        let p = PORT_BASE + (crate::entropy::u64() % u64::from(PORT_SPAN)) as u16;
        if !TCP_CLIENT_PORTS.is_open(p) {
            return p;
        }
    }
}

/// `d` ± 10 %, at random.
fn jitter(d: Duration) -> Duration {
    let tenth = d.as_millis() as u64 / 10;
    let off = if tenth == 0 { 0 } else { crate::entropy::u64() % (2 * tenth + 1) };
    Duration::from_millis(d.as_millis() as u64 - tenth + off)
}

fn mib(bytes: u64) -> String {
    format!("{}.{} MB", bytes / 1_000_000, bytes % 1_000_000 / 100_000)
}

impl Blocklists {
    pub fn new(key: HashKey, d: &DnsConfig) -> Self {
        let mut b = Blocklists {
            key,
            tls: Err(String::new()),
            own: None,
            sources: Vec::new(),
            refresh: Duration::ZERO,
            wan_up: false,
            fetch: None,
            queries: Vec::new(),
            next_id: (crate::entropy::u64() as u16).max(1),
            build: None,
            dirty: false,
            more: false,
            closing: Vec::new(),
            longest_step: Duration::ZERO,
            longest_fetch: Duration::ZERO,
            longest_build: Duration::ZERO,
            last_build: None,
            save_due: false,
            stored: None,
        };
        b.configure(d);
        b
    }

    /// New `[dns.block]` / `[[dns.blocklist]]`: a list whose URL stays
    /// keeps its entries and validators; a fetch of a list that went away
    /// stops.
    fn configure(&mut self, d: &DnsConfig) {
        self.own = own_list(d, self.key);
        self.refresh = Duration::from_secs(u64::from(d.block_refresh_hours) * 3600);
        self.tls = if d.blocklists.is_empty() {
            Err(String::new())
        } else {
            crate::net::dot::tls_config(d.tls_ca.as_deref())
        };
        if let Err(e) = &self.tls
            && !e.is_empty()
        {
            println!("  dns blocklist   : TLS: {e}");
        }
        let mut old = core::mem::take(&mut self.sources);
        let fetching = self.fetch.as_ref().map(|f| old[f.src].url.clone());
        for (url, mask) in &d.blocklists {
            let view = mask.map_or(EVERYONE, View);
            let s = match old.iter().position(|s| s.url == *url) {
                Some(i) => {
                    let mut s = old.swap_remove(i);
                    s.view = view;
                    s
                }
                None => {
                    let mut s = source(url, view);
                    if self.wan_up {
                        s.next_at = Some(timer::Instant::now());
                    }
                    s
                }
            };
            self.sources.push(s);
        }
        // The running fetch follows its list, or stops with it.
        if let Some(f) = self.fetch.as_mut() {
            match self.sources.iter().position(|s| Some(&s.url) == fetching.as_ref()) {
                Some(i) => f.src = i,
                None => self.fetch = None, // its socket: `reconfigure` aborts it
            }
        }
        self.build = None;
        self.dirty = true;
    }

    /// The saved set (at boot, before any fetch): its key replaces this
    /// boot's, the config's own names are hashed again with it, and each
    /// list whose URL the config still has takes its entries and
    /// validators (the others are dropped). The set is built by the next
    /// steps. Returns what happened, for the log.
    pub fn load(&mut self, payload: &[u8], d: &DnsConfig) -> String {
        let Some(saved) = proto_dns::block_saved::decode(payload) else {
            return String::from("saved set not readable: fetching as without it");
        };
        let total = saved.lists.len();
        let keep: Vec<_> = saved.lists.into_iter().filter(|l| self.sources.iter().any(|s| s.url == l.url)).collect();
        if keep.is_empty() {
            return format!("saved set: none of its {total} list(s) is in the config any more: not used");
        }
        self.key = saved.key;
        self.own = own_list(d, self.key);
        let mut entries = 0;
        for l in keep.iter() {
            if let Some(s) = self.sources.iter_mut().find(|s| s.url == l.url) {
                entries += l.list.len();
                s.list = Some(Arc::new(l.list.clone()));
                s.etag = l.etag.clone();
                s.last_modified = l.last_modified.clone();
                s.fetched_unix = l.fetched_unix;
                s.bytes = l.bytes;
                s.phase = Phase::Stored;
            }
        }
        self.build = None;
        self.dirty = true;
        let dropped = total - keep.len();
        format!(
            "saved set loaded: {} list(s), {entries} entries{}",
            keep.len(),
            if dropped > 0 { format!(", {dropped} no longer in the config dropped") } else { String::new() }
        )
    }

    /// Save the lists at the next chance (a data partition appeared).
    pub fn save_soon(&mut self) {
        self.save_due = self.sources.iter().any(|s| s.list.is_some());
    }

    /// The set to save, once a round of downloads that changed a list is
    /// over (no fetch running or due): the payload for the data
    /// partition's `blocklst` record.
    pub fn take_save(&mut self) -> Option<Vec<u8>> {
        let now = timer::Instant::now();
        let idle = self.fetch.is_none() && !self.sources.iter().any(|s| s.next_at.is_some_and(|t| t <= now) && self.wan_up);
        if !self.save_due || !idle {
            return None;
        }
        self.save_due = false;
        let lists: Vec<proto_dns::block_saved::SaveList<'_>> = self
            .sources
            .iter()
            .filter_map(|s| {
                Some(proto_dns::block_saved::SaveList {
                    url: &s.url,
                    etag: s.etag.as_deref(),
                    last_modified: s.last_modified.as_deref(),
                    fetched_unix: s.fetched_unix,
                    bytes: s.bytes,
                    list: s.list.as_deref()?,
                })
            })
            .collect();
        if lists.is_empty() {
            return None;
        }
        Some(proto_dns::block_saved::encode(&self.key, &lists))
    }

    /// The config changed (see [`Self::configure`]); returns the new set
    /// when it is small enough to build at once.
    pub fn reconfigure(&mut self, d: &DnsConfig, wan: &mut HostIf) -> Option<Option<BlockSet>> {
        let sock = self.fetch.as_ref().and_then(|f| match &f.step {
            Step::Transfer(t) => Some((t.sock, t.port)),
            Step::Resolve { .. } => None,
        });
        self.configure(d);
        if self.fetch.is_none()
            && let Some((h, port)) = sock
        {
            wan.tcp.get_mut(h).abort();
            self.closing.push((h, port, later(timer::Instant::now(), LINGER)));
        }
        self.try_build_at_once()
    }

    /// The set as it stands now, built at once if small (boot, a config
    /// with only `[dns.block]` names); else the build runs in steps.
    pub fn try_build_at_once(&mut self) -> Option<Option<BlockSet>> {
        let total = self.own.as_ref().map_or(0, |l| l.len())
            + self.sources.iter().filter_map(|s| s.list.as_ref()).map(|l| l.len()).sum::<usize>();
        if total > BUILD_AT_ONCE {
            return None;
        }
        self.dirty = false;
        Some(self.sources().map(|v| {
            let mut b = SetBuilder::new(self.key, v);
            loop {
                if let Some(s) = b.step(usize::MAX) {
                    break s;
                }
            }
        }))
    }

    /// The sources for a set: own names (always source 0, empty if none)
    /// and every list (empty until loaded), so a source keeps its index
    /// and its hit counter. `None` when there is nothing to block.
    fn sources(&self) -> Option<Vec<(View, Arc<List>)>> {
        if self.own.is_none() && self.sources.iter().all(|s| s.list.is_none()) {
            return None;
        }
        let empty = || Arc::new(List::default());
        let mut v = alloc::vec![(EVERYONE, self.own.clone().unwrap_or_else(empty))];
        v.extend(self.sources.iter().map(|s| (s.view, s.list.clone().unwrap_or_else(empty))));
        Some(v)
    }

    /// The WAN got or lost its address: lists not loaded yet are due.
    pub fn set_wan(&mut self, up: bool) {
        if up && !self.wan_up {
            let now = timer::Instant::now();
            for s in &mut self.sources {
                if s.next_at.is_none() || s.list.is_none() {
                    s.next_at = Some(now);
                    s.failures = 0;
                }
            }
        }
        self.wan_up = up;
    }

    /// Fetch every list now (also those loaded).
    pub fn update_now(&mut self) {
        let now = timer::Instant::now();
        for s in &mut self.sources {
            s.next_at = Some(now);
        }
    }

    /// Lookups for the resolver (as from [`SELF_CLIENT`], `View::ROUTER`).
    pub fn lookups(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.queries)
    }

    fn lookup(&mut self, host: &str, v6: bool) -> u16 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.queries.push(wire::build_query(id, host, if v6 { wire::TYPE_AAAA } else { wire::TYPE_A }));
        id
    }

    /// The resolver's answer to one of our lookups.
    pub fn dns_answer(&mut self, data: &[u8], wan: &mut HostIf) {
        let Ok(h) = wire::Header::parse(data) else { return };
        let Some(f) = self.fetch.as_ref() else { return };
        let Step::Resolve { id, v6 } = f.step else { return };
        if h.id != id {
            return;
        }
        let recs = wire::records(data).unwrap_or_default();
        let addr = if v6 {
            wire::answer_ipv6s(data, &recs).first().copied().map(IpAddr::V6)
        } else {
            wire::answer_ipv4s(data, &recs).first().copied().map(IpAddr::V4)
        };
        // A global source address (asked for a documentation address, so
        // the answer stands for any global destination): AAAA is worth
        // asking for.
        let has_v6 = wan.link.source6(core::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)).is_some();
        match addr {
            Some(a) => self.connect(a, wan),
            None if !v6 && has_v6 => {
                let host = f.url.host.clone();
                let id = self.lookup(&host, true);
                if let Some(f) = self.fetch.as_mut() {
                    f.step = Step::Resolve { id, v6: true };
                }
            }
            None => {
                let host = f.url.host.clone();
                self.end(wan, Outcome::Failed(format!("cannot resolve {host} (rcode {})", h.rcode())));
            }
        }
    }

    /// Start the next due list.
    fn start(&mut self, wan: &mut HostIf) {
        if !self.wan_up || self.fetch.is_some() {
            return;
        }
        let now = timer::Instant::now();
        let Some(i) = (0..self.sources.len()).filter(|&i| self.sources[i].next_at.is_some_and(|t| t <= now)).min_by_key(|&i| self.sources[i].next_at) else {
            return;
        };
        self.sources[i].phase = Phase::Fetching;
        self.sources[i].next_at = None;
        match Url::parse(&self.sources[i].url) {
            Ok(url) => self.begin(i, url, 0, wan),
            Err(e) => {
                self.fetch = Some(Fetch { src: i, url: Url { host: String::new(), port: 443, path: String::new() }, redirects: 0, step: Step::Resolve { id: 0, v6: false }, started: now, until: now });
                self.end(wan, Outcome::Failed(format!("{e}")));
            }
        }
    }

    /// Fetch `url` for source `src`: resolve its host, or connect to an
    /// address literal.
    fn begin(&mut self, src: usize, url: Url, redirects: u8, wan: &mut HostIf) {
        let now = timer::Instant::now();
        let ip = url.ip();
        let id = if ip.is_none() { self.lookup(&url.host.clone(), false) } else { 0 };
        let started = self.fetch.as_ref().map_or(now, |f| f.started);
        self.fetch = Some(Fetch { src, url, redirects, step: Step::Resolve { id, v6: false }, started, until: later(now, RESOLVE_TIMEOUT) });
        if let Some(ip) = ip {
            self.connect(ip, wan);
        }
    }

    fn connect(&mut self, ip: IpAddr, wan: &mut HostIf) {
        let Some(f) = self.fetch.as_mut() else { return };
        let source = match ip {
            IpAddr::V4(_) => wan.link.source4().map(IpAddr::V4),
            IpAddr::V6(d) => wan.link.source6(d).map(IpAddr::V6),
        };
        let Some(source) = source else {
            return self.end(wan, Outcome::Failed(format!("no WAN address to reach {ip}")));
        };
        let tls = match &self.tls {
            Ok(cfg) => ServerName::try_from(f.url.host.clone())
                .map_err(|_| String::from("bad server name"))
                .and_then(|n| Stream::new(cfg, n).map_err(|e| format!("{e}"))),
            Err(e) => Err(e.clone()),
        };
        let mut tls = match tls {
            Ok(t) => t,
            Err(e) => return self.end(wan, Outcome::Failed(format!("TLS: {e}"))),
        };
        let s = &self.sources[f.src];
        tls.send(&proto_http::client::request(&f.url, s.etag.as_deref(), s.last_modified.as_deref()));
        let port = free_port();
        let mut sock = Socket::new(RX_BUF, TX_BUF);
        sock.set_timeout(Some(CONNECT_TIMEOUT.as_millis() as u64));
        if let Err(e) = sock.connect(SocketAddr::new(source, port), SocketAddr::new(ip, f.url.port)) {
            return self.end(wan, Outcome::Failed(format!("connect: {e:?}")));
        }
        TCP_CLIENT_PORTS.open(port);
        let sock = wan.tcp.add(sock);
        f.until = later(timer::Instant::now(), CONNECT_TIMEOUT);
        f.step = Step::Transfer(Box::new(Transfer {
            sock,
            port,
            tls,
            resp: Response::new(MAX_BODY),
            head: None,
            list: None,
            error: None,
            done: false,
        }));
    }

    /// The fetch ended: record it, close its connection, follow a
    /// redirect, schedule the list's next fetch.
    fn end(&mut self, wan: &mut HostIf, outcome: Outcome) {
        let Some(f) = self.fetch.take() else { return };
        if let Step::Transfer(t) = &f.step {
            let s = wan.tcp.get_mut(t.sock);
            if matches!(outcome, Outcome::Failed(_)) {
                s.abort();
            } else {
                s.close();
            }
            self.closing.push((t.sock, t.port, later(timer::Instant::now(), LINGER)));
        }
        let now = timer::Instant::now();
        let took = now.saturating_duration_since(f.started);
        let refresh = jitter(self.refresh);
        let s = &mut self.sources[f.src];
        match outcome {
            Outcome::Redirect(loc) => {
                // The next request, or a failure, as a fetch of its own.
                match f.url.join(&loc) {
                    Ok(_) if f.redirects >= MAX_REDIRECTS => {
                        self.fetch = Some(Fetch { step: Step::Resolve { id: 0, v6: false }, ..f });
                        self.end(wan, Outcome::Failed(format!("more than {MAX_REDIRECTS} redirects")))
                    }
                    Ok(next) => {
                        let (src, n) = (f.src, f.redirects + 1);
                        self.fetch = Some(Fetch { step: Step::Resolve { id: 0, v6: false }, ..f });
                        self.begin(src, next, n, wan)
                    }
                    Err(e) => {
                        self.fetch = Some(Fetch { step: Step::Resolve { id: 0, v6: false }, ..f });
                        self.end(wan, Outcome::Failed(format!("redirect to {loc}: {e}")))
                    }
                }
            }
            Outcome::Loaded(list, etag, modified, bytes) => {
                println!(
                    "  dns blocklist   : {}: {} name(s), {} allowed, {} line(s) ignored, {} in {} ms",
                    s.url,
                    list.stats.blocked,
                    list.stats.allowed,
                    list.stats.ignored,
                    mib(bytes),
                    took.as_millis()
                );
                s.list = Some(Arc::new(list));
                s.fetched_unix = crate::wallclock::now().map_or(0, |t| t.secs());
                self.save_due = true;
                s.etag = etag;
                s.last_modified = modified;
                s.bytes = bytes;
                s.downloads += 1;
                s.phase = Phase::Loaded;
                s.failures = 0;
                s.last_ok = Some(now);
                s.next_at = Some(later(now, refresh));
                self.dirty = true;
            }
            Outcome::NotModified => {
                println!("  dns blocklist   : {}: not modified", s.url);
                s.not_modified += 1;
                s.phase = Phase::NotModified;
                s.failures = 0;
                s.last_ok = Some(now);
                s.next_at = Some(later(now, refresh));
            }
            Outcome::Failed(why) => {
                let wait = RETRIES.get(s.failures).copied().unwrap_or(refresh);
                println!(
                    "  dns blocklist   : {}: {why}; {}next try in {} min",
                    s.url,
                    if s.list.is_some() { "old entries kept; " } else { "" },
                    wait.as_secs() / 60
                );
                s.failures += 1;
                s.failed += 1;
                s.phase = Phase::Failed(why);
                s.next_at = Some(later(now, wait));
            }
        }
    }

    /// A WAN change ends a download (its address is gone).
    pub fn wan_changed(&mut self, wan: &mut HostIf) {
        if self.fetch.is_some() {
            self.end(wan, Outcome::Failed(String::from("the WAN changed")));
        }
    }

    /// Download, parse, merge for at most [`STEP_BUDGET`]; a new set to
    /// install when a build finished.
    pub fn step(&mut self, wan: &mut HostIf) -> Option<Option<BlockSet>> {
        let t0 = timer::Instant::now();
        let stop = later(t0, STEP_BUDGET);
        self.more = false;
        if UPDATE.swap(false, Ordering::Relaxed) {
            self.update_now();
        }
        self.start(wan);
        self.transfer(wan, stop);
        let t1 = timer::Instant::now();
        self.longest_fetch = self.longest_fetch.max(t1.saturating_duration_since(t0));
        // A build once no list is being fetched or due (a round of fetches
        // gives one build), or when the config changed.
        let idle = self.fetch.is_none() && !self.sources.iter().any(|s| s.next_at.is_some_and(|t| t <= t0) && self.wan_up);
        if self.dirty && idle && self.build.is_none() {
            if let Some(set) = self.try_build_at_once() {
                self.longest_build = self.longest_build.max(timer::Instant::now().saturating_duration_since(t1));
                self.note_step(t0);
                return Some(set);
            }
            self.dirty = false;
            if let Some(v) = self.sources() {
                self.build = Some((SetBuilder::new(self.key, v), t0, 0));
            }
        }
        let mut out = None;
        if let Some((b, began, steps)) = self.build.as_mut() {
            *steps += 1;
            loop {
                if let Some(set) = b.step(MERGE_BATCH) {
                    let took = timer::Instant::now().saturating_duration_since(*began);
                    self.last_build = Some((took, *steps));
                    println!(
                        "  dns block       : {} name(s) blocked, {} allowed, {} bytes; built in {} ms, {} steps",
                        set.blocked_len(),
                        set.allowed_len(),
                        set.bytes(),
                        took.as_millis(),
                        steps
                    );
                    out = Some(Some(set));
                    break;
                }
                if timer::Instant::now() >= stop {
                    self.more = true;
                    break;
                }
            }
            if out.is_some() {
                self.build = None;
            }
            self.longest_build = self.longest_build.max(timer::Instant::now().saturating_duration_since(t1));
        }
        // Sockets on their way out.
        let now = timer::Instant::now();
        self.closing.retain(|&(h, port, until)| {
            let s = wan.tcp.get_mut(h);
            let done = s.state() == TcpState::Closed || now >= until;
            if done {
                s.abort();
                wan.tcp.remove(h);
                TCP_CLIENT_PORTS.close(port);
            }
            !done
        });
        self.note_step(t0);
        out
    }

    fn note_step(&mut self, t0: timer::Instant) {
        self.longest_step = self.longest_step.max(timer::Instant::now().saturating_duration_since(t0));
    }

    /// Move the download along until `stop`.
    fn transfer(&mut self, wan: &mut HostIf, stop: timer::Instant) {
        let now = timer::Instant::now();
        let Some(f) = self.fetch.as_mut() else { return };
        if now >= f.until && !matches!(&f.step, Step::Transfer(t) if t.head.is_some()) {
            let why = match f.step {
                Step::Resolve { .. } => format!("no answer resolving {}", f.url.host),
                Step::Transfer(_) => String::from("no answer (TCP, TLS or HTTP timed out)"),
            };
            return self.end(wan, Outcome::Failed(why));
        }
        if now.saturating_duration_since(f.started) > DOWNLOAD_TIMEOUT {
            return self.end(wan, Outcome::Failed(format!("not done after {} s", DOWNLOAD_TIMEOUT.as_secs())));
        }
        let Step::Transfer(t) = &mut f.step else { return };
        let others: usize = self.own.as_ref().map_or(0, |l| l.len())
            + self.sources.iter().enumerate().filter(|&(i, _)| i != f.src).filter_map(|(_, s)| s.list.as_ref()).map(|l| l.len()).sum::<usize>();
        let limit = block::MAX_ENTRIES.saturating_sub(others);
        let s = wan.tcp.get_mut(t.sock);
        let mut buf = [0u8; READ];
        loop {
            // TLS bytes out (the request, handshake, alerts).
            while !t.tls.outgoing().is_empty() && s.can_send() {
                match s.send_slice(t.tls.outgoing()) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => t.tls.consume(n),
                }
            }
            if t.done || t.error.is_some() || !s.can_recv() {
                break;
            }
            if timer::Instant::now() >= stop {
                self.more = true;
                break;
            }
            match s.recv_slice(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => t.tls.receive(&buf[..n]),
            }
            let plain = t.tls.take_plain();
            let Transfer { resp, head, list, error, done, .. } = &mut **t;
            let key = self.key;
            let r = resp.feed(&plain, |e| match e {
                Event::Head(h) => {
                    if h.status == 200 {
                        *list = Some(ListBuilder::new(key, limit));
                    }
                    *head = Some(h);
                }
                Event::Body(b) => {
                    if let Some(l) = list.as_mut()
                        && error.is_none()
                        && l.feed(b).is_err()
                    {
                        *error = Some(format!("more than {limit} entries"));
                    }
                }
                Event::Done => *done = true,
            });
            if let Err(e) = r {
                t.error = Some(format!("HTTP: {e}"));
            }
        }
        let gone = matches!(
            s.state(),
            TcpState::Closed | TcpState::CloseWait | TcpState::TimeWait | TcpState::Closing | TcpState::LastAck
        );
        // The end of the stream: the server's close_notify (the TCP close
        // may wait for ours: stunnel does), or TCP closed after all was
        // read. A body that runs until the close counts only with the
        // close_notify.
        if (gone || t.tls.peer_closed()) && !t.done && t.error.is_none() && !s.can_recv() {
            let clean = t.tls.peer_closed();
            if !clean {
                t.tls.tcp_closed();
            }
            let Transfer { resp, done, .. } = &mut **t;
            match resp.close(clean, |e| {
                if e == Event::Done {
                    *done = true;
                }
            }) {
                Ok(()) => {}
                Err(_) if t.head.is_none() && matches!(t.tls.state(), TlsState::Handshaking | TlsState::Failed(_) | TlsState::Closed) => {
                    t.error = Some(match t.tls.state() {
                        TlsState::Failed(e) => format!("TLS: {e}"),
                        _ => String::from("connection refused or closed before an answer"),
                    });
                }
                Err(e) => t.error = Some(format!("HTTP: {e}")),
            }
        }
        if let TlsState::Failed(e) = t.tls.state()
            && t.error.is_none()
            && !t.done
        {
            t.error = Some(format!("TLS: {e}"));
        }
        let outcome = if let Some(e) = t.error.take() {
            Outcome::Failed(e)
        } else if t.done {
            let head = t.head.take().expect("a response ends after its head");
            match head.status {
                200 => {
                    let list = t.list.take().expect("made at the head");
                    match list.finish() {
                        Ok(l) => Outcome::Loaded(
                            l,
                            head.header("etag").map(String::from),
                            head.header("last-modified").map(String::from),
                            t.resp.body_len(),
                        ),
                        Err(_) => Outcome::Failed(format!("more than {limit} entries")),
                    }
                }
                304 => Outcome::NotModified,
                _ if head.is_redirect() => match head.header("location") {
                    Some(l) => Outcome::Redirect(String::from(l)),
                    None => Outcome::Failed(format!("HTTP {} without a Location", head.status)),
                },
                code => Outcome::Failed(format!("HTTP {code}")),
            }
        } else {
            return;
        };
        if t.done {
            t.tls.close();
            while !t.tls.outgoing().is_empty() && s.can_send() {
                match s.send_slice(t.tls.outgoing()) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => t.tls.consume(n),
                }
            }
        }
        self.end(wan, outcome);
    }

    /// Source `i` of the set as people know it: `dns.block` (the config's
    /// own names) or the list's URL.
    pub fn source_name(&self, i: usize) -> String {
        match i {
            0 => String::from("dns.block"),
            i => self.sources.get(i - 1).map_or_else(|| format!("source {i}"), |s| s.url.clone()),
        }
    }

    /// `dns block test` in words.
    pub fn verdict_text(&self, name: &str, network: &str, v: Verdict) -> String {
        match v {
            Verdict::Blocked(m) => format!(
                "{name}: blocked for {network} by {} (entry {}{})",
                self.source_name(m.source),
                m.rule(name),
                if m.sub { " and its subdomains" } else { ", exact" }
            ),
            Verdict::Allowed => format!("{name}: allowed for {network} (an allow entry beats the block)"),
            Verdict::Pass => format!("{name}: not blocked for {network}"),
        }
    }

    /// The same as JSON (`GET /api/dns/block/test`).
    pub fn verdict_json(&self, name: &str, network: &str, v: Verdict) -> String {
        use proto_http::json_str;
        let (verdict, source, rule, sub) = match v {
            Verdict::Blocked(m) => ("blocked", json_str(&self.source_name(m.source)), json_str(m.rule(name)), m.sub),
            Verdict::Allowed => ("allowed", String::from("null"), String::from("null"), false),
            Verdict::Pass => ("pass", String::from("null"), String::from("null"), false),
        };
        format!(
            "{{\"name\":{},\"network\":{},\"verdict\":\"{verdict}\",\"source\":{source},\"rule\":{rule},\"subdomains\":{sub}}}",
            json_str(name),
            json_str(network)
        )
    }

    /// Work waiting that should not wait for a packet or a timer.
    pub fn busy(&self) -> bool {
        self.more || !self.queries.is_empty() || UPDATE.load(Ordering::Relaxed)
    }

    /// When [`Self::step`] must run again.
    pub fn next_deadline(&self) -> Option<timer::Instant> {
        let due = if self.wan_up && self.fetch.is_none() { self.sources.iter().filter_map(|s| s.next_at).min() } else { None };
        let fetch = self.fetch.as_ref().map(|f| f.until.min(later(f.started, DOWNLOAD_TIMEOUT)));
        let closing = self.closing.iter().map(|c| c.2).min();
        [due, fetch, closing].into_iter().flatten().min()
    }
}
