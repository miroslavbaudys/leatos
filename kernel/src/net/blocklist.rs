//! DNS blocklists fetched over HTTPS (docs/dns-blocklists.md §5), in the
//! services task: the config's own `[dns.block]` names (source 0) and the
//! `[[dns.blocklist]]` URLs (sources 1–15), merged into the resolver's
//! `BlockSet`.
//!
//! One download at a time, list after list, by `https.rs`; the host name
//! goes through the router's own resolver as [`SELF_CLIENT`]
//! (`View::ROUTER`, so no list can block it).
//! The body (at most [`MAX_BODY`]) is parsed as it streams in
//! (`block::ListBuilder` sorts every 8k entries), so no list is ever held
//! as text.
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
//! download keeps the list's last entries, and so does one without a
//! name in it (an error page sent as 200); retries after 5, 15 and 60
//! minutes, then at the next refresh (`refresh_hours`, ±10 %). A WAN
//! change starts a download again, no failure of the server's. Saved
//! changes count at once: `allow` / `deny` also while a list downloads,
//! a shorter `refresh_hours` for the lists already loaded, another
//! `tls_ca` for those that failed. A list taken before the time was known
//! (its certificate's dates unchecked) is fetched again, in full, once it
//! is.
//!
//! **Saved set** (docs/data-partition.md §6): with a data partition, the
//! lists, their validators and the hash key are saved after a round of
//! downloads that changed a list ([`Blocklists::take_save`], written by
//! `svc` through `datapart`), and loaded at boot ([`Blocklists::load`]):
//! blocking works before the WAN is up, and the first fetch is a
//! conditional GET. The key then stays the saved one (random when the
//! set was first saved), as the saved entries are hashed with it.

use crate::config::Dns as DnsConfig;
use crate::net::https::{End, Get, Https, Tls, jitter, later};
use crate::net::svc::HostIf;
use crate::{println, timer};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;
use proto_dns::block::{self, BlockSet, HashKey, List, ListBuilder, SetBuilder, Verdict};
use proto_dns::block_saved;
use proto_dns::zone::View;
use proto_http::client::{Answer, Event};

/// The "client" the router's own lookups come from: `send_dns` hands the
/// resolver's answers to it back here (SNTP's is port 1).
pub const SELF_CLIENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2);

/// Work per [`Blocklists::step`] at most (reading, parsing, merging).
const STEP_BUDGET: Duration = Duration::from_micros(500);
/// After a failure: retries, then the next refresh.
const RETRIES: [Duration; 3] = [Duration::from_secs(5 * 60), Duration::from_secs(15 * 60), Duration::from_secs(60 * 60)];
/// A list's body at most (bytes on the wire, no compression).
pub const MAX_BODY: u64 = 32 << 20;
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
    /// Its entries came over a connection whose certificate's dates were
    /// not checked (`End::Content`).
    undated: bool,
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

struct Fetch {
    src: usize,
    /// The body's entries so far (200 only).
    list: Option<ListBuilder>,
    /// The list's state before it.
    before: Phase,
    started: timer::Instant,
}

pub struct Blocklists {
    key: HashKey,
    tls: Tls,
    /// The CA `tls` was made with (`dns.tls_ca`).
    tls_ca: Option<String>,
    https: Https,
    /// `[dns.block]`'s own names (source 0; `None`: there are none).
    own: Option<Arc<List>>,
    pub sources: Vec<Source>,
    refresh: Duration,
    wan_up: bool,
    fetch: Option<Fetch>,
    build: Option<(SetBuilder, timer::Instant, u32)>,
    /// The lists changed since the last build began.
    dirty: bool,
    /// The config changed since: build without waiting for downloads.
    changed: bool,
    /// More to do right away (a build running).
    more: bool,
    /// The longest step since boot, and the last build: (time, steps).
    pub longest_step: Duration,
    /// Its parts: download (TCP, TLS, HTTP, parsing, a list's end) and
    /// build (merging into a set), each the longest since boot.
    pub longest_fetch: Duration,
    pub longest_build: Duration,
    pub last_build: Option<(Duration, u32)>,
    /// A download changed a list since the set was last saved.
    save_due: bool,
    /// The set to save, being written in memory.
    saving: Option<block_saved::Encoder>,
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
        undated: false,
        next_at: None,
        last_ok: None,
        bytes: 0,
        downloads: 0,
        not_modified: 0,
        failed: 0,
    }
}

fn mib(bytes: u64) -> String {
    format!("{}.{} MB", bytes / 1_000_000, bytes % 1_000_000 / 100_000)
}

impl Blocklists {
    pub fn new(key: HashKey, d: &DnsConfig) -> Self {
        let mut b = Blocklists {
            key,
            tls: Err(String::new()),
            tls_ca: None,
            https: Https::new(),
            own: None,
            sources: Vec::new(),
            refresh: Duration::ZERO,
            wan_up: false,
            fetch: None,
            build: None,
            dirty: false,
            changed: false,
            more: false,
            longest_step: Duration::ZERO,
            longest_fetch: Duration::ZERO,
            longest_build: Duration::ZERO,
            last_build: None,
            save_due: false,
            saving: None,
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
        let refresh = Duration::from_secs(u64::from(d.block_refresh_hours) * 3600);
        let sooner = refresh < core::mem::replace(&mut self.refresh, refresh);
        let other_ca = self.tls_ca != d.tls_ca;
        self.tls_ca = d.tls_ca.clone();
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
                    if sooner && let (Some(ok), Some(at)) = (s.last_ok, s.next_at) {
                        s.next_at = Some(at.min(later(ok, jitter(refresh))));
                    }
                    if other_ca && matches!(s.phase, Phase::Failed(_)) {
                        s.failures = 0;
                        s.next_at = Some(timer::Instant::now());
                    }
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
                None => self.fetch = None, // `reconfigure` ends the download
            }
        }
        self.build = None;
        self.dirty = true;
        self.changed = true;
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
    /// partition's `blocklst` record, written here in parts of
    /// [`STEP_BUDGET`] (`None` until it is whole).
    pub fn take_save(&mut self) -> Option<Vec<u8>> {
        let now = timer::Instant::now();
        let idle = self.fetch.is_none() && !self.sources.iter().any(|s| s.next_at.is_some_and(|t| t <= now) && self.wan_up);
        if self.save_due && idle {
            // Also in place of one begun before the last change.
            self.saving = self.encoder();
            self.save_due = false;
        }
        let e = self.saving.as_mut()?;
        let stop = later(now, STEP_BUDGET);
        let mut out = None;
        while out.is_none() && timer::Instant::now() < stop {
            out = e.step(MERGE_BATCH);
        }
        if out.is_some() {
            self.saving = None;
        } else {
            self.more = true;
        }
        self.note_step(now);
        out
    }

    fn encoder(&self) -> Option<block_saved::Encoder> {
        let lists: Vec<block_saved::SaveList> = self
            .sources
            .iter()
            .filter_map(|s| {
                Some(block_saved::SaveList {
                    url: s.url.clone(),
                    etag: s.etag.clone(),
                    last_modified: s.last_modified.clone(),
                    fetched_unix: s.fetched_unix,
                    bytes: s.bytes,
                    list: s.list.clone()?,
                })
            })
            .collect();
        (!lists.is_empty()).then(|| block_saved::Encoder::new(&self.key, lists))
    }

    /// The config changed (see [`Self::configure`]); returns the new set
    /// when it is small enough to build at once.
    pub fn reconfigure(&mut self, d: &DnsConfig, wan: &mut HostIf) -> Option<Option<BlockSet>> {
        self.configure(d);
        if self.fetch.is_none() {
            self.https.cancel(wan);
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
        self.changed = false;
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
        self.https.lookups()
    }

    /// The resolver's answer to one of our lookups.
    pub fn dns_answer(&mut self, data: &[u8], wan: &mut HostIf) {
        self.https.dns_answer(data, &self.tls, wan);
    }

    /// The WAN is up and no list is being downloaded: others may.
    pub fn line_free(&self) -> bool {
        self.wan_up && self.fetch.is_none()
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
        let s = &mut self.sources[i];
        let before = core::mem::replace(&mut s.phase, Phase::Fetching);
        s.next_at = None;
        let get = Get {
            url: s.url.clone(),
            etag: s.etag.clone(),
            last_modified: s.last_modified.clone(),
            have_copy: s.list.is_some(),
            max_body: MAX_BODY,
        };
        self.fetch = Some(Fetch { src: i, list: None, before, started: now });
        self.https.get(get, &self.tls, wan);
    }

    /// The fetch ended: record it, schedule the list's next one.
    fn end(&mut self, end: End) {
        let Some(f) = self.fetch.take() else { return };
        let now = timer::Instant::now();
        let took = now.saturating_duration_since(f.started);
        let refresh = jitter(self.refresh);
        let limit = self.limit(f.src);
        let s = &mut self.sources[f.src];
        // The end of a list counts it, so it can still be too long.
        let loaded = match end {
            End::Content { etag, last_modified, bytes, undated } => {
                let list = f.list.expect("made at the head").finish();
                match list {
                    Err(_) => Err(format!("more than {limit} entries")),
                    // A web page or an empty file: not what the list became.
                    Ok(l) if l.is_empty() && s.list.as_ref().is_some_and(|old| !old.is_empty()) => {
                        Err(format!("no names in the answer ({} line(s), {bytes} bytes)", l.stats.lines))
                    }
                    Ok(l) => Ok(Some((l, etag, last_modified, bytes, undated))),
                }
            }
            End::NotModified => Ok(None),
            End::Failed(why) => Err(why),
        };
        match loaded {
            Ok(Some((list, etag, modified, bytes, undated))) => {
                println!(
                    "  dns blocklist   : {}: {} name(s), {} allowed, {} line(s) ignored, {} in {} ms",
                    s.url,
                    list.stats.blocked,
                    list.stats.allowed,
                    list.stats.ignored,
                    mib(bytes),
                    took.as_millis()
                );
                // Without validators (also in the saved set) the next fetch is
                // a whole one: a list whose sender was not checked, or
                // without a name, must not be confirmed by a 304.
                let (etag, modified) = if undated || list.is_empty() { (None, None) } else { (etag, modified) };
                s.undated = undated;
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
            Ok(None) => {
                println!("  dns blocklist   : {}: not modified", s.url);
                s.not_modified += 1;
                s.phase = Phase::NotModified;
                s.failures = 0;
                s.last_ok = Some(now);
                s.next_at = Some(later(now, refresh));
            }
            Err(why) => {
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

    /// How many entries list `src` may have, with the others as they are.
    fn limit(&self, src: usize) -> usize {
        let others: usize = self.own.as_ref().map_or(0, |l| l.len())
            + self.sources.iter().enumerate().filter(|&(i, _)| i != src).filter_map(|(_, s)| s.list.as_ref()).map(|l| l.len()).sum::<usize>();
        block::MAX_ENTRIES.saturating_sub(others)
    }

    /// A WAN change ends a download (its address is gone): it starts again
    /// once the WAN is up.
    pub fn wan_changed(&mut self, wan: &mut HostIf) {
        if let Some(f) = self.fetch.take() {
            self.https.cancel(wan);
            let s = &mut self.sources[f.src];
            s.phase = f.before;
            s.next_at = Some(timer::Instant::now());
        }
    }

    /// The time is known: the lists taken without it are due.
    fn check_undated(&mut self) {
        if self.sources.iter().any(|s| s.undated) && crate::wallclock::synced_now().is_some() {
            for s in self.sources.iter_mut().filter(|s| s.undated) {
                println!("  dns blocklist   : {}: fetched before the time was known: again", s.url);
                s.undated = false;
                s.next_at = Some(timer::Instant::now());
            }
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
        self.check_undated();
        self.start(wan);
        self.transfer(wan, stop);
        let t1 = timer::Instant::now();
        self.longest_fetch = self.longest_fetch.max(t1.saturating_duration_since(t0));
        // A build once no list is being fetched or due (a round of fetches
        // gives one build), or when the config changed.
        let idle = self.fetch.is_none() && !self.sources.iter().any(|s| s.next_at.is_some_and(|t| t <= t0) && self.wan_up);
        if self.dirty && (idle || self.changed) && self.build.is_none() {
            if let Some(set) = self.try_build_at_once() {
                self.longest_build = self.longest_build.max(timer::Instant::now().saturating_duration_since(t1));
                self.note_step(t0);
                return Some(set);
            }
            self.dirty = false;
            self.changed = false;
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
        self.note_step(t0);
        out
    }

    fn note_step(&mut self, t0: timer::Instant) {
        self.longest_step = self.longest_step.max(timer::Instant::now().saturating_duration_since(t0));
    }

    /// Move the download along until `stop`.
    fn transfer(&mut self, wan: &mut HostIf, stop: timer::Instant) {
        let limit = self.fetch.as_ref().map_or(0, |f| self.limit(f.src));
        let have_copy = self.fetch.as_ref().is_some_and(|f| self.sources[f.src].list.is_some());
        let key = self.key;
        let mut list = self.fetch.as_mut().map(|f| &mut f.list);
        // Also without a fetch: closed connections are cleared away there.
        let end = self.https.step(&self.tls, wan, stop, |e| {
            let Some(list) = list.as_mut() else { return Ok(()) };
            match e {
                Event::Head(h) if h.answer(have_copy) == Answer::Content => **list = Some(ListBuilder::new(key, limit)),
                Event::Body(b) => {
                    if let Some(l) = list.as_mut() {
                        l.feed(b).map_err(|_| format!("more than {limit} entries"))?;
                    }
                }
                _ => {}
            }
            Ok(())
        });
        if let Some(end) = end {
            self.end(end);
        }
    }

    /// Source `i` of the set as people know it: `dns.block` (the config's
    /// own names) or the list's URL.
    pub fn source_name(&self, i: usize) -> String {
        match i {
            0 => String::from("dns.block"),
            i => self.sources.get(i - 1).map_or_else(|| format!("source {i}"), |s| s.url.clone()),
        }
    }

    /// `dns block test` in words. `cname`: the CNAME target the entry
    /// matched, if not the name itself.
    pub fn verdict_text(&self, name: &str, network: &str, v: Verdict, cname: Option<&str>) -> String {
        match v {
            Verdict::Blocked(m) => format!(
                "{name}: blocked for {network} by {} (entry {}{}{})",
                self.source_name(m.source),
                m.rule(cname.unwrap_or(name)),
                if m.sub { " and its subdomains" } else { ", exact" },
                cname.map_or_else(String::new, |c| format!("; its CNAME leads to {c}")),
            ),
            Verdict::Allowed => format!("{name}: allowed for {network} (an allow entry beats the block)"),
            Verdict::Pass => format!("{name}: not blocked for {network}"),
        }
    }

    /// The same as JSON (`GET /api/dns/block/test`).
    pub fn verdict_json(&self, name: &str, network: &str, v: Verdict, cname: Option<&str>) -> String {
        use proto_http::json_str;
        let (verdict, source, rule, sub) = match v {
            Verdict::Blocked(m) => ("blocked", json_str(&self.source_name(m.source)), json_str(m.rule(cname.unwrap_or(name))), m.sub),
            Verdict::Allowed => ("allowed", String::from("null"), String::from("null"), false),
            Verdict::Pass => ("pass", String::from("null"), String::from("null"), false),
        };
        format!(
            "{{\"name\":{},\"network\":{},\"verdict\":\"{verdict}\",\"source\":{source},\"rule\":{rule},\"subdomains\":{sub},\"cname\":{}}}",
            json_str(name),
            json_str(network),
            cname.map_or(String::from("null"), json_str)
        )
    }

    /// Work waiting that should not wait for a packet or a timer.
    pub fn busy(&self) -> bool {
        self.more || self.https.busy() || UPDATE.load(Ordering::Relaxed)
    }

    /// When [`Self::step`] must run again.
    pub fn next_deadline(&self) -> Option<timer::Instant> {
        let due = if self.wan_up && self.fetch.is_none() { self.sources.iter().filter_map(|s| s.next_at).min() } else { None };
        [due, self.https.next_deadline()].into_iter().flatten().min()
    }
}
