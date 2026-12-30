//! Traffic per device (`[traffic]`, docs/traffic.md): the glue
//! around `traffic::Book`.
//!
//! The datapath's housekeeping copies what each connection carried since the
//! last second ([`collect`], under a conntrack shard's lock) and hands it
//! over ([`hand_over`]); all else runs in `svc`: who has which address,
//! the totals and the web interface's report.

use crate::net::services::LanServices;
use crate::net::shared::Shared;
use crate::{config, println, timer, wallclock};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use fwd::forwarder::{Forwarder, Traffic as Carried};
use proto_http::json_str;
use spin::Mutex;
use traffic::{Book, Key, Range};

/// Connections handed over at once; what does not fit waits a second.
const BATCH: usize = 4_096;
/// How often the devices' addresses are read again, and how soon for an
/// address nobody is known to have.
const OWNERS_MS: u64 = 10_000;
const OWNERS_SOON_MS: u64 = 1_000;
/// How often `svc` looks.
const STEP_MS: u64 = 1_000;

/// The setting, for the datapath.
static ON: AtomicBool = AtomicBool::new(false);
/// From the datapath's housekeeping to `svc`; only `svc` allocates it.
static BATCHES: Mutex<Vec<Carried>> = Mutex::new(Vec::new());
/// Used by `svc` only (the lock is never waited for).
static BOOK: Mutex<Option<Book>> = Mutex::new(None);
/// The longest a report took to build, µs.
static REPORT_MAX_US: AtomicU64 = AtomicU64::new(0);

/// There is a data partition with room for the history.
static DISK: AtomicBool = AtomicBool::new(false);
/// To do on the disk: write the history, wipe the area (deleted); after a
/// failure not before `RETRY_MS` of uptime.
static SAVE: AtomicBool = AtomicBool::new(false);
static WIPE: AtomicBool = AtomicBool::new(false);
/// The disk holds a history.
static HELD: AtomicBool = AtomicBool::new(false);
/// It did not read: nothing is saved over it, until it is deleted.
static UNREAD: AtomicBool = AtomicBool::new(false);
static RETRY_MS: AtomicU64 = AtomicU64::new(0);
const RETRY_AFTER_MS: u64 = 300_000;

/// What [`job`] wants done on the disk (`datapart::traffic_job`).
pub enum Job {
    Save(Vec<u8>),
    Wipe,
}

pub fn set_disk(can: bool) {
    DISK.store(can, Ordering::Relaxed);
    // A new or erased partition: what is in memory goes there.
    SAVE.store(true, Ordering::Relaxed);
    RETRY_MS.store(0, Ordering::Relaxed);
    UNREAD.store(false, Ordering::Relaxed);
}

/// The disk holds a history that is not loaded; `unread`: the disk failed, so
/// it may be a good one.
pub fn held(unread: bool) {
    HELD.store(true, Ordering::Relaxed);
    UNREAD.store(unread, Ordering::Relaxed);
}

/// At boot, before anything is counted.
pub fn restore(payload: &[u8]) -> String {
    HELD.store(true, Ordering::Relaxed);
    match Book::restore(payload) {
        Some(b) => {
            let (rows, hours) = b.size();
            *BOOK.lock() = Some(b);
            SAVE.store(false, Ordering::Relaxed);
            format!("saved history loaded: {hours} hours, {rows} rows")
        }
        None => String::from("the saved history does not read: not used"),
    }
}

/// Something to do on the disk now? `last`: before a restart, the hour being
/// counted too, whatever is due.
pub fn job(last: bool) -> Option<Job> {
    if !DISK.load(Ordering::Relaxed) || !last && now_ms() < RETRY_MS.load(Ordering::Relaxed) {
        return None;
    }
    if WIPE.load(Ordering::Relaxed) {
        return Some(Job::Wipe);
    }
    if UNREAD.load(Ordering::Relaxed) {
        return None;
    }
    let mut guard = BOOK.lock();
    let book = guard.as_mut()?;
    let changed = book.take_changed();
    let due = changed | SAVE.swap(false, Ordering::Relaxed) | (last && ON.load(Ordering::Relaxed));
    if !due {
        return None;
    }
    // All of it too old by now: nothing may stay on the disk either. Without
    // such a change the disk's is one this kernel cannot use: it stays.
    book.save().map(Job::Save).or_else(|| (changed && HELD.load(Ordering::Relaxed)).then_some(Job::Wipe))
}

pub fn job_done(job: &Job, ok: bool) {
    let flag = if matches!(job, Job::Wipe) { &WIPE } else { &SAVE };
    flag.store(!ok, Ordering::Relaxed);
    if ok {
        HELD.store(matches!(job, Job::Save(_)), Ordering::Relaxed);
        UNREAD.store(false, Ordering::Relaxed);
    } else {
        RETRY_MS.store(now_ms() + RETRY_AFTER_MS, Ordering::Relaxed);
    }
}

fn now_ms() -> u64 {
    timer::uptime().as_millis() as u64
}

/// The datapath's side, in its housekeeping.
#[derive(Default)]
pub struct Collector {
    batch: Vec<Carried>,
    on: bool,
}

impl Collector {
    /// Before a pass over the shards.
    pub fn begin(&mut self) -> Pass {
        let on = ON.load(Ordering::Acquire);
        match (core::mem::replace(&mut self.on, on), on) {
            (_, false) => {
                self.batch = Vec::new();
                Pass::Off
            }
            (false, true) => Pass::Skip,
            (true, true) => Pass::Take,
        }
    }

    /// One shard, under its lock: copies only.
    pub fn shard(&mut self, pass: Pass, f: &mut Forwarder) {
        match pass {
            Pass::Off => {}
            Pass::Skip => f.skip_traffic(),
            Pass::Take => f.take_traffic(&mut self.batch),
        }
    }

    /// After it, no shard's lock held: a full buffer for an empty one of
    /// `svc`'s (the first pass has none to give). If `svc` has not taken the
    /// last batch yet, this one waits, and then the connections do.
    pub fn hand_over(&mut self) {
        if !self.on || self.batch.is_empty() && self.batch.capacity() > 0 {
            return;
        }
        let mut b = BATCHES.lock();
        if b.is_empty() && b.capacity() > 0 {
            core::mem::swap(&mut *b, &mut self.batch);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Pass {
    Off,
    /// Just switched on: count from here.
    Skip,
    Take,
}

/// The services' side.
pub struct Traffic {
    /// Emptied, to swap for the full one.
    spare: Vec<Carried>,
    next_ms: u64,
    owners_ms: u64,
}

impl Traffic {
    pub fn new() -> Self {
        Self { spare: Vec::new(), next_ms: 0, owners_ms: 0 }
    }

    /// When to call [`Self::step`] again (ns of uptime).
    pub fn next_ns(&self) -> Option<u64> {
        ON.load(Ordering::Relaxed).then_some(self.next_ms * 1_000_000)
    }

    pub fn step(&mut self, sh: &Shared, services: &LanServices) {
        let now = now_ms();
        if now < self.next_ms {
            return;
        }
        self.next_ms = now + STEP_MS;
        let cfg = config::traffic();
        if cfg.enabled != ON.load(Ordering::Relaxed) {
            self.switch(cfg.enabled);
        }
        let mut guard = BOOK.lock();
        let Some(book) = guard.as_mut() else { return };
        // Switched off, what was counted stays until it is too old.
        book.tick(wallclock::now().map(|t| t.secs()), cfg.keep_days);
        if !cfg.enabled {
            return;
        }
        if self.spare.capacity() == 0 {
            self.spare.reserve_exact(BATCH);
        }
        core::mem::swap(&mut *BATCHES.lock(), &mut self.spare);
        let excluded = |ip| {
            let listed = |n: &str| cfg.exclude.iter().any(|x| x == n);
            !cfg.exclude.is_empty() && services.network_of(ip).is_none_or(listed)
        };
        self.spare.retain(|c| !excluded(c.inside));
        let soon = self.spare.iter().any(|c| !book.knows(c.inside));
        if now >= self.owners_ms + if soon { OWNERS_SOON_MS } else { OWNERS_MS } {
            self.owners_ms = now;
            let mut owners = services.owners(sh, now);
            owners.retain(|(ip, _)| !excluded(*ip));
            book.set_owners(owners);
        }
        for &Carried { inside, down, up } in &self.spare {
            if !book.knows(inside)
                && let Some(o) = services.owner_of(inside)
            {
                book.add_owner(inside, o);
            }
            book.add(inside, down, up);
        }
        self.spare.clear();
    }

    fn switch(&mut self, on: bool) {
        // Made before the lock is taken.
        let batch = || if on { Vec::with_capacity(BATCH) } else { Vec::new() };
        self.spare = batch();
        let new = batch();
        let old = core::mem::replace(&mut *BATCHES.lock(), new);
        drop(old);
        if on {
            BOOK.lock().get_or_insert_with(Book::new);
            self.owners_ms = 0;
        } else {
            // The hour being counted too: a restart saves it only while on.
            SAVE.store(true, Ordering::Relaxed);
        }
        ON.store(on, Ordering::Release);
        println!("  traffic         : {}", if on { "counted per device" } else { "not counted" });
    }
}

/// `POST /api/traffic/clear`.
pub fn clear() {
    if let Some(b) = BOOK.lock().as_mut() {
        b.clear();
    }
    WIPE.store(true, Ordering::Relaxed);
    RETRY_MS.store(0, Ordering::Relaxed);
}

/// `GET /api/traffic?range=day|week|month&tz=MINUTES`: `devices` [name,
/// network, MAC address or `null`], `cells` [step, device (an index into them), bytes down, up];
/// step 0 began at `start` (seconds since 1970, `null` without a clock).
pub fn report_json(query: &str) -> String {
    let began = timer::Instant::now();
    let range = match proto_http::query_param(query, "range").as_deref() {
        Some("week") => Range::Week,
        Some("month") => Range::Month,
        _ => Range::Day,
    };
    let tz = proto_http::query_param(query, "tz").and_then(|t| t.parse().ok()).unwrap_or(0);
    let (hours_per_step, steps) = range.steps();
    let mut out = format!(
        "{{\"on\":{},\"hours_per_step\":{hours_per_step},\"steps\":{steps}",
        ON.load(Ordering::Relaxed)
    );
    let guard = BOOK.lock();
    let Some(book) = guard.as_ref() else {
        out.push_str(",\"start\":null,\"devices\":[],\"cells\":[]}");
        return out;
    };
    let r = book.report(range, tz);
    // Only the devices in it, numbered as they come.
    let mut devices = Vec::new();
    let mut cells = String::with_capacity(r.cells.len() * 32);
    for c in &r.cells {
        let d = devices.iter().position(|d| *d == c.device).unwrap_or_else(|| {
            devices.push(c.device);
            devices.len() - 1
        });
        let _ = write!(cells, "{}[{},{d},{},{}]", if cells.is_empty() { "" } else { "," }, c.step, c.down, c.up);
    }
    let _ = write!(out, ",\"start\":{},\"devices\":[", r.start.map_or(String::from("null"), |s| format!("{s}")));
    for (i, d) in devices.iter().enumerate() {
        let d = book.device_info(*d);
        let net = d.map_or("", |d| d.network.as_str());
        let mac = d.and_then(|d| if let Key::Mac(_) = d.key { Some(d.key.to_string()) } else { None });
        let mac = mac.map_or("null".into(), |m| json_str(&m));
        let _ = write!(out, "{}[{},{},{mac}]", if i > 0 { "," } else { "" }, json_str(&traffic::label(d)), json_str(net));
    }
    let _ = write!(out, "],\"cells\":[{cells}]}}");
    REPORT_MAX_US.fetch_max(began.elapsed().as_micros() as u64, Ordering::Relaxed);
    out
}

/// `/api/status` `traffic`: rows and hours kept, the longest report.
pub fn status_json() -> String {
    let (rows, hours) = BOOK.lock().as_ref().map_or((0, 0), Book::size);
    format!(
        "{{\"on\":{},\"disk\":{},\"rows\":{rows},\"hours\":{hours},\"report_max_us\":{}}}",
        ON.load(Ordering::Relaxed),
        DISK.load(Ordering::Relaxed),
        REPORT_MAX_US.load(Ordering::Relaxed)
    )
}
