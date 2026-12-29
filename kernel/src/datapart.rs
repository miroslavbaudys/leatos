//! The data partition's users and status (docs/data-partition.md, M22).
//! `store` finds the partition and moves its sectors; this module runs in
//! `svc`: it saves the kernel log into the `log` ring (§7: the boot log,
//! then batches of new lines, everything before a reboot), reads it back
//! (`log disk`, `/api/log/disk`), and keeps the status the CLI (`storage
//! data status`) and `/api/status` (`data`) show.
//!
//! `storage data create` / `format` (§5.2) show what they would write
//! and remember it; the same command with `yes` within [`CONFIRM_FOR`]
//! writes exactly that, if planning again still gives the same (`store`
//! checks), else nothing.

use core::pin::Pin;
use crate::println;
use crate::store::{FormatPlan, Store};
use crate::timer::{self, Instant};
use cli::StorageArg;
use config_store::data::{CreatePlan, DataLayout};
use config_store::logfmt;
use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use proto_http::json_str;

/// The `blocklst` record's payload version (`proto_dns::block_saved`).
const BLOCKLIST_VERSION: u32 = 1;

/// At boot, after [`boot`]: the saved blocklist set into the resolver.
pub async fn load_blocklists(st: &mut Store, svc: &mut crate::net::services::LanServices) {
    if st.data().is_none() {
        return;
    }
    let t0 = Instant::now();
    match st.data_read_current("blocklst", BLOCKLIST_VERSION).await {
        Ok((Some(rec), _)) => {
            let (bytes, read) = (rec.payload.len(), t0.elapsed());
            let note = svc.blocklist_load(&rec.payload);
            println!(
                "  dns blocklist   : {note} ({} KiB, slot {} seq {}; read in {} ms, decoded in {} ms)",
                bytes / 1024,
                crate::store::slot_name(rec.slot),
                rec.header.seq,
                read.as_millis(),
                t0.elapsed().saturating_sub(read).as_millis()
            );
        }
        Ok((None, _)) => println!("  dns blocklist   : no saved set"),
        Err(e) => println!("  dns blocklist   : reading the saved set: {e}"),
    }
}

/// A round of downloads changed the lists: save the set.
pub fn save_blocklists(st: &mut Store, payload: Vec<u8>) -> Work<'_, String> {
    Box::pin(save_blocklists_now(st, payload))
}

async fn save_blocklists_now(st: &mut Store, payload: Vec<u8>) -> String {
    let t0 = Instant::now();
    let note = match st.data_write_record("blocklst", BLOCKLIST_VERSION, &payload).await {
        Ok((slot, h)) => format!(
            "saved {} KiB (slot {} seq {}) in {} ms",
            payload.len() / 1024,
            crate::store::slot_name(slot),
            h.seq,
            t0.elapsed().as_millis()
        ),
        Err(e) => format!("saving {} KiB failed: {e}", payload.len() / 1024),
    };
    println!("  dns blocklist   : {note}");
    refresh(st).await;
    note
}

// ---- the traffic history (docs/traffic.md) --------------------------------

use config_store::data::{TRAFFIC_AREA, TRAFFIC_SLOT_SECTORS};
use crate::net::traffic::{self, Job};

const _: () = assert!(::traffic::saved::MAX_BYTES <= (TRAFFIC_SLOT_SECTORS as usize - 1) * config_store::SECTOR);

/// What is on the disk when no history could be loaded: `None`: nothing;
/// else whether the disk failed, so a good one may be there, which must not
/// be saved over (or a record this kernel does not read).
fn left(r: Result<(Option<crate::store::Record>, config_store::AreaState), crate::store::Error>, who: &str, what: &str) -> Option<bool> {
    let (state, why) = match r {
        Ok((_, s)) => (Some(s), String::from("disk error")),
        Err(e) => (None, format!("{e}")),
    };
    if state.is_some_and(|s| s.is_empty()) {
        return None;
    }
    let unread = state.is_none_or(|s| s.unreadable());
    if unread {
        println!("  {who}: the saved {what} cannot be read ({why}): none is saved until a restart reads it");
    }
    Some(unread)
}

/// At boot, after [`boot`], and when a data partition was made: whether the
/// history can be saved; at boot also the saved one.
pub fn load_traffic(st: &mut Store, at_boot: bool) -> Work<'_, ()> {
    Box::pin(load_traffic_now(st, at_boot))
}

async fn load_traffic_now(st: &mut Store, at_boot: bool) {
    traffic::set_disk(st.data_has_or_fits(TRAFFIC_AREA, TRAFFIC_SLOT_SECTORS));
    if !at_boot || !st.data().is_some_and(|d| d.layout.area(TRAFFIC_AREA).is_some()) {
        return;
    }
    let t0 = Instant::now();
    match st.data_read_current(TRAFFIC_AREA, ::traffic::saved::VERSION).await {
        Ok((Some(rec), _)) => println!(
            "  traffic         : {} ({} KiB, slot {} seq {}, {} ms)",
            traffic::restore(&rec.payload),
            rec.payload.len().div_ceil(1024),
            crate::store::slot_name(rec.slot),
            rec.header.seq,
            t0.elapsed().as_millis()
        ),
        r => {
            if let Some(unread) = left(r, "traffic         ", "history") {
                traffic::held(unread);
            }
        }
    }
}

/// The history to the disk, or off it (deleted).
pub fn traffic_job(st: &mut Store, job: Job) -> Work<'_, ()> {
    Box::pin(traffic_job_now(st, job))
}

async fn traffic_job_now(st: &mut Store, job: Job) {
    let t0 = Instant::now();
    let there = |st: &Store| st.data().is_some_and(|d| d.layout.area(TRAFFIC_AREA).is_some());
    let done = match &job {
        Job::Wipe if !there(st) => Ok(String::from("deleted")),
        Job::Wipe => st.data_wipe(TRAFFIC_AREA).await.map(|()| String::from("deleted, on the disk too")),
        Job::Save(payload) => {
            let added = if there(st) { Ok(()) } else { st.data_add_blob(TRAFFIC_AREA, TRAFFIC_SLOT_SECTORS).await };
            match added {
                Ok(()) => st.data_write_record(TRAFFIC_AREA, ::traffic::saved::VERSION, payload).await.map(|(slot, h)| {
                    format!("saved {} KiB (slot {} seq {})", payload.len().div_ceil(1024), crate::store::slot_name(slot), h.seq)
                }),
                Err(e) => Err(e),
            }
        }
    };
    match &done {
        Ok(what) => println!("  traffic         : history {what} in {} ms", t0.elapsed().as_millis()),
        Err(e) => println!("  traffic         : the history on the disk: {e}"),
    }
    traffic::job_done(&job, done.is_ok());
    refresh(st).await;
}

/// Before a reboot, an upgrade or a power-off.
pub async fn traffic_flush(st: &mut Store) {
    // A deletion that waits, then what was counted since: a save is the
    // last (`job` has one each time).
    for _ in 0..2 {
        let Some(job) = traffic::job(true) else { break };
        let wipe = matches!(job, Job::Wipe);
        traffic_job(st, job).await;
        if !wipe {
            break;
        }
    }
}

// ---- where Wi-Fi clients were (docs/unifi-devices.md §23) -------------------

use crate::net::unifi::history as clients;
use config_store::data::{AIR_AREA, AIR_SLOT_SECTORS, CLIENTS_AREA, CLIENTS_SLOT_SECTORS, FLOWS_AREA, FLOWS_SLOT_SECTORS};
use unifi_control::air::{MAX_BYTES as AIR_MAX, VERSION as AIR_VERSION};
use unifi_control::flow::{MAX_BYTES as FLOWS_MAX, VERSION as FLOWS_VERSION};
use unifi_control::history::{MAX_BYTES as CLIENTS_MAX, VERSION as CLIENTS_VERSION};

const _: () = assert!(AIR_MAX + unifi_control::channel::MAX_BYTES <= (AIR_SLOT_SECTORS as usize - 1) * config_store::SECTOR);
const _: () = assert!(FLOWS_MAX <= (FLOWS_SLOT_SECTORS as usize - 1) * config_store::SECTOR);
const _: () = assert!(CLIENTS_MAX <= (CLIENTS_SLOT_SECTORS as usize - 1) * config_store::SECTOR);

/// Where a history of the UniFi devices goes, and what the log calls it.
pub struct Place {
    area: &'static str,
    slot_sectors: u32,
    version: u32,
    what: &'static str,
}

pub const CLIENTS: Place = Place { area: CLIENTS_AREA, slot_sectors: CLIENTS_SLOT_SECTORS, version: CLIENTS_VERSION, what: "client history" };
/// What went through them (§31).
pub const FLOWS: Place = Place { area: FLOWS_AREA, slot_sectors: FLOWS_SLOT_SECTORS, version: FLOWS_VERSION, what: "traffic history" };
const AIR: Place = Place { area: AIR_AREA, slot_sectors: AIR_SLOT_SECTORS, version: AIR_VERSION, what: "use of the channels" };

/// As [`load_traffic`].
pub async fn load_log<T: clients::Kept>(st: &mut Store, p: &Place, log: &mut clients::Log<T>, at_boot: bool) {
    log.set_disk(st.data_has_or_fits(p.area, p.slot_sectors));
    if !at_boot || !st.data().is_some_and(|d| d.layout.area(p.area).is_some()) {
        return;
    }
    match st.data_read_current(p.area, p.version).await {
        Ok((Some(rec), _)) => log.restore(rec.payload),
        r => {
            if let Some(unread) = left(r, "unifi           ", p.what) {
                log.held(unread);
            }
        }
    }
}

/// How busy the channels were (§28), to the disk.
pub fn air_job<'a>(st: &'a mut Store, job: &'a clients::Job) -> Work<'a, bool> {
    unifi_job(st, &AIR, job)
}

/// The history to the disk, or off it; whether that worked.
pub fn unifi_job<'a>(st: &'a mut Store, p: &'a Place, job: &'a clients::Job) -> Work<'a, bool> {
    Box::pin(unifi_job_now(st, p, job))
}

async fn unifi_job_now(st: &mut Store, p: &Place, job: &clients::Job) -> bool {
    let t0 = Instant::now();
    let there = st.data().is_some_and(|d| d.layout.area(p.area).is_some());
    let done = match job {
        clients::Job::Wipe if !there => Ok(String::from("deleted")),
        clients::Job::Wipe => st.data_wipe(p.area).await.map(|()| String::from("deleted, on the disk too")),
        clients::Job::Save(payload) => {
            let added = if there { Ok(()) } else { st.data_add_blob(p.area, p.slot_sectors).await };
            match added {
                Ok(()) => st.data_write_record(p.area, p.version, payload).await.map(|(slot, h)| {
                    format!("saved: {} KiB (slot {} seq {})", payload.len().div_ceil(1024), crate::store::slot_name(slot), h.seq)
                }),
                Err(e) => Err(e),
            }
        }
    };
    match &done {
        Ok(what) => println!("  unifi           : {} {what} in {} ms", p.what, t0.elapsed().as_millis()),
        Err(e) => println!("  unifi           : the {} on the disk: {e}", p.what),
    }
    refresh(st).await;
    done.is_ok()
}

/// As [`load_log`].
pub async fn load_air(st: &mut Store, air: &mut clients::AirLog, at_boot: bool) {
    air.set_disk(st.data_has_or_fits(AIR_AREA, AIR_SLOT_SECTORS));
    if !at_boot || !st.data().is_some_and(|d| d.layout.area(AIR_AREA).is_some()) {
        return;
    }
    match st.data_read_current(AIR_AREA, AIR_VERSION).await {
        Ok((Some(rec), _)) => air.restore(rec.payload),
        r => {
            if left(r, "unifi           ", AIR.what) == Some(true) {
                air.set_disk(false);
            }
        }
    }
}

/// As [`unifi_flush`].
pub async fn air_flush(st: &mut Store, air: &mut clients::AirLog) {
    if let Some(job) = air.job(true) {
        let ok = air_job(st, &job).await;
        air.job_done(ok);
    }
}

/// Before a reboot, an upgrade or a power-off.
pub async fn unifi_flush<T: clients::Kept>(st: &mut Store, p: &Place, log: &mut clients::Log<T>) {
    // A deletion that waits, then what was seen since.
    for _ in 0..2 {
        if let Some(job) = log.job(true) {
            let ok = unifi_job(st, p, &job).await;
            log.job_done(&job, ok);
        }
    }
}

/// The status as text (CLI) and JSON (`/api/status`); empty until `boot`.
static STATUS: spin::Mutex<(String, String)> = spin::Mutex::new((String::new(), String::new()));

/// The log ring's newest batch as text (the boot line until step 6).
static NEWEST: spin::Mutex<String> = spin::Mutex::new(String::new());

/// How long a shown plan can be confirmed with `yes`.
pub const CONFIRM_FOR: Duration = Duration::from_secs(60);

/// The plan last shown, and when.
enum Shown {
    Create(Box<CreatePlan>),
    Format(FormatPlan),
    Enlarge(Box<config_store::enlarge::Plan>),
}
static SHOWN: spin::Mutex<Option<(Shown, Instant)>> = spin::Mutex::new(None);

fn areas_text(l: &DataLayout) -> String {
    let v: Vec<String> = l
        .areas()
        .iter()
        .map(|a| match a.as_blob() {
            Some(b) => format!("{} (2 x {} MiB)", a.name(), b.slot_sectors >> 11),
            None => format!("{} (ring {} MiB)", a.name(), a.sectors() >> 11),
        })
        .collect();
    v.join(", ")
}

fn shown_fresh() -> Option<Shown> {
    let mut s = SHOWN.lock();
    match s.take() {
        Some((p, at)) if at.elapsed() < CONFIRM_FOR => Some(p),
        _ => None,
    }
}

/// Created or formatted since [`take_changed`] last looked: the services
/// task saves what belongs there (the blocklist set) at once.
static CHANGED: AtomicBool = AtomicBool::new(false);

/// Whether the data partition was created or formatted since the last call.
pub fn take_changed() -> bool {
    CHANGED.swap(false, Ordering::Relaxed)
}

/// A new (or newly formatted) partition: its log starts with this boot's
/// boot log, then the lines from now on (what came before is not kept).
fn log_restart() {
    let mut w = LOG_W.lock();
    w.boot = None;
    w.cursor = crate::console::log_total();
    w.failing = false;
}

/// Work on the store for `svc`, on the heap: its state is large, and what it takes of the
/// services task's own frame is missing on the stack everywhere else (parsing a config).
pub type Work<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// `storage data create|format [yes]`, `storage enlarge [yes]`, in `svc`: the text to print.
pub fn command(store: Option<&mut Store>, arg: StorageArg) -> Work<'_, String> {
    Box::pin(command_text(store, arg))
}

async fn command_text(store: Option<&mut Store>, arg: StorageArg) -> String {
    let Some(st) = store else { return String::from("error: no store") };
    let cli_hint = match &arg {
        StorageArg::Create { yes: false } => Some("data create"),
        StorageArg::Format { yes: false } => Some("data format"),
        StorageArg::Enlarge { yes: false } => Some("enlarge"),
        _ => None,
    };
    match run(st, arg).await {
        Ok(t) => match cli_hint {
            Some(c) => format!("{t}\ntype \"storage {c} yes\" within {} s to write it", CONFIRM_FOR.as_secs()),
            None => t,
        },
        Err(e) => format!("error: {e}"),
    }
}

/// Create or format (shown, or with `yes` written), for the CLI and the
/// web interface (`POST /api/storage/data/...`): the plan or the result.
pub fn run(st: &mut Store, arg: StorageArg) -> Work<'_, Result<String, String>> {
    Box::pin(run_arg(st, arg))
}

async fn run_arg(st: &mut Store, arg: StorageArg) -> Result<String, String> {
    let r = match arg {
        StorageArg::Status => Ok(cli_text()),
        StorageArg::Create { yes: false } => show_create(st).await,
        StorageArg::Format { yes: false } => show_format(st).await,
        StorageArg::Enlarge { yes: false } => show_enlarge(st).await,
        StorageArg::Enlarge { yes: true } => match shown_fresh() {
            Some(Shown::Enlarge(p)) => {
                let r = st.enlarge(&p).await;
                refresh(st).await;
                match r {
                    Ok(()) => Ok(format!("the store is {} MiB: kernels of up to {} MiB", p.store.sectors >> 11, slot_mib(&p.store))),
                    Err(e) => Err(format!("not finished: {e}; what was there is still used, \"storage enlarge\" goes on")),
                }
            }
            _ => Err(String::from("no plan shown in the last minute: show it first (storage enlarge), nothing written")),
        },
        StorageArg::Create { yes: true } => match shown_fresh() {
            Some(Shown::Create(p)) => match st.data_create(&p).await {
                Ok(()) => {
                    println!("  data            : created p{}: {} MiB at LBA {}", p.index + 1, p.sectors >> 11, p.first_lba);
                    CHANGED.store(true, Ordering::Relaxed);
                    log_restart();
                    refresh(st).await;
                    Ok(format!("created p{} ({} MiB)\n{}", p.index + 1, p.sectors >> 11, cli_text()))
                }
                Err(e) => Err(format!("not created: {e}")),
            },
            _ => Err(String::from("no plan shown in the last minute: show it first (storage data create), nothing written")),
        },
        StorageArg::Format { yes: true } => match shown_fresh() {
            Some(Shown::Format(p)) => match st.data_format(&p).await {
                Ok(()) => {
                    println!("  data            : formatted p{} (generation {})", p.index + 1, p.layout.generation);
                    CHANGED.store(true, Ordering::Relaxed);
                    log_restart();
                    refresh(st).await;
                    Ok(format!("formatted p{}\n{}", p.index + 1, cli_text()))
                }
                Err(e) => Err(format!("not formatted: {e}")),
            },
            _ => Err(String::from("no plan shown in the last minute: show it first (storage data format), nothing written")),
        },
    };
    if r.is_err() {
        refresh(st).await;
    }
    r
}

async fn show_create(st: &mut Store) -> Result<String, String> {
    if let Some(d) = st.data() {
        return Err(format!("p{} is the data partition already (storage data status)", d.index + 1));
    }
    let p = match st.data_plan_create().await {
        Ok(Ok(p)) => p,
        Ok(Err(why)) => return Err(format!("no data partition can be made: {why}")),
        Err(e) => return Err(format!("{e}")),
    };
    let text = format!(
        "would create p{n}, type 0xda: {mib} MiB from LBA {first} ({from} MiB) to {to} MiB of the {disk} MiB disk\n\
         areas: {areas}\n\
         writes its format, then sector 0 (the MBR: p{n} added, the other entries unchanged)",
        n = p.index + 1,
        mib = p.sectors >> 11,
        first = p.first_lba,
        from = p.first_lba >> 11,
        to = (p.first_lba as u64 + p.sectors as u64) >> 11,
        disk = st.disk_mib(),
        areas = areas_text(&p.layout),
    );
    *SHOWN.lock() = Some((Shown::Create(Box::new(p)), Instant::now()));
    Ok(text)
}

/// A kernel slot of the store, whole MiB.
fn slot_mib(l: &config_store::Layout) -> u32 {
    l.area("images").map_or(0, |a| a.slot_sectors >> 11)
}

async fn show_enlarge(st: &mut Store) -> Result<String, String> {
    let p = match st.enlarge_plan().await {
        Ok(Ok(p)) => p,
        Ok(Err(why)) => return Err(format!("the store is not made bigger: {why}")),
        Err(e) => return Err(format!("{e}")),
    };
    let copied: u64 = p.phases.iter().flat_map(|p| &p.ops).map(|o| match o {
        config_store::enlarge::Op::Copy { sectors, .. } => *sectors,
        _ => 0,
    }).sum();
    let data = match &p.data {
        Some((at, l)) => format!("the data partition starts at {} MiB then and keeps what it holds: {}\n", at >> 11, areas_text(l)),
        None => String::new(),
    };
    let text = format!(
        "would make the store {} MiB, for kernels of up to {} MiB\n{data}\
         copies {} KiB, then writes the partition table (sector 0) and the store's header",
        p.store.sectors >> 11,
        slot_mib(&p.store),
        copied / 2,
    );
    *SHOWN.lock() = Some((Shown::Enlarge(Box::new(p)), Instant::now()));
    Ok(text)
}

async fn show_format(st: &mut Store) -> Result<String, String> {
    let p = match st.data_plan_format().await {
        Ok(Ok(p)) => p,
        Ok(Err(why)) => return Err(why),
        Err(e) => return Err(format!("{e}")),
    };
    let now = match &p.old {
        None => String::from("its header is not valid"),
        Some(o) if o.store_id != st.id() => {
            format!("it belongs to store {} (not this one)", crate::store::id_text(o.store_id))
        }
        Some(o) => format!("in use, generation {}", o.generation),
    };
    let text = format!(
        "would format p{n} ({mib} MiB at LBA {first}; {now}): ERASES what it holds (the blocklist set, the log, the traffic and Wi-Fi client history)\n\
         areas: {areas}",
        n = p.index + 1,
        mib = p.sectors >> 11,
        first = p.first_lba,
        areas = areas_text(&p.layout),
    );
    *SHOWN.lock() = Some((Shown::Format(p), Instant::now()));
    Ok(text)
}

/// The boot batch's payload: one line.
/// At boot, in `svc`: the rings found, a boot batch, the status.
pub async fn boot(store: Option<&mut Store>) {
    let Some(st) = store else {
        set_status(String::from("no store"), String::from("null"));
        return;
    };
    if st.data().is_none() {
        refresh(st).await;
        return;
    }
    match st.ring_open("log").await {
        Ok(i) => println!(
            "  data            : log ring: {} of {} blocks in use, next batch {} (block {}, sector {})",
            i.in_use, i.blocks, i.head.next_seq, i.head.block, i.head.offset
        ),
        Err(e) => println!("  data            : log ring: {e}"),
    }
    // The boot batch follows once boot is over (the boot log complete):
    // [`log_tick`].
    refresh(st).await;
}

// ---- the log (docs/data-partition.md §7) ---------------------------------

const LOG_RING: &str = "log";
/// A batch's payload at most (header line included).
const LOG_BATCH: usize = 64 * 1024;
/// Write once this much waits (the RAM log holds 64 KiB: room to spare).
const LOG_SOON: u64 = 32 * 1024;
/// ... or once anything has waited this long.
const LOG_EVERY: Duration = Duration::from_secs(300);

#[derive(Clone, Copy)]
struct LogWriter {
    /// This boot's number (its boot batch's `seq`), once written.
    boot: Option<u64>,
    /// The RAM log is saved up to here (`console::log_total`).
    cursor: u64,
    /// The last write (or try).
    last: Option<Instant>,
    /// The last write failed: wait [`LOG_EVERY`] before trying again.
    failing: bool,
    batches: u64,
    lost: u64,
}

static LOG_W: spin::Mutex<LogWriter> =
    spin::Mutex::new(LogWriter { boot: None, cursor: 0, last: None, failing: false, batches: 0, lost: 0 });

/// Whether [`log_tick`] has something to write (cheap: atomics and a lock).
pub fn log_due() -> bool {
    let w = *LOG_W.lock();
    let waited = w.last.is_none_or(|t| t.elapsed() >= LOG_EVERY);
    if w.failing {
        return waited;
    }
    if w.boot.is_none() {
        return crate::console::boot_over();
    }
    let pending = crate::console::log_total().saturating_sub(w.cursor);
    pending >= LOG_SOON || (pending > 0 && waited)
}

/// In `svc` when [`log_due`]: the boot batch, or the lines logged since
/// (whole lines, one batch).
pub async fn log_tick(st: &mut Store) {
    if st.data().is_none() {
        return;
    }
    let boot = LOG_W.lock().boot.is_none();
    let ok = if boot { write_boot(st).await } else { write_lines(st, false).await.is_ok() };
    let mut w = LOG_W.lock();
    w.failing = !ok;
    w.last = Some(Instant::now());
}

/// Before a reboot, an upgrade or a power-off: everything logged so far.
pub async fn log_flush(st: &mut Store) {
    if st.data().is_none() || LOG_W.lock().failing {
        return;
    }
    if LOG_W.lock().boot.is_none() && !write_boot(st).await {
        return;
    }
    // A few batches at most (the RAM log holds 64 KiB).
    for _ in 0..4 {
        match write_lines(st, true).await {
            Ok(true) => {}
            _ => break,
        }
    }
}

/// The header line for a batch written now.
fn log_header(boot: u64, kind: &str, lost: u64) -> String {
    logfmt::Info {
        kind,
        boot,
        build: env!("LEATOS_BUILD"),
        arch: if cfg!(target_arch = "x86_64") { "x86_64" } else { "aarch64" },
        uptime_ms: timer::uptime().as_millis() as u64,
        unix_ms: crate::wallclock::now().map(|t| t.0 / 1_000_000),
        lost,
    }
    .line()
}

/// The boot batch: what boot printed (the boot log). Its `seq` is this
/// boot's number.
async fn write_boot(st: &mut Store) -> bool {
    let Some(seq) = st.ring_info(LOG_RING).map(|i| i.head.next_seq) else {
        return match st.ring_open(LOG_RING).await {
            Ok(_) => false, // next time
            Err(e) => {
                println!("  data            : log ring: {e}");
                false
            }
        };
    };
    let (mut text, mid_line) = crate::console::boot_snapshot();
    if mid_line {
        text.push(b'\n');
    }
    let mut payload = log_header(seq, "boot", 0).into_bytes();
    let room = LOG_BATCH - payload.len();
    if text.len() > room {
        // The boot log is 32 KiB at most: never cut in practice.
        text.truncate(room);
    }
    payload.extend_from_slice(&text);
    match st.ring_append(LOG_RING, &payload).await {
        Ok(h) => {
            println!("  data            : boot recorded as batch {} ({} KiB of boot log)", h.seq, text.len() / 1024);
            let mut w = LOG_W.lock();
            w.boot = Some(h.seq);
            w.batches += 1;
            drop(w);
            *NEWEST.lock() = logfmt::describe(h.seq, &payload);
            refresh(st).await;
            true
        }
        Err(e) => {
            println!("  data            : recording the boot: {e}");
            false
        }
    }
}

/// One batch of the lines logged since the last one (with `partial`, a
/// line in progress too). `Ok(true)`: more may wait.
async fn write_lines(st: &mut Store, partial: bool) -> Result<bool, ()> {
    let (boot, cursor) = {
        let w = LOG_W.lock();
        (w.boot.unwrap_or(0), w.cursor)
    };
    let header_room = 200;
    let (text, next, lost) = crate::console::log_since(cursor, LOG_BATCH - header_room, partial);
    if text.is_empty() && lost == 0 {
        return Ok(false);
    }
    let mut payload = log_header(boot, "lines", lost).into_bytes();
    payload.extend_from_slice(&text);
    match st.ring_append(LOG_RING, &payload).await {
        Ok(h) => {
            let mut w = LOG_W.lock();
            w.cursor = next;
            w.batches += 1;
            w.lost += lost;
            drop(w);
            *NEWEST.lock() = logfmt::describe(h.seq, &payload);
            refresh(st).await;
            Ok(crate::console::log_total() > next)
        }
        Err(e) => {
            println!("  data            : writing the log: {e}");
            Err(())
        }
    }
}

/// `log disk N`: the saved log's last `n` lines, oldest first.
pub fn log_disk_text(st: &mut Store, n: usize) -> Work<'_, String> {
    Box::pin(log_disk_text_now(st, n))
}

async fn log_disk_text_now(st: &mut Store, n: usize) -> String {
    if st.data().is_none() {
        return format!("error: no data partition ({})\n", st.data_note());
    }
    // Newest batches until `n` lines (or 4 MiB read).
    let mut batches: Vec<String> = Vec::new();
    let (mut lines, mut bytes, mut before) = (0usize, 0usize, None);
    loop {
        match st.ring_read(LOG_RING, before, LOG_BATCH).await {
            Ok((got, more)) => {
                for (seq, p) in got {
                    bytes += p.len();
                    before = Some(seq);
                    let mut text = String::new();
                    logfmt::render(&p, &mut text);
                    lines += text.matches('\n').count();
                    batches.push(text);
                }
                if !more || lines > n || bytes > 4 << 20 {
                    break;
                }
            }
            Err(e) => return format!("error: reading the log: {e}\n"),
        }
    }
    if batches.is_empty() {
        return String::from("the saved log is empty\n");
    }
    let out: String = batches.iter().rev().map(String::as_str).collect();
    let all: Vec<&str> = out.split_inclusive('\n').collect();
    let from = all.len().saturating_sub(n);
    all[from..].concat()
}

/// `GET /api/log/disk[?before=SEQ]`: a page of the saved log (about
/// 128 KiB of batches older than `before`), oldest first, as JSON:
/// `{"text", "older": SEQ to ask for next | null, "batches"}`.
pub async fn log_disk_json(st: &mut Store, before: Option<u64>) -> Result<String, String> {
    if st.data().is_none() {
        return Err(format!("no data partition ({})", st.data_note()));
    }
    let (got, more) = st.ring_read(LOG_RING, before, 2 * LOG_BATCH).await.map_err(|e| format!("{e}"))?;
    let mut text = String::new();
    for (_, p) in got.iter().rev() {
        logfmt::render(p, &mut text);
    }
    let older = match (more, got.last()) {
        (true, Some((seq, _))) => format!("{seq}"),
        _ => String::from("null"),
    };
    Ok(format!("{{\"text\":{},\"older\":{older},\"batches\":{}}}", json_str(&text), got.len()))
}

/// Read the partition's state again (at boot, after a write) into the
/// status: with a data partition its areas and their use; without one
/// what `create` would make (or why it cannot) and whether `format` can
/// start one again.
pub async fn refresh(st: &mut Store) {
    let disk_mib = st.disk_mib();
    let disk = disk_json(st).await;
    if st.data().is_none() {
        let note = String::from(st.data_note());
        let (create, refused) = match st.data_plan_create().await {
            Ok(Ok(p)) => (
                format!(
                    "{{\"partition\":{},\"mib\":{},\"from_mib\":{},\"areas\":{}}}",
                    p.index + 1,
                    p.sectors >> 11,
                    p.first_lba >> 11,
                    json_str(&areas_text(&p.layout))
                ),
                String::from("null"),
            ),
            Ok(Err(why)) => (String::from("null"), json_str(&format!("{why}"))),
            Err(e) => (String::from("null"), json_str(&format!("{e}"))),
        };
        let format = matches!(st.data_plan_format().await, Ok(Ok(_)));
        set_status(
            format!("data partition: none in use ({note})"),
            format!(
                "{{\"used\":false,\"note\":{},\"disk_mib\":{disk_mib},{disk},\"create\":{create},\"create_refused\":{refused},\"format\":{format}}}",
                json_str(&note)
            ),
        );
        return;
    }
    let Some(d) = st.data() else { return };
    let (index, sectors, copy, generation, free) =
        (d.index, d.sectors, d.copy, d.layout.generation, d.layout.free_sectors());
    // The kernel's names: only areas it knows are shown in detail.
    let areas: Vec<(&'static str, bool, u64)> = d
        .layout
        .areas()
        .iter()
        .filter_map(|a| {
            let n: &'static str = match a.name() {
                "blocklst" => "blocklst",
                "log" => "log",
                "traffic" => "traffic",
                "clients" => "clients",
                "air" => "air",
                "flows" => "flows",
                _ => return None,
            };
            Some((n, a.as_blob().is_some(), a.sectors()))
        })
        .collect();
    let mib = |s: u64| s >> 11;
    let mut text = format!(
        "data partition p{}: {} MiB of the {disk_mib} MiB disk, header copy {copy} generation {generation}, {} MiB not in an area",
        index + 1,
        mib(sectors),
        mib(free)
    );
    let mut json = Vec::new();
    for (name, blob, area_sectors) in areas {
        if blob {
            // Header sectors only: the status never reads a whole set.
            match st.data_blob_headers(name).await {
                Ok(hs) => {
                    let show = |h: &Option<config_store::RecordHeader>| match h {
                        Some(h) => format!("seq {}, {} KiB", h.seq, h.len / 1024),
                        None => String::from("empty"),
                    };
                    let (a, b) = (show(&hs[0]), show(&hs[1]));
                    // A blob holds one record (the other slot is the one
                    // before it): its use is the newest record's size.
                    let used = hs.iter().flatten().max_by_key(|h| h.seq).map_or(0, |h| h.len as u64);
                    let slot_bytes = area_sectors / 2 * 512;
                    text += &format!(
                        "\n  {name:8} 2 x {} MiB, {} KiB used ({} %); A: {a}   B: {b}",
                        mib(area_sectors / 2),
                        used / 1024,
                        used * 100 / slot_bytes.max(1)
                    );
                    json.push(format!(
                        "{{\"name\":{},\"kind\":\"blob\",\"mib\":{},\"slot_bytes\":{slot_bytes},\"used_bytes\":{used},\"a\":{},\"b\":{}}}",
                        json_str(name),
                        mib(area_sectors),
                        json_str(&a),
                        json_str(&b)
                    ));
                }
                Err(e) => text += &format!("\n  {name:8} {e}"),
            }
        } else {
            let info = match st.ring_info(name) {
                Some(i) => Ok(i),
                None => st.ring_open(name).await,
            };
            match info {
                Ok(i) => {
                    let last = NEWEST.lock().clone();
                    text += &format!(
                        "\n  {name:8} ring {} MiB, {} of {} blocks in use ({} %), next batch {}; newest: {last}",
                        mib(area_sectors),
                        i.in_use,
                        i.blocks,
                        i.in_use as u64 * 100 / (i.blocks as u64).max(1),
                        i.head.next_seq
                    );
                    json.push(format!(
                        "{{\"name\":{},\"kind\":\"ring\",\"mib\":{},\"blocks\":{},\"in_use\":{},\"next_seq\":{},\"newest\":{}}}",
                        json_str(name),
                        mib(area_sectors),
                        i.blocks,
                        i.in_use,
                        i.head.next_seq,
                        json_str(&last)
                    ));
                }
                Err(e) => text += &format!("\n  {name:8} {e}"),
            }
        }
    }
    set_status(
        text,
        format!(
            "{{\"used\":true,\"partition\":{},\"mib\":{},\"disk_mib\":{disk_mib},{disk},\"copy\":{copy},\"generation\":{generation},\"free_mib\":{},\"areas\":[{}]}}",
            index + 1,
            mib(sectors),
            mib(free),
            json.join(",")
        ),
    );
}

/// `"partitions":[…],"store":[…]` for the status: the disk's MBR entries
/// and the store's areas with their newest record's size.
async fn disk_json(st: &mut Store) -> String {
    let parts = match st.partitions().await {
        Ok(ps) => ps
            .iter()
            .map(|p| {
                format!(
                    "{{\"n\":{},\"kind\":\"{:#04x}\",\"from_mib\":{},\"mib\":{}}}",
                    p.index + 1,
                    p.kind,
                    p.first_lba >> 11,
                    p.sectors >> 11
                )
            })
            .collect::<Vec<_>>()
            .join(","),
        Err(_) => String::new(),
    };
    let store = match st.usage().await {
        Ok(u) => u
            .iter()
            .map(|(n, slot, used)| format!("{{\"name\":{},\"slot_bytes\":{slot},\"used_bytes\":{used}}}", json_str(n)))
            .collect::<Vec<_>>()
            .join(","),
        Err(_) => String::new(),
    };
    format!("\"partitions\":[{parts}],\"store\":[{store}]")
}

fn set_status(text: String, json: String) {
    *STATUS.lock() = (text, json);
}

/// For `storage data status`.
pub fn cli_text() -> String {
    let s = STATUS.lock();
    if s.0.is_empty() { String::from("data partition: not looked at yet") } else { s.0.clone() }
}

/// For `/api/status` `data`.
pub fn json() -> String {
    let s = STATUS.lock();
    if s.1.is_empty() { String::from("null") } else { s.1.clone() }
}
