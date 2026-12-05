//! The data partition's users and status (docs/data-partition.md, M22).
//! `store` finds the partition and moves its sectors; this module runs in
//! `svc`: at boot it scans the `log` ring and appends one batch saying
//! which build booted (the log itself is step 6), and it keeps the status
//! the CLI (`storage data status`) and `/api/status` (`data`) show.
//!
//! `storage data create` / `format` (§5.2) show what they would write
//! and remember it; the same command with `yes` within [`CONFIRM_FOR`]
//! writes exactly that, if planning again still gives the same (`store`
//! checks), else nothing.

use crate::println;
use crate::store::{FormatPlan, Store};
use crate::timer::{self, Instant};
use cli::StorageArg;
use config_store::data::{CreatePlan, DataLayout};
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
pub async fn save_blocklists(st: &mut Store, svc: &mut crate::net::services::LanServices, payload: Vec<u8>) {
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
    svc.blocklist_saved(note);
    refresh(st).await;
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

/// `storage data create|format [yes]`, in `svc`: the text to print.
pub async fn command(store: Option<&mut Store>, arg: StorageArg) -> String {
    let Some(st) = store else { return String::from("error: no store") };
    let cli_hint = match &arg {
        StorageArg::Create { yes: false } => Some("create"),
        StorageArg::Format { yes: false } => Some("format"),
        _ => None,
    };
    match run(st, arg).await {
        Ok(t) => match cli_hint {
            Some(c) => format!("{t}\ntype \"storage data {c} yes\" within {} s to write it", CONFIRM_FOR.as_secs()),
            None => t,
        },
        Err(e) => format!("error: {e}"),
    }
}

/// Create or format (shown, or with `yes` written), for the CLI and the
/// web interface (`POST /api/storage/data/...`): the plan or the result.
pub async fn run(st: &mut Store, arg: StorageArg) -> Result<String, String> {
    let r = match arg {
        StorageArg::Status => Ok(cli_text()),
        StorageArg::Create { yes: false } => show_create(st).await,
        StorageArg::Format { yes: false } => show_format(st).await,
        StorageArg::Create { yes: true } => match shown_fresh() {
            Some(Shown::Create(p)) => match st.data_create(&p).await {
                Ok(()) => {
                    println!("  data            : created p{}: {} MiB at LBA {}", p.index + 1, p.sectors >> 11, p.first_lba);
                    CHANGED.store(true, Ordering::Relaxed);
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
        "would format p{n} ({mib} MiB at LBA {first}; {now}): ERASES what it holds (the blocklist set, the log)\n\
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
fn boot_line() -> String {
    format!(
        "boot: leatos {} ({}), {} ms after start",
        env!("LEATOS_BUILD"),
        if cfg!(target_arch = "x86_64") { "x86_64" } else { "aarch64" },
        timer::uptime().as_millis()
    )
}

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
    let line = boot_line();
    match st.ring_append("log", line.as_bytes()).await {
        Ok(h) => {
            println!("  data            : boot recorded as batch {}", h.seq);
            *NEWEST.lock() = line;
        }
        Err(e) => println!("  data            : recording the boot: {e}"),
    }
    refresh(st).await;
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
