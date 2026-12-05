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

/// How long a shown plan can be confirmed with `yes`.
const CONFIRM_FOR: Duration = Duration::from_secs(60);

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

/// `storage data create|format [yes]`, in `svc`: the text to print.
pub async fn command(store: Option<&mut Store>, arg: StorageArg) -> String {
    let Some(st) = store else { return String::from("error: no store") };
    let r = match arg {
        StorageArg::Status => Ok(cli_text()),
        StorageArg::Create { yes: false } => show_create(st).await,
        StorageArg::Format { yes: false } => show_format(st).await,
        StorageArg::Create { yes: true } => match shown_fresh() {
            Some(Shown::Create(p)) => match st.data_create(&p).await {
                Ok(()) => {
                    println!("  data            : created p{}: {} MiB at LBA {}", p.index + 1, p.sectors >> 11, p.first_lba);
                    refresh(st).await;
                    Ok(format!("created p{} ({} MiB)\n{}", p.index + 1, p.sectors >> 11, cli_text()))
                }
                Err(e) => Err(format!("not created: {e}")),
            },
            _ => Err(String::from("run storage data create first: it shows what it writes")),
        },
        StorageArg::Format { yes: true } => match shown_fresh() {
            Some(Shown::Format(p)) => match st.data_format(&p).await {
                Ok(()) => {
                    println!("  data            : formatted p{} (generation {})", p.index + 1, p.layout.generation);
                    refresh(st).await;
                    Ok(format!("formatted p{}\n{}", p.index + 1, cli_text()))
                }
                Err(e) => Err(format!("not formatted: {e}")),
            },
            _ => Err(String::from("run storage data format first: it shows what it writes")),
        },
    };
    r.unwrap_or_else(|e| format!("error: {e}"))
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
         writes its format, then sector 0 (the MBR: p{n} added, the other entries unchanged)\n\
         type \"storage data create yes\" within {secs} s to write it",
        n = p.index + 1,
        mib = p.sectors >> 11,
        first = p.first_lba,
        from = p.first_lba >> 11,
        to = (p.first_lba as u64 + p.sectors as u64) >> 11,
        disk = st.disk_mib(),
        areas = areas_text(&p.layout),
        secs = CONFIRM_FOR.as_secs(),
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
         areas: {areas}\n\
         type \"storage data format yes\" within {secs} s to write it",
        n = p.index + 1,
        mib = p.sectors >> 11,
        first = p.first_lba,
        areas = areas_text(&p.layout),
        secs = CONFIRM_FOR.as_secs(),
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
        let note = String::from(st.data_note());
        set_status(note.clone(), format!("{{\"used\":false,\"note\":{}}}", json_str(&note)));
        return;
    }
    match st.ring_open("log").await {
        Ok(i) => println!(
            "  data            : log ring: {} of {} blocks in use, next batch {} (block {}, sector {})",
            i.in_use, i.blocks, i.head.next_seq, i.head.block, i.head.offset
        ),
        Err(e) => println!("  data            : log ring: {e}"),
    }
    match st.ring_append("log", boot_line().as_bytes()).await {
        Ok(h) => println!("  data            : boot recorded as batch {}", h.seq),
        Err(e) => println!("  data            : recording the boot: {e}"),
    }
    refresh(st).await;
}

/// Read the partition's state again (after a write) into the status.
pub async fn refresh(st: &mut Store) {
    let Some(d) = st.data() else { return };
    let (index, sectors, copy, generation, free) =
        (d.index, d.sectors, d.copy, d.layout.generation, d.layout.free_sectors());
    let areas: Vec<(&'static str, bool)> = d
        .layout
        .areas()
        .iter()
        .filter_map(|a| {
            // The kernel's names: only areas it knows are shown in detail.
            let n: &'static str = match a.name() {
                "blocklst" => "blocklst",
                "log" => "log",
                _ => return None,
            };
            Some((n, a.as_blob().is_some()))
        })
        .collect();
    let mut text = format!(
        "data partition p{}: {} MiB, header copy {copy} generation {generation}, {} MiB free",
        index + 1,
        sectors >> 11,
        free >> 11
    );
    let mut json = Vec::new();
    for (name, blob) in areas {
        if blob {
            match st.data_slots(name).await {
                Ok(s) => {
                    let (a, b) = (crate::store::describe(&s.a), crate::store::describe(&s.b));
                    text += &format!("\n  {name:8} A: {a}   B: {b}");
                    json.push(format!(
                        "{{\"name\":{},\"kind\":\"blob\",\"a\":{},\"b\":{}}}",
                        json_str(name),
                        json_str(&a),
                        json_str(&b)
                    ));
                }
                Err(e) => text += &format!("\n  {name:8} {e}"),
            }
        } else {
            match (st.ring_open(name).await, st.ring_read(name, 1).await) {
                (Ok(i), Ok(newest)) => {
                    let last = newest.first().map(|(_, p)| String::from_utf8_lossy(p).into_owned()).unwrap_or_default();
                    text += &format!(
                        "\n  {name:8} ring: {} of {} blocks in use, next batch {}; newest: {last}",
                        i.in_use, i.blocks, i.head.next_seq
                    );
                    json.push(format!(
                        "{{\"name\":{},\"kind\":\"ring\",\"blocks\":{},\"in_use\":{},\"next_seq\":{},\"newest\":{}}}",
                        json_str(name),
                        i.blocks,
                        i.in_use,
                        i.head.next_seq,
                        json_str(&last)
                    ));
                }
                (Err(e), _) | (_, Err(e)) => text += &format!("\n  {name:8} {e}"),
            }
        }
    }
    set_status(
        text,
        format!(
            "{{\"used\":true,\"partition\":{},\"mib\":{},\"copy\":{copy},\"generation\":{generation},\"free_mib\":{},\"areas\":[{}]}}",
            index + 1,
            sectors >> 11,
            free >> 11,
            json.join(",")
        ),
    );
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
