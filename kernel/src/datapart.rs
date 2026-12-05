//! The data partition's users and status (docs/data-partition.md, M22).
//! `store` finds the partition and moves its sectors; this module runs in
//! `svc`: at boot it scans the `log` ring and appends one batch saying
//! which build booted (the log itself is step 6), and it keeps the status
//! the CLI (`storage data status`) and `/api/status` (`data`) show.

use crate::println;
use crate::store::Store;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use proto_http::json_str;

/// The status as text (CLI) and JSON (`/api/status`); empty until `boot`.
static STATUS: spin::Mutex<(String, String)> = spin::Mutex::new((String::new(), String::new()));

/// The boot batch's payload: one line.
fn boot_line() -> String {
    format!(
        "boot: leatos {} ({}), {} ms after start",
        env!("LEATOS_BUILD"),
        if cfg!(target_arch = "x86_64") { "x86_64" } else { "aarch64" },
        crate::timer::uptime().as_millis()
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
