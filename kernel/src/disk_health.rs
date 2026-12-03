//! Disk health (docs/disk-health.md), step 1: each disk's raw health data,
//! read once at boot while `store::open` probes it, kept for
//! `GET /api/disk/raw` (hex dumps: fixtures for the parsing crates) and
//! summed up in one log line. Parsing, the verdict and polling come later
//! (§5 steps 3–4).

use crate::drivers::ahci::{self, HealthRaw, SmartStatus};
use crate::drivers::{Disk, RawHealth};
use crate::executor::block_on;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

struct Entry {
    name: String,
    desc: String,
    health: Option<RawHealth>,
}

static DISKS: spin::Mutex<Vec<Entry>> = spin::Mutex::new(Vec::new());

/// Read `disk`'s health (at boot, before the store probe takes it) and
/// keep it; log one line for a disk that has health data.
pub fn read_at_boot(name: &str, disk: &mut Disk) {
    let desc = disk.describe();
    let health = block_on(disk.health_raw());
    if let Some(RawHealth::Ata(h)) = &health {
        crate::println!("  disk health     : {name}: {}", summary(h));
    }
    DISKS.lock().push(Entry { name: String::from(name), desc, health });
}

/// One line: the disk's verdict and which parts it gave.
fn summary(h: &HealthRaw) -> String {
    let mut s = String::new();
    match &h.identify {
        Some(Err(e)) => return format!("IDENTIFY failed ({e})"),
        None => return String::from("not read"),
        Some(Ok(_)) => {}
    }
    match &h.power_mode {
        Some(Ok(0)) => return String::from("in standby: not read (it would spin up)"),
        Some(Err(e)) => _ = write!(s, "power mode unknown ({e}); "),
        _ => {}
    }
    match &h.status {
        None => s.push_str("SMART not supported or off"),
        Some(Ok(SmartStatus::Passed)) => s.push_str("SMART passed"),
        Some(Ok(SmartStatus::Failed)) => s.push_str("SMART FAILED (a threshold is exceeded)"),
        Some(Ok(SmartStatus::Unknown(m, hi))) => _ = write!(s, "SMART status unknown ({m:#04x}/{hi:#04x})"),
        Some(Err(e)) => _ = write!(s, "SMART status failed ({e})"),
    }
    if let Some((_, Ok(d))) = h.parts.iter().find(|(p, _)| *p == ahci::Part::SmartData) {
        let n = (0..30).filter(|i| d[2 + 12 * i] != 0).count();
        _ = write!(s, ", {n} attributes");
    }
    let ok: Vec<String> = h.parts.iter().filter(|(_, r)| r.is_ok()).map(|(p, _)| format!("{p}")).collect();
    let bad: Vec<String> =
        h.parts.iter().filter_map(|(p, r)| r.as_ref().err().map(|e| format!("{p} ({e})"))).collect();
    if !ok.is_empty() {
        _ = write!(s, "; read {}", ok.join(" "));
    }
    if !bad.is_empty() {
        _ = write!(s, "; refused {}", bad.join(", "));
    }
    s
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(2 * b.len());
    for x in b {
        _ = write!(s, "{x:02x}");
    }
    s
}

fn part_json<T>(r: &Result<T, ahci::Error>, ok: impl Fn(&T) -> String) -> String {
    match r {
        Ok(v) => ok(v),
        Err(e) => format!("{{\"error\":{}}}", proto_http::json_str(&format!("{e}"))),
    }
}

/// `GET /api/disk/raw`: every disk with its raw health data; each part
/// a hex string, or `{"error": ...}` if the disk refused it.
pub fn raw_json() -> String {
    let js = proto_http::json_str;
    let disks = DISKS.lock();
    let mut out = String::from("{\"disks\":[");
    for (i, e) in disks.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        _ = write!(out, "{{\"name\":{},\"desc\":{},\"health\":", js(&e.name), js(&e.desc));
        match &e.health {
            None => out.push_str("null"),
            Some(RawHealth::Ata(h)) => {
                out.push_str("{\"format\":\"ata\"");
                let mut field = |k: &str, v: String| _ = write!(out, ",{}:{v}", js(k));
                if let Some(r) = &h.identify {
                    field("identify", part_json(r, |b| js(&hex(b))));
                }
                if let Some(r) = &h.power_mode {
                    field("power_mode", part_json(r, |m| format!("{m}")));
                }
                if let Some(r) = &h.status {
                    field(
                        "status",
                        part_json(r, |s| {
                            js(&match s {
                                SmartStatus::Passed => String::from("passed"),
                                SmartStatus::Failed => String::from("failed"),
                                SmartStatus::Unknown(m, hi) => format!("unknown {m:02x}/{hi:02x}"),
                            })
                        }),
                    );
                }
                for (p, r) in &h.parts {
                    field(&format!("{p}"), part_json(r, |b| js(&hex(b))));
                }
                out.push('}');
            }
        }
        out.push('}');
    }
    out.push_str("]}");
    out
}
