//! Disk health (docs/disk-health.md §2.3): every disk's health data, read
//! once while `store::open` probes it, the store disk's again every
//! [`POLL`] by the services task (`svc`, which owns the store, so reads
//! take turns with store writes on the one command slot). Parsed by
//! `crates/ata` or `crates/nvme` into `crates/disk-health`'s model; kept in a snapshot for
//! `/api/status` `disk_health`, `GET /api/disk`, `GET /api/disk/raw` and
//! the CLI's `disk`, so none of them touches the disk.
//!
//! A log line at boot; later only when the verdict changes or a counter
//! rises (`disk_health::rises`). After [`MAX_FAILURES`] failed reads in a
//! row polling stops: a failing command costs a port recovery (maybe a
//! COMRESET) or a controller reset on the disk that holds the store.

use crate::drivers::ahci::{self, HealthRaw, Part, SmartStatus};
use crate::drivers::nvme as nvme_drv;
use crate::drivers::{Disk, RawHealth};
use crate::executor::block_on;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use core::time::Duration;
use ::disk_health::{Assessment, Counter, Finding, Health, SelfTestResult, Verdict};
use proto_http::json_str as js;

/// How often the store disk is read again (`disk_poll_s=` for the lab).
const POLL: Duration = Duration::from_secs(30 * 60);

fn poll_interval() -> Duration {
    crate::config::arg_of("disk_poll_s")
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&s| s > 0)
        .map_or(POLL, Duration::from_secs)
}

/// What a disk's health data parse into, per format.
enum Report {
    Ata(ata::Report),
    Nvme(::nvme::Report),
}

impl Report {
    fn health(&self) -> &Health {
        match self {
            Report::Ata(r) => &r.health,
            Report::Nvme(r) => &r.health,
        }
    }
}
/// While a self-test runs, or right after one was started.
const POLL_TEST: Duration = Duration::from_secs(60);
const POLL_SOON: Duration = Duration::from_secs(3);
const MAX_FAILURES: u32 = 3;
/// The write rate needs this much time between two readings.
const RATE_MIN: Duration = Duration::from_secs(3600);

struct Entry {
    name: String,
    desc: String,
    /// Holds the store: polled after boot.
    store: bool,
    raw: Option<RawHealth>,
    report: Option<Report>,
    assessment: Option<Assessment>,
    /// Uptime of the last read, and the first (for the write rate).
    read_at: Duration,
    first: Option<(Duration, Health)>,
    failures: u32,
    /// Why polling stopped, or the last read's failure.
    problem: Option<String>,
}

static DISKS: spin::Mutex<Vec<Entry>> = spin::Mutex::new(Vec::new());
/// Zero: the first `due` sets it from [`poll_interval`] (a boot argument
/// cannot be read in a static's initialiser).
static NEXT_POLL: spin::Mutex<Duration> = spin::Mutex::new(Duration::ZERO);

/// Read `disk`'s health at boot (before the store probe takes it).
pub fn read_at_boot(name: &str, disk: &mut Disk) {
    let desc = disk.describe();
    let raw = block_on(disk.health_raw());
    let mut e = Entry {
        name: String::from(name),
        desc,
        store: false,
        raw: None,
        report: None,
        assessment: None,
        read_at: crate::timer::uptime(),
        first: None,
        failures: 0,
        problem: None,
    };
    if raw.is_some() {
        update(&mut e, raw, true);
    }
    DISKS.lock().push(e);
}

/// `store::open` chose this disk for the store: it is the one polled.
pub fn mark_store(name: &str) {
    for e in DISKS.lock().iter_mut() {
        e.store = e.name == name;
    }
}

/// The services task: time to read the store disk again?
pub fn due() -> bool {
    let mut next = NEXT_POLL.lock();
    if next.is_zero() {
        *next = poll_interval();
    }
    let due = crate::timer::uptime() >= *next;
    drop(next);
    due
        && DISKS.lock().iter().any(|e| e.store && e.raw.is_some() && e.failures < MAX_FAILURES)
}

/// Read the store disk again (the services task, when [`due`]).
pub async fn poll(store: Option<&mut crate::store::Store>) {
    *NEXT_POLL.lock() = crate::timer::uptime() + poll_interval();
    let Some(st) = store else { return };
    let raw = st.health_raw().await;
    let mut disks = DISKS.lock();
    let Some(e) = disks.iter_mut().find(|e| e.store) else { return };
    update(e, raw, false);
    let testing = e
        .report
        .as_ref()
        .and_then(|r| r.health().last_self_test)
        .is_some_and(|t| t.result == SelfTestResult::InProgress);
    if testing {
        *NEXT_POLL.lock() = crate::timer::uptime() + POLL_TEST;
    }
}

/// A self-test was started: read again in a moment, then every minute
/// while it runs.
pub fn poll_soon() {
    *NEXT_POLL.lock() = crate::timer::uptime() + POLL_SOON;
}

/// Why a read failed as a whole (the disk did not answer); `None` if it
/// answered, even with some parts refused.
fn ata_failure(h: &HealthRaw) -> Option<String> {
    let fatal = |e: &ahci::Error| matches!(e, ahci::Error::Timeout(_) | ahci::Error::NotReady { .. });
    if let Some(Err(e)) = &h.identify {
        return Some(format!("IDENTIFY failed ({e})"));
    }
    let mut errors = h.parts.iter().filter_map(|(_, r)| r.as_ref().err());
    let status = h.status.as_ref().and_then(|r| r.as_ref().err());
    if let Some(e) = status.into_iter().chain(&mut errors).find(|e| fatal(e)) {
        return Some(format!("{e}"));
    }
    // SMART on, yet both RETURN STATUS and READ DATA refused: no reading
    // at all (not "passed").
    let data = h.parts.iter().find(|(p, _)| *p == Part::SmartData).and_then(|(_, r)| r.as_ref().err());
    match (status, data) {
        (Some(e), Some(_)) => Some(format!("SMART commands refused ({e})")),
        _ => None,
    }
}

/// The same for NVMe: without the health log there is no reading.
fn nvme_failure(h: &nvme_drv::HealthRaw) -> Option<String> {
    if let Err(e) = &h.identify {
        return Some(format!("identify failed ({e})"));
    }
    match &h.smart {
        None => Some(String::from("health log not read")),
        Some(Err(e)) => Some(format!("health log refused ({e})")),
        Some(Ok(_)) => None,
    }
}

/// Parse `raw` into `e`, log what changed.
fn update(e: &mut Entry, raw: Option<RawHealth>, boot: bool) {
    let now = crate::timer::uptime();
    let Some(r) = &raw else { return };
    let (failed, standby) = match r {
        RawHealth::Ata(h) => (ata_failure(h), matches!(h.power_mode, Some(Ok(0)))),
        RawHealth::Nvme(h) => (nvme_failure(h), false),
    };
    if let Some(why) = failed {
        e.failures += 1;
        e.problem = Some(if e.failures >= MAX_FAILURES {
            format!("not read again: {} failed reads in a row, the last: {why}", e.failures)
        } else {
            format!("last read failed: {why}")
        });
        crate::println!("  disk health     : {}: {}", e.name, e.problem.as_deref().unwrap_or(""));
        if boot {
            e.raw = raw;
        }
        return;
    }
    e.failures = 0;
    e.problem = None;
    if standby && !boot {
        // Not woken: keep the last reading.
        return;
    }
    let report = match r {
        RawHealth::Ata(h) => Report::Ata(ata_report(h)),
        RawHealth::Nvme(h) => Report::Nvme(nvme_report(h)),
    };
    let assessment = ::disk_health::assess(report.health());
    if boot || e.report.is_none() {
        crate::println!("  disk health     : {}: {}", e.name, summary_line(&report, &assessment, standby));
    } else {
        let old = e.report.as_ref().map(Report::health);
        let was = e.assessment.as_ref().map(|a| a.verdict);
        if was != Some(assessment.verdict) {
            crate::println!(
                "  disk health     : {}: {} -> {} ({})",
                e.name,
                was.map(verdict_text).unwrap_or("unknown"),
                verdict_text(assessment.verdict),
                findings_text(&assessment.findings)
            );
        }
        if let Some(old) = old {
            for r in ::disk_health::rises(old, report.health()) {
                crate::println!(
                    "  disk health     : {}: {} {} -> {}",
                    e.name,
                    counter_text(r.counter),
                    r.from,
                    r.to
                );
            }
        }
    }
    if e.first.is_none() {
        e.first = Some((now, report.health().clone()));
    }
    e.read_at = now;
    e.raw = raw;
    e.report = Some(report);
    e.assessment = Some(assessment);
}

fn nvme_report(h: &nvme_drv::HealthRaw) -> ::nvme::Report {
    fn ok(r: &Option<Result<Vec<u8>, nvme_drv::Error>>) -> Option<&[u8]> {
        r.as_ref().and_then(|r| r.as_ref().ok()).map(Vec::as_slice)
    }
    ::nvme::report(&::nvme::Raw {
        identify: h.identify.as_ref().ok().map(Vec::as_slice),
        smart: ok(&h.smart),
        self_test: ok(&h.self_test),
    })
}

fn ata_report(h: &HealthRaw) -> ata::Report {
    let part = |p: Part| {
        h.parts.iter().find(|(q, _)| *q == p).and_then(|(_, r)| r.as_ref().ok()).map(Vec::as_slice)
    };
    let pages: Vec<&[u8]> = h
        .parts
        .iter()
        .filter_map(|(p, r)| match (p, r) {
            (Part::DevStats(n), Ok(v)) if *n != 0 => Some(v.as_slice()),
            _ => None,
        })
        .collect();
    ata::report(&ata::Raw {
        identify: h.identify.as_ref().and_then(|r| r.as_ref().ok()).map(Vec::as_slice),
        status: h.status.as_ref().and_then(|r| r.as_ref().ok()).map(|s| match s {
            SmartStatus::Passed => ata::Status::Passed,
            SmartStatus::Failed => ata::Status::Failed,
            SmartStatus::Unknown(..) => ata::Status::Unknown,
        }),
        smart_data: part(Part::SmartData),
        thresholds: part(Part::Thresholds),
        self_test_log: part(Part::SelfTestLog),
        device_statistics: &pages,
        phy_events: part(Part::PhyEvents),
    })
}

fn verdict_text(v: Verdict) -> &'static str {
    match v {
        Verdict::Passed => "passed",
        Verdict::Warning => "warning",
        Verdict::Failing => "FAILING",
    }
}

fn counter_text(c: Counter) -> &'static str {
    match c {
        Counter::MediaErrors => "media errors",
        Counter::LinkErrors => "link errors",
        Counter::UnsafeShutdowns => "unsafe shutdowns",
        Counter::TemperatureMax => "highest temperature",
    }
}

pub fn finding_text(f: &Finding) -> String {
    match *f {
        Finding::DiskFails => String::from("the disk reports it is failing"),
        Finding::WornOut { used } => format!("worn out ({used} % used)"),
        Finding::WearHigh { used } => format!("nearly worn out ({used} % used)"),
        Finding::SpareLow { spare, threshold } => format!("spare {spare} % below {threshold} %"),
        Finding::MediaErrors { count } => format!("{count} media errors"),
        Finding::LinkErrors { count } => format!("{count} link errors (slot or cable)"),
        Finding::TooHot { now, limit } => format!("{now} °C, limit {limit} °C"),
        Finding::SelfTestFailed { code } => format!("last self-test failed (code {code})"),
        Finding::AttributeAtThreshold { id, prefail } => {
            format!("attribute {id} at its threshold{}", if prefail { " (pre-fail)" } else { "" })
        }
        Finding::AttributeFailedInPast { id } => format!("attribute {id} was at its threshold"),
        Finding::BadChecksum => String::from("SMART data checksum wrong"),
        Finding::ReadOnly => String::from("read-only"),
        Finding::ReliabilityDegraded => String::from("reliability degraded"),
        Finding::CountersDisagree { attribute } => {
            format!("write counters disagree (attribute {attribute})")
        }
    }
}

fn findings_text(f: &[Finding]) -> String {
    if f.is_empty() {
        return String::from("no findings");
    }
    f.iter().map(finding_text).collect::<Vec<_>>().join("; ")
}

/// The boot line: verdict, then the main values.
fn summary_line(r: &Report, a: &Assessment, standby: bool) -> String {
    if standby {
        return String::from("in standby: SMART not read (it would spin up)");
    }
    let h = r.health();
    let mut s = String::new();
    match r {
        Report::Ata(r)
            if r.smart.is_none()
                && r.identity.as_ref().is_some_and(|i| !i.smart_supported || !i.smart_enabled) =>
        {
            s.push_str("SMART not supported or off")
        }
        _ => s.push_str(verdict_text(a.verdict)),
    }
    let mut v = Vec::new();
    match h.temperature_c {
        Some(t) => v.push(format!("{t} °C")),
        None => v.push(String::from("no temperature")),
    }
    if let Some(u) = h.percentage_used {
        v.push(format!("{u} % used{}", if h.used_estimated { " (estimated)" } else { "" }));
    }
    if let Some(n) = h.power_on_hours {
        v.push(format!("{n} h"));
    }
    if let Some(n) = h.unsafe_shutdowns {
        v.push(format!("{n} unsafe shutdowns"));
    }
    match r {
        Report::Ata(r) => {
            if let Some(n) = r.smart.as_ref().map(|s| s.attributes.len()) {
                v.push(format!("{n} attributes"));
            }
        }
        Report::Nvme(_) => {
            if let (Some(sp), Some(t)) = (h.spare_pct, h.spare_threshold_pct) {
                v.push(format!("spare {sp} % (threshold {t} %)"));
            }
        }
    }
    let _ = write!(s, " ({})", v.join(", "));
    if !a.findings.is_empty() {
        let _ = write!(s, "; {}", findings_text(&a.findings));
    }
    s
}

fn opt<T: core::fmt::Display>(v: Option<T>) -> String {
    v.map(|x| format!("{x}")).unwrap_or_else(|| String::from("null"))
}

/// The shared fields of one disk (`/api/status` and `/api/disk`).
fn summary_json(e: &Entry, out: &mut String) {
    let now = crate::timer::uptime();
    let _ = write!(out, "\"name\":{},\"desc\":{},\"store\":{}", js(&e.name), js(&e.desc), e.store);
    let _ = write!(out, ",\"problem\":{}", e.problem.as_deref().map(js).unwrap_or_else(|| String::from("null")));
    let (Some(r), Some(a)) = (&e.report, &e.assessment) else {
        out.push_str(",\"verdict\":null");
        return;
    };
    let h = r.health();
    let findings: Vec<String> = a.findings.iter().map(|f| js(&finding_text(f))).collect();
    let rate = e.first.as_ref().and_then(|(t0, first)| {
        let secs = e.read_at.checked_sub(*t0)?;
        (secs >= RATE_MIN).then(|| ::disk_health::write_rate(first, h, secs.as_secs()))?
    });
    let self_test = h.last_self_test.map(|t| {
        let result = match t.result {
            SelfTestResult::Passed => String::from("passed"),
            SelfTestResult::Aborted => String::from("aborted"),
            SelfTestResult::InProgress => String::from("running"),
            SelfTestResult::Failed(c) => format!("failed ({c})"),
        };
        format!("{{\"result\":{},\"at_hours\":{}}}", js(&result), opt(t.at_hours))
    });
    let _ = write!(
        out,
        ",\"verdict\":\"{}\",\"findings\":[{}],\"read_s_ago\":{},\"temperature_c\":{},\"temperature_max_c\":{},\
         \"temperature_warn_c\":{},\"percentage_used\":{},\"used_estimated\":{},\"spare_pct\":{},\"spare_threshold_pct\":{},\
         \"media_errors\":{},\"link_errors\":{},\"unsafe_shutdowns\":{},\"power_cycles\":{},\
         \"power_on_hours\":{},\"bytes_written\":{},\"bytes_read\":{},\"written_per_day\":{},\"last_self_test\":{}",
        verdict_text(a.verdict).to_ascii_lowercase(),
        findings.join(","),
        now.saturating_sub(e.read_at).as_secs(),
        opt(h.temperature_c),
        opt(h.temperature_max_c),
        opt(h.temperature_warn_c),
        opt(h.percentage_used),
        h.used_estimated,
        opt(h.spare_pct),
        opt(h.spare_threshold_pct),
        opt(h.media_errors),
        opt(h.link_errors),
        opt(h.unsafe_shutdowns),
        opt(h.power_cycles),
        opt(h.power_on_hours),
        opt(h.bytes_written),
        opt(h.bytes_read),
        opt(rate),
        self_test.unwrap_or_else(|| String::from("null"))
    );
}

/// `/api/status` `disk_health`: the disks that report health.
pub fn status_json() -> String {
    let disks = DISKS.lock();
    let mut out = String::from("[");
    for e in disks.iter().filter(|e| e.raw.is_some()) {
        if out.len() > 1 {
            out.push(',');
        }
        out.push('{');
        summary_json(e, &mut out);
        out.push('}');
    }
    out.push(']');
    out
}

/// `GET /api/disk`: every disk; for ATA also the parsed details.
pub fn disk_json() -> String {
    let disks = DISKS.lock();
    let mut out = String::from("{\"disks\":[");
    for (i, e) in disks.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('{');
        summary_json(e, &mut out);
        let _ = write!(out, ",\"available\":{}", e.raw.is_some());
        match &e.report {
            Some(Report::Ata(r)) => {
                out.push_str(",\"ata\":");
                ata_json(r, &mut out);
            }
            Some(Report::Nvme(r)) => {
                out.push_str(",\"nvme\":");
                nvme_json(r, &mut out);
            }
            None => {}
        }
        out.push('}');
    }
    out.push_str("]}");
    out
}

fn ata_json(r: &ata::Report, out: &mut String) {
    out.push('{');
    if let Some(id) = &r.identity {
        let _ = write!(
            out,
            "\"model\":{},\"serial\":{},\"firmware\":{},\"ssd\":{},\"trim\":{},\"sata_gen\":{},\"smart_enabled\":{},",
            js(&id.model),
            js(&id.serial),
            js(&id.firmware),
            opt(id.ssd),
            id.trim,
            opt(id.sata_gen),
            id.smart_enabled
        );
    }
    let status = match r.status {
        Some(ata::Status::Passed) => "\"passed\"",
        Some(ata::Status::Failed) => "\"failed\"",
        Some(ata::Status::Unknown) => "\"unknown\"",
        None => "null",
    };
    let _ = write!(out, "\"status\":{status}");
    if let Some(s) = &r.smart {
        let attrs: Vec<String> = s
            .attributes
            .iter()
            .map(|a| {
                format!(
                    "{{\"id\":{},\"name\":{},\"prefail\":{},\"value\":{},\"worst\":{},\"threshold\":{},\"raw\":{},\"raw32\":{}}}",
                    a.id,
                    a.name().map(js).unwrap_or_else(|| String::from("null")),
                    a.prefail(),
                    a.value,
                    a.worst,
                    opt(a.threshold),
                    a.raw48(),
                    a.raw32()
                )
            })
            .collect();
        let _ = write!(
            out,
            ",\"checksum_ok\":{},\"short_test_minutes\":{},\"extended_test_minutes\":{},\"attributes\":[{}]",
            s.checksum_ok,
            s.short_test_minutes,
            s.extended_test_minutes,
            attrs.join(",")
        );
    }
    let tests: Vec<String> = r
        .self_tests
        .iter()
        .map(|t| format!("{{\"test\":{},\"result\":{},\"at_hours\":{}}}", t.test, t.result, t.at_hours))
        .collect();
    let stats: Vec<String> = r
        .stats
        .entries
        .iter()
        .map(|&(p, o, q)| format!("{{\"page\":{p},\"offset\":{o},\"valid\":{},\"value\":{}}}", q >> 62 & 1 != 0, q & 0x00ff_ffff_ffff_ffff))
        .collect();
    let phy: Vec<String> = r.phy.iter().map(|&(id, v)| format!("{{\"id\":{id},\"value\":{v}}}")).collect();
    let _ = write!(
        out,
        ",\"self_tests\":[{}],\"device_statistics\":[{}],\"phy_events\":[{}]}}",
        tests.join(","),
        stats.join(","),
        phy.join(",")
    );
}

fn nvme_json(r: &::nvme::Report, out: &mut String) {
    out.push('{');
    if let Some(c) = &r.controller {
        let (maj, min, ter) = ::nvme::regs::version(c.version);
        let _ = write!(
            out,
            "\"model\":{},\"serial\":{},\"firmware\":{},\"version\":\"{maj}.{min}.{ter}\",\"self_test\":{},",
            js(&c.model),
            js(&c.serial),
            js(&c.firmware),
            c.self_test()
        );
    }
    match &r.smart {
        None => out.push_str("\"log\":null"),
        Some(s) => {
            let sensors: Vec<String> = s.sensors_k.iter().filter(|&&k| k != 0).map(|k| format!("{k}")).collect();
            let _ = write!(
                out,
                "\"log\":{{\"critical_warning\":{},\"temperature_k\":{},\"spare_pct\":{},\"spare_threshold_pct\":{},\
                 \"percentage_used\":{},\"data_units_read\":{},\"data_units_written\":{},\"host_reads\":{},\
                 \"host_writes\":{},\"busy_minutes\":{},\"power_cycles\":{},\"power_on_hours\":{},\
                 \"unsafe_shutdowns\":{},\"media_errors\":{},\"error_log_entries\":{},\"warn_temp_minutes\":{},\
                 \"crit_temp_minutes\":{},\"sensors_k\":[{}]}}",
                s.critical_warning,
                s.temperature_k,
                s.spare_pct,
                s.spare_threshold_pct,
                s.percentage_used,
                s.data_units_read,
                s.data_units_written,
                s.host_reads,
                s.host_writes,
                s.busy_time,
                s.power_cycles,
                s.power_on_hours,
                s.unsafe_shutdowns,
                s.media_errors,
                s.error_log_entries,
                s.warn_temp_minutes,
                s.crit_temp_minutes,
                sensors.join(",")
            );
        }
    }
    let tests: Vec<String> = r
        .self_tests
        .iter()
        .flat_map(|l| &l.entries)
        .map(|t| format!("{{\"test\":{},\"result\":{},\"at_hours\":{}}}", t.code, t.result, t.power_on_hours))
        .collect();
    let _ = write!(out, ",\"self_tests\":[{}]}}", tests.join(","));
}

/// The CLI's `disk`.
pub fn cli_text() -> String {
    let disks = DISKS.lock();
    let mut out = String::new();
    for e in disks.iter() {
        let _ = writeln!(out, "{} {}{}", e.name, e.desc, if e.store { " (store)" } else { "" });
        if e.raw.is_none() {
            out.push_str("  no health data (only SATA and NVMe disks report it)\n");
            continue;
        }
        if let Some(p) = &e.problem {
            let _ = writeln!(out, "  {p}");
        }
        let (Some(r), Some(a)) = (&e.report, &e.assessment) else { continue };
        let _ = writeln!(out, "  {}", summary_line(r, a, false));
        let h = r.health();
        if let (Some(w), Some(rd)) = (h.bytes_written, h.bytes_read) {
            let _ = writeln!(out, "  written {} MiB, read {} MiB", w >> 20, rd >> 20);
        }
        if let Some(t) = h.last_self_test {
            let _ = writeln!(out, "  last self-test: {:?}", t.result);
        }
        if let Report::Nvme(n) = r
            && let Some(s) = &n.smart
        {
            let _ = writeln!(
                out,
                "  critical warning {:#04x}, {} media errors, {} error log entries, {} write commands",
                s.critical_warning, s.media_errors, s.error_log_entries, s.host_writes
            );
        }
        if let Report::Ata(r) = r
            && let Some(s) = &r.smart
        {
            out.push_str("  id  value worst thresh raw\n");
            for a in &s.attributes {
                let _ = writeln!(
                    out,
                    "  {:3} {:5} {:5} {:6} {:<12} {}",
                    a.id,
                    a.value,
                    a.worst,
                    a.threshold.map(|t| format!("{t}")).unwrap_or_else(|| String::from("-")),
                    a.raw32(),
                    a.name().unwrap_or("")
                );
            }
        }
    }
    if out.is_empty() {
        out.push_str("no disks\n");
    }
    out
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(2 * b.len());
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

fn part_json<T, E: core::fmt::Display>(r: &Result<T, E>, ok: impl Fn(&T) -> String) -> String {
    match r {
        Ok(v) => ok(v),
        Err(e) => format!("{{\"error\":{}}}", js(&format!("{e}"))),
    }
}

/// `GET /api/disk/raw`: every disk with its last raw health data; each
/// part a hex string, or `{"error": ...}` if the disk refused it.
pub fn raw_json() -> String {
    let disks = DISKS.lock();
    let mut out = String::from("{\"disks\":[");
    for (i, e) in disks.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "{{\"name\":{},\"desc\":{},\"health\":", js(&e.name), js(&e.desc));
        match &e.raw {
            None => out.push_str("null"),
            Some(RawHealth::Ata(h)) => {
                out.push_str("{\"format\":\"ata\"");
                let mut field = |k: &str, v: String| {
                    let _ = write!(out, ",{}:{v}", js(k));
                };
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
            Some(RawHealth::Nvme(h)) => {
                let _ = write!(out, "{{\"format\":\"nvme\",\"identify\":{}", part_json(&h.identify, |b| js(&hex(b))));
                for (k, p) in [("smart", &h.smart), ("self_test", &h.self_test)] {
                    if let Some(r) = p {
                        let _ = write!(out, ",{}:{}", js(k), part_json(r, |b| js(&hex(b))));
                    }
                }
                out.push('}');
            }
        }
        out.push('}');
    }
    out.push_str("]}");
    out
}
