//! The log's batches on the data partition (docs/data-partition.md §7):
//! each payload is a header line `#leatos-log v1 key=value ...` and the
//! log text as the kernel printed it (`[uptime] ` stamps). [`render`]
//! turns a batch into text for people: a boot batch starts with a
//! `---- boot N` line, and each stamp becomes the wall-clock time where
//! the batch knew it.

use alloc::format;
use alloc::string::String;

/// The first line's start.
pub const MAGIC: &str = "#leatos-log v1";

/// A batch's header fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Info<'a> {
    /// `boot` (the boot log) or `lines` (what was logged after it).
    pub kind: &'a str,
    /// The boot's number: its boot batch's `seq`.
    pub boot: u64,
    pub build: &'a str,
    pub arch: &'a str,
    /// Uptime when the batch was written.
    pub uptime_ms: u64,
    /// Unix time then, if the router knew it.
    pub unix_ms: Option<i64>,
    /// Log bytes before this batch's text that were never saved.
    pub lost: u64,
}

impl Info<'_> {
    /// The header line (with its newline).
    pub fn line(&self) -> String {
        let unix = self.unix_ms.map_or(String::from("-"), |u| format!("{u}"));
        format!(
            "{MAGIC} kind={} boot={} build={} arch={} uptime_ms={} unix_ms={unix} lost={}\n",
            self.kind, self.boot, self.build, self.arch, self.uptime_ms, self.lost
        )
    }
}

/// Split a batch into its header and text (`None`: not this format).
pub fn parse(payload: &[u8]) -> (Option<Info<'_>>, &[u8]) {
    let nl = payload.iter().position(|&b| b == b'\n').map_or(payload.len(), |i| i + 1);
    let Ok(first) = core::str::from_utf8(&payload[..nl]) else { return (None, payload) };
    let Some(rest) = first.trim_end().strip_prefix(MAGIC) else { return (None, payload) };
    let mut i = Info { kind: "", boot: 0, build: "?", arch: "?", uptime_ms: 0, unix_ms: None, lost: 0 };
    for kv in rest.split_whitespace() {
        let Some((k, v)) = kv.split_once('=') else { continue };
        match k {
            "kind" => i.kind = v,
            "boot" => i.boot = v.parse().unwrap_or(0),
            "build" => i.build = v,
            "arch" => i.arch = v,
            "uptime_ms" => i.uptime_ms = v.parse().unwrap_or(0),
            "unix_ms" => i.unix_ms = v.parse().ok(),
            "lost" => i.lost = v.parse().unwrap_or(0),
            _ => {}
        }
    }
    (Some(i), &payload[nl..])
}

/// `[    12.345] rest` → (12345, `rest`).
pub fn stamp_ms(line: &str) -> Option<(u64, &str)> {
    let inner = line.strip_prefix('[')?;
    let (stamp, rest) = inner.split_once("] ")?;
    let (s, ms) = stamp.trim().split_once('.')?;
    if ms.len() != 3 {
        return None;
    }
    Some((s.parse::<u64>().ok()?.checked_mul(1000)?.checked_add(ms.parse().ok()?)?, rest))
}

/// `2026-12-05T14:49:02.123Z` (UTC) for Unix milliseconds.
pub fn utc(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem / 60 % 60,
        rem % 60,
        ms.rem_euclid(1000)
    )
}

/// A batch as text for people, appended to `out` (ending in a newline). Not as
/// many lines as the payload has: its first one is not shown, others are added.
pub fn render(payload: &[u8], out: &mut String) {
    let (info, text) = parse(payload);
    let text = String::from_utf8_lossy(text);
    match &info {
        // An earlier format (M22 step 2's one-line boot record): as it is.
        None => out.push_str(&text),
        Some(i) => {
            if i.kind == "boot" {
                out.push_str(&format!("---- boot {}: LeatOS {} ({}) ----\n", i.boot, i.build, i.arch));
            }
            if i.lost > 0 {
                out.push_str(&format!(
                    "({} bytes of log not saved here: the RAM log overflowed or was cleared)\n",
                    i.lost
                ));
            }
            // The same for every line of a boot: Unix time minus uptime.
            let offset = i.unix_ms.map(|u| u.saturating_sub(i.uptime_ms as i64));
            for line in text.split_inclusive('\n') {
                match (offset, stamp_ms(line)) {
                    (Some(off), Some((ms, rest))) => {
                        out.push_str(&utc(off.saturating_add(ms as i64)));
                        out.push(' ');
                        out.push_str(rest);
                    }
                    _ => out.push_str(line),
                }
            }
        }
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
}

/// The status's one-line summary of a batch.
pub fn describe(seq: u64, payload: &[u8]) -> String {
    let (info, text) = parse(payload);
    let when = match &info {
        Some(Info { unix_ms: Some(u), .. }) => utc(*u),
        Some(i) => format!("uptime {} s", i.uptime_ms / 1000),
        None => String::from("?"),
    };
    let what = if info.as_ref().is_some_and(|i| i.kind == "boot") { "boot log" } else { "log lines" };
    format!("batch {seq}: {what}, {} KiB, written {when}", text.len().div_ceil(1024))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn info(kind: &str, unix_ms: Option<i64>, lost: u64) -> Info<'_> {
        Info { kind, boot: 7, build: "abc123", arch: "x86_64", uptime_ms: 75_520, unix_ms, lost }
    }

    #[test]
    fn header_round_trip() {
        for i in [info("boot", Some(1_764_946_142_123), 0), info("lines", None, 4096)] {
            let line = i.line();
            let mut p: Vec<u8> = line.clone().into_bytes();
            p.extend_from_slice(b"[    1.000] x\n");
            let (got, text) = parse(&p);
            assert_eq!(got, Some(i));
            assert_eq!(text, b"[    1.000] x\n");
        }
        assert_eq!(parse(b"boot: leatos 1 (x)").0, None);
    }

    #[test]
    fn utc_dates() {
        assert_eq!(utc(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(utc(951_782_400_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(utc(1_764_946_142_123), "2025-12-05T14:49:02.123Z");
        assert_eq!(utc(-1), "1969-12-31T23:59:59.999Z");
    }

    #[test]
    fn stamps() {
        assert_eq!(stamp_ms("[    12.345] rest\n"), Some((12_345, "rest\n")));
        assert_eq!(stamp_ms("[123456.007]   x"), Some((123_456_007, "  x")));
        assert_eq!(stamp_ms("no stamp"), None);
        assert_eq!(stamp_ms("[  1.5] short ms"), None);
        assert_eq!(stamp_ms("[99999999999999999999.000] x"), None);
    }

    #[test]
    fn render_puts_wall_clock_times_where_known() {
        // Written at uptime 75.520 s = 14:49:02.123: a line at 75.000 s
        // was 520 ms before.
        let mut p = info("boot", Some(1_764_946_142_123), 0).line().into_bytes();
        p.extend_from_slice(b"[    75.000]   ntp : synced\nno stamp\n[     0.001] boot");
        let mut out = String::new();
        render(&p, &mut out);
        assert_eq!(
            out,
            "---- boot 7: LeatOS abc123 (x86_64) ----\n\
             2025-12-05T14:49:01.603Z   ntp : synced\n\
             no stamp\n\
             2025-12-05T14:47:46.604Z boot\n"
        );
        // Without the time: stamps kept; lost bytes said.
        let mut p = info("lines", None, 300).line().into_bytes();
        p.extend_from_slice(b"[    80.000] a\n");
        let mut out = String::new();
        render(&p, &mut out);
        assert_eq!(
            out,
            "(300 bytes of log not saved here: the RAM log overflowed or was cleared)\n[    80.000] a\n"
        );
        // The earlier one-line format: as it is.
        let mut out = String::new();
        render(b"boot: leatos x (aarch64), 113 ms after start", &mut out);
        assert_eq!(out, "boot: leatos x (aarch64), 113 ms after start\n");
    }

    #[test]
    fn describe_names_kind_size_and_time() {
        let mut p = info("lines", Some(1_764_946_142_123), 0).line().into_bytes();
        p.extend_from_slice(&[b'x'; 1500]);
        assert_eq!(describe(9, &p), "batch 9: log lines, 2 KiB, written 2025-12-05T14:49:02.123Z");
        let p = info("boot", None, 0).line().into_bytes();
        assert_eq!(describe(1, &p), "batch 1: boot log, 0 KiB, written uptime 75 s");
    }
}
