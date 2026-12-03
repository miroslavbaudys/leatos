//! One health model for every disk that reports one (docs/disk-health.md
//! §2.1): ATA (`crates/ata`) and, later, NVMe fill a [`Health`] with what
//! the disk states; [`assess`] turns it into a [`Verdict`] with the
//! [`Finding`]s behind it, and [`rises`] / [`write_rate`] compare two
//! readings. The rules live only here, so every disk is judged alike.
//!
//! Sans-IO: values in, values out. Fields are `None` where the disk does
//! not state them; nothing is guessed here (estimates are marked by the
//! format crate, e.g. [`Health::used_estimated`]).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;

/// What a disk states about its health, in common units.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Health {
    /// The disk's own verdict says it fails now (ATA: RETURN STATUS or a
    /// pre-fail attribute at its threshold; NVMe: a critical warning bit).
    pub fails_now: Option<bool>,
    /// °C, only when plausible (a constant or out-of-range value from a
    /// disk without a sensor is left out by the format crate).
    pub temperature_c: Option<i16>,
    /// Highest ever, °C.
    pub temperature_max_c: Option<i16>,
    /// The disk's warning threshold (NVMe `WCTEMP`; ATA: the specified
    /// maximum operating temperature), °C.
    pub temperature_warn_c: Option<i16>,
    /// The disk's critical threshold (NVMe `CCTEMP`), °C.
    pub temperature_crit_c: Option<i16>,
    /// Endurance used, %; may exceed 100.
    pub percentage_used: Option<u16>,
    /// `percentage_used` comes from a vendor attribute, not a standard
    /// field.
    pub used_estimated: bool,
    /// Available spare, %, and the threshold below which it is low.
    pub spare_pct: Option<u8>,
    pub spare_threshold_pct: Option<u8>,
    /// Media and data integrity errors (ATA: reallocated, pending,
    /// uncorrectable; NVMe: the log's count). Lifetime.
    pub media_errors: Option<u64>,
    /// Interface errors: a slot, cable or link problem, not wear.
    pub link_errors: Option<u64>,
    pub unsafe_shutdowns: Option<u64>,
    pub power_cycles: Option<u64>,
    pub power_on_hours: Option<u64>,
    pub bytes_written: Option<u64>,
    pub bytes_read: Option<u64>,
    /// The most recent self-test.
    pub last_self_test: Option<SelfTest>,
    /// Findings only the format crate can make (e.g. an ATA attribute at
    /// its threshold, a bad checksum); [`assess`] adds them to its own.
    pub format_findings: Vec<Finding>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelfTest {
    pub result: SelfTestResult,
    /// Power-on hours when it ran, if the log says.
    pub at_hours: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelfTestResult {
    Passed,
    /// Aborted by the host or interrupted by a reset: not a disk fault.
    Aborted,
    InProgress,
    /// The format's result code.
    Failed(u8),
}

/// How bad a finding is; the verdict is the worst one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Passed,
    /// Worth a look; the disk still works.
    Warning,
    /// Replace the disk.
    Failing,
}

/// Why the verdict is what it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finding {
    /// The disk's own verdict ([`Health::fails_now`]).
    DiskFails,
    /// Endurance used up (≥ 100 %).
    WornOut { used: u16 },
    /// Endurance nearly used up (≥ 90 %).
    WearHigh { used: u16 },
    /// Available spare below its (non-zero) threshold.
    SpareLow { spare: u8, threshold: u8 },
    MediaErrors { count: u64 },
    /// A slot, cable or link problem, not wear.
    LinkErrors { count: u64 },
    TooHot { now: i16, limit: i16 },
    SelfTestFailed { code: u8 },
    /// ATA: an attribute's value is at or below its threshold now
    /// (`prefail` ones also set `fails_now`).
    AttributeAtThreshold { id: u8, prefail: bool },
    /// ATA: an attribute's worst value was at or below its threshold.
    AttributeFailedInPast { id: u8 },
    /// ATA: a SMART data sector's checksum is wrong (some firmware gets it
    /// wrong; the values are still shown).
    BadChecksum,
    /// NVMe: the medium is read-only.
    ReadOnly,
    /// NVMe: reliability degraded.
    ReliabilityDegraded,
    /// Two counters of the same thing disagree (ATA: Device Statistics
    /// against a vendor attribute); the standard one is shown.
    CountersDisagree { attribute: u8 },
}

impl Finding {
    pub fn severity(&self) -> Verdict {
        match self {
            Self::DiskFails | Self::WornOut { .. } | Self::ReadOnly | Self::ReliabilityDegraded => Verdict::Failing,
            Self::AttributeAtThreshold { prefail: true, .. } => Verdict::Failing,
            Self::CountersDisagree { .. } => Verdict::Passed,
            _ => Verdict::Warning,
        }
    }
}

/// The verdict and every finding behind it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assessment {
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
}

/// Judge `h` (docs/disk-health.md §2.1).
pub fn assess(h: &Health) -> Assessment {
    let mut f = Vec::new();
    if h.fails_now == Some(true) {
        f.push(Finding::DiskFails);
    }
    if let Some(used) = h.percentage_used {
        if used >= 100 {
            f.push(Finding::WornOut { used });
        } else if used >= 90 {
            f.push(Finding::WearHigh { used });
        }
    }
    // A zero threshold never trips (QEMU's NVMe states spare 0 / 0).
    if let (Some(spare), Some(threshold)) = (h.spare_pct, h.spare_threshold_pct)
        && threshold > 0
        && spare < threshold
    {
        f.push(Finding::SpareLow { spare, threshold });
    }
    if let Some(count) = h.media_errors.filter(|&n| n > 0) {
        f.push(Finding::MediaErrors { count });
    }
    if let Some(count) = h.link_errors.filter(|&n| n > 0) {
        f.push(Finding::LinkErrors { count });
    }
    if let (Some(now), Some(limit)) = (h.temperature_c, h.temperature_warn_c)
        && now >= limit
    {
        f.push(Finding::TooHot { now, limit });
    }
    if let Some(SelfTest { result: SelfTestResult::Failed(code), .. }) = h.last_self_test {
        f.push(Finding::SelfTestFailed { code });
    }
    for x in &h.format_findings {
        if !f.contains(x) {
            f.push(*x);
        }
    }
    let verdict = f.iter().map(Finding::severity).max().unwrap_or(Verdict::Passed);
    Assessment { verdict, findings: f }
}

/// A counter that went up between two readings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Counter {
    MediaErrors,
    LinkErrors,
    UnsafeShutdowns,
    /// The highest temperature ever (°C, as u64 of the i16).
    TemperatureMax,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rise {
    pub counter: Counter,
    pub from: u64,
    pub to: u64,
}

/// What rose from `old` to `new` (both stated; a counter that went down,
/// e.g. after the disk was swapped, is not a rise).
pub fn rises(old: &Health, new: &Health) -> Vec<Rise> {
    let temp = |h: &Health| h.temperature_max_c.and_then(|t| u64::try_from(t).ok());
    let pairs = [
        (Counter::MediaErrors, old.media_errors, new.media_errors),
        (Counter::LinkErrors, old.link_errors, new.link_errors),
        (Counter::UnsafeShutdowns, old.unsafe_shutdowns, new.unsafe_shutdowns),
        (Counter::TemperatureMax, temp(old), temp(new)),
    ];
    pairs
        .into_iter()
        .filter_map(|(counter, a, b)| match (a, b) {
            (Some(from), Some(to)) if to > from => Some(Rise { counter, from, to }),
            _ => None,
        })
        .collect()
}

/// Bytes written per day between two readings `secs` apart; `None`
/// without both counts, with no time between them, or if it went down.
pub fn write_rate(old: &Health, new: &Health, secs: u64) -> Option<u64> {
    let d = new.bytes_written?.checked_sub(old.bytes_written?)?;
    if secs == 0 {
        return None;
    }
    Some(((d as u128) * 86_400 / secs as u128).min(u64::MAX as u128) as u64)
}

#[cfg(test)]
mod tests;
