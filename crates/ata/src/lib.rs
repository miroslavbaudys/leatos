//! ATA (SATA, mSATA) health, sans-IO (docs/disk-health.md §1.1, §2.1):
//! the sectors the kernel's AHCI driver reads (`Ahci::health_raw`) in, a
//! [`Report`] out: the parsed parts for the details and a
//! [`disk_health::Health`] in common units for the verdict.
//!
//! SMART attributes are vendor-specific, so the standard sources come
//! first (Device Statistics, the self-test log) and vendor attributes are
//! a fallback, marked where they are an estimate. What a real disk does
//! that the spec does not say (the apu4's mSATA, docs/disk-health.md §7)
//! is handled here: a constant temperature from a disk without a sensor,
//! packed raw values, write counters that disagree.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod identify;
pub mod log;
pub mod smart;

use alloc::vec::Vec;
use disk_health::{Finding, Health, SelfTest, SelfTestResult};

pub use identify::Identity;
pub use log::{DeviceStats, SelfTestEntry};
pub use smart::{Attribute, SmartData};

/// SMART RETURN STATUS, as the driver read it from the registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Passed,
    /// A threshold is exceeded.
    Failed,
    /// Neither register pattern.
    Unknown,
}

/// What the disk gave; `None` / empty for what it did not (not supported,
/// refused, or not asked). Every sector is checked for length here, so
/// any bytes are safe input.
#[derive(Clone, Copy, Debug, Default)]
pub struct Raw<'a> {
    pub identify: Option<&'a [u8]>,
    pub status: Option<Status>,
    pub smart_data: Option<&'a [u8]>,
    pub thresholds: Option<&'a [u8]>,
    pub self_test_log: Option<&'a [u8]>,
    /// Device Statistics pages, each identified by its own header.
    pub device_statistics: &'a [&'a [u8]],
    pub phy_events: Option<&'a [u8]>,
}

/// Everything parsed, and the health it adds up to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub identity: Option<Identity>,
    pub status: Option<Status>,
    pub smart: Option<SmartData>,
    pub self_tests: Vec<SelfTestEntry>,
    pub stats: DeviceStats,
    pub phy: Vec<(u16, u64)>,
    pub health: Health,
}

/// The hottest a real disk reports, °C; above it (or −128, 80h as a signed
/// byte) the value is no reading. The apu4's mSATA, which has no sensor,
/// reports 80h everywhere.
const TEMP_MAX: i16 = 125;
const TEMP_MIN: i16 = -40;

fn plausible_temp(t: i16) -> Option<i16> {
    (TEMP_MIN..=TEMP_MAX).contains(&t).then_some(t)
}

/// Parse what `raw` holds and judge it.
pub fn report(raw: &Raw) -> Report {
    let identity = raw.identify.and_then(identify::parse);
    let smart = raw.smart_data.and_then(|d| smart::parse(d, raw.thresholds));
    let self_tests = raw.self_test_log.map(log::self_tests).unwrap_or_default();
    let mut stats = DeviceStats::default();
    for page in raw.device_statistics {
        stats.add_page(page);
    }
    let phy = raw.phy_events.map(log::phy_events).unwrap_or_default();
    let health = health(raw.status, identity.as_ref(), smart.as_ref(), &self_tests, &stats, &phy);
    Report { identity, status: raw.status, smart, self_tests, stats, phy, health }
}

fn health(
    status: Option<Status>,
    id: Option<&Identity>,
    smart: Option<&SmartData>,
    self_tests: &[SelfTestEntry],
    stats: &DeviceStats,
    phy: &[(u16, u64)],
) -> Health {
    let attr = |n: u8| smart.and_then(|s| s.get(n));
    let mut h = Health::default();
    let mut findings = Vec::new();

    // The disk's verdict: RETURN STATUS, and pre-fail attributes at their
    // threshold (some disks only show it there).
    let mut prefail_now = false;
    if let Some(s) = smart {
        for a in &s.attributes {
            if a.at_threshold(true) {
                prefail_now |= a.prefail();
                findings.push(Finding::AttributeAtThreshold { id: a.id, prefail: a.prefail() });
            } else if a.at_threshold(false) {
                findings.push(Finding::AttributeFailedInPast { id: a.id });
            }
        }
        if !s.checksum_ok || s.thresholds_checksum_ok == Some(false) {
            findings.push(Finding::BadChecksum);
        }
    }
    h.fails_now = match status {
        Some(Status::Failed) => Some(true),
        _ if prefail_now => Some(true),
        Some(Status::Passed) => Some(false),
        Some(Status::Unknown) | None => smart.map(|_| false),
    };

    // Temperature: Device Statistics, else attribute 194, else 190.
    h.temperature_c = stats
        .temp(log::TEMPERATURE, log::TEMP_NOW)
        .and_then(plausible_temp)
        .or_else(|| attr(194).or_else(|| attr(190)).and_then(|a| plausible_temp(a.raw_temp())));
    h.temperature_max_c = stats.temp(log::TEMPERATURE, log::TEMP_HIGHEST).and_then(plausible_temp);
    h.temperature_warn_c = stats.temp(log::TEMPERATURE, log::TEMP_SPEC_MAX).and_then(plausible_temp);

    // Wear: Device Statistics' percentage used, else vendor attributes
    // whose normalised value is the life left (231, 169). Not 233: Intel's
    // media wearout indicator there, the apu4's mSATA counts GiB in it.
    let life_left = |a: &Attribute| (1..=100).contains(&a.value).then(|| 100 - a.value as u16);
    if let Some(used) = stats.get(log::SSD, log::PERCENTAGE_USED) {
        h.percentage_used = Some((used & 0xff) as u16);
    } else if let Some(used) = attr(231).or_else(|| attr(169)).and_then(life_left) {
        h.percentage_used = Some(used);
        h.used_estimated = true;
    }
    if let Some(a) = attr(232).filter(|a| (1..=100).contains(&a.value)) {
        h.spare_pct = Some(a.value);
        h.spare_threshold_pct = a.threshold;
    }

    // Counters: low 32 bits of the raw values (vendors pack the rest).
    let media: Vec<u64> = [5, 187, 197, 198].iter().filter_map(|&i| attr(i)).map(Attribute::raw32).collect();
    h.media_errors = (!media.is_empty()).then(|| media.iter().fold(0u64, |a, &b| a.saturating_add(b)));
    h.link_errors = match (attr(199).map(Attribute::raw32), log::phy_errors(phy)) {
        (None, None) => None,
        (a, b) => Some(a.unwrap_or(0).saturating_add(b.unwrap_or(0))),
    };
    // 174 on SSDs; 192 means power-off retracts on a spinning disk.
    let ssd = id.and_then(|i| i.ssd) == Some(true);
    h.unsafe_shutdowns =
        attr(174).or_else(|| attr(192).filter(|_| ssd)).map(Attribute::raw32);
    h.power_cycles = stats.get(log::GENERAL, log::POWER_ON_RESETS).or_else(|| attr(12).map(Attribute::raw32));
    h.power_on_hours = stats.get(log::GENERAL, log::POWER_ON_HOURS).or_else(|| attr(9).map(Attribute::raw32));
    h.bytes_written = stats.get(log::GENERAL, log::SECTORS_WRITTEN).map(|s| s.saturating_mul(512));
    h.bytes_read = stats.get(log::GENERAL, log::SECTORS_READ).map(|s| s.saturating_mul(512));
    if let (Some(bytes), Some(a)) = (h.bytes_written, attr(241))
        && !agrees(bytes, a.raw48())
    {
        findings.push(Finding::CountersDisagree { attribute: 241 });
    }

    // The newest self-test; one running now (byte 363) wins.
    h.last_self_test = self_tests.first().map(|e| SelfTest {
        result: match e.result {
            0 => SelfTestResult::Passed,
            1 | 2 => SelfTestResult::Aborted,
            0xf => SelfTestResult::InProgress,
            r => SelfTestResult::Failed(r),
        },
        at_hours: Some(e.at_hours as u64),
    });
    if smart.is_some_and(|s| s.self_test_status >> 4 == 0xf) {
        h.last_self_test = Some(SelfTest { result: SelfTestResult::InProgress, at_hours: None });
    }
    h.format_findings = findings;
    h
}

/// Does attribute 241's raw value match `bytes` in one of the units
/// vendors use (sectors, 32 MiB, GiB, GB), within a factor of 1.5?
fn agrees(bytes: u64, raw: u64) -> bool {
    [512u64, 32 << 20, 1 << 30, 1_000_000_000].iter().any(|&unit| {
        let other = raw.saturating_mul(unit) as u128;
        let b = bytes as u128;
        other * 3 >= b * 2 && other * 2 <= b * 3
    })
}

#[cfg(test)]
mod tests;
