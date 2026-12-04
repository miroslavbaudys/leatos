//! NVMe, sans-IO (docs/disk-health.md §1.2, §3): what the kernel's driver
//! (`drivers/nvme.rs`, M20) needs that can be tested on the host, and the
//! health logs turned into a [`disk_health::Health`].
//!
//! - [`regs`]: controller registers (CAP, CC, CSTS, AQA) and doorbells.
//! - [`command`]: the 64-byte submission entries leatos sends.
//! - [`queue`]: completions, the rings' head / tail / phase, PRPs.
//! - [`identify`]: Identify Controller / Namespace, active namespaces.
//! - [`log`]: the SMART / Health log (02h) and the self-test log (06h).
//!
//! Every parser checks lengths: any bytes a controller (or a confused one)
//! returns are safe input (fuzz target `nvme`).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod command;
pub mod identify;
pub mod log;
pub mod queue;
pub mod regs;

use alloc::vec::Vec;
use disk_health::{Finding, Health, SelfTest, SelfTestResult};

pub use command::Command;
pub use identify::{Controller, LbaFormat, Namespace};
pub use log::{SelfTestEntry, SelfTestLog, SmartLog};
pub use queue::{Completion, CqRing, Prp, Prp2, SqRing, Status};

/// What the controller gave; `None` for what it did not (not supported,
/// refused, or not asked).
#[derive(Clone, Copy, Debug, Default)]
pub struct Raw<'a> {
    pub identify: Option<&'a [u8]>,
    pub smart: Option<&'a [u8]>,
    pub self_test: Option<&'a [u8]>,
}

/// Everything parsed, and the health it adds up to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub controller: Option<Controller>,
    pub smart: Option<SmartLog>,
    pub self_tests: Option<SelfTestLog>,
    pub health: Health,
}

/// The hottest and coldest a real controller reports, °C; outside them the
/// value is no reading.
const TEMP_MAX: i16 = 125;
const TEMP_MIN: i16 = -40;

fn celsius(k: u16) -> Option<i16> {
    let c = i32::from(k) - 273;
    (k != 0 && (i32::from(TEMP_MIN)..=i32::from(TEMP_MAX)).contains(&c)).then_some(c as i16)
}

/// Bytes in a data unit (1000 × 512).
pub const DATA_UNIT: u64 = 512_000;

/// Parse what `raw` holds and judge it.
pub fn report(raw: &Raw) -> Report {
    let controller = raw.identify.and_then(Controller::parse);
    let smart = raw.smart.and_then(SmartLog::parse);
    let self_tests = raw.self_test.and_then(SelfTestLog::parse);
    let health = health(controller.as_ref(), smart.as_ref(), self_tests.as_ref());
    Report { controller, smart, self_tests, health }
}

fn health(c: Option<&Controller>, s: Option<&SmartLog>, t: Option<&SelfTestLog>) -> Health {
    let mut h = Health::default();
    let plausible = |v: Option<i16>| v.filter(|t| (TEMP_MIN..=TEMP_MAX).contains(t));
    if let Some(c) = c {
        h.temperature_warn_c = plausible(c.warn_temp_c);
        h.temperature_crit_c = plausible(c.crit_temp_c);
    }
    if let Some(s) = s {
        let w = s.critical_warning;
        h.fails_now = Some(w != 0);
        let mut f = Vec::new();
        if w & log::WARN_READ_ONLY != 0 {
            f.push(Finding::ReadOnly);
        }
        if w & log::WARN_RELIABILITY != 0 {
            f.push(Finding::ReliabilityDegraded);
        }
        h.format_findings = f;
        h.temperature_c = celsius(s.temperature_k);
        h.percentage_used = Some(u16::from(s.percentage_used));
        h.spare_pct = Some(s.spare_pct);
        h.spare_threshold_pct = Some(s.spare_threshold_pct);
        h.media_errors = Some(s.media_errors);
        h.unsafe_shutdowns = Some(s.unsafe_shutdowns);
        h.power_cycles = Some(s.power_cycles);
        h.power_on_hours = Some(s.power_on_hours);
        h.bytes_written = Some(s.data_units_written.saturating_mul(DATA_UNIT));
        h.bytes_read = Some(s.data_units_read.saturating_mul(DATA_UNIT));
    }
    if let Some(t) = t {
        h.last_self_test = if t.current != 0 {
            Some(SelfTest { result: SelfTestResult::InProgress, at_hours: None })
        } else {
            t.entries.first().map(|e| SelfTest {
                result: match e.result {
                    0 => SelfTestResult::Passed,
                    5..=7 => SelfTestResult::Failed(e.result),
                    _ => SelfTestResult::Aborted,
                },
                at_hours: Some(e.power_on_hours),
            })
        };
    }
    h
}

#[cfg(test)]
mod tests;
