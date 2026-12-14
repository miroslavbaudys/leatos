//! Platform watchdog: QEMU `virt` has none of its own (the lab uses the
//! PCI i6300esb, `drivers::i6300esb`); the Raspberry Pi's is its PM
//! block's (`power`: the block that also resets and halts it without
//! PSCI; with PSCI, TF-A or UEFI, the watchdog stays ours), as Linux's
//! `bcm2835_wdt`: WDOG = ticks left (65536
//! per second, 20 bits: at most 15 s), RSTC = full reset when it ends.

use super::power::{
    self, PM_PASSWORD, PM_RSTC, PM_RSTC_RESET, PM_RSTC_WRCFG_CLR, PM_RSTC_WRCFG_FULL_RESET,
    PM_WDOG, PM_WDOG_TIME_SET,
};
use crate::drivers::watchdog::HwWatchdog;
use alloc::boxed::Box;

const TICKS_PER_SEC: u32 = 65536;
const MAX_SECS: u32 = PM_WDOG_TIME_SET / TICKS_PER_SEC;

pub fn probe(_smbus_rev: Option<u8>) -> Option<Box<dyn HwWatchdog>> {
    if !power::has_pm() {
        return None;
    }
    Some(Box::new(PmWatchdog { ticks: 0 }))
}

struct PmWatchdog {
    ticks: u32,
}

impl PmWatchdog {
    fn load(&self) {
        power::pm_write(PM_WDOG, PM_PASSWORD | (self.ticks & PM_WDOG_TIME_SET));
        let rstc = power::pm_read(PM_RSTC) & PM_RSTC_WRCFG_CLR;
        power::pm_write(PM_RSTC, rstc | PM_PASSWORD | PM_RSTC_WRCFG_FULL_RESET);
    }
}

impl HwWatchdog for PmWatchdog {
    fn name(&self) -> &'static str {
        "BCM2711 PM"
    }

    fn start(&mut self, secs: u32) {
        self.ticks = secs.clamp(1, MAX_SECS) * TICKS_PER_SEC;
        self.load();
    }

    fn max_secs(&self) -> u32 {
        MAX_SECS
    }

    fn pet(&mut self) {
        if self.ticks != 0 {
            self.load();
        }
    }

    fn stop(&mut self) {
        power::pm_write(PM_RSTC, PM_PASSWORD | PM_RSTC_RESET);
        self.ticks = 0;
    }

    /// Not told apart: a reboot resets through the same timer (the
    /// persistent log's end says which it was).
    fn fired_last_boot(&self) -> bool {
        false
    }
}
