//! The end of every fatal path (panic, unhandled exception, watchdog):
//! stop the other cores, give the serial console time to drain, reset.
//!
//! A router that halts stays down until someone power-cycles it; one that
//! reboots is back in seconds (docs/architecture.md, "no isolation").
//! Boot argument `panic=halt` keeps the machine stopped instead
//! (debugging: the message stays on the console, the state stays in RAM).
//!
//! [`enter`] before the report (`fatal_println!`), [`die`] after it. Allocates
//! nothing and takes no locks, so it works from any context, including an
//! exception on the exception stack.

use crate::{arch, config, fatal_println, smp, timer};
use core::sync::atomic::{AtomicBool, Ordering};

/// Seconds between the report and the reset.
const REBOOT_DELAY_SECS: u64 = 3;

static DYING: AtomicBool = AtomicBool::new(false);

/// How long [`enter`] waits for the other cores to stop.
const STOP_WAIT_MS: u64 = 10;

/// Start a fatal report: call before printing it. Only the first core to
/// get here reports (two watchdog checkers may notice the same stall at
/// once); any other, and a second fault while dying, parks.
///
/// The other cores are stopped *before* the report: the report takes no
/// lock, so a core printing meanwhile (it holds the console lock) wove its
/// line into the report's characters (seen: the smoke `wdt-task` case with
/// 4 cores under KVM lost its `WATCHDOG:` line to a qdisc statistics line).
/// A core with interrupts masked cannot take the stop IPI: after
/// `STOP_WAIT_MS` the report goes ahead anyway.
pub fn enter() {
    arch::cpu::irq_disable();
    if DYING.swap(true, Ordering::AcqRel) {
        smp::park();
    }
    smp::stop_others();
    let freq = timer::frequency();
    if freq > 1 {
        let until = timer::ticks().saturating_add(freq * STOP_WAIT_MS / 1000);
        while smp::parked() + 1 < smp::online() && timer::ticks() < until {
            core::hint::spin_loop();
        }
    }
}

/// Finish a fatal path ([`enter`] first, then the report).
pub fn die() -> ! {
    arch::cpu::irq_disable();
    DYING.store(true, Ordering::Release);
    smp::stop_others();
    // What led up to it, if log output went to RAM (`console::log_to_ram`).
    crate::console::fatal_dump_log();
    // The next boot shows how this one ended (`crate::pstore`).
    crate::pstore::end(crate::pstore::End::Fatal);
    // Before the clock runs (very early boot) there is no way to wait, and
    // a fault that early would only fault again: halt.
    let freq = timer::frequency();
    if config::panic_halts() || freq <= 1 {
        fatal_println!("!!! halted ({})", if freq <= 1 { "early boot" } else { "panic=halt" });
        arch::cpu::halt();
    }
    fatal_println!("!!! rebooting in {REBOOT_DELAY_SECS} s (boot argument panic=halt stops instead)");
    let until = timer::ticks().saturating_add(REBOOT_DELAY_SECS * freq);
    while timer::ticks() < until {
        core::hint::spin_loop();
    }
    // Some chipset watchdogs survive a reset and would cut the next
    // firmware boot short.
    crate::watchdog::stop();
    arch::power::reset()
}
