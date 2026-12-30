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
use core::sync::atomic::{AtomicUsize, Ordering};

/// Seconds between the report and the reset.
const REBOOT_DELAY_SECS: u64 = 3;

/// The core that reports, plus one; 0: none yet.
static DYING: AtomicUsize = AtomicUsize::new(0);
/// Faults of that core since then.
static AGAIN: AtomicUsize = AtomicUsize::new(0);

/// How long [`enter`] waits for the other cores to stop.
const STOP_WAIT_MS: u64 = 10;

/// Start a fatal report: call before printing it. Only the first core to
/// get here reports (two watchdog checkers may notice the same stall at
/// once); any other parks. The same core once more: a fault in the report
/// itself, so no more of it, only the end ([`again`]).
///
/// The other cores are stopped *before* the report: the report takes no
/// lock, so a core printing meanwhile (it holds the console lock) wove its
/// line into the report's characters (seen: the smoke `wdt-task` case with
/// 4 cores under KVM lost its `WATCHDOG:` line to a qdisc statistics line).
/// A core with interrupts masked cannot take the stop IPI: after
/// `STOP_WAIT_MS` the report goes ahead anyway.
pub fn enter() {
    arch::cpu::irq_disable();
    // Alone it needs no number (asking for it early in the boot may fault).
    let me = 1 + if smp::online() > 1 { smp::current() } else { 0 };
    match DYING.compare_exchange(0, me, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => {}
        Err(first) if first == me => again(),
        Err(_) => smp::park(),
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

/// The reporting core faulted once more. Each step may be what faults, so
/// every further time does less.
fn again() -> ! {
    let n = AGAIN.fetch_add(1, Ordering::Relaxed);
    if n == 0 {
        fatal_println!("\n!!! another fault while reporting this one");
        crate::pstore::end(crate::pstore::End::Fatal);
    }
    if n <= 1 {
        crate::watchdog::stop();
    }
    if config::panic_halts() || timer::frequency() <= 1 {
        arch::cpu::halt();
    }
    arch::power::reset()
}

/// Finish a fatal path ([`enter`] first, then the report).
pub fn die() -> ! {
    arch::cpu::irq_disable();
    smp::stop_others();
    assert!(config::fatal_test() != Some("twice"), "fatal_test: once more, in the report");
    // What led up to it, if log output went to RAM (`console::log_to_ram`).
    crate::console::fatal_dump_log();
    // The next boot shows how this one ended (`crate::pstore`).
    crate::pstore::end(crate::pstore::End::Fatal);
    // Before the clock runs (very early boot) there is no way to wait, and
    // a fault that early would only fault again: halt.
    let freq = timer::frequency();
    if config::panic_halts() || freq <= 1 {
        // Nobody pets the hardware timer any more: it would reset.
        crate::watchdog::stop();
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
