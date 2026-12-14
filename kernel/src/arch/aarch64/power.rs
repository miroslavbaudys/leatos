//! Power control: PSCI, or without it (the Raspberry Pi's own firmware)
//! the BCM2835/2711 power-management block's watchdog, as Linux's
//! `bcm2835_wdt` restarts and halts.

use crate::platform::PowerMethod;
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const SYSTEM_OFF: u64 = 0x8400_0008;
const SYSTEM_RESET: u64 = 0x8400_0009;
pub(super) const CPU_OFF: u64 = 0x8400_0002;
/// AFFINITY_INFO (SMC64): 0 = on, 1 = off, 2 = on pending.
pub(super) const AFFINITY_INFO: u64 = 0xc400_0004;
static USE_SMC: AtomicBool = AtomicBool::new(false);
/// The PM block's base (0: none): the Pi's, with or without PSCI.
static PM: AtomicUsize = AtomicUsize::new(0);
/// Reset and power-off through the PM block (no PSCI).
static USE_PM: AtomicBool = AtomicBool::new(false);

// BCM2835/2711 PM registers (Linux bcm2835_wdt.c).
pub(super) const PM_RSTC: usize = 0x1c;
const PM_RSTS: usize = 0x20;
pub(super) const PM_WDOG: usize = 0x24;
pub(super) const PM_PASSWORD: u32 = 0x5a00_0000;
pub(super) const PM_WDOG_TIME_SET: u32 = 0x000f_ffff;
pub(super) const PM_RSTC_WRCFG_CLR: u32 = 0xffff_ffcf;
pub(super) const PM_RSTC_WRCFG_FULL_RESET: u32 = 0x0000_0020;
/// RSTC after a stop (Linux `PM_RSTC_RESET`): no reset configured.
pub(super) const PM_RSTC_RESET: u32 = 0x0000_0102;
/// Boot partition 63 in RSTS: the firmware halts instead of booting.
const PM_RSTS_HALT: u32 = 0x555;

pub fn init(method: PowerMethod, pm_block: Option<usize>) {
    USE_SMC.store(matches!(method, PowerMethod::PsciSmc), Ordering::Relaxed);
    let pm = match method {
        PowerMethod::Bcm2835Pm { base } => Some(base),
        _ => pm_block,
    };
    PM.store(pm.unwrap_or(0), Ordering::Relaxed);
    USE_PM.store(matches!(method, PowerMethod::Bcm2835Pm { .. }), Ordering::Relaxed);
}

/// The PM block is there (its watchdog: `arch::watchdog`).
pub(super) fn has_pm() -> bool {
    PM.load(Ordering::Relaxed) != 0
}

/// Whether PSCI is there (CPU_OFF, AFFINITY_INFO, CPU_ON); without it
/// the PM block is (`arch::watchdog`).
pub(super) fn has_psci() -> bool {
    !USE_PM.load(Ordering::Relaxed)
}

pub(super) fn pm_read(offset: usize) -> u32 {
    let addr = PM.load(Ordering::Relaxed) + offset;
    // SAFETY: the PM block from the device tree, mapped as device memory
    // (boot map, then mm::mmu from BootInfo::mmio); written only by the
    // power paths, which do not return, and `arch::watchdog` (RSTC and
    // WDOG, under its owner's lock).
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

pub(super) fn pm_write(offset: usize, value: u32) {
    let addr = PM.load(Ordering::Relaxed) + offset;
    // SAFETY: as in `pm_read`.
    unsafe { core::ptr::write_volatile(addr as *mut u32, value) }
}

/// A full reset by the PM watchdog after 10 ticks (about 150 us).
fn pm_restart() -> ! {
    pm_write(PM_WDOG, PM_PASSWORD | (10 & PM_WDOG_TIME_SET));
    let rstc = pm_read(PM_RSTC) & PM_RSTC_WRCFG_CLR;
    pm_write(PM_RSTC, rstc | PM_PASSWORD | PM_RSTC_WRCFG_FULL_RESET);
    loop {
        core::hint::spin_loop();
    }
}

/// PSCI conduit: SMC (secure monitor) or HVC (hypervisor).
pub(super) fn uses_smc() -> bool {
    USE_SMC.load(Ordering::Relaxed)
}

/// A PSCI call (SMC64/HVC64 convention) through the platform's conduit:
/// function `fid` with up to three arguments; the return value in x0.
pub(super) fn psci(fid: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let ret: i64;
    if USE_SMC.load(Ordering::Relaxed) {
        // SAFETY: a PSCI call to the secure monitor; callers pass functions
        // that only affect power state (CPU_OFF, AFFINITY_INFO).
        unsafe {
            asm!("smc #0", inlateout("x0") fid as i64 => ret, inlateout("x1") a1 => _, inlateout("x2") a2 => _, inlateout("x3") a3 => _, options(nostack))
        };
    } else {
        // SAFETY: as above, through the hypervisor.
        unsafe {
            asm!("hvc #0", inlateout("x0") fid as i64 => ret, inlateout("x1") a1 => _, inlateout("x2") a2 => _, inlateout("x3") a3 => _, options(nostack))
        };
    }
    ret
}

/// Reset the machine (PSCI SYSTEM_RESET, or the PM watchdog).
pub fn reset() -> ! {
    if !has_psci() {
        pm_restart();
    }
    if USE_SMC.load(Ordering::Relaxed) {
        // SAFETY: PSCI SYSTEM_RESET via the secure monitor; does not return on success.
        unsafe { asm!("smc #0", in("x0") SYSTEM_RESET, options(nomem, nostack)) };
    } else {
        // SAFETY: PSCI SYSTEM_RESET via the hypervisor; does not return on success.
        unsafe { asm!("hvc #0", in("x0") SYSTEM_RESET, options(nomem, nostack)) };
    }
    loop {
        core::hint::spin_loop();
    }
}

/// No power button handled yet (QEMU `virt` signals it on PL061 GPIO
/// line 3, boards differ).
pub fn button_init() -> Result<&'static str, &'static str> {
    Err("not handled on aarch64")
}

pub fn button_pressed() -> bool {
    false
}

/// Power the machine off. In QEMU this exits the emulator. Without PSCI
/// the Pi cannot cut its power: it resets into the firmware's halt
/// (boot partition 63), as Linux's power-off does there.
pub fn off() -> ! {
    if !has_psci() {
        pm_write(PM_RSTS, pm_read(PM_RSTS) | PM_PASSWORD | PM_RSTS_HALT);
        pm_restart();
    }
    if USE_SMC.load(Ordering::Relaxed) {
        // SAFETY: PSCI SYSTEM_OFF via the secure monitor; does not return on success.
        unsafe { asm!("smc #0", in("x0") SYSTEM_OFF, options(nomem, nostack)) };
    } else {
        // SAFETY: PSCI SYSTEM_OFF via the hypervisor; does not return on success.
        unsafe { asm!("hvc #0", in("x0") SYSTEM_OFF, options(nomem, nostack)) };
    }
    loop {
        core::hint::spin_loop();
    }
}
