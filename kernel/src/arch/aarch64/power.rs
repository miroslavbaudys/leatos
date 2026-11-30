//! PSCI power control.

use crate::platform::PowerMethod;
use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

const SYSTEM_OFF: u64 = 0x8400_0008;
const SYSTEM_RESET: u64 = 0x8400_0009;
pub(super) const CPU_OFF: u64 = 0x8400_0002;
/// AFFINITY_INFO (SMC64): 0 = on, 1 = off, 2 = on pending.
pub(super) const AFFINITY_INFO: u64 = 0xc400_0004;
static USE_SMC: AtomicBool = AtomicBool::new(false);

pub fn init(method: PowerMethod) {
    USE_SMC.store(matches!(method, PowerMethod::PsciSmc), Ordering::Relaxed);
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

/// Reset the machine (PSCI SYSTEM_RESET).
pub fn reset() -> ! {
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

/// Power the machine off. In QEMU this exits the emulator.
pub fn off() -> ! {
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
