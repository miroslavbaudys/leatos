//! Clock = TSC; deadlines = local APIC timer in one-shot mode.
//!
//! The TSC frequency comes from CPUID when the CPU or hypervisor states it
//! (the hypervisor's timing leaf 0x4000_0010, then leaf 0x15), else from
//! the 8254 PIT (channel 2, 10 ms windows, each bracketed; the tightest
//! of 5, see [`pit_window`]), which is measured anyway as
//! a cross-check shown on the boot line (before the command line is known:
//! `timer::init_clock` runs first); the local APIC timer frequency is calibrated against the TSC. TSC-deadline
//! mode is not used: the apu4's AMD GX-412TC doesn't have it, and one-shot
//! counts work everywhere. A deadline further away than the 32-bit counter
//! reaches fires early; `crate::timer` then simply re-arms.

use super::irqchip::{TIMER_CURRENT, TIMER_INITIAL, with_lapic};
use super::port::{inb, outb};
use core::arch::x86_64::_rdtsc;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Once;

/// The TSC frequency, where it came from, and the PIT's measurement.
static TSC_HZ: Once<(u64, &'static str, u64)> = Once::new();
static LAPIC_HZ: AtomicU64 = AtomicU64::new(0);

const PIT_HZ: u64 = 1_193_182;
const PIT_COUNT: u64 = PIT_HZ / 100; // 10 ms

/// PIT windows measured; the one known most tightly is used.
const PIT_WINDOWS: usize = 5;

/// Busy-wait 10 ms on PIT channel 2 and bracket it in TSC ticks: the
/// window's length lies in `(min, max)`. Both edges are bracketed, the
/// start by reads around the write that starts the count, the end by the
/// read before the last poll that saw the output low and the read after
/// the poll that saw it high. A vCPU held up at either edge (TCG, a busy
/// host) widens the bracket instead of biasing the length: taking the
/// shortest window, as before 2026-12-03, picked exactly the ones whose
/// start was read late (the router's clock then ran up to 0.17 % fast,
/// x86_64 TCG with 4 cores).
fn pit_window() -> (u64, u64) {
    // Gate channel 2 on, speaker off; mode 0 (interrupt on terminal count).
    outb(0x61, (inb(0x61) & !0x02) | 0x01);
    outb(0x43, 0xb0);
    outb(0x42, PIT_COUNT as u8);
    let start_lo = ticks_ordered();
    outb(0x42, (PIT_COUNT >> 8) as u8); // the count starts here
    let start_hi = ticks_ordered();
    let mut low_at = start_hi;
    loop {
        let t = ticks_ordered();
        if inb(0x61) & 0x20 != 0 {
            let end_hi = ticks_ordered();
            // Went high after the last poll that saw it low began (`low_at`).
            return (low_at.saturating_sub(start_hi), end_hi - start_lo);
        }
        low_at = t;
        core::hint::spin_loop();
    }
}

/// The TSC frequency against the PIT: the window with the narrowest
/// bracket of [`PIT_WINDOWS`], at its midpoint.
fn pit_hz() -> u64 {
    let (lo, hi) = (0..PIT_WINDOWS)
        .map(|_| pit_window())
        .min_by_key(|&(lo, hi)| hi - lo)
        .unwrap_or((1, 1));
    (lo + hi) / 2 * PIT_HZ / PIT_COUNT
}

/// A stated TSC frequency is believed only within this range.
fn plausible(hz: u64) -> bool {
    (100_000_000..=10_000_000_000).contains(&hz)
}

/// The TSC frequency as CPUID states it, and from which leaf. A VM's
/// PIT-based calibration is at the mercy of vCPU scheduling; a stated
/// frequency is exact.
fn cpuid_hz() -> Option<(u64, &'static str)> {
    use super::cpu::{cpuid, hypervisor};
    // The hypervisor timing leaf (VMware's convention, followed by KVM /
    // QEMU, `vmware-cpuid-freq`): EAX = TSC kHz. Present only when the
    // hypervisor leaf range reaches it.
    if hypervisor() && cpuid(0x4000_0000).eax >= 0x4000_0010 {
        let hz = u64::from(cpuid(0x4000_0010).eax) * 1000;
        if plausible(hz) {
            return Some((hz, "CPUID 0x40000010"));
        }
    }
    // Time Stamp Counter and core crystal clock (Intel): TSC = crystal Hz
    // (ECX) x EBX / EAX; ECX 0 means the crystal is not stated.
    if cpuid(0).eax >= 0x15 {
        let r = cpuid(0x15);
        if r.eax != 0 && r.ebx != 0 && r.ecx != 0 {
            let hz = u64::from(r.ecx) * u64::from(r.ebx) / u64::from(r.eax);
            if plausible(hz) {
                return Some((hz, "CPUID 0x15"));
            }
        }
    }
    None
}

fn calibrate() -> (u64, &'static str, u64) {
    let pit = pit_hz();
    match cpuid_hz() {
        Some((hz, source)) => (hz, source, pit),
        None => (pit, "PIT", pit),
    }
}

/// TSC frequency in Hz (determined on first use).
pub fn frequency() -> u64 {
    TSC_HZ.call_once(calibrate).0
}

/// Where [`frequency`] came from, and the PIT's own measurement (Hz) as a
/// cross-check (the boot line `timer`).
pub fn frequency_source() -> (&'static str, Option<u64>) {
    let &(_, source, pit) = TSC_HZ.call_once(calibrate);
    (source, Some(pit))
}

#[inline]
pub fn ticks() -> u64 {
    // SAFETY: RDTSC has no side effects (an unsafe intrinsic only by convention).
    unsafe { _rdtsc() }
}

/// `ticks` read only after every earlier instruction has completed (LFENCE,
/// then RDTSC: RDTSC alone may execute early), for comparing counters across
/// cores (`smp`'s counter check). Not for hot paths.
#[inline]
pub fn ticks_ordered() -> u64 {
    // SAFETY: LFENCE only waits for earlier instructions to complete; no
    // memory or register effects (the target has no SSE2 for `_mm_lfence`).
    unsafe { core::arch::asm!("lfence", options(nostack, preserves_flags)) };
    ticks()
}

/// Measure the local APIC timer against the TSC (APIC initialised, IRQs off).
pub(super) fn calibrate_lapic() {
    let window = frequency() / 100; // 10 ms
    let start = with_lapic(|r| {
        r.write32(TIMER_INITIAL, u32::MAX);
        ticks()
    });
    while ticks() - start < window {
        core::hint::spin_loop();
    }
    let left = with_lapic(|r| {
        let left = r.read32(TIMER_CURRENT);
        r.write32(TIMER_INITIAL, 0);
        left
    });
    LAPIC_HZ.store((u32::MAX - left) as u64 * 100, Ordering::Relaxed);
}

pub(super) fn lapic_hz() -> u64 {
    LAPIC_HZ.load(Ordering::Relaxed)
}

/// Arm a one-shot interrupt at TSC value `deadline` (past = immediately).
pub fn set_deadline(deadline: u64) {
    let delta = deadline.saturating_sub(ticks()) as u128;
    let counts = delta * lapic_hz() as u128 / frequency() as u128;
    let counts = counts.clamp(1, u32::MAX as u128) as u32;
    with_lapic(|r| r.write32(TIMER_INITIAL, counts));
}

pub fn stop() {
    with_lapic(|r| r.write32(TIMER_INITIAL, 0));
}

pub fn mask_from_irq() {
    // One-shot: the timer is already idle after firing.
}
