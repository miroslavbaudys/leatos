//! Clock = TSC; deadlines = local APIC timer in one-shot mode.
//!
//! The TSC frequency comes from CPUID when the CPU or hypervisor states it
//! (the hypervisor's timing leaf 0x4000_0010, then leaf 0x15, then KVM's
//! paravirtual clock, see [`kvmclock_hz`]), else from
//! the 8254 PIT (channel 2, 10 ms windows, each bracketed; the tightest
//! of 5, see [`pit_window`]), which is measured anyway, where there is one, as
//! a cross-check shown on the boot line (before the command line is known:
//! `timer::init_clock` runs first); the local APIC timer frequency is calibrated against the TSC. TSC-deadline
//! mode is not used: the apu4's AMD GX-412TC doesn't have it, and one-shot
//! counts work everywhere. A deadline further away than the 32-bit counter
//! reaches fires early; `crate::timer` then simply re-arms.

use super::irqchip::{TIMER_CURRENT, TIMER_INITIAL, with_lapic};
use super::port::{inb, outb};
use core::arch::asm;
use core::arch::x86_64::_rdtsc;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use spin::Once;

/// The TSC frequency, where it came from, and the PIT's measurement.
static TSC_HZ: Once<(u64, &'static str, Option<u64>)> = Once::new();
static LAPIC_HZ: AtomicU64 = AtomicU64::new(0);

const PIT_HZ: u64 = 1_193_182;
const PIT_COUNT: u64 = PIT_HZ / 100; // 10 ms

/// Give a PIT window up after so many TSC ticks: 40 ms at 10 GHz (the
/// fastest `plausible` TSC), 400 ms at 1 GHz.
const PIT_GIVE_UP: u64 = 400_000_000;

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
/// x86_64 TCG with 4 cores). `None`: the count never ended. Firmware
/// may gate the 8254's clock (newer Intel PCs) and a VM may have none; this
/// runs before the console, so waiting on would be a silent hang.
fn pit_window() -> Option<(u64, u64)> {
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
            return Some((low_at.saturating_sub(start_hi), end_hi - start_lo));
        }
        if t.saturating_sub(start_hi) > PIT_GIVE_UP {
            return None;
        }
        low_at = t;
        core::hint::spin_loop();
    }
}

/// The TSC frequency against the PIT: the window with the narrowest
/// bracket of [`PIT_WINDOWS`], at its midpoint. `None` without a PIT: port
/// 0x61 then reads as all ones (a window of no length) or never changes.
fn pit_hz() -> Option<u64> {
    let (lo, hi) = (0..PIT_WINDOWS)
        .filter_map(|_| pit_window())
        .min_by_key(|&(lo, hi)| hi - lo)?;
    Some((lo + hi) / 2 * PIT_HZ / PIT_COUNT).filter(|&hz| plausible(hz))
}

/// The processor's base frequency (CPUID 0x16, Intel, in MHz), which is the
/// TSC's nominal one: only where neither the exact leaves nor a PIT help.
fn base_hz() -> Option<u64> {
    use super::cpu::cpuid;
    let mhz = if cpuid(0).eax >= 0x16 { cpuid(0x16).eax & 0xffff } else { 0 };
    Some(u64::from(mhz) * 1_000_000).filter(|&hz| plausible(hz))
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

/// KVM's per-vCPU time information (`pvclock_vcpu_time_info`, 32 bytes),
/// which KVM writes into guest memory at the address given to
/// `MSR_KVM_SYSTEM_TIME_NEW`. Atomics, as the hypervisor writes it behind
/// the compiler's back (like a device doing DMA); only `version`, the
/// multiplier and the shift are read.
#[repr(C, align(64))]
struct PvClock {
    /// Odd while KVM updates the record.
    version: AtomicU32,
    _pad0: AtomicU32,
    _tsc_timestamp: AtomicU64,
    _system_time: AtomicU64,
    /// ns = ((tsc delta) shifted by `tsc_shift`) × mul / 2^32.
    tsc_to_system_mul: AtomicU32,
    /// Byte 0: `tsc_shift` (i8); byte 1: flags; 2 bytes padding.
    shift_flags: AtomicU32,
}

static PVCLOCK: PvClock = PvClock {
    version: AtomicU32::new(0),
    _pad0: AtomicU32::new(0),
    _tsc_timestamp: AtomicU64::new(0),
    _system_time: AtomicU64::new(0),
    tsc_to_system_mul: AtomicU32::new(0),
    shift_flags: AtomicU32::new(0),
};

const MSR_KVM_SYSTEM_TIME_NEW: u32 = 0x4b56_4d01;

/// Point KVM's clock record at [`PVCLOCK`] (`on`) or stop KVM from writing
/// it. Taking nothing but this static keeps the hypervisor's writes inside
/// memory that exists for them.
fn kvmclock_msr(on: bool) {
    // RAM is identity-mapped (VA == PA, `mm::dma`), so the static's address
    // is its guest-physical address. Bit 0 enables.
    let value = if on { (&raw const PVCLOCK) as u64 | 1 } else { 0 };
    // SAFETY: the caller checked KVM_FEATURE_CLOCKSOURCE2, so the MSR
    // exists; its only effect is that KVM writes 32 bytes to `PVCLOCK`
    // (a static of atomics, 64-byte aligned so it never crosses a page),
    // or stops doing so.
    unsafe {
        asm!("wrmsr", in("ecx") MSR_KVM_SYSTEM_TIME_NEW, in("eax") value as u32,
             in("edx") (value >> 32) as u32, options(nostack, preserves_flags))
    };
}

/// The TSC frequency as KVM's paravirtual clock (kvmclock) states it:
/// KVM derives `tsc_to_system_mul` from the vCPU's TSC rate in kHz, the
/// same number QEMU puts in CPUID 0x4000_0010, but kvmclock is offered
/// without invariant TSC (Proxmox's default CPU), so the PIT is not needed
/// there. Read once on the boot core and switched off at once: left on,
/// KVM would keep writing the record into memory that belongs to whatever
/// kernel a kexec upgrade starts next (Linux disables it for that reason).
fn kvmclock_hz() -> Option<u64> {
    use super::cpu::{cpuid, kvm};
    const CLOCKSOURCE2: u32 = 1 << 3; // KVM_FEATURE_CLOCKSOURCE2
    if !kvm() {
        return None;
    }
    // The KVM leaves sit at 0x4000_0000, or at 0x4000_0100 when Hyper-V's
    // are presented first.
    let base = [0x4000_0000, 0x4000_0100].into_iter().find(|&b| {
        let r = cpuid(b);
        (r.ebx, r.ecx, r.edx) == (0x4b4d_564b, 0x564b_4d56, 0x0000_004d)
    })?;
    if cpuid(base + 1).eax & CLOCKSOURCE2 == 0 {
        return None;
    }
    kvmclock_msr(true);
    // KVM fills the record before the vCPU resumes after the MSR write;
    // wait boundedly for an even, non-zero version anyway, then read it
    // consistently (same even version before and after).
    let mut read = None;
    for _ in 0..1_000_000 {
        let v = PVCLOCK.version.load(Ordering::Acquire);
        if v != 0 && v & 1 == 0 {
            let mul = PVCLOCK.tsc_to_system_mul.load(Ordering::Acquire);
            let shift = PVCLOCK.shift_flags.load(Ordering::Acquire) as u8 as i8;
            if PVCLOCK.version.load(Ordering::Acquire) == v {
                read = Some((mul, shift));
                break;
            }
        }
        core::hint::spin_loop();
    }
    kvmclock_msr(false);
    let (mul, shift) = read?;
    if mul == 0 || !(-31..=31).contains(&shift) {
        return None;
    }
    // Linux's `pvclock_tsc_khz`: Hz = 10^9 × 2^32 / mul, shifted back.
    let hz = (1_000_000_000u64 << 32) / u64::from(mul);
    let hz = if shift < 0 { hz << -shift } else { hz >> shift };
    // KVM's source is kHz; the multiplier's rounding is below 1 Hz.
    let hz = (hz + 500) / 1000 * 1000;
    plausible(hz).then_some(hz)
}

fn calibrate() -> (u64, &'static str, Option<u64>) {
    let pit = pit_hz();
    let stated = cpuid_hz().or_else(|| kvmclock_hz().map(|hz| (hz, "kvmclock")));
    match stated {
        Some((hz, source)) => (hz, source, pit),
        None => match (pit, base_hz()) {
            (Some(hz), _) => (hz, "PIT", pit),
            (None, Some(hz)) => (hz, "CPUID 0x16", None),
            (None, None) => {
                // Before the console: set it up, or nobody learns why.
                super::console::init(None);
                panic!("timer: no clock to measure the TSC with: no PIT, and CPUID does not state its frequency")
            }
        },
    }
}

/// TSC frequency in Hz (determined on first use).
pub fn frequency() -> u64 {
    TSC_HZ.call_once(calibrate).0
}

/// Each core has its own TSC.
pub const ONE_COUNTER: bool = false;

/// Where [`frequency`] came from, and the PIT's own measurement (Hz) as a
/// cross-check, if there is a PIT (the boot line `timer`).
pub fn frequency_source() -> (&'static str, Option<u64>) {
    let &(_, source, pit) = TSC_HZ.call_once(calibrate);
    (source, pit)
}

#[inline]
pub fn ticks() -> u64 {
    // SAFETY: RDTSC has no side effects (an unsafe intrinsic only by convention).
    unsafe { _rdtsc() }
}

/// `ticks` read only after every earlier instruction has completed (RDTSC
/// alone may execute early), for comparing counters across cores (`smp`'s
/// counter check). LFENCE does it on Intel; on AMD only if firmware set
/// DE_CFG's bit 1, else MFENCE does (Linux's `MFENCE_RDTSC`): both, rather
/// than an MSR write a hypervisor may refuse. Not for hot paths.
#[inline]
pub fn ticks_ordered() -> u64 {
    // SAFETY: the fences only wait for earlier instructions to complete; no
    // memory or register effects (the target has no SSE2 for `_mm_lfence`).
    unsafe { core::arch::asm!("mfence", "lfence", options(nostack, preserves_flags)) };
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
