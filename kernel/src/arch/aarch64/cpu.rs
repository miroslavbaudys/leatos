//! CPU state: exception level, interrupt masking, idle, halt.

use aarch64_cpu::registers::{CurrentEL, Read};
use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

/// Current exception level (0–3).
pub fn privilege_level() -> u8 {
    CurrentEL.read(CurrentEL::EL) as u8
}

/// This core's index (`smp`), kept in `TPIDR_EL1` (set by `boot.S`: 0 on
/// the boot core, the index passed to `CPU_ON` on the others).
#[inline]
pub fn core_id() -> usize {
    let v: u64;
    // SAFETY: reads a system register; no side effects.
    unsafe { asm!("mrs {}, tpidr_el1", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v as usize
}

/// This core's hardware ID: MPIDR affinity in the device tree's `reg`
/// layout (Aff2.Aff1.Aff0 in bits 0..24, Aff3 in bits 32..40).
pub fn hw_core_id() -> u64 {
    let m: u64;
    // SAFETY: reads a system register; no side effects.
    unsafe { asm!("mrs {}, mpidr_el1", out(reg) m, options(nomem, nostack, preserves_flags)) };
    m & 0xff_00ff_ffff
}

/// No CPU signature or microcode to report: firmware updates the cores
/// on Arm (the x86_64 one is printed by `smp::start`).
pub fn cpu_signature() -> Option<&'static str> {
    None
}

pub fn microcode_revision() -> Option<u32> {
    None
}

/// No CPU random instruction used yet (FEAT_RNG's RNDR would be the one;
/// Apple's cores under HVF lack it).
pub fn hw_random_source() -> Option<&'static str> {
    None
}

pub fn hw_random(_source: &'static str) -> Option<u64> {
    None
}

/// Unmask IRQs on this core.
#[inline]
pub fn irq_enable() {
    // SAFETY: only changes PSTATE.I. Not `nomem`: it ends a critical
    // section, so it must also be a compiler barrier (no load or store of
    // the section moves past it; Linux's "memory" clobber).
    unsafe { asm!("msr daifclr, #2", options(nostack)) };
}

/// Mask IRQs on this core.
#[inline]
pub fn irq_disable() {
    // SAFETY: only changes PSTATE.I. Not `nomem`, as in `irq_enable`.
    unsafe { asm!("msr daifset, #2", options(nostack)) };
}

/// Are IRQs currently unmasked?
#[inline]
pub fn irqs_enabled() -> bool {
    let daif: u64;
    // SAFETY: reading DAIF has no side effects.
    unsafe { asm!("mrs {}, daif", out(reg) daif, options(nomem, nostack)) };
    daif & (1 << 7) == 0
}

/// Order memory accesses against a DMA-capable device (descriptor writes
/// before the doorbell MMIO write; status read before the data it guards).
/// `dmb osh`: the outer-shareable domain includes the devices.
#[inline]
pub fn dma_barrier() {
    // SAFETY: a memory barrier; no other effect.
    unsafe { asm!("dmb osh", options(nostack, preserves_flags)) };
}

/// The smallest data cache line (`CTR_EL0.DminLine`), for cache maintenance
/// by address; a DMA buffer must be aligned to it (`net::packet::BUF_ALIGN`).
pub fn dcache_line() -> usize {
    let ctr: u64;
    // SAFETY: reads a read-only ID register; no other effect.
    unsafe { asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack, preserves_flags)) };
    4 << ((ctr >> 16) & 0xf)
}

/// Non-coherent DMA (docs/raspberry-pi.md step 4), before a device reads
/// `len` bytes at `ptr` (a frame to send): written back to the point of
/// coherency (`dc cvac`), then `dsb sy` so it lands before the doorbell.
/// `ptr` is the CPU's address, never the device's (`mm::dma::bus_addr`).
pub fn dma_to_device(ptr: *const u8, len: usize) {
    dcache_op(ptr as usize, len, false);
}

/// Non-coherent DMA, around a device writing `len` bytes at `ptr` (a
/// receive buffer): cleaned and invalidated (`dc civac`, never loses data),
/// once before the buffer is handed over (no dirty line may later be
/// evicted over what the device wrote) and once after the device is done
/// (lines fetched speculatively meanwhile hold stale bytes). Every line
/// the range touches must belong to the buffer, which nothing else writes
/// while the device owns it: buffers aligned to [`dcache_line`]
/// (`net::packet`'s slab).
pub fn dma_from_device(ptr: *const u8, len: usize) {
    dcache_op(ptr as usize, len, true);
}

fn dcache_op(addr: usize, len: usize, invalidate: bool) {
    if len == 0 {
        return;
    }
    let line = dcache_line();
    let mut a = addr & !(line - 1);
    while a < addr + len {
        if invalidate {
            // SAFETY: clean + invalidate of one line by VA; mapped memory
            // (the buffer), data is written back first, so nothing is lost.
            unsafe { asm!("dc civac, {}", in(reg) a, options(nostack, preserves_flags)) };
        } else {
            // SAFETY: clean of one line by VA: a write-back, no data change.
            unsafe { asm!("dc cvac, {}", in(reg) a, options(nostack, preserves_flags)) };
        }
        a += line;
    }
    // SAFETY: a barrier: the maintenance completes before later accesses
    // (the descriptor / doorbell writes, or reading the received bytes).
    unsafe { asm!("dsb sy", options(nostack, preserves_flags)) };
}

/// Sleep until an interrupt is pending (works even while IRQs are masked).
#[cfg_attr(feature = "idle-poll", allow(dead_code))]
pub fn wait_for_interrupt() {
    aarch64_cpu::asm::wfi();
}

/// Set by `smp::park_others` before an in-RAM upgrade: parked cores turn
/// themselves off, so the next kernel can start them again (PSCI CPU_ON
/// refuses a core that is still on).
pub(super) static PARK_OFF: AtomicBool = AtomicBool::new(false);

/// Stop this core: a core stopped by another (`smp::stop_others`) while
/// that one still reports and resets. It waits (`wfe`) until the machine
/// resets, or until [`PARK_OFF`] asks it to power off (PSCI CPU_OFF).
pub fn park() -> ! {
    irq_disable();
    loop {
        if PARK_OFF.load(Ordering::Acquire) {
            // Does not return on success (QEMU's HVF backend returns, and
            // then never restarts the core at the new kernel's entry:
            // docs/uefi-and-pie.md §4).
            super::power::psci(super::power::CPU_OFF, 0, 0, 0);
        }
        aarch64_cpu::asm::wfe();
    }
}


/// Stop forever. With the `smoke-test` feature, power off instead so an
/// automated QEMU run terminates.
pub fn halt() -> ! {
    #[cfg(feature = "smoke-test")]
    super::power::off();
    #[allow(unreachable_code)]
    loop {
        aarch64_cpu::asm::wfe();
    }
}
