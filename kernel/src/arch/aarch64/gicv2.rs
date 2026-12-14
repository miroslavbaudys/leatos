//! GICv2 interrupt controller (GIC-400 on the Raspberry Pi 4 / CM4, QEMU
//! `virt` with `gic-version=2`): distributor (GICD) and the memory-mapped
//! CPU interface (GICC), banked per core.
//!
//! Interrupt groups are left as the firmware set them, as Linux does:
//! without security extensions (QEMU) everything is Group 0, signalled as
//! IRQ (GICC_CTLR.FIQEn clear); in the non-secure view firmware made them
//! Group 1 and bit 0 of both CTLRs enables exactly that group.
//!
//! Locking as in `gicv3`: the distributor only with IRQs masked
//! (`with_gic`). The CPU interface is banked per core, so `ack` / `eoi` use
//! it without a lock.

use super::irqchip::{IPI_INTID, MAX_INTID};
use crate::irq::Trigger;
use crate::mmio::Region;
use crate::println;
use core::arch::asm;
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use spin::Mutex;

// Distributor registers
const GICD_SIZE: usize = 0x1000;
const GICD_CTLR: usize = 0x000;
const GICD_TYPER: usize = 0x004;
const GICD_ISENABLER: usize = 0x100;
const GICD_ISACTIVER: usize = 0x300;
const GICD_ICENABLER: usize = 0x180;
const GICD_ICPENDR: usize = 0x280;
const GICD_ICACTIVER: usize = 0x380;
const GICD_IPRIORITYR: usize = 0x400;
const GICD_ITARGETSR: usize = 0x800;
const GICD_ICFGR: usize = 0xc00;
const GICD_SGIR: usize = 0xf00;

// CPU interface registers
const GICC_CTLR: usize = 0x000;
const GICC_PMR: usize = 0x004;
const GICC_BPR: usize = 0x008;
const GICC_IAR: usize = 0x00c;
const GICC_EOIR: usize = 0x010;
const GICC_RPR: usize = 0x014;
const GICC_APR: usize = 0x0d0;
/// GICC_RPR with no interrupt active.
const RPR_IDLE: u32 = 0xff;

/// Default priority for every interrupt (lower = more urgent; PMR 0xff).
const DEFAULT_PRIO: u32 = 0xa0a0_a0a0;

struct Gic {
    gicd: Region,
    lines: usize,
}

static GIC: Mutex<Option<Gic>> = Mutex::new(None);

/// The CPU interface's base (same address on every core, banked).
static GICC: AtomicUsize = AtomicUsize::new(0);

/// Each core's CPU interface bit (GICD_ITARGETSR, SGI target list).
static CPU_MASK: [AtomicU8; crate::smp::MAX_CORES] =
    [const { AtomicU8::new(0) }; crate::smp::MAX_CORES];

/// Run `f` on the distributor with IRQs masked (module doc).
fn with_gic<R>(f: impl FnOnce(&mut Gic) -> R) -> R {
    let was_enabled = super::cpu::irqs_enabled();
    super::cpu::irq_disable();
    let r = f(GIC.lock().as_mut().expect("gic: not initialised"));
    if was_enabled {
        super::cpu::irq_enable();
    }
    r
}

fn gicc_read(offset: usize) -> u32 {
    let addr = GICC.load(Ordering::Relaxed) + offset;
    // SAFETY: GICC is the CPU interface `init` mapped as device memory
    // (mm::mmu) and checked non-zero; its registers are banked per core,
    // so this read touches only this core's interface.
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

fn gicc_write(offset: usize, value: u32) {
    let addr = GICC.load(Ordering::Relaxed) + offset;
    // SAFETY: as in `gicc_read`, for a write to this core's interface.
    unsafe { core::ptr::write_volatile(addr as *mut u32, value) }
}

impl Gic {
    /// This core's CPU interface bit: the banked GICD_ITARGETSR0..7 read
    /// back this core's mask (as Linux's `gic_get_cpumask`); zero on a
    /// uniprocessor GIC, where everything goes to the one core.
    fn cpu_mask(&mut self) -> u8 {
        for i in (0..32).step_by(4) {
            let v = self.gicd.read32(GICD_ITARGETSR + i);
            let m = (v | v >> 8 | v >> 16 | v >> 24) as u8;
            if m != 0 {
                return m;
            }
        }
        1
    }

    fn init_distributor(&mut self, mask: u8) {
        self.gicd.write32(GICD_CTLR, 0);
        // SPIs (32..): disabled, not pending, not active (an in-RAM
        // upgrade may leave one active, see gicv3), default priority,
        // level, routed to this core.
        for i in (32..self.lines).step_by(32) {
            self.gicd.write32(GICD_ICENABLER + i / 8, 0xffff_ffff);
            self.gicd.write32(GICD_ICPENDR + i / 8, 0xffff_ffff);
            self.gicd.write32(GICD_ICACTIVER + i / 8, 0xffff_ffff);
        }
        let targets = u32::from_ne_bytes([mask; 4]);
        for i in (32..self.lines).step_by(4) {
            self.gicd.write32(GICD_IPRIORITYR + i, DEFAULT_PRIO);
            self.gicd.write32(GICD_ITARGETSR + i, targets);
        }
        for i in (32..self.lines).step_by(16) {
            self.gicd.write32(GICD_ICFGR + i / 4, 0);
        }
        self.gicd.write32(GICD_CTLR, 1);
    }

    /// This core's banked part: SGIs and PPIs (0..32). Ends what the
    /// previous kernel left active on this core first: before a kexec the
    /// stop IPI's handler parks each secondary without an EOI (`smp::park`
    /// -> PSCI `CPU_OFF`), and unlike GICv3's CPU_ON nothing resets a GICv2
    /// CPU interface, so its running priority stayed at the IPI's and no
    /// interrupt of that priority reached the core again (the watchdog
    /// found core 1 stalled after an in-RAM upgrade on 4 cores).
    fn init_banked(&mut self) {
        let active = self.gicd.read32(GICD_ISACTIVER);
        for i in (0..32).filter(|i| active & (1 << i) != 0) {
            if i < 16 {
                // An SGI's EOI names its source core (unknown): try each.
                for src in 0..8 {
                    gicc_write(GICC_EOIR, src << 10 | i);
                }
            } else {
                gicc_write(GICC_EOIR, i);
            }
        }
        // And the priority bookkeeping, as Linux's gic_cpu_init does.
        for i in 0..4 {
            gicc_write(GICC_APR + i * 4, 0);
        }
        let rpr = gicc_read(GICC_RPR) & 0xff;
        if rpr != RPR_IDLE {
            println!("  irqchip         : GICv2 running priority {rpr:#x} left active");
        }
        self.gicd.write32(GICD_ICENABLER, 0xffff_ffff);
        self.gicd.write32(GICD_ICPENDR, 0xffff_ffff);
        // Not active: the stop IPI's handler may have parked this core in
        // the old kernel (gicv3's redistributor note).
        self.gicd.write32(GICD_ICACTIVER, 0xffff_ffff);
        for i in (0..32).step_by(4) {
            self.gicd.write32(GICD_IPRIORITYR + i, DEFAULT_PRIO);
        }
    }

    fn set_enabled(&mut self, intid: u32, on: bool) {
        let i = intid as usize;
        let reg = if on { GICD_ISENABLER } else { GICD_ICENABLER };
        self.gicd.write32(reg + (i / 32) * 4, 1 << (i % 32));
    }
}

fn init_cpu_interface() {
    gicc_write(GICC_PMR, 0xff); // accept all priorities
    gicc_write(GICC_BPR, 0); // no priority grouping
    gicc_write(GICC_CTLR, 1);
}

pub(super) fn init(gicd: usize, gicc: usize) {
    assert!(gicc != 0, "gic: no CPU interface");
    // SAFETY: the distributor is device memory from the DTB, mapped by
    // mm::mmu, and owned exclusively by this module from here on.
    let mut d = unsafe { Region::new(gicd, GICD_SIZE) };
    // The CPU interface (GICC_SIZE bytes, mapped by mm::mmu) is used
    // through its base directly: banked per core, so no lock (`gicc_read`).
    GICC.store(gicc, Ordering::Relaxed);
    let lines = (((d.read32(GICD_TYPER) & 0x1f) as usize + 1) * 32).min(MAX_INTID);
    super::smp::set_boot_mpidr(super::cpu::hw_core_id());
    let mut gic = Gic { gicd: d, lines };
    let mask = gic.cpu_mask();
    CPU_MASK[0].store(mask, Ordering::Relaxed);
    gic.init_distributor(mask);
    gic.init_banked();
    *GIC.lock() = Some(gic);
    init_cpu_interface();
    println!("  irqchip         : GICv2 up, {lines} lines, cpu interface {gicc:#x}");
}

/// Bring up this (secondary) core's banked registers and CPU interface.
pub(super) fn init_secondary() {
    let core = super::cpu::core_id();
    with_gic(|g| {
        let mask = g.cpu_mask();
        // GICv2 has 8 CPU interfaces; a core without one gets no IPIs.
        assert!(
            mask != 0 && core < 8,
            "gic: core {core} has no GICv2 CPU interface"
        );
        CPU_MASK[core].store(mask, Ordering::Relaxed);
        g.init_banked();
    });
    init_cpu_interface();
}

/// Send the wake/stop IPI (SGI 0) to `core`.
pub(super) fn send_ipi(core: usize) {
    let mask = CPU_MASK[core].load(Ordering::Relaxed) as u32;
    // SAFETY: a barrier only: earlier stores become visible to the target
    // core before the SGI (a device write) can reach it.
    unsafe { asm!("dsb ishst", options(nostack, preserves_flags)) };
    with_gic(|g| g.gicd.write32(GICD_SGIR, mask << 16 | IPI_INTID));
}

/// Enable an interrupt. SPIs (>= 32) are routed to this core with `trigger`.
pub(super) fn enable(intid: u32, trigger: Trigger) {
    let core = super::cpu::core_id();
    with_gic(|g| {
        let i = intid as usize;
        if i >= 32 {
            let cfg = GICD_ICFGR + (i / 16) * 4;
            let bit = 1 << ((i % 16) * 2 + 1);
            g.gicd.modify32(cfg, |v| match trigger {
                Trigger::Edge => v | bit,
                Trigger::Level => v & !bit,
            });
            let mask = CPU_MASK[core].load(Ordering::Relaxed) as u32;
            let shift = (i % 4) * 8;
            g.gicd.modify32(GICD_ITARGETSR + (i & !3), |v| {
                v & !(0xff << shift) | mask << shift
            });
        }
        g.set_enabled(intid, true);
    });
}

/// Disable an interrupt. Safe to call from IRQ context.
pub(super) fn disable(intid: u32) {
    with_gic(|g| g.set_enabled(intid, false));
}

/// Acknowledge the highest-priority pending interrupt (raw GICC_IAR value:
/// the source core of an SGI in bits 10..13, needed again by [`eoi`]).
#[inline]
pub(super) fn ack() -> u32 {
    gicc_read(GICC_IAR)
}

/// End of interrupt for a value returned by [`ack`].
#[inline]
pub(super) fn eoi(iar: u32) {
    gicc_write(GICC_EOIR, iar);
}
