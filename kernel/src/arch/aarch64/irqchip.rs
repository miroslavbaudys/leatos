//! The interrupt controller: GICv3 (`gicv3`, QEMU `virt` default) or GICv2
//! (`gicv2`, GIC-400: Raspberry Pi 4 / CM4, QEMU `gic-version=2`), chosen
//! once by `init` from the device tree. Both route SPIs to the core that
//! enables them, use SGI 0 as the wake/stop IPI and one default priority.

use crate::irq::Trigger;
use crate::platform::{BootInfo, IrqChipInfo, PcieInfo};
use core::sync::atomic::{AtomicBool, Ordering};

use super::{gicv2, gicv3, msi};

/// The wake/stop IPI (`smp`): SGI 0.
pub const IPI_INTID: u32 = 0;

/// INTIDs 1020..=1023 are special (spurious); nothing at or above is used.
pub const MAX_INTID: usize = 1020;

/// Set once by `init` before any interrupt is enabled.
static V2: AtomicBool = AtomicBool::new(false);

fn v2() -> bool {
    V2.load(Ordering::Relaxed)
}

pub fn init(info: &BootInfo) {
    match info.irqchip {
        Some(IrqChipInfo::GicV3 {
            gicd,
            gicr,
            gicr_size,
        }) => gicv3::init(gicd, gicr, gicr_size),
        Some(IrqChipInfo::GicV2 { gicd, gicc }) => {
            V2.store(true, Ordering::Relaxed);
            gicv2::init(gicd, gicc);
        }
        _ => panic!("irqchip: no GICv2 or GICv3 in the device tree"),
    }
    msi::init(info.v2m);
}

/// Bring up this (secondary) core's part of the GIC.
pub fn init_secondary() {
    if v2() {
        gicv2::init_secondary()
    } else {
        gicv3::init_secondary()
    }
}

/// Send the wake/stop IPI (SGI 0) to `core`.
pub fn send_ipi(core: usize) {
    if v2() {
        gicv2::send_ipi(core)
    } else {
        gicv3::send_ipi(core)
    }
}

/// Device vectors [`msi_vector`] hands out at most (fewer, or none,
/// without a receiver).
pub const MSI_VECTOR_COUNT: usize = msi::VECTORS;

/// The PCIe host controller runs: start the MSI receiver inside it, if it
/// has one (BCM2711). Before any device's MSI-X is set up.
pub fn pcie_started(info: &PcieInfo) {
    msi::pcie_started(info);
}

pub use msi::{attach as attach_msix, message as msi_message, vector as msi_vector};

/// Enable an interrupt. SPIs (>= 32) are routed with `trigger` to this
/// core, or for MSI-X to the one its message was asked for.
pub fn enable(intid: u32, trigger: Trigger) {
    assert!((intid as usize) < MAX_INTID);
    let core = msi::core(intid).unwrap_or_else(super::cpu::core_id);
    // A message of the PCIe controller is no interrupt of the GIC's: that
    // has one line for them all.
    if let Some(line) = msi::line_to_enable(intid) {
        let trigger = if line == intid { trigger } else { Trigger::Level };
        if v2() {
            gicv2::enable(line, trigger, core)
        } else {
            gicv3::enable(line, trigger, core)
        }
    }
    msi::unmask(intid);
}

/// IRQ context: hand an acknowledged interrupt to `crate::irq`.
#[inline]
pub(super) fn deliver(intid: u32) {
    if !msi::deliver(intid) {
        crate::irq::dispatch(intid);
    }
}

/// Disable an interrupt. Safe to call from IRQ context.
pub fn disable(intid: u32) {
    if msi::mask(intid) {
        return;
    }
    if v2() {
        gicv2::disable(intid)
    } else {
        gicv3::disable(intid)
    }
}

/// Acknowledge the highest-priority pending interrupt: the raw value for
/// [`eoi`] and its INTID (GICv2 keeps an SGI's source core above bit 9).
#[inline]
pub(super) fn ack() -> (u32, u32) {
    if v2() {
        let iar = gicv2::ack();
        (iar, iar & 0x3ff)
    } else {
        let iar = gicv3::ack();
        (iar, iar & 0x00ff_ffff)
    }
}

/// End of interrupt for a raw value returned by [`ack`].
#[inline]
pub(super) fn eoi(iar: u32) {
    if v2() {
        gicv2::eoi(iar)
    } else {
        gicv3::eoi(iar)
    }
}
