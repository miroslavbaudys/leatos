//! The interrupt controller: GICv3 (`gicv3`, QEMU `virt` default) or GICv2
//! (`gicv2`, GIC-400: Raspberry Pi 4 / CM4, QEMU `gic-version=2`), chosen
//! once by `init` from the device tree. Both route SPIs to the core that
//! enables them, use SGI 0 as the wake/stop IPI and one default priority.

use crate::irq::Trigger;
use crate::platform::{BootInfo, IrqChipInfo};
use core::sync::atomic::{AtomicBool, Ordering};

use super::{gicv2, gicv3};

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

/// MSI-X isn't used on aarch64 (QEMU virt routes INTx through the GIC;
/// MSI would need the GICv3 ITS or GICv2m).
pub fn msi_vector(_n: usize) -> Option<u32> {
    None
}

/// Device vectors [`msi_vector`] hands out: none.
pub const MSI_VECTOR_COUNT: usize = 0;

pub fn msi_message(_vector: u32, _core: usize) -> Option<(u64, u32)> {
    None
}

pub fn attach_msix(_vector: u32, _entry: crate::mmio::Region) {
    unreachable!("aarch64: msi_message() is None, so MSI-X is never attached")
}

/// Enable an interrupt. SPIs (>= 32) are routed to this core with `trigger`.
pub fn enable(intid: u32, trigger: Trigger) {
    assert!((intid as usize) < MAX_INTID);
    if v2() {
        gicv2::enable(intid, trigger)
    } else {
        gicv3::enable(intid, trigger)
    }
}

/// Disable an interrupt. Safe to call from IRQ context.
pub fn disable(intid: u32) {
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
