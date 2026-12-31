//! Local APIC (xAPIC, MMIO) with the legacy 8259 PICs masked.
//!
//! Interrupt IDs are **vectors**: 32 = local APIC timer, 33 = wake/stop IPI,
//! 34 = COM1 (the serial console's RX), 35 = the PS/2 keyboard, 36 = COM2
//! (the guest agent), 48-63 = device MSI-X (`crate::pci`), 255 = spurious.
//! PCI INTx via the IOAPIC is not used: on PCs its routing needs the ACPI
//! `_PRT` (AML), while MSI-X works on every device leatos targets
//! (virtio-net, virtio-blk, igb). The IOAPIC entries in use are ISA IRQs the
//! MADT alone describes (interrupt source overrides): COM1's IRQ 4, COM2's
//! IRQ 3 and the keyboard's IRQ 1.
//!
//! Locking: the APIC is used from thread context (timer programming,
//! enable) and IRQ context (EOI, NAPI-style disable), so every access runs
//! with IRQs masked (`with_lapic`), so an interrupt never finds the lock
//! held by the code it interrupted.

use super::exceptions::{
    COM1_VECTOR, COM2_VECTOR, KBD_VECTOR, MSI_VECTORS, PIC_VECTORS, SPURIOUS_VECTOR, TIMER_VECTOR,
};
use super::port::{inb, outb};
use crate::irq::Trigger;
use crate::mmio::Region;
use crate::platform::{BootInfo, IrqChipInfo};
use crate::println;
use spin::Mutex;

const ID: usize = 0x020;
const VERSION: usize = 0x030;
const TPR: usize = 0x080;
const EOI: usize = 0x0b0;
const SVR: usize = 0x0f0;
const ESR: usize = 0x280;
const LVT_TIMER: usize = 0x320;
const LVT_LINT0: usize = 0x350;
const LVT_LINT1: usize = 0x360;
const LVT_ERROR: usize = 0x370;
pub(super) const TIMER_INITIAL: usize = 0x380;
pub(super) const TIMER_CURRENT: usize = 0x390;
const TIMER_DIVIDE: usize = 0x3e0;
const MASKED: u32 = 1 << 16;
const SVR_ENABLE: u32 = 1 << 8;

static LAPIC: Mutex<Option<Region>> = Mutex::new(None);
/// Device vectors [`msi_vector`] hands out (`MSI_VECTORS`).
pub const MSI_VECTOR_COUNT: usize = (*MSI_VECTORS.end() - *MSI_VECTORS.start() + 1) as usize;
/// MSI-X table entries per device vector (index = vector - 48).
static MSIX: Mutex<[Option<Region>; MSI_VECTOR_COUNT]> = Mutex::new([const { None }; MSI_VECTOR_COUNT]);
/// Local APIC ID of this CPU (MSI destination).
static APIC_ID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

const MSIX_CTRL: usize = 12;
const MSIX_MASKED: u32 = 1;

/// Run `f` on the local APIC with IRQs masked (see the module docs).
pub(super) fn with_lapic<R>(f: impl FnOnce(&mut Region) -> R) -> R {
    let was = super::cpu::irqs_enabled();
    super::cpu::irq_disable();
    let r = f(LAPIC.lock().as_mut().expect("lapic not initialised"));
    if was {
        super::cpu::irq_enable();
    }
    r
}

const PIC1: u16 = 0x20;
const PIC2: u16 = 0xa0;
const PIC_EOI: u8 = 0x20;

fn pic_wait() {
    outb(0x80, 0); // POST port: a short delay between PIC commands
}

fn remap_and_mask_pics() {
    let base = *PIC_VECTORS.start() as u8;
    for (port, icw2, icw3) in [(PIC1, base, 1 << 2), (PIC2, base + 8, 2)] {
        outb(port, 0x11); // ICW1: init, cascade, ICW4 follows
        pic_wait();
        outb(port + 1, icw2); // vector base
        pic_wait();
        outb(port + 1, icw3); // master: slave on IRQ 2; slave: cascade identity
        pic_wait();
        outb(port + 1, 0x01); // ICW4: 8086 mode
        pic_wait();
        outb(port + 1, 0xff); // mask all
    }
    // Clear anything the BIOS left in service.
    outb(PIC2, PIC_EOI);
    outb(PIC1, PIC_EOI);
}

/// A legacy PIC vector arrived (`irq` 0-15). A spurious IRQ 7/15 has no
/// in-service bit and takes no EOI from that PIC (a spurious IRQ 15 still
/// takes one from the master: the cascade IRQ 2 was acknowledged). Called
/// from the trap handler.
pub(super) fn legacy_pic_ack(irq: u8) {
    let (port, bit) = if irq < 8 {
        (PIC1, irq)
    } else {
        (PIC2, irq - 8)
    };
    outb(port, 0x0b); // OCW3: next read returns the in-service register
    let in_service = inb(port) & (1 << bit) != 0;
    if in_service {
        outb(port, PIC_EOI);
    }
    if irq >= 8 {
        outb(PIC1, PIC_EOI);
    }
}

pub fn init(info: &BootInfo) {
    let Some(IrqChipInfo::Apic { lapic, ioapics, .. }) = info.irqchip else {
        panic!("irqchip: no local APIC described");
    };
    // Every interrupt comes through the local APIC: remap the 8259 PICs
    // away from the CPU exception vectors (BIOS leaves them at 8-15, where
    // a spurious IRQ 7 looks like exception 15) and mask them.
    remap_and_mask_pics();
    mask_ioapics(&ioapics);
    // SAFETY: the MADT's local APIC page, mapped as device memory by
    // mm::mmu (PLATFORM_MMIO), owned exclusively by this module.
    *LAPIC.lock() = Some(unsafe { Region::new(lapic, 0x1000) });
    let (id, version) = setup_local();
    APIC_ID.store(id, core::sync::atomic::Ordering::Relaxed);
    APIC_IDS[0].store(id, core::sync::atomic::Ordering::Relaxed);
    super::timer::calibrate_lapic();
    println!(
        "  irqchip         : local APIC id {id}, version {version:#x}, timer {} MHz (8259 PICs masked)",
        super::timer::lapic_hz() / 1_000_000
    );
}

/// For the MSI receiver inside a PCIe controller (aarch64); here the local
/// APICs take every message.
pub fn pcie_started(_info: &crate::platform::PcieInfo) {}

/// The `n`-th device interrupt vector (MSI-X), if there is one.
pub fn msi_vector(n: usize) -> Option<u32> {
    let v = MSI_VECTORS.start() + n as u32;
    MSI_VECTORS.contains(&v).then_some(v)
}

/// MSI message for `vector`: fixed delivery, edge, physical destination =
/// the local APIC of `core` (online, or 0).
pub fn msi_message(vector: u32, core: usize) -> Option<(u64, u32)> {
    MSI_VECTORS.contains(&vector).then(|| {
        let id = APIC_IDS[core].load(core::sync::atomic::Ordering::Relaxed);
        (0xfee0_0000 | (id as u64) << 12, vector)
    })
}

/// Take ownership of the (masked) MSI-X table entry that raises `vector`.
pub fn attach_msix(vector: u32, entry: Region) {
    let i = (vector - MSI_VECTORS.start()) as usize;
    with_msix(|t| t[i] = Some(entry));
}

fn with_msix<R>(f: impl FnOnce(&mut [Option<Region>; MSI_VECTOR_COUNT]) -> R) -> R {
    let was = super::cpu::irqs_enabled();
    super::cpu::irq_disable();
    let r = f(&mut MSIX.lock());
    if was {
        super::cpu::irq_enable();
    }
    r
}

fn set_msix_mask(vector: u32, masked: bool) {
    let i = (vector - MSI_VECTORS.start()) as usize;
    with_msix(|t| {
        if let Some(e) = t[i].as_mut() {
            e.write32(MSIX_CTRL, if masked { MSIX_MASKED } else { 0 });
        }
    });
}

/// The first IOAPIC, and the redirection entry of each routed ISA IRQ
/// ([`IsaIrq`]).
static IOAPIC: Mutex<Option<(Region, [Option<u32>; 3])>> = Mutex::new(None);

/// The ISA IRQs routed through the IOAPIC.
#[derive(Clone, Copy)]
enum IsaIrq {
    Com1 = 0,
    Kbd = 1,
    Com2 = 2,
}
const IOREGSEL: usize = 0x00;
const IOWIN: usize = 0x10;
const RTE_MASKED: u32 = 1 << 16;
const RTE_DELIVERY: u32 = 7 << 8;
const RTE_SMI: u32 = 2 << 8;

fn with_ioapic<R>(irq: IsaIrq, f: impl FnOnce(&mut Region, u32) -> R) -> Option<R> {
    let was = super::cpu::irqs_enabled();
    super::cpu::irq_disable();
    let r = IOAPIC.lock().as_mut().and_then(|(r, pins)| Some(f(r, pins[irq as usize]?)));
    if was {
        super::cpu::irq_enable();
    }
    r
}

fn ioapic_write(r: &mut Region, reg: u32, v: u32) {
    r.write32(IOREGSEL, reg);
    r.write32(IOWIN, v);
}

/// Program COM1's IOAPIC entry (masked) to raise [`COM1_VECTOR`] on the
/// boot core. `None` without an IOAPIC, or if the GSI is not on the first.
pub(super) fn route_com1(info: &BootInfo) -> Option<(u32, Trigger)> {
    let Some(IrqChipInfo::Apic { com1, .. }) = info.irqchip else {
        return None;
    };
    route_isa(info, IsaIrq::Com1, com1, COM1_VECTOR)
}

/// The same for the PS/2 keyboard's IRQ 1 ([`KBD_VECTOR`]).
pub(super) fn route_kbd(info: &BootInfo) -> Option<(u32, Trigger)> {
    let Some(IrqChipInfo::Apic { kbd, .. }) = info.irqchip else {
        return None;
    };
    route_isa(info, IsaIrq::Kbd, kbd, KBD_VECTOR)
}

/// The same for COM2's IRQ 3 ([`COM2_VECTOR`]).
pub(super) fn route_com2(info: &BootInfo) -> Option<(u32, Trigger)> {
    let Some(IrqChipInfo::Apic { com2, .. }) = info.irqchip else {
        return None;
    };
    route_isa(info, IsaIrq::Com2, com2, COM2_VECTOR)
}

/// Mask every entry of every IOAPIC: the firmware may have left its timer's
/// on, with a vector that means nothing here. Not those that raise an SMI,
/// which are the firmware's own (as Linux's `clear_IO_APIC`). The first one
/// is kept for the ISA IRQs.
fn mask_ioapics(ioapics: &[Option<(usize, u32)>]) {
    for &(base, _) in ioapics.iter().flatten() {
        crate::mm::mmu::map_device(base, base + 0x1000);
        // SAFETY: the MADT's IOAPIC page, mapped as device memory just
        // above (or by PLATFORM_MMIO), owned exclusively by this module: the
        // first one's region moves into `IOAPIC`, the others end here.
        let mut r = unsafe { Region::new(base, 0x1000) };
        r.write32(IOREGSEL, 1);
        let entries = (r.read32(IOWIN) >> 16 & 0xff) + 1;
        let mut masked = 0;
        for pin in 0..entries {
            r.write32(IOREGSEL, 0x10 + 2 * pin);
            let v = r.read32(IOWIN);
            if v & RTE_MASKED == 0 && v & RTE_DELIVERY != RTE_SMI {
                r.write32(IOWIN, v | RTE_MASKED);
                masked += 1;
            }
        }
        if masked > 0 {
            println!("  irqchip         : IOAPIC {base:#x}: {masked} interrupt(s) left on by the firmware, masked");
        }
        IOAPIC.lock().get_or_insert((r, [None; 3]));
    }
}

fn route_isa(
    info: &BootInfo,
    irq: IsaIrq,
    (gsi, flags): (u32, u16),
    vector: u32,
) -> Option<(u32, Trigger)> {
    let Some(IrqChipInfo::Apic {
        ioapics: [Some((_, gsi_base)), ..],
        ..
    }) = info.irqchip
    else {
        return None;
    };
    let was = super::cpu::irqs_enabled();
    super::cpu::irq_disable();
    let mut guard = IOAPIC.lock();
    let (r, pins) = guard.as_mut().expect("irqchip: route_isa before init");
    r.write32(IOREGSEL, 1);
    let entries = (r.read32(IOWIN) >> 16 & 0xff) + 1;
    let routed = gsi.checked_sub(gsi_base).filter(|&p| p < entries).map(|pin| {
        // MPS INTI flags: polarity bits 0-1 (3 = active low), trigger bits
        // 2-3 (3 = level); 0 = the ISA default, edge and active high.
        let low_active = flags & 3 == 3;
        let level = flags >> 2 & 3 == 3;
        let lo = vector | RTE_MASKED | (low_active as u32) << 13 | (level as u32) << 15;
        let dest = APIC_IDS[0].load(core::sync::atomic::Ordering::Relaxed);
        ioapic_write(r, 0x10 + 2 * pin + 1, dest << 24);
        ioapic_write(r, 0x10 + 2 * pin, lo);
        pins[irq as usize] = Some(pin);
        (vector, if level { Trigger::Level } else { Trigger::Edge })
    });
    drop(guard);
    if was {
        super::cpu::irq_enable();
    }
    routed
}

fn set_isa_mask(irq: IsaIrq, masked: bool) {
    with_ioapic(irq, |r, pin| {
        r.write32(IOREGSEL, 0x10 + 2 * pin);
        let v = r.read32(IOWIN);
        r.write32(IOWIN, if masked { v | RTE_MASKED } else { v & !RTE_MASKED });
    });
}

/// Unmask: the LVT timer, COM1's or the keyboard's IOAPIC entry, or a device's MSI-X
/// entry. A message that came in while masked is pending in the device and is delivered
/// now.
pub fn enable(intid: u32, _trigger: Trigger) {
    if intid == TIMER_VECTOR {
        with_lapic(|r| r.modify32(LVT_TIMER, |v| v & !MASKED));
    } else if intid == COM1_VECTOR {
        set_isa_mask(IsaIrq::Com1, false);
    } else if intid == KBD_VECTOR {
        set_isa_mask(IsaIrq::Kbd, false);
    } else if intid == COM2_VECTOR {
        set_isa_mask(IsaIrq::Com2, false);
    } else if MSI_VECTORS.contains(&intid) {
        set_msix_mask(intid, false);
    }
}

/// Mask (also from IRQ context, NAPI-style).
pub fn disable(intid: u32) {
    if intid == TIMER_VECTOR {
        with_lapic(|r| r.modify32(LVT_TIMER, |v| v | MASKED));
    } else if intid == COM1_VECTOR {
        set_isa_mask(IsaIrq::Com1, true);
    } else if intid == KBD_VECTOR {
        set_isa_mask(IsaIrq::Kbd, true);
    } else if intid == COM2_VECTOR {
        set_isa_mask(IsaIrq::Com2, true);
    } else if MSI_VECTORS.contains(&intid) {
        set_msix_mask(intid, true);
    }
}

/// The wake/stop IPI vector (`smp`). Not maskable per source; `enable`
/// ignores it.
pub const IPI_INTID: u32 = 33;

const ICR_LO: usize = 0x300;
const ICR_HI: usize = 0x310;
const ICR_PENDING: u32 = 1 << 12;

/// Local APIC ID of each core.
static APIC_IDS: [core::sync::atomic::AtomicU32; crate::smp::MAX_CORES] =
    [const { core::sync::atomic::AtomicU32::new(0) }; crate::smp::MAX_CORES];

/// This core's local APIC: priorities, masked LVTs, timer divider, enable.
/// Returns (APIC ID, version).
/// First back to xAPIC mode, on each core: an INIT keeps x2APIC mode.
fn setup_local() -> (u32, u32) {
    match super::cpu::leave_x2apic() {
        Ok(true) if super::cpu::core_id() == 0 => println!("  irqchip         : local APICs were in x2APIC mode, switched back"),
        Ok(_) => {}
        Err(e) => panic!("irqchip: {e}"),
    }
    with_lapic(|r| {
        r.write32(TPR, 0); // accept all priorities
        r.write32(LVT_TIMER, MASKED | TIMER_VECTOR);
        r.write32(LVT_LINT0, MASKED);
        r.write32(LVT_LINT1, MASKED);
        r.write32(LVT_ERROR, MASKED);
        r.write32(ESR, 0);
        r.write32(TIMER_DIVIDE, 0b1011); // divide by 1
        r.write32(TIMER_INITIAL, 0);
        r.write32(SVR, SVR_ENABLE | SPURIOUS_VECTOR);
        (r.read32(ID) >> 24, r.read32(VERSION) & 0xff)
    })
}

/// A secondary core's local APIC (the timer calibration is shared).
pub fn init_secondary() {
    let (id, _) = setup_local();
    APIC_IDS[super::cpu::core_id()].store(id, core::sync::atomic::Ordering::Relaxed);
}

/// Write the ICR (destination APIC `id`, command `lo`) once it is free.
fn icr(id: u32, lo: u32) {
    with_lapic(|r| {
        while r.read32(ICR_LO) & ICR_PENDING != 0 {
            core::hint::spin_loop();
        }
        r.write32(ICR_HI, id << 24);
        r.write32(ICR_LO, lo);
    });
}

/// Send the wake/stop IPI to `core` (fixed delivery, physical destination).
pub fn send_ipi(core: usize) {
    icr(
        APIC_IDS[core].load(core::sync::atomic::Ordering::Relaxed),
        IPI_INTID,
    );
}

/// INIT (assert, level) to the APIC `id`: the core resets into
/// wait-for-SIPI.
pub(super) fn send_init(id: u32) {
    icr(id, 0x0000_4500);
}

/// INIT to a started secondary core.
pub(super) fn send_init_core(core: usize) {
    send_init(APIC_IDS[core].load(core::sync::atomic::Ordering::Relaxed));
}

/// Startup IPI: the core starts in real mode at `page` × 4 KiB.
pub(super) fn send_sipi(id: u32, page: u8) {
    icr(id, 0x0000_0600 | page as u32);
}

/// Record a secondary core's APIC ID before it starts (for `send_ipi`).
pub(super) fn set_apic_id(core: usize, id: u32) {
    APIC_IDS[core].store(id, core::sync::atomic::Ordering::Relaxed);
}

/// End of interrupt (IRQ context).
pub(super) fn eoi() {
    with_lapic(|r| r.write32(EOI, 0));
}
