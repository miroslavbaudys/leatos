//! MSI-X on aarch64 (docs/msi-x-arm.md): the receivers that turn a PCI
//! device's message into an interrupt. The machine has one of:
//!
//! - **GICv2m** (QEMU's `virt` beside its GICv2, and beside its GICv3 under
//!   HVF): the device writes an interrupt number and that SPI fires,
//!   edge-triggered. Every vector goes to the core its message was asked for
//!   ([`message`]), not to the one that enables it.
//! - **The BCM2711's PCIe controller** (Pi 4 / CM4): 32 messages behind one
//!   level-triggered SPI. [`deliver`] reads which arrived, so a vector is no
//!   INTID of the GIC's: they are numbered from [`BCM_FIRST`], past its 256.
//!   All go to one core, the one of the first vector enabled.
//!
//! Without one (a GICv3 with only an ITS) PCI devices are polled.

use super::irqchip::MAX_INTID;
use crate::mmio::Region;
use crate::platform::{PcieAccess, PcieInfo, V2M_LEN, V2mInfo};
use crate::println;
use bcm2711_pcie::{self as chip, reg};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicUsize, Ordering};
use spin::{Mutex, Once};

/// Device vectors handed out at most (the network stack's and the guest
/// agent's; checked against their number in `net::stack`).
pub const VECTORS: usize = 16;

/// GICv2m `MSI_TYPER`: first SPI in bits 25:16, their number in bits 9:0.
const V2M_TYPER: usize = 0x008;
/// GICv2m `MSI_SETSPI_NS`: writing an interrupt number raises that SPI.
const V2M_SETSPI_NS: usize = 0x040;
/// MSI-X table entry: vector control (bit 0 = masked).
const MSIX_CTRL: usize = 12;

/// The BCM2711's vectors, as `crate::irq` numbers them.
const BCM_FIRST: u32 = (MAX_INTID - VECTORS) as u32;

#[derive(Clone, Copy)]
struct Receiver {
    /// The bus address devices write to.
    addr: u64,
    /// Vectors `first..first + count`.
    first: u32,
    count: u32,
    bcm: bool,
}

static RECEIVER: Once<Receiver> = Once::new();
/// The core each vector is for.
static CORE: [AtomicU8; VECTORS] = [const { AtomicU8::new(0) }; VECTORS];
/// Table entries still masked: [`unmask`] opens them once, later masking is
/// done elsewhere. Thread context only.
static ENTRIES: Mutex<[Option<Region>; VECTORS]> = Mutex::new([const { None }; VECTORS]);

/// BCM2711: the controller's registers, its SPI (0 = this is not the
/// receiver) and whether that is enabled yet; the messages not masked.
static BCM_REGS: AtomicUsize = AtomicUsize::new(0);
static BCM_SPI: AtomicU32 = AtomicU32::new(0);
static BCM_SPI_ON: AtomicBool = AtomicBool::new(false);
static BCM_UNMASKED: AtomicU32 = AtomicU32::new(0);

/// Use the GICv2m frame, if the machine has one.
pub(super) fn init(frame: Option<V2mInfo>) {
    let Some(f) = frame else { return };
    // SAFETY: the frame's registers from the device tree (size checked
    // there), mapped as device memory by mm::mmu (BootInfo::mmio). Only
    // read here, once; from then on only devices write to it.
    let mut regs = unsafe { Region::new(f.base, V2M_LEN) };
    let typer = regs.read32(V2M_TYPER);
    let first = f.first_spi.unwrap_or(typer >> 16 & 0x3ff);
    let count = f.spis.unwrap_or(typer & 0x3ff).min(VECTORS as u32);
    if first < 32 || count == 0 || first.saturating_add(count) as usize > MAX_INTID {
        println!("  msi             : GICv2m states SPIs {first}+{count}: not used");
        return;
    }
    RECEIVER.call_once(|| Receiver { addr: (f.base + V2M_SETSPI_NS) as u64, first, count, bcm: false });
    println!("  msi             : GICv2m {:#x}, intids {first}..{}", f.base, first + count);
}

fn bcm_read(offset: usize) -> u32 {
    let addr = BCM_REGS.load(Ordering::Relaxed) + offset;
    // SAFETY: the running PCIe controller's registers, mapped as device
    // memory by mm::mmu; `BCM_REGS` is set before any use. Only this module
    // touches the MSI ones after the controller's start, and reading them
    // has no side effects.
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

fn bcm_write(offset: usize, value: u32) {
    let addr = BCM_REGS.load(Ordering::Relaxed) + offset;
    // SAFETY: as in `bcm_read`. They are set up before the first interrupt,
    // and from then on only its write-1 registers are written: no
    // read-modify-write, so cores need no lock between them.
    unsafe { core::ptr::write_volatile(addr as *mut u32, value) }
}

/// The PCIe controller's link is up (its registers answer): use its
/// receiver, if it is a BCM2711.
pub(super) fn pcie_started(info: &PcieInfo) {
    let PcieAccess::Bcm2711 { regs, dma, msi: Some(spi) } = info.access else {
        return;
    };
    let window = chip::Window { pci: dma.pci_addr, cpu: dma.cpu_addr, size: dma.size };
    let Some(addr) = chip::msi_address(&window) else {
        println!("  msi             : BCM2711: no address outside the DMA window, not used");
        return;
    };
    BCM_REGS.store(regs.0, Ordering::Relaxed);
    bcm_write(reg::MSI_MASK_SET, u32::MAX);
    bcm_write(reg::MSI_CLEAR, u32::MAX);
    bcm_write(reg::MSI_ADDR_HI, (addr >> 32) as u32);
    bcm_write(reg::MSI_ADDR_LO, addr as u32 | 1);
    bcm_write(reg::MSI_DATA, chip::MSI_DATA_32);
    BCM_SPI.store(spi, Ordering::Relaxed);
    RECEIVER.call_once(|| Receiver { addr, first: BCM_FIRST, count: VECTORS as u32, bcm: true });
    println!("  msi             : BCM2711 PCIe, intid {spi}, messages {BCM_FIRST}..{MAX_INTID}");
}

/// The `n`-th device vector, if there is a receiver.
pub fn vector(n: usize) -> Option<u32> {
    let r = RECEIVER.get()?;
    (n < r.count as usize).then(|| r.first + n as u32)
}

/// The receiver and the number of `intid` in it, if it is a device vector.
fn lookup(intid: u32) -> Option<(&'static Receiver, usize)> {
    let r = RECEIVER.get()?;
    let i = intid.checked_sub(r.first)?;
    (i < r.count).then_some((r, i as usize))
}

/// Address and data for `vector`, whose interrupts go to `core`.
pub fn message(vector: u32, core: usize) -> Option<(u64, u32)> {
    let (r, i) = lookup(vector)?;
    CORE[i].store(core as u8, Ordering::Relaxed);
    Some((r.addr, if r.bcm { chip::msi_data(i as u32) } else { vector }))
}

/// Take ownership of the (masked) table entry that raises `vector`.
pub fn attach(vector: u32, entry: Region) {
    let (_, i) = lookup(vector).expect("msi: not a device vector");
    ENTRIES.lock()[i] = Some(entry);
}

/// The core `intid` goes to, if it is a device vector.
pub(super) fn core(intid: u32) -> Option<usize> {
    Some(usize::from(CORE[lookup(intid)?.1].load(Ordering::Relaxed)))
}

/// The GIC's interrupt to enable for `intid`: itself, or for a message of
/// the BCM2711 its SPI, the first time.
pub(super) fn line_to_enable(intid: u32) -> Option<u32> {
    match lookup(intid) {
        Some((r, _)) if r.bcm => {
            (!BCM_SPI_ON.swap(true, Ordering::Relaxed)).then(|| BCM_SPI.load(Ordering::Relaxed))
        }
        _ => Some(intid),
    }
}

/// After the GIC was set up for `intid`: let the message through. (Before
/// the SPI is edge-triggered one could get lost.)
pub(super) fn unmask(intid: u32) {
    let Some((r, i)) = lookup(intid) else { return };
    if r.bcm {
        BCM_UNMASKED.fetch_or(1 << i, Ordering::Relaxed);
        bcm_write(reg::MSI_MASK_CLEAR, 1 << i);
    }
    if let Some(mut e) = ENTRIES.lock()[i].take() {
        e.write32(MSIX_CTRL, 0);
    }
}

/// Mask `intid` if the BCM2711 is where that is done; else `false`. One
/// that arrives meanwhile is kept. Safe in IRQ context.
pub(super) fn mask(intid: u32) -> bool {
    match lookup(intid) {
        Some((r, i)) if r.bcm => {
            bcm_write(reg::MSI_MASK_SET, 1 << i);
            BCM_UNMASKED.fetch_and(!(1 << i), Ordering::Relaxed);
            true
        }
        _ => false,
    }
}

/// IRQ context: the BCM2711's SPI? Then dispatch the messages behind it.
/// They are cleared first, so one that arrives from then on raises the SPI
/// again.
#[inline]
pub(super) fn deliver(intid: u32) -> bool {
    if intid != BCM_SPI.load(Ordering::Relaxed) || intid == 0 {
        return false;
    }
    let mut arrived = bcm_read(reg::MSI_STATUS) & BCM_UNMASKED.load(Ordering::Relaxed);
    bcm_write(reg::MSI_CLEAR, arrived);
    bcm_write(reg::MSI_EOI, 1);
    while arrived != 0 {
        crate::irq::dispatch(BCM_FIRST + arrived.trailing_zeros());
        arrived &= arrived - 1;
    }
    true
}
