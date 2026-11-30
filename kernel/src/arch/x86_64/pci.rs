//! PCI configuration mechanism #1 (ports 0xCF8 address, 0xCFC data): the
//! config access of PCs without ECAM, such as QEMU's `pc` machine
//! (i440fx, Proxmox's default; docs/proxmox.md step 5). 256 bytes of
//! config space per function, no extended space.
//!
//! An access is two port operations (address, then data), and the ports
//! are shared by every core and by every handle (`PciRoot`, its clones,
//! drivers' [`PortDword`]s), so each pair runs under [`LOCK`]. Nothing
//! touches PCI config space from an interrupt handler.

use super::port::{inb, outb};
use core::arch::asm;
use spin::Mutex;
use virtio_drivers::transport::pci::bus::{ConfigurationAccess, DeviceFunction};

const ADDR: u16 = 0xcf8;
const DATA: u16 = 0xcfc;
const ENABLE: u32 = 1 << 31;

static LOCK: Mutex<()> = Mutex::new(());

fn address(df: DeviceFunction, offset: u8) -> u32 {
    ENABLE
        | u32::from(df.bus) << 16
        | u32::from(df.device & 0x1f) << 11
        | u32::from(df.function & 7) << 8
        | u32::from(offset & 0xfc)
}

fn outl(port: u16, v: u32) {
    // SAFETY: a single port write to the PCI config ports, under `LOCK`.
    unsafe { asm!("out dx, eax", in("dx") port, in("eax") v, options(nomem, nostack, preserves_flags)) };
}

fn inl(port: u16) -> u32 {
    let v: u32;
    // SAFETY: a single port read from the PCI config ports, under `LOCK`.
    unsafe { asm!("in eax, dx", in("dx") port, out("eax") v, options(nomem, nostack, preserves_flags)) };
    v
}

/// Is mechanism #1 there? The address register reads back what was
/// written (the classic probe, as Linux's `pci_check_type1`); the old value
/// is restored. Discovery time, one core.
pub fn probe() -> bool {
    let _g = LOCK.lock();
    let old = inl(ADDR);
    outl(ADDR, ENABLE);
    let ok = inl(ADDR) == ENABLE;
    outl(ADDR, old);
    ok
}

/// Config access over the ports, for `virtio-drivers`' `PciRoot`.
pub struct PortCam(());

impl PortCam {
    /// Only after [`probe`] said yes.
    pub fn new() -> Self {
        Self(())
    }
}

impl ConfigurationAccess for PortCam {
    fn read_word(&self, df: DeviceFunction, offset: u8) -> u32 {
        let _g = LOCK.lock();
        outl(ADDR, address(df, offset));
        inl(DATA)
    }

    fn write_word(&mut self, df: DeviceFunction, offset: u8, data: u32) {
        let _g = LOCK.lock();
        outl(ADDR, address(df, offset));
        outl(DATA, data);
    }

    unsafe fn unsafe_clone(&self) -> Self {
        Self(())
    }
}

/// One dword of a function's config space for a driver (`Pci::config_dword`),
/// with the narrow accesses some registers need.
pub struct PortDword {
    addr: u32,
}

impl PortDword {
    pub fn new(df: DeviceFunction, offset: u8) -> Self {
        Self { addr: address(df, offset) }
    }

    pub fn read32(&self) -> u32 {
        let _g = LOCK.lock();
        outl(ADDR, self.addr);
        inl(DATA)
    }

    /// Byte `i` (0..4) of the dword: data port + `i`.
    pub fn write8(&mut self, i: usize, v: u8) {
        let _g = LOCK.lock();
        outl(ADDR, self.addr);
        outb(DATA + (i as u16 & 3), v);
    }

    #[allow(dead_code)] // the byte counterpart of `write8`, for symmetry
    pub fn read8(&self, i: usize) -> u8 {
        let _g = LOCK.lock();
        outl(ADDR, self.addr);
        inb(DATA + (i as u16 & 3))
    }
}
