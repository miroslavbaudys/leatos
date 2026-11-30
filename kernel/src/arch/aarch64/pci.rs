//! No legacy PCI config ports on Arm: PCI is reached through ECAM only.
//! These types exist so neutral code compiles unchanged; they are
//! uninhabited, never constructed.

use virtio_drivers::transport::pci::bus::{ConfigurationAccess, DeviceFunction};

#[allow(dead_code)] // the x86_64 backend's discovery calls its own
pub fn probe() -> bool {
    false
}

pub enum PortCam {}

impl PortCam {
    #[allow(dead_code)] // x86_64 only: `probe` is false here
    pub fn new() -> Self {
        unreachable!("no PCI config ports on aarch64")
    }
}

impl ConfigurationAccess for PortCam {
    fn read_word(&self, _df: DeviceFunction, _offset: u8) -> u32 {
        match *self {}
    }

    fn write_word(&mut self, _df: DeviceFunction, _offset: u8, _data: u32) {
        match *self {}
    }

    unsafe fn unsafe_clone(&self) -> Self {
        match *self {}
    }
}

pub enum PortDword {}

impl PortDword {
    #[allow(dead_code)] // x86_64 only
    pub fn new(_df: DeviceFunction, _offset: u8) -> Self {
        unreachable!("no PCI config ports on aarch64")
    }

    pub fn read32(&self) -> u32 {
        match *self {}
    }

    pub fn write8(&mut self, _i: usize, _v: u8) {
        match *self {}
    }
}
