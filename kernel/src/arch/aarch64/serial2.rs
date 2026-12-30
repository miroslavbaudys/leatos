//! No second UART for the guest agent on aarch64 (QEMU `virt` has one
//! PL011); the API exists so neutral code compiles unchanged.

pub fn init() -> bool {
    false
}

pub fn irq_setup(_info: &crate::platform::BootInfo) -> Option<(u32, crate::irq::Trigger)> {
    None
}

pub fn mask_from_irq() {}

pub fn unmask() {}

pub fn read() -> Option<u8> {
    None
}

pub fn send(_out: &mut alloc::collections::VecDeque<u8>) {}
