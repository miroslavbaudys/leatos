//! 16550 UART on COM2 (I/O port 0x2f8, ISA IRQ 3): the QEMU guest agent's
//! channel (Proxmox `agent: 1,type=isa` adds an `isa-serial`, which takes
//! COM2 after `serial0`'s COM1; docs/proxmox.md step 4). Byte I/O only;
//! the protocol is `crates/proto-qga`, run by `net::qga` in `svc`.
//!
//! Interrupts NAPI-style at the device: the IRQ action clears the receive
//! interrupt enable ([`mask_from_irq`]) and signals; the task reads the
//! FIFO empty, then [`unmask`] sets the enable again, and a 16550 raises a
//! fresh interrupt if data arrived in between, so the edge-triggered ISA
//! line loses nothing.

use super::port::{inb, outb};
use alloc::collections::VecDeque;
use core::sync::atomic::{AtomicBool, Ordering};

const BASE: u16 = 0x2f8;
const IER: u16 = 1;
const IIR_FCR: u16 = 2;
const LCR: u16 = 3;
const MCR: u16 = 4;
const LSR: u16 = 5;
const SCR: u16 = 7;
const LSR_DR: u8 = 1 << 0;
const LSR_THRE: u8 = 1 << 5;
const IER_RX: u8 = 1 << 0;
/// Bytes of the transmit FIFO.
const FIFO: usize = 16;
/// MCR OUT2: gates the UART's interrupt onto the ISA line on PCs.
const MCR_OUT2: u8 = 1 << 3;

static PRESENT: AtomicBool = AtomicBool::new(false);

/// Is there a UART at COM2? The scratch register keeps what is written
/// (absent hardware reads 0xff); then 115200 8N1 with FIFOs, interrupts
/// off until [`unmask`].
pub fn init() -> bool {
    for v in [0x5a, 0xa5] {
        outb(BASE + SCR, v);
        if inb(BASE + SCR) != v {
            return false;
        }
    }
    outb(BASE + IER, 0);
    outb(BASE + LCR, 0x80); // DLAB: divisor follows
    outb(BASE, 1); // 115200 baud
    outb(BASE + IER, 0);
    outb(BASE + LCR, 0x03); // 8N1
    outb(BASE + IIR_FCR, 0x07); // enable + clear FIFOs, RX interrupt at 1 byte
    outb(BASE + MCR, 0x03 | MCR_OUT2); // DTR, RTS, OUT2
    while inb(BASE + LSR) & LSR_DR != 0 {
        let _ = inb(BASE); // stale input
    }
    PRESENT.store(true, Ordering::Relaxed);
    true
}

/// Route IRQ 3 through the IOAPIC, masked.
pub fn irq_setup(info: &crate::platform::BootInfo) -> Option<(u32, crate::irq::Trigger)> {
    super::irqchip::route_com2(info)
}

/// IRQ context: no more receive interrupts until [`unmask`].
pub fn mask_from_irq() {
    outb(BASE + IER, 0);
    let _ = inb(BASE + IIR_FCR); // read the identification: the line drops
}

/// Receive interrupts on (again).
pub fn unmask() {
    outb(BASE + IER, IER_RX);
}

/// One received byte, if the FIFO has one.
pub fn read() -> Option<u8> {
    (inb(BASE + LSR) & LSR_DR != 0).then(|| inb(BASE))
}

/// Send from `out` what the transmitter takes now. Under QEMU that is all,
/// until the program on the host stops reading: then the rest stays.
pub fn send(out: &mut VecDeque<u8>) {
    while !out.is_empty() && inb(BASE + LSR) & LSR_THRE != 0 {
        // Empty: room for the whole FIFO.
        for b in out.drain(..out.len().min(FIFO)) {
            outb(BASE, b);
        }
    }
}

/// No more interrupts (before entering another kernel).
pub(super) fn irq_off() {
    if PRESENT.load(Ordering::Relaxed) {
        outb(BASE + IER, 0);
    }
}
