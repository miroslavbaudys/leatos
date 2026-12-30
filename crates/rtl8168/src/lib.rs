//! Realtek RTL8111H (= RTL8168H), a PCIe gigabit Ethernet controller
//! (docs/realtek-nic.md): its registers, descriptors and PHY access words,
//! encoded and decoded. Sans-IO: `kernel/src/drivers/rtl8168.rs` does the
//! register and memory accesses.
//!
//! Realtek publishes no datasheet for this chip. The facts here were
//! learned from the FreeBSD and OpenBSD `re` drivers; the code is our own.
//!
//! What the chip writes is not trusted: [`rx_frame`] hands out a length
//! only for a whole, error-free frame that fits the buffer.

#![no_std]
#![forbid(unsafe_code)]

/// Register offsets in the memory BAR ([`reg::BAR`]).
pub mod reg {
    /// The memory BAR with the registers (BAR0 is I/O, BAR4 MSI-X).
    pub const BAR: usize = 2;
    pub const LEN: usize = 0x1000;
    /// Station address, 6 bytes, loaded by the chip.
    pub const IDR0: usize = 0x00;
    pub const IDR4: usize = 0x04;
    /// Multicast hash filter, 64 bits.
    pub const MAR0: usize = 0x08;
    pub const MAR4: usize = 0x0c;
    /// Counter block: address (64-byte aligned) and, in bit 3, the start.
    pub const COUNTERS_LO: usize = 0x10;
    pub const COUNTERS_HI: usize = 0x14;
    pub const TX_RING_LO: usize = 0x20;
    pub const TX_RING_HI: usize = 0x24;
    /// 8 bits.
    pub const COMMAND: usize = 0x37;
    /// The TX doorbell, 8 bits.
    pub const TX_POLL: usize = 0x38;
    /// 16 bits.
    pub const INT_MASK: usize = 0x3c;
    /// 16 bits, write 1 to clear.
    pub const INT_STATUS: usize = 0x3e;
    pub const TX_CONFIG: usize = 0x40;
    pub const RX_CONFIG: usize = 0x44;
    pub const PHY_ACCESS: usize = 0x60;
    /// Link state, 8 bits ([`super::link`]).
    pub const PHY_STATUS: usize = 0x6c;
    /// FIFO state, 8 bits.
    pub const FIFO_STATUS: usize = 0xd3;
    /// Longest frame accepted, FCS included, 16 bits.
    pub const RX_MAX_LEN: usize = 0xda;
    /// 16 bits.
    pub const CPLUS_COMMAND: usize = 0xe0;
    /// Interrupt moderation, 16 bits; 0 = none.
    pub const INT_MODERATION: usize = 0xe2;
    pub const RX_RING_LO: usize = 0xe4;
    pub const RX_RING_HI: usize = 0xe8;
    /// 8 bits, in units of 128 bytes.
    pub const TX_EARLY_THRESHOLD: usize = 0xec;
    pub const MISC: usize = 0xf0;
}

pub const CMD_TX_ENABLE: u8 = 1 << 2;
pub const CMD_RX_ENABLE: u8 = 1 << 3;
/// Sending and receiving. **The chip clears both by itself** about 11 ms
/// after some PHY mode changes (seen on an RTL8111H, 2026-12-18: leaving
/// power-down), before the link comes up. No other register changes, but
/// frames that were being sent then stay stuck even with the bits set
/// again, and sometimes none were: reset the chip and start over.
pub const CMD_ENABLE: u8 = CMD_TX_ENABLE | CMD_RX_ENABLE;
/// Clears the enable bits and the chip's place in both rings; every other
/// register keeps its value (checked on the chip).
pub const CMD_RESET: u8 = 1 << 4;

/// [`reg::TX_POLL`]: look at the TX ring.
pub const TX_POLL_NORMAL: u8 = 1 << 6;

pub const INT_RX_OK: u16 = 1 << 0;
pub const INT_RX_ERROR: u16 = 1 << 1;
pub const INT_TX_OK: u16 = 1 << 2;
pub const INT_TX_ERROR: u16 = 1 << 3;
/// The RX ring ran out of descriptors.
pub const INT_RX_NO_DESC: u16 = 1 << 4;
pub const INT_LINK_CHANGE: u16 = 1 << 5;
pub const INT_RX_FIFO_OVERFLOW: u16 = 1 << 6;
/// What the driver wants to be woken for. TX completions too: a lost
/// doorbell is only noticed when the batch before it completes. Link
/// changes: the chip may have switched itself off ([`CMD_ENABLE`]).
pub const INTERRUPTS: u16 = INT_RX_OK
    | INT_RX_ERROR
    | INT_TX_OK
    | INT_TX_ERROR
    | INT_RX_NO_DESC
    | INT_LINK_CHANGE
    | INT_RX_FIFO_OVERFLOW;

/// Standard interframe gap, DMA bursts up to 2 KiB.
pub const TX_CONFIG: u32 = 0x0300_0000 | 0x0700 | TX_CONFIG_AUTO_FIFO;
/// The chip manages its transmit FIFO by itself (the driver finds it on).
/// Without it the sender gets stuck for good under load both ways, every
/// minute or so, until a reset (docs/realtek-nic.md §10).
const TX_CONFIG_AUTO_FIFO: u32 = 1 << 7;
/// [`reg::TX_CONFIG`]: no frame waits in the TX queue.
pub const TX_CONFIG_QUEUE_EMPTY: u32 = 1 << 11;
const TX_CONFIG_VERSION: u32 = 0x7cc0_0000;

pub const RX_ACCEPT_OWN: u32 = 1 << 1;
pub const RX_ACCEPT_MULTICAST: u32 = 1 << 2;
pub const RX_ACCEPT_BROADCAST: u32 = 1 << 3;
/// Every bit that lets frames in (also promiscuous, runts, bad frames).
pub const RX_ACCEPT_MASK: u32 = 0x3f;
/// No FIFO threshold, unlimited DMA bursts, early receive off.
pub const RX_CONFIG: u32 = 0xff00;

/// No checksum offload, no VLAN stripping, MAC statistics off.
pub const CPLUS_COMMAND: u16 = 0x0089;
pub const TX_EARLY_THRESHOLD: u8 = 16;

/// [`reg::MISC`]: the gate between the PHY and the receiver is closed.
pub const MISC_RXDV_GATED: u32 = 1 << 19;

pub const FIFO_RX_EMPTY: u8 = 1 << 4;
pub const FIFO_TX_EMPTY: u8 = 1 << 5;
pub const FIFOS_EMPTY: u8 = FIFO_RX_EMPTY | FIFO_TX_EMPTY;

/// [`reg::COUNTERS_LO`]: write the block; the chip clears it when done.
pub const COUNTERS_START: u32 = 1 << 3;
pub const COUNTERS_LEN: usize = 64;
/// Offset of the dword whose low half is the missed-packet count.
pub const COUNTERS_MISSED: usize = 28;

/// The chip version in [`reg::TX_CONFIG`], if it is one this crate knows.
/// The PCI ID does not tell: 10ec:8168 is used by many generations.
/// `Err`: the version bits of an unknown chip.
pub fn model(tx_config: u32) -> Result<&'static str, u32> {
    match tx_config & TX_CONFIG_VERSION {
        0x5400_0000 => Ok("rtl8111h"),
        v => Err(v),
    }
}

/// A station address as read from `IDR0` / `IDR4`; `None` if it is not a
/// usable unicast address.
pub fn mac(idr0: u32, idr4: u32) -> Option<[u8; 6]> {
    let (a, b) = (idr0.to_le_bytes(), idr4.to_le_bytes());
    let mac = [a[0], a[1], a[2], a[3], b[0], b[1]];
    (mac != [0; 6] && mac[0] & 1 == 0).then_some(mac)
}

/// [`reg::PHY_STATUS`]: (up, speed in Mbit/s, full duplex).
pub fn link(phy_status: u8) -> (bool, u32, bool) {
    let speed = if phy_status & 0x10 != 0 {
        1000
    } else if phy_status & 0x08 != 0 {
        100
    } else {
        10
    };
    (phy_status & 0x02 != 0, speed, phy_status & 0x01 != 0)
}

/// [`reg::PHY_ACCESS`]: bit 31 is set when a read is done, and clear when
/// a write is done.
pub const PHY_FLAG: u32 = 1 << 31;

pub fn phy_read(phy_reg: u8) -> u32 {
    u32::from(phy_reg & 0x1f) << 16
}

pub fn phy_write(phy_reg: u8, value: u16) -> u32 {
    PHY_FLAG | phy_read(phy_reg) | u32::from(value)
}

/// Descriptor size: status, VLAN, buffer address (64 bits).
pub const DESC_LEN: usize = 16;
/// Alignment of a ring.
pub const RING_ALIGN: usize = 256;
/// The chip owns the descriptor.
pub const DESC_OWN: u32 = 1 << 31;
/// The last descriptor of the ring.
pub const DESC_END_OF_RING: u32 = 1 << 30;
const DESC_FIRST: u32 = 1 << 29;
const DESC_LAST: u32 = 1 << 28;
const RX_ERROR: u32 = 1 << 21;
const RX_LEN: u32 = 0x3fff;
const FCS_LEN: usize = 4;

/// Largest RX buffer a descriptor can describe.
pub const MAX_RX_BUF: usize = 0x3ff8;

fn end_of_ring(last: bool) -> u32 {
    if last { DESC_END_OF_RING } else { 0 }
}

/// Status word that gives an RX descriptor with a buffer of `buf_len`
/// bytes (a multiple of 8) to the chip; `last`: of the ring.
pub fn rx_give(buf_len: usize, last: bool) -> u32 {
    assert!(buf_len.is_multiple_of(8) && (8..=MAX_RX_BUF).contains(&buf_len));
    DESC_OWN | end_of_ring(last) | buf_len as u32
}

/// Status word that gives a whole frame of `len` bytes (without FCS) to
/// the chip.
pub fn tx_give(len: u16, last: bool) -> u32 {
    DESC_OWN | end_of_ring(last) | DESC_FIRST | DESC_LAST | u32::from(len)
}

/// A descriptor the chip is done with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rx {
    /// A whole frame of this many bytes, without the FCS.
    Frame(usize),
    /// Damaged, empty, or not whole in this descriptor: drop it. The chip
    /// marks the first and last piece of a frame, so a piece is never
    /// taken for a frame of its own.
    Drop,
}

/// The status word of an RX descriptor with a buffer of `buf_len` bytes;
/// `None`: the chip still owns it.
pub fn rx_frame(status: u32, buf_len: usize) -> Option<Rx> {
    if status & DESC_OWN != 0 {
        return None;
    }
    let whole = status & (DESC_FIRST | DESC_LAST) == DESC_FIRST | DESC_LAST;
    let with_fcs = (status & RX_LEN) as usize;
    Some(if whole && status & RX_ERROR == 0 && with_fcs > FCS_LEN && with_fcs <= buf_len {
        Rx::Frame(with_fcs - FCS_LEN)
    } else {
        Rx::Drop
    })
}

/// Frames missed since `last`, from the dword at [`COUNTERS_MISSED`]; the
/// count is 16 bits and wraps. Returns the new `last` too.
pub fn missed_since(dword: u32, last: u16) -> (u16, u16) {
    let now = dword as u16;
    (now.wrapping_sub(last), now)
}

/// When to ring the TX doorbell again. It can be lost when it is rung while
/// the chip finishes the frames before, and the new ones then wait with
/// nothing in progress and no interrupt to come. Times in ticks of any clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct Doorbell {
    rung: u64,
    /// Rung again since a frame completed, as time had passed.
    again: u8,
}

impl Doorbell {
    /// So often a look at the ring is asked for ([`Self::look_in`]) with no
    /// frame completed; without a link none ever is.
    const LOOKS: u8 = 3;

    pub fn rang(&mut self, now: u64) {
        self.rung = now;
    }

    /// A frame completed.
    pub fn progress(&mut self) {
        self.again = 0;
    }

    /// The ring was looked at and frames are left; `progress`: behind one that
    /// completed. Ring again? Else once `after` ticks have passed.
    pub fn ring_again(&mut self, now: u64, after: u64, progress: bool) -> bool {
        let late = !progress && now.wrapping_sub(self.rung) >= after;
        self.again = self.again.saturating_add(u8::from(late));
        progress || late
    }

    /// Frames are in flight: look at the ring again in so many ticks at the
    /// latest. `None`: that did not help, the check once a second is enough.
    pub fn look_in(&self, now: u64, after: u64) -> Option<u64> {
        (self.again < Self::LOOKS).then(|| after.saturating_sub(now.wrapping_sub(self.rung)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WHOLE: u32 = DESC_FIRST | DESC_LAST;

    #[test]
    fn versions() {
        // Other bits of the register must not matter.
        assert_eq!(model(0x5400_0000 | TX_CONFIG | TX_CONFIG_QUEUE_EMPTY), Ok("rtl8111h"));
        assert_eq!(model(0x5080_0000), Err(0x5080_0000)); // 8168GU
        assert_eq!(model(0), Err(0));
        assert!(model(u32::MAX).is_err()); // a device that fell off the bus
    }

    #[test]
    fn station_address() {
        assert_eq!(mac(0x4433_2202, 0xffff_6655), Some([0x02, 0x22, 0x33, 0x44, 0x55, 0x66]));
        assert_eq!(mac(0, 0xffff_0000), None);
        assert_eq!(mac(u32::MAX, u32::MAX), None);
        assert_eq!(mac(1, 0), None); // multicast
    }

    #[test]
    fn link_states() {
        assert_eq!(link(0x13), (true, 1000, true));
        assert_eq!(link(0x0a), (true, 100, false));
        assert_eq!(link(0x07), (true, 10, true));
        assert!(!link(0).0);
    }

    #[test]
    fn phy_words() {
        assert_eq!(phy_read(2), 0x0002_0000);
        assert_eq!(phy_write(0x1f, 0), 0x801f_0000);
        assert_eq!(phy_write(0, 0x1200), 0x8000_1200);
        assert_eq!(phy_read(0xff), 0x001f_0000);
    }

    #[test]
    fn give() {
        assert_eq!(rx_give(2048, false), 0x8000_0800);
        assert_eq!(rx_give(2048, true), 0xc000_0800);
        assert_eq!(tx_give(60, false), 0xb000_003c);
        assert_eq!(tx_give(1514, true), 0xf000_05ea);
        assert_eq!(rx_frame(rx_give(2048, true), 2048), None);
    }

    #[test]
    #[should_panic]
    fn give_unaligned() {
        rx_give(2047, false);
    }

    #[test]
    fn receive() {
        assert_eq!(rx_frame(WHOLE | 64, 2048), Some(Rx::Frame(60)));
        assert_eq!(rx_frame(WHOLE | DESC_END_OF_RING | 1518, 2048), Some(Rx::Frame(1514)));
        assert_eq!(rx_frame(WHOLE | 2048, 2048), Some(Rx::Frame(2044)));
        // Longer than the buffer, no more than the FCS, damaged.
        assert_eq!(rx_frame(WHOLE | 2049, 2048), Some(Rx::Drop));
        assert_eq!(rx_frame(WHOLE | 4, 2048), Some(Rx::Drop));
        assert_eq!(rx_frame(WHOLE, 2048), Some(Rx::Drop));
        assert_eq!(rx_frame(WHOLE | RX_ERROR | 64, 2048), Some(Rx::Drop));
        // Pieces: first, middle, last.
        assert_eq!(rx_frame(DESC_FIRST | 2048, 2048), Some(Rx::Drop));
        assert_eq!(rx_frame(2048, 2048), Some(Rx::Drop));
        assert_eq!(rx_frame(DESC_LAST | 64, 2048), Some(Rx::Drop));
    }

    #[test]
    fn missed_wraps() {
        assert_eq!(missed_since(0xabcd_0005, 2), (3, 5));
        assert_eq!(missed_since(1, 0xffff), (2, 1));
    }

    /// Ticks until a frame whose doorbell was lost is rung for again, the
    /// interrupt of the frame before it `irq` ticks after it was queued
    /// (`None`: reaped already). `looks`: the sender comes back by itself.
    fn lost_for(irq: Option<u64>, looks: bool) -> u64 {
        const AFTER: u64 = 100;
        let mut d = Doorbell::default();
        d.rang(1000);
        // Woken by that interrupt, by its own time, or once a second.
        let mut now = 1000;
        for i in 0..10 {
            let sleep = d.look_in(now, AFTER).filter(|_| looks).unwrap_or(1_000_000);
            now += if i == 0 { irq.map_or(sleep, |t| sleep.min(t)) } else { sleep };
            if d.ring_again(now, AFTER, false) {
                return now - 1000;
            }
        }
        panic!("never")
    }

    #[test]
    fn a_lost_doorbell_does_not_wait_for_the_next_packet() {
        assert_eq!([None, Some(20), Some(150)].map(|irq| lost_for(irq, true)), [100; 3]);
        // As it was: only what else woke the sender made it look.
        assert_eq!(lost_for(Some(20), false), 1_000_020);
    }

    #[test]
    fn without_a_link_the_sender_sleeps() {
        let mut d = Doorbell::default();
        let mut looks = 0;
        let mut now = 0;
        d.rang(now);
        while let Some(t) = d.look_in(now, 100) {
            now += t;
            assert!(d.ring_again(now, 100, false));
            d.rang(now);
            looks += 1;
            assert!(looks < 100);
        }
        // More frames queued: still none. One sent: from the start.
        d.rang(now + 5);
        assert_eq!((looks, d.look_in(now + 5, 100)), (3, None));
        d.progress();
        assert_eq!(d.look_in(now + 5, 100), Some(100));
        assert!(d.ring_again(now + 6, 100, true), "behind a completed one: at once");
    }
}
