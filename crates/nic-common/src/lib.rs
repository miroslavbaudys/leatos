//! What the Ethernet drivers (`kernel/src/drivers/{igb,genet,rtl8168}.rs`)
//! decide alike, without their registers: how much one poll takes off a
//! ring ([`poll`]), when a transmitter is stuck ([`TxWatch`]), what a drop
//! counter's reading adds ([`DropCounter`]) and what a Broadcom PHY says
//! about its link ([`bcm_link`]). Sans-IO.

#![no_std]
#![forbid(unsafe_code)]

/// What one receive descriptor held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Received<T> {
    Frame(T),
    /// A damaged frame, or no buffer to replace it with: dropped, its
    /// descriptor given back. There may be more.
    Dropped,
    /// Nothing (more) received.
    Empty,
}

/// Take at most `budget` descriptors off a ring; `true`: the budget ran out,
/// so there may be more (poll again before waiting for an interrupt).
/// Dropped frames count: with only those coming in (a bad cable, an empty
/// buffer pool) a poll would never end, and it holds the NIC's lock.
pub fn poll<T>(budget: usize, mut receive: impl FnMut() -> Received<T>, mut take: impl FnMut(T)) -> bool {
    for _ in 0..budget {
        match receive() {
            Received::Frame(f) => take(f),
            Received::Dropped => {}
            Received::Empty => return false,
        }
    }
    true
}

/// Notices a transmitter that stopped: asked once a second, frames in
/// flight with the link up and none completed since the last time.
#[derive(Clone, Copy, Debug, Default)]
pub struct TxWatch {
    completed: u64,
    /// `completed` at the last [`Self::stuck`], if frames were waiting.
    seen: Option<u64>,
    stalls: u32,
}

impl TxWatch {
    /// A frame was sent.
    pub fn complete(&mut self) {
        self.completed += 1;
    }

    /// Frames sent so far.
    pub fn completed(&self) -> u64 {
        self.completed
    }

    /// `waiting`: frames are in flight and the link is up.
    pub fn stuck(&mut self, waiting: bool) -> bool {
        let stuck = waiting && self.seen == Some(self.completed);
        // A stall is reported once; the restart gets a full interval.
        self.seen = (waiting && !stuck).then_some(self.completed);
        self.stalls = self.stalls.saturating_add(u32::from(stuck));
        stuck
    }

    /// The device was restarted: its frames are gone.
    pub fn restarted(&mut self) {
        self.seen = None;
    }

    /// How often it was stuck, if worth a line in the log: the 1st, 2nd,
    /// 4th, 8th … time, so a broken card does not fill it.
    pub fn report(&self) -> Option<u32> {
        self.stalls.is_power_of_two().then_some(self.stalls)
    }
}

/// A 32-bit hardware counter of dropped frames.
#[derive(Clone, Copy, Debug)]
pub struct DropCounter {
    clears: bool,
    last: u32,
}

impl DropCounter {
    /// `clears`: reading sets the counter to zero (Intel 82576), otherwise
    /// it runs on and wraps (i210, i211). `now`: a reading to start from.
    pub fn new(clears: bool, now: u32) -> Self {
        Self { clears, last: now }
    }

    /// Frames dropped since the last reading.
    pub fn since(&mut self, now: u32) -> u32 {
        let last = core::mem::replace(&mut self.last, now);
        if self.clears { now } else { now.wrapping_sub(last) }
    }
}

/// Link up, Mbit/s, full duplex.
pub type Link = (bool, u32, bool);

// PHY registers: IEEE 802.3 clause 22, and Broadcom's auxiliary status.
/// Basic mode status.
pub const BMSR: u8 = 1;
const ANAR: u8 = 4;
const ANLPAR: u8 = 5;
const CTRL1000: u8 = 9;
const STAT1000: u8 = 10;
const AUX_STATUS: u8 = 0x19;
/// The link is up; latches low until read.
pub const BMSR_LINK: u16 = 1 << 2;

/// The mode a BCM54xx runs at, from its auxiliary status register (bits
/// 10:8, as U-Boot's `bcm54xx_parse_status`); `None`: none reported.
fn aux_mode(aux: u16) -> Option<(u32, bool)> {
    Some(match aux >> 8 & 7 {
        1 => (10, false),
        2 => (10, true),
        3 => (100, false),
        5 => (100, true),
        6 => (1000, false),
        7 => (1000, true),
        _ => return None, // 4 = 100BASE-T4, which nothing here speaks
    })
}

/// The link of a Broadcom BCM54xx PHY (the CM4's BCM54210PE); `read` reads a
/// register, `None` when the MDIO bus failed. `None`: not known now, ask
/// again: a guess would set the MAC to a speed the wire does not have, and
/// nothing gets through until the link drops.
///
/// The speed is the one the PHY reports. The best both ends advertise is
/// not always it: with a pair of the cable broken the PHY settles for 100
/// Mbit/s ("Ethernet@Wirespeed"). It is the answer only while the PHY
/// reports none.
pub fn bcm_link(mut read: impl FnMut(u8) -> Option<u16>) -> Option<Link> {
    read(BMSR)?; // the link bit latches low: the second reading is now
    if read(BMSR)? & BMSR_LINK == 0 {
        return Some((false, 0, false));
    }
    if let Some((mbps, full)) = aux_mode(read(AUX_STATUS)?) {
        return Some((true, mbps, full));
    }
    let gigabit = read(CTRL1000)? & read(STAT1000)? >> 2;
    let common = read(ANAR)? & read(ANLPAR)?;
    Some(match (gigabit, common) {
        (g, _) if g & 0x0200 != 0 => (true, 1000, true),
        (g, _) if g & 0x0100 != 0 => (true, 1000, false),
        (_, c) if c & 0x0100 != 0 => (true, 100, true),
        (_, c) if c & 0x0080 != 0 => (true, 100, false),
        (_, c) if c & 0x0040 != 0 => (true, 10, true),
        (_, c) if c & 0x0020 != 0 => (true, 10, false),
        _ => return None,
    })
}

#[cfg(test)]
mod tests;
