//! NXP PCF85063A real-time clock, as on the Raspberry Pi CM4 IO board
//! (I2C address [`ADDR`]): its registers, decoded and encoded. Sans-IO:
//! the kernel's I2C driver (`kernel/src/drivers/bcm2835_i2c.rs`) moves
//! the bytes, `kernel/src/rtc.rs` drives it.
//!
//! Reading: one transfer of [`READ_LEN`] registers from [`CONTROL_1`]
//! (Control_1 says 12- or 24-hour mode; the chip freezes the time
//! registers during a read, so one read is consistent), then [`decode`].
//! The OS flag (seconds bit 7) says the oscillator stopped since the time
//! was last set (no battery, power lost): the time is then unknown,
//! [`Error::Stopped`].
//!
//! Setting: [`stop`], [`time`], [`start`]. Stopping holds the divider
//! chain in reset; the first second after the start ends [`FIRST_TICK_NS`]
//! later (measured on a CM4 IO board), so the kernel can place the
//! clock's second boundaries. [`time`] alone (no stop) keeps the phase.
//! Every write selects 24-hour mode and clears the OS flag; Control_1's
//! load capacitance selection and interrupt enable are kept.

#![no_std]
#![forbid(unsafe_code)]

/// The chip's 7-bit I2C address.
pub const ADDR: u8 = 0x51;
/// Control_1 (the first register).
pub const CONTROL_1: u8 = 0x00;
/// Seconds (the first time register).
pub const SECONDS: u8 = 0x04;
/// Registers read at once: Control_1, Control_2, Offset, RAM_byte, then
/// seconds, minutes, hours, days, weekdays, months, years.
pub const READ_LEN: usize = 11;

/// Control_1: the clock is stopped (divider chain held in reset).
pub const CTRL1_STOP: u8 = 1 << 5;
/// Control_1: software reset (never written here).
pub const CTRL1_SR: u8 = 1 << 4;
/// Control_1: correction interrupt enable (kept as found).
pub const CTRL1_CIE: u8 = 1 << 2;
/// Control_1: 12-hour mode.
pub const CTRL1_12H: u8 = 1 << 1;
/// Control_1: 12.5 pF crystal load instead of 7 pF (kept as found).
pub const CTRL1_CAP_SEL: u8 = 1 << 0;
/// Seconds: the oscillator stopped since the time was set.
pub const SECONDS_OS: u8 = 1 << 7;

/// After [`start`], the clock's first second ends this much later
/// (measured on a CM4 IO board: 499.6–501.4 ms, the I2C write included).
pub const FIRST_TICK_NS: u64 = 500_000_000;

/// A date and time (UTC by the kernel's convention), 2000–2099.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Time {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub min: u8,
    pub sec: u8,
}

impl Time {
    /// A date the chip can hold, with the day within its month.
    pub fn is_valid(&self) -> bool {
        (2000..=2099).contains(&self.year)
            && (1..=12).contains(&self.month)
            && self.day >= 1
            && self.day <= days_in_month(self.year, self.month)
            && self.hour < 24
            && self.min < 60
            && self.sec < 60
    }

    /// Day of the week, 0 = Sunday (the chip's weekday register).
    pub fn weekday(&self) -> u8 {
        // Sakamoto's method.
        const T: [u16; 12] = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4];
        let y = if self.month < 3 { self.year - 1 } else { self.year };
        let m = usize::from(self.month.clamp(1, 12)) - 1;
        ((y + y / 4 - y / 100 + y / 400 + T[m] + u16::from(self.day)) % 7) as u8
    }
}

fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The OS flag: the oscillator stopped, the time is unknown.
    Stopped,
    /// A register (its address) is not BCD.
    Bcd(u8),
    /// Not a date (e.g. 31 April).
    Range,
}

fn from_bcd(v: u8, reg: u8) -> Result<u8, Error> {
    if v >> 4 > 9 || v & 0xf > 9 {
        return Err(Error::Bcd(reg));
    }
    Ok((v >> 4) * 10 + (v & 0xf))
}

fn to_bcd(v: u8) -> u8 {
    ((v / 10) << 4) | (v % 10)
}

/// The time in [`READ_LEN`] registers read from [`CONTROL_1`].
pub fn decode(regs: &[u8; READ_LEN]) -> Result<Time, Error> {
    let [ctrl1, _, _, _, sec, min, hour, day, _, month, year] = *regs;
    if sec & SECONDS_OS != 0 {
        return Err(Error::Stopped);
    }
    let hour = if ctrl1 & CTRL1_12H != 0 {
        // Bit 5 = PM, hours 1–12 (12 = 0).
        let h = from_bcd(hour & 0x1f, 0x06)?;
        if !(1..=12).contains(&h) {
            return Err(Error::Range);
        }
        h % 12 + if hour & 0x20 != 0 { 12 } else { 0 }
    } else {
        from_bcd(hour & 0x3f, 0x06)?
    };
    let t = Time {
        year: 2000 + u16::from(from_bcd(year, 0x0a)?),
        month: from_bcd(month & 0x1f, 0x09)?,
        day: from_bcd(day & 0x3f, 0x07)?,
        hour,
        min: from_bcd(min & 0x7f, 0x05)?,
        sec: from_bcd(sec & 0x7f, 0x04)?,
    };
    if t.is_valid() { Ok(t) } else { Err(Error::Range) }
}

/// One I2C write: a register address and the bytes from it on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Write {
    bytes: [u8; 8],
    len: usize,
}

impl Write {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Control_1 to write: 24-hour mode, no test or reset bits, the load
/// capacitance and interrupt enable as found in `ctrl1`.
fn control_1(ctrl1: u8) -> u8 {
    ctrl1 & (CTRL1_CAP_SEL | CTRL1_CIE)
}

/// Stop the clock (24-hour mode).
pub fn stop(ctrl1: u8) -> Write {
    let mut bytes = [0; 8];
    bytes[..2].copy_from_slice(&[CONTROL_1, control_1(ctrl1) | CTRL1_STOP]);
    Write { bytes, len: 2 }
}

/// Start the clock (24-hour mode): its first second ends
/// [`FIRST_TICK_NS`] after this write.
pub fn start(ctrl1: u8) -> Write {
    let mut bytes = [0; 8];
    bytes[..2].copy_from_slice(&[CONTROL_1, control_1(ctrl1)]);
    Write { bytes, len: 2 }
}

/// Whether Control_1 as read needs [`start`] before a [`time`] write
/// without a stop: 12-hour mode, stopped, or bits we never leave set.
pub fn needs_control(ctrl1: u8) -> bool {
    ctrl1 != control_1(ctrl1)
}

/// The time registers for `t` (24-hour mode, OS flag cleared); `None`
/// for a time the chip cannot hold.
pub fn time(t: &Time) -> Option<Write> {
    if !t.is_valid() {
        return None;
    }
    let bytes = [
        SECONDS,
        to_bcd(t.sec),
        to_bcd(t.min),
        to_bcd(t.hour),
        to_bcd(t.day),
        t.weekday(),
        to_bcd(t.month),
        to_bcd((t.year - 2000) as u8),
    ];
    Some(Write { bytes, len: 8 })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn regs(ctrl1: u8, time: [u8; 7]) -> [u8; READ_LEN] {
        let mut r = [0; READ_LEN];
        r[0] = ctrl1;
        r[4..].copy_from_slice(&time);
        r
    }

    fn t(year: u16, month: u8, day: u8, hour: u8, min: u8, sec: u8) -> Time {
        Time { year, month, day, hour, min, sec }
    }

    /// Read from the CM4 IO board's chip (2026-12-14), and the same before
    /// it was set: counting from its reset date with the OS flag up.
    #[test]
    fn board_reads() {
        let set = [0x00, 0x00, 0x00, 0x00, 0x27, 0x05, 0x14, 0x14, 0x01, 0x12, 0x26];
        assert_eq!(decode(&set), Ok(t(2026, 12, 14, 14, 5, 27)));
        let unset = [0x00, 0x00, 0x00, 0x00, 0xb1, 0x32, 0x03, 0x01, 0x06, 0x01, 0x00];
        assert_eq!(decode(&unset), Err(Error::Stopped));
    }

    #[test]
    fn twelve_hour_mode() {
        let h12 = CTRL1_12H;
        // 12 AM = 0, 12 PM = 12, 11 PM = 23.
        assert_eq!(decode(&regs(h12, [0, 0, 0x12, 1, 0, 1, 0x26])).unwrap().hour, 0);
        assert_eq!(decode(&regs(h12, [0, 0, 0x32, 1, 0, 1, 0x26])).unwrap().hour, 12);
        assert_eq!(decode(&regs(h12, [0, 0, 0x31, 1, 0, 1, 0x26])).unwrap().hour, 23);
        assert_eq!(decode(&regs(h12, [0, 0, 0x00, 1, 0, 1, 0x26])), Err(Error::Range));
    }

    #[test]
    fn refuses_bad_registers() {
        assert_eq!(decode(&regs(0, [0x5a, 0, 0, 1, 0, 1, 0])), Err(Error::Bcd(0x04)));
        assert_eq!(decode(&regs(0, [0, 0, 0x24, 1, 0, 1, 0])), Err(Error::Range));
        // 31 April, 29 February 2026 (no leap year), month 0.
        assert_eq!(decode(&regs(0, [0, 0, 0, 0x31, 0, 0x04, 0x26])), Err(Error::Range));
        assert_eq!(decode(&regs(0, [0, 0, 0, 0x29, 0, 0x02, 0x26])), Err(Error::Range));
        assert_eq!(decode(&regs(0, [0, 0, 0, 0x01, 0, 0x00, 0x26])), Err(Error::Range));
        assert!(decode(&regs(0, [0, 0, 0, 0x29, 0, 0x02, 0x24])).is_ok());
    }

    #[test]
    fn weekdays() {
        assert_eq!(t(2026, 12, 14, 0, 0, 0).weekday(), 1); // Monday
        assert_eq!(t(2000, 1, 1, 0, 0, 0).weekday(), 6); // Saturday
        assert_eq!(t(2024, 2, 29, 0, 0, 0).weekday(), 4); // Thursday
        assert_eq!(t(2099, 12, 31, 0, 0, 0).weekday(), 4); // Thursday
    }

    #[test]
    fn writes() {
        let w = time(&t(2026, 12, 14, 14, 5, 27)).unwrap();
        assert_eq!(w.as_bytes(), [0x04, 0x27, 0x05, 0x14, 0x14, 0x01, 0x12, 0x26]);
        assert_eq!(time(&t(2100, 1, 1, 0, 0, 0)), None);
        assert_eq!(time(&t(2026, 2, 30, 0, 0, 0)), None);
        // Kept: load capacitance, interrupt enable. Dropped: test, reset,
        // 12-hour mode.
        let found = 0x80 | CTRL1_SR | CTRL1_CIE | CTRL1_12H | CTRL1_CAP_SEL;
        assert_eq!(stop(found).as_bytes(), [0x00, CTRL1_STOP | CTRL1_CIE | CTRL1_CAP_SEL]);
        assert_eq!(start(found).as_bytes(), [0x00, CTRL1_CIE | CTRL1_CAP_SEL]);
        assert!(needs_control(found) && needs_control(CTRL1_STOP) && needs_control(CTRL1_12H));
        assert!(!needs_control(0) && !needs_control(CTRL1_CAP_SEL | CTRL1_CIE));
    }

    /// Every hour of two years (a leap year included) back through the
    /// registers, and the whole range's ends.
    #[test]
    fn round_trip() {
        let mut checked = 0;
        for year in [2000, 2024, 2026, 2099] {
            for month in 1..=12 {
                for day in 1..=days_in_month(year, month) {
                    for hour in 0..24 {
                        let x = t(year, month, day, hour, (hour * 7) % 60, (day * 3) % 60);
                        let w = time(&x).unwrap();
                        let mut r = [0; READ_LEN];
                        r[0] = start(0).as_bytes()[1];
                        r[4..].copy_from_slice(&w.as_bytes()[1..]);
                        assert_eq!(decode(&r), Ok(x));
                        assert_eq!(r[8], x.weekday());
                        checked += 1;
                    }
                }
            }
        }
        assert_eq!(checked, (366 + 366 + 365 + 365) * 24);
    }
}
