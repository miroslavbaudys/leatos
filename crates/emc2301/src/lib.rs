//! Microchip (SMSC) EMC2301 PWM fan controller, as on the Raspberry Pi CM4
//! IO board (I2C address [`ADDR`], the 4-pin 12 V connector J17): its
//! registers, the fan's speed from its tachometer, and the control of the
//! drive by the CPU's temperature ([`Control`]). Sans-IO: the kernel's
//! `kernel/src/fan.rs` moves the bytes and calls [`Control::step`] once a
//! round.
//!
//! The chip is used in direct mode (the host sets the PWM duty), with its
//! watchdog in continuous mode: 4 s without an access to its registers and
//! it drives the fan at full speed by itself ([`arm`]). So a hung router, or
//! a kernel without this driver, ends with a fast fan, not a stopped one.
//! A watchdog that fired holds full speed until it is switched off, so
//! [`arm`] is also the way back ([`needs_arm`]).

#![no_std]
#![forbid(unsafe_code)]

/// The chip's 7-bit I2C address.
pub const ADDR: u8 = 0x2f;

/// Configuration.
pub const CONFIG: u8 = 0x20;
/// Fan Status (cleared by reading it).
pub const STATUS: u8 = 0x24;
/// Fan Setting: the PWM duty, 0–255.
pub const SETTING: u8 = 0x30;
/// Fan Configuration 1: closed loop, tachometer range and edges.
pub const FAN_CONFIG1: u8 = 0x32;
/// TACH Reading, high byte; reading it latches the low byte.
pub const TACH_HIGH: u8 = 0x3e;
pub const TACH_LOW: u8 = 0x3f;
pub const PRODUCT_ID: u8 = 0xfd;
pub const MANUFACTURER_ID: u8 = 0xfe;

/// [`PRODUCT_ID`] and [`MANUFACTURER_ID`] of an EMC2301.
pub const IDS: (u8, u8) = (0x37, 0x5d);

/// Configuration: no SMBus timeout (the reset value).
const CONFIG_DIS_TO: u8 = 1 << 6;
/// Configuration: the watchdog runs continuously.
const CONFIG_WD_EN: u8 = 1 << 5;
/// What [`arm`] leaves in [`CONFIG`].
pub const CONFIG_ARMED: u8 = CONFIG_DIS_TO | CONFIG_WD_EN;
/// Fan Status: the watchdog fired.
pub const STATUS_WATCH: u8 = 1 << 7;
/// Fan Configuration 1: direct mode, speeds from 500 rpm on (range 00; the
/// reset value starts at 1000), 5 edges a turn (2 poles), 400 ms updates.
pub const FAN_CONFIG1_VALUE: u8 = 0x0b;

/// Full speed.
pub const FULL: u8 = 255;

/// The register writes (address, value) that set the fan to `drive` and
/// start the watchdog, in this order: off first, as a watchdog that fired
/// holds the fan at full speed until then.
pub fn arm(drive: u8) -> [[u8; 2]; 4] {
    [
        [CONFIG, CONFIG_DIS_TO],
        [FAN_CONFIG1, FAN_CONFIG1_VALUE],
        [SETTING, drive],
        [CONFIG, CONFIG_ARMED],
    ]
}

/// Whether [`CONFIG`] and [`STATUS`] as read ask for [`arm`]: the chip was
/// reset, or its watchdog fired.
pub fn needs_arm(config: u8, status: u8) -> bool {
    config != CONFIG_ARMED || status & STATUS_WATCH != 0
}

/// The fan's speed from the TACH Reading registers (range 00, a fan with two
/// pulses a turn); `None`: stopped, slower than about 480 rpm, or no fan.
pub fn rpm(high: u8, low: u8) -> Option<u32> {
    // 13 bits: 32.768 kHz clocks over one turn.
    let count = u32::from(high) << 5 | u32::from(low) >> 3;
    // The counter's end: no turn seen. 0 is no speed either.
    (count != 0 && count < 0x1fff).then(|| 3_932_160 / count)
}

/// The drive for `percent` (at most 100), the inverse of [`percent`].
pub fn from_percent(percent: u32) -> u8 {
    ((percent.min(100) * 255 + 50) / 100) as u8
}

/// `drive` in percent, rounded.
pub fn percent(drive: u8) -> u32 {
    (u32::from(drive) * 100 + 127) / 255
}

/// Drive by temperature: [`Curve::min`] up to `low_mc`, then rising evenly
/// to [`FULL`] at `high_mc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Curve {
    pub min: u8,
    pub low_mc: i32,
    pub high_mc: i32,
    /// The fan slows down only once it is this much cooler.
    pub hysteresis_mc: i32,
}

/// 30 % (a speed every 4-pin fan keeps turning at) up to 50 °C, full at
/// 70 °C; the BCM2711 throttles at 80.
pub const CURVE: Curve = Curve { min: 77, low_mc: 50_000, high_mc: 70_000, hysteresis_mc: 3_000 };

impl Curve {
    pub fn drive(&self, mc: i32) -> u8 {
        if mc >= self.high_mc {
            return FULL;
        }
        if mc <= self.low_mc {
            return self.min;
        }
        let (over, span) = (i64::from(mc) - i64::from(self.low_mc), i64::from(self.high_mc) - i64::from(self.low_mc));
        (i64::from(self.min) + i64::from(FULL - self.min) * over / span) as u8
    }

    /// The drive after `now` at temperature `mc`: up at once, down with
    /// the hysteresis.
    fn next(&self, now: u8, mc: i32) -> u8 {
        let up = self.drive(mc);
        if up >= now { up } else { self.drive(mc.saturating_add(self.hysteresis_mc)).min(now) }
    }
}

/// Rounds in a row without a turning fan before it counts as stopped (a fan
/// needs a moment after a change of its drive).
pub const STOPPED_ROUNDS: u8 = 5;
/// A fan that stopped below full speed is driven at least this much more
/// from then on (10 %).
pub const FLOOR_STEP: u8 = 26;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The first speed read, or the fan turns again.
    Turning,
    /// No turn for [`STOPPED_ROUNDS`] rounds: full speed until it turns.
    Stopped,
}

/// The fan's control, one [`Control::step`] a round.
#[derive(Clone, Copy, Debug)]
pub struct Control {
    curve: Curve,
    /// A drive set by the user, instead of the curve's.
    fixed: Option<u8>,
    /// The least drive, raised when the fan stopped.
    floor: u8,
    drive: u8,
    stopped: u8,
    turning: bool,
}

impl Control {
    /// Full speed until the first [`Control::step`].
    pub const fn new(curve: Curve) -> Self {
        Self { curve, fixed: None, floor: 0, drive: FULL, stopped: 0, turning: false }
    }

    /// A fixed drive instead of the curve's, or `None` for the curve. Full
    /// speed still holds at the curve's end and without a temperature. A
    /// change forgets where the fan stopped before.
    pub fn set_fixed(&mut self, fixed: Option<u8>) {
        if self.fixed != fixed {
            self.fixed = fixed;
            self.floor = 0;
        }
    }

    /// The drive after this one at temperature `mc`.
    fn next(&self, mc: i32) -> u8 {
        let Some(fixed) = self.fixed else { return self.curve.next(self.drive, mc) };
        // Full speed ends the hysteresis below the curve's end.
        let from = if self.drive == FULL { mc.saturating_add(self.curve.hysteresis_mc) } else { mc };
        if from >= self.curve.high_mc { FULL } else { fixed }
    }

    /// Counted as stopped (or never seen turning).
    pub fn is_stopped(&self) -> bool {
        self.stopped >= STOPPED_ROUNDS
    }

    /// The drive to set now.
    pub fn drive(&self) -> u8 {
        self.drive
    }

    /// One round: the CPU's temperature (`None`: unknown, full speed) and
    /// the fan's speed ([`rpm`]) give the next [`Control::drive`].
    pub fn step(&mut self, mc: Option<i32>, rpm: Option<u32>) -> Option<Event> {
        let mut event = None;
        if rpm.is_some() {
            self.stopped = 0;
            if !self.turning {
                self.turning = true;
                event = Some(Event::Turning);
            }
        } else if self.stopped < STOPPED_ROUNDS {
            self.stopped += 1;
            if self.stopped == STOPPED_ROUNDS {
                self.turning = false;
                event = Some(Event::Stopped);
                if self.drive < FULL {
                    self.floor = self.floor.max(self.drive).saturating_add(FLOOR_STEP);
                }
            }
        }
        self.drive = match mc {
            Some(mc) if self.stopped < STOPPED_ROUNDS => self.next(mc).max(self.floor),
            _ => FULL,
        };
        event
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn speeds() {
        // The reset value (no turn seen), and a bus of zeros.
        assert_eq!(rpm(0xff, 0xf8), None);
        assert_eq!(rpm(0, 0), None);
        // The datasheet's example: 3000 rpm = 1310 clocks (0x51e).
        assert_eq!(rpm((1310u32 >> 5) as u8, (1310u32 << 3) as u8), Some(3001));
        // The low byte's unused bits do not count.
        assert_eq!(rpm(0x28, 0xf7), rpm(0x28, 0xf0));
        assert_eq!(rpm(0xff, 0xf0), Some(480));
        assert_eq!((percent(0), percent(77), percent(FULL)), (0, 30, 100));
    }

    #[test]
    fn arming() {
        // Off, then the speed, then on.
        assert_eq!(arm(77), [[0x20, 0x40], [0x32, 0x0b], [0x30, 77], [0x20, 0x60]]);
        assert!(!needs_arm(CONFIG_ARMED, 0));
        // After the chip's reset (0x40), and after the watchdog fired.
        assert!(needs_arm(0x40, 0) && needs_arm(CONFIG_ARMED, STATUS_WATCH));
        // A stall alone does not.
        assert!(!needs_arm(CONFIG_ARMED, 0x03));
    }

    #[test]
    fn curve() {
        assert_eq!(CURVE.drive(-10_000), 77);
        assert_eq!(CURVE.drive(50_000), 77);
        assert_eq!(CURVE.drive(60_000), 166);
        assert_eq!(CURVE.drive(69_999), 254);
        assert_eq!(CURVE.drive(70_000), FULL);
        assert_eq!(CURVE.drive(i32::MAX), FULL);
        assert_eq!(CURVE.drive(i32::MIN), 77);
        let mut last = 0;
        for mc in (0..100_000).step_by(100) {
            assert!(CURVE.drive(mc) >= last);
            last = CURVE.drive(mc);
        }
    }

    #[test]
    fn hysteresis() {
        let mut c = Control::new(CURVE);
        assert_eq!(c.drive(), FULL);
        assert_eq!(c.step(Some(40_000), Some(2000)), Some(Event::Turning));
        assert_eq!(c.drive(), 77);
        assert_eq!(c.step(Some(60_000), Some(1200)), None);
        assert_eq!(c.drive(), 166);
        // Up to 3 °C cooler changes nothing, then it follows.
        for mc in [59_000, 57_000, 59_900, 60_000] {
            c.step(Some(mc), Some(1200));
            assert_eq!(c.drive(), 166, "{mc}");
        }
        c.step(Some(56_000), Some(1200));
        assert_eq!(c.drive(), CURVE.drive(59_000));
        c.step(Some(45_000), Some(1200));
        assert_eq!(c.drive(), 77);
    }

    #[test]
    fn no_temperature_is_full_speed() {
        let mut c = Control::new(CURVE);
        c.step(Some(40_000), Some(900));
        assert_eq!(c.drive(), 77);
        c.step(None, Some(900));
        assert_eq!(c.drive(), FULL);
    }

    #[test]
    fn a_stopped_fan() {
        let mut c = Control::new(CURVE);
        c.step(Some(40_000), Some(900));
        // A short gap is nothing.
        for _ in 1..STOPPED_ROUNDS {
            assert_eq!(c.step(Some(40_000), None), None);
            assert_eq!(c.drive(), 77);
        }
        assert_eq!(c.step(Some(40_000), None), Some(Event::Stopped));
        assert_eq!(c.drive(), FULL);
        // Reported once; full speed as long as it lasts.
        for _ in 0..300 {
            assert_eq!(c.step(Some(40_000), None), None);
            assert_eq!(c.drive(), FULL);
        }
        // It turns again: from now on 10 % more.
        assert_eq!(c.step(Some(40_000), Some(2000)), Some(Event::Turning));
        assert_eq!(c.drive(), 77 + FLOOR_STEP);
    }

    #[test]
    fn percents() {
        for p in 0..=100 {
            assert_eq!(percent(from_percent(p)), p);
        }
        assert_eq!((from_percent(30), from_percent(100), from_percent(u32::MAX)), (77, FULL, FULL));
    }

    #[test]
    fn a_fixed_speed() {
        let mut c = Control::new(CURVE);
        c.set_fixed(Some(51));
        c.step(Some(40_000), Some(900));
        assert_eq!(c.drive(), 51, "below the curve's least");
        c.step(Some(69_000), Some(900));
        assert_eq!(c.drive(), 51);
        // Too hot: full, until 3 °C cooler.
        for (mc, drive) in [(70_000, FULL), (68_000, FULL), (67_000, FULL), (66_000, 51)] {
            c.step(Some(mc), Some(900));
            assert_eq!(c.drive(), drive, "{mc}");
        }
        c.step(None, Some(900));
        assert_eq!(c.drive(), FULL, "no temperature");
        c.step(Some(40_000), Some(900));
        assert_eq!(c.drive(), 51);
        // It stops there: faster from then on, until the setting changes.
        for _ in 0..STOPPED_ROUNDS {
            c.step(Some(40_000), None);
        }
        assert!(c.is_stopped() && c.drive() == FULL);
        c.step(Some(40_000), Some(2000));
        assert_eq!(c.drive(), 51 + FLOOR_STEP);
        c.set_fixed(Some(51));
        c.step(Some(40_000), Some(900));
        assert_eq!(c.drive(), 51 + FLOOR_STEP, "the same setting again");
        c.set_fixed(None);
        c.step(Some(40_000), Some(900));
        assert_eq!(c.drive(), 77);
    }

    #[test]
    fn no_fan() {
        let mut c = Control::new(CURVE);
        let events = (0..100).filter_map(|_| c.step(Some(40_000), None)).count();
        assert_eq!((events, c.drive()), (1, FULL));
    }
}
