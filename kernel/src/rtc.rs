//! The battery-backed clock `wallclock` reads and sets, in UTC: a chip on
//! an I2C bus from the DTB (the CM4 IO board's NXP PCF85063A:
//! `drivers::bcm2835_i2c` + `crates/pcf85063`, docs/raspberry-pi.md), else
//! the CPU platform's (`arch::rtc`: the PC's CMOS clock; aarch64: none).
//!
//! Same contract as `arch::rtc`: [`read`] gives the time only when the
//! chip vouches for it (the PCF85063A's OS flag: its oscillator stopped,
//! as without a battery); [`write`] with `divider_reset` stops the clock,
//! sets it and starts it, so its first second ends 500 ms after the call
//! returns (`pcf85063::FIRST_TICK_NS`); without, the time is written and
//! the phase kept (the lab).

use crate::drivers::bcm2835_i2c::{self, Bsc};
use crate::platform::BootInfo;
use crate::println;
use crate::wallclock::DateTime;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use pcf85063::{ADDR, CONTROL_1, READ_LEN, Time};

/// The PCF85063A's bus, once it answered at boot.
static CHIP: spin::Mutex<Option<Bsc>> = spin::Mutex::new(None);
static HAVE_CHIP: AtomicBool = AtomicBool::new(false);
/// Failed transfers since boot (logged at 1, 2, 4, 8, …).
static ERRORS: AtomicU32 = AtomicU32::new(0);

/// Find the board's RTC chip (before `wallclock::init_rtc`).
pub fn init(info: &BootInfo) {
    let Some(r) = info.rtc_i2c else { return };
    let mut bus = Bsc::new(&r);
    match read_regs(&mut bus) {
        Ok(regs) => {
            match pcf85063::decode(&regs) {
                Ok(t) => println!("  rtc chip        : PCF85063A at {ADDR:#x}, reads {}", date(&t)),
                Err(pcf85063::Error::Stopped) => println!(
                    "  rtc chip        : PCF85063A at {ADDR:#x}, its clock stopped since it was set \
                     (no battery?): unknown until SNTP sets it"
                ),
                Err(e) => println!("  rtc chip        : PCF85063A at {ADDR:#x}, no time ({e:?})"),
            }
            *CHIP.lock() = Some(bus);
            HAVE_CHIP.store(true, Ordering::Release);
        }
        Err(e) => println!("  rtc chip        : none (I2C {e:?} at {ADDR:#x})"),
    }
}

/// There is a clock to read and set.
pub fn present() -> bool {
    HAVE_CHIP.load(Ordering::Acquire) || crate::arch::rtc::present()
}

/// The clock's time, if it vouches for it.
pub fn read() -> Option<DateTime> {
    if !HAVE_CHIP.load(Ordering::Acquire) {
        return crate::arch::rtc::read();
    }
    let regs = {
        let mut chip = CHIP.lock();
        read_regs(chip.as_mut()?)
    };
    let t = pcf85063::decode(&regs.map_err(failed).ok()?).ok()?;
    Some(date(&t))
}

/// Set the clock to `d` (see the module comment for `divider_reset`).
pub fn write(d: &DateTime, divider_reset: bool) {
    if !HAVE_CHIP.load(Ordering::Acquire) {
        return crate::arch::rtc::write(d, divider_reset);
    }
    let t = Time { year: d.year, month: d.month, day: d.day, hour: d.hour, min: d.min, sec: d.sec };
    let Some(time) = pcf85063::time(&t) else { return };
    let mut chip = CHIP.lock();
    let Some(bus) = chip.as_mut() else { return };
    let result = (|| {
        let mut ctrl1 = [0u8];
        bus.write(ADDR, &[CONTROL_1])?;
        bus.read(ADDR, &mut ctrl1)?;
        let ctrl1 = ctrl1[0];
        if divider_reset {
            bus.write(ADDR, pcf85063::stop(ctrl1).as_bytes())?;
            bus.write(ADDR, time.as_bytes())?;
            // The first second ends `pcf85063::FIRST_TICK_NS` after this.
            bus.write(ADDR, pcf85063::start(ctrl1).as_bytes())
        } else {
            if pcf85063::needs_control(ctrl1) {
                bus.write(ADDR, pcf85063::start(ctrl1).as_bytes())?;
            }
            bus.write(ADDR, time.as_bytes())
        }
    })();
    drop(chip);
    if let Err(e) = result {
        failed(e);
    }
}

/// Control_1 through the years register, in one read.
fn read_regs(bus: &mut Bsc) -> Result<[u8; READ_LEN], bcm2835_i2c::Error> {
    let mut regs = [0u8; READ_LEN];
    bus.write(ADDR, &[CONTROL_1])?;
    bus.read(ADDR, &mut regs)?;
    Ok(regs)
}

fn failed(e: bcm2835_i2c::Error) {
    let n = ERRORS.fetch_add(1, Ordering::Relaxed) + 1;
    if n.is_power_of_two() {
        println!("  rtc chip        : I2C {e:?} ({n} failed transfers since boot)");
    }
}

fn date(t: &Time) -> DateTime {
    DateTime { year: t.year, month: t.month, day: t.day, hour: t.hour, min: t.min, sec: t.sec }
}
