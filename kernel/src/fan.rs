//! The fan on the CM4 IO board's connector J17: an EMC2301 on the RTC's I2C
//! bus (`crate::i2c`, registers and control in `crates/emc2301`), driven by
//! the CPU's temperature (docs/raspberry-pi.md, "The fan").
//!
//! One round a second, on the services core. Every register is its own short
//! hold of the bus (0.4 ms, polled), with other tasks in between. The rounds
//! keep the chip's 4 s watchdog from firing: without them (a hang, a reboot,
//! a kernel without this driver) it drives the fan at full speed by itself,
//! and the next round that gets through takes over again.

use crate::drivers::bcm2835_i2c::Error;
use crate::drivers::cputemp;
use crate::executor::{self, Priority};
use crate::{config, i2c, println, timer};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use core::time::Duration;
use emc2301::{ADDR, CONFIG, CURVE, Control, Event, IDS, PRODUCT_ID, SETTING, STATUS, TACH_HIGH, TACH_LOW};

/// A quarter of the chip's watchdog time.
const ROUND: Duration = Duration::from_secs(1);
/// Between two registers of a round, for the core's other tasks.
const GAP: Duration = Duration::from_millis(1);

static PRESENT: AtomicBool = AtomicBool::new(false);
/// The last round's speed (0: no turn seen) and drive, and whether it failed.
static RPM: AtomicU32 = AtomicU32::new(0);
static DRIVE: AtomicU32 = AtomicU32::new(0);
static STOPPED: AtomicBool = AtomicBool::new(false);
static FAILED: AtomicBool = AtomicBool::new(false);
/// Times the fan stopped or turned again: the first 8 are logged, then 16, 32, …
static EVENTS: AtomicU32 = AtomicU32::new(0);

fn read(reg: u8) -> Result<u8, Error> {
    i2c::with(|bus| i2c::read_regs::<1>(bus, ADDR, reg)).unwrap_or(Err(Error::Nack)).map(|[v]| v)
}

fn write(data: &[u8]) -> Result<(), Error> {
    i2c::with(|bus| bus.write(ADDR, data)).unwrap_or(Err(Error::Nack))
}

/// Find the controller (after `i2c::init`). Writes nothing: until the
/// first round the fan runs as the chip left it.
pub fn init() {
    if config::fan_off() {
        println!("  fan controller  : left alone (fan=0)");
        return;
    }
    let Some(ids) = i2c::with(|bus| {
        let [product] = i2c::read_regs(bus, ADDR, PRODUCT_ID)?;
        let [maker] = i2c::read_regs(bus, ADDR, emc2301::MANUFACTURER_ID)?;
        Ok::<_, Error>((product, maker))
    }) else {
        return; // no such bus: not this board
    };
    match ids {
        Ok(IDS) => {
            PRESENT.store(true, Ordering::Release);
            println!("  fan controller  : EMC2301 at {ADDR:#x}, by the CPU's temperature");
        }
        Ok((product, maker)) => {
            println!("  fan controller  : none (a chip at {ADDR:#x} with IDs {product:#04x} {maker:#04x}: not used)");
        }
        Err(e) => println!("  fan controller  : none (I2C {e:?} at {ADDR:#x})"),
    }
}

/// Start the control on `core` (the services'), if there is a controller.
pub fn spawn(core: usize) {
    if PRESENT.load(Ordering::Acquire) {
        executor::spawn_on(core, Priority::Service, "fan", run());
    }
}

/// Wait for the first log line about the fan's speed (its second round), at
/// most 5 s: the smoke test powers off after it, else about when it comes.
#[cfg(feature = "smoke-test")]
pub async fn first_event() {
    for _ in 0..50 {
        if !PRESENT.load(Ordering::Acquire) || EVENTS.load(Ordering::Relaxed) != 0 {
            return;
        }
        timer::sleep(core::time::Duration::from_millis(100)).await;
    }
}

async fn run() {
    let mut control = Control::new(CURVE);
    // What the chip was last told; `None`: nothing yet.
    let mut set = None;
    let (mut failed, mut fired) = (0u32, 0u32);
    loop {
        match round(&mut control, &mut set).await {
            Ok(watchdog_fired) => {
                if FAILED.swap(false, Ordering::Relaxed) {
                    println!("fan: the controller answers again");
                }
                if watchdog_fired {
                    fired += 1;
                    if fired.is_power_of_two() {
                        println!("fan: the controller's watchdog had set full speed ({fired} times since boot)");
                    }
                }
            }
            Err(e) => {
                FAILED.store(true, Ordering::Relaxed);
                failed += 1;
                if failed.is_power_of_two() {
                    println!("fan: I2C {e:?} ({failed} failed rounds since boot)");
                }
            }
        }
        timer::sleep(ROUND).await;
    }
}

/// One round: the speed read, the next drive set. Gives whether the chip's
/// watchdog had fired since the round before.
async fn round(control: &mut Control, set: &mut Option<u8>) -> Result<bool, Error> {
    let config = read(CONFIG)?;
    timer::sleep(GAP).await;
    let status = read(STATUS)?;
    let watchdog_fired = set.is_some() && status & emc2301::STATUS_WATCH != 0;
    if emc2301::needs_arm(config, status) {
        // Kept past a failed transfer below: reading the status cleared it.
        *set = None;
    }
    timer::sleep(GAP).await;
    // The high byte latches the low one.
    let high = read(TACH_HIGH)?;
    timer::sleep(GAP).await;
    let low = read(TACH_LOW)?;

    // The tachometer's range is only known once the chip is set up.
    let rpm = if set.is_some() { emc2301::rpm(high, low) } else { None };
    let temp = cputemp::read();
    control.set_fixed(config::fan_percent().map(emc2301::from_percent));
    let event = control.step(temp, rpm);
    let drive = control.drive();
    if set.is_none() {
        for w in emc2301::arm(drive) {
            timer::sleep(GAP).await;
            write(&w)?;
        }
        // A watchdog that fired before this is dealt with: not news to the
        // next round.
        timer::sleep(GAP).await;
        read(STATUS)?;
    } else if *set != Some(drive) {
        timer::sleep(GAP).await;
        write(&[SETTING, drive])?;
    }
    *set = Some(drive);
    RPM.store(rpm.unwrap_or(0), Ordering::Relaxed);
    DRIVE.store(u32::from(drive), Ordering::Relaxed);
    STOPPED.store(control.is_stopped(), Ordering::Relaxed);

    let percent = emc2301::percent(drive);
    // A tacho signal that comes and goes must not fill the log.
    let n = if event.is_some() { EVENTS.fetch_add(1, Ordering::Relaxed) + 1 } else { 0 };
    match event.filter(|_| n <= 8 || n.is_power_of_two()) {
        Some(Event::Turning) => {
            let at = temp.map_or_else(|| "temperature unknown".into(), cputemp::fmt_mc);
            println!("fan: turning at {} rpm, set to {percent} % ({at})", rpm.unwrap_or(0));
        }
        Some(Event::Stopped) => println!("fan: not turning (no fan, stuck, or no tacho signal): set to {percent} %"),
        None => {}
    }
    Ok(watchdog_fired)
}

/// "1240 rpm, set to 30 %" for the CLI; `None` without a controller.
pub fn status() -> Option<alloc::string::String> {
    if !PRESENT.load(Ordering::Acquire) {
        return None;
    }
    if FAILED.load(Ordering::Relaxed) {
        return Some("the controller does not answer (its watchdog sets full speed)".into());
    }
    let percent = emc2301::percent(DRIVE.load(Ordering::Relaxed) as u8);
    Some(match RPM.load(Ordering::Relaxed) {
        0 => alloc::format!("no speed read, set to {percent} %"),
        rpm => alloc::format!("{rpm} rpm, set to {percent} %"),
    })
}

/// `/api/status` `fan`: `null` without a controller. `rpm` is null while no
/// turn is seen, `percent` the drive, `stopped` no turn for some rounds,
/// `failed` the controller not answering (the other values are then old).
pub fn status_json() -> alloc::string::String {
    if !PRESENT.load(Ordering::Acquire) {
        return "null".into();
    }
    let rpm = match RPM.load(Ordering::Relaxed) {
        0 => "null".into(),
        rpm => alloc::format!("{rpm}"),
    };
    alloc::format!(
        "{{\"rpm\":{rpm},\"percent\":{},\"stopped\":{},\"failed\":{}}}",
        emc2301::percent(DRIVE.load(Ordering::Relaxed) as u8),
        STOPPED.load(Ordering::Relaxed),
        FAILED.load(Ordering::Relaxed)
    )
}
