//! The board's I2C bus (the CM4 IO board: `BootInfo::rtc_i2c`,
//! `drivers::bcm2835_i2c`), shared by the chips on it: the RTC
//! (`crate::rtc`) and the fan controller (`crate::fan`).
//!
//! Transfers are polled, so whoever holds the bus keeps its core busy
//! (about 0.1 ms a byte): callers hold it for one register or one block of
//! them, and run on the services core.

use crate::drivers::bcm2835_i2c::{Bsc, Error};
use crate::platform::BootInfo;

static BUS: spin::Mutex<Option<Bsc>> = spin::Mutex::new(None);

/// Set the bus up, if the board has one (before its chips' `init`).
pub fn init(info: &BootInfo) {
    if let Some(r) = info.rtc_i2c {
        *BUS.lock() = Some(Bsc::new(&r));
    }
}

/// Run `f` with the bus held; `None` without one.
pub fn with<R>(f: impl FnOnce(&mut Bsc) -> R) -> Option<R> {
    BUS.lock().as_mut().map(f)
}

/// Read registers of the chip at `addr` from `reg` on.
pub fn read_regs<const N: usize>(bus: &mut Bsc, addr: u8, reg: u8) -> Result<[u8; N], Error> {
    let mut regs = [0u8; N];
    bus.write(addr, &[reg])?;
    bus.read(addr, &mut regs)?;
    Ok(regs)
}
