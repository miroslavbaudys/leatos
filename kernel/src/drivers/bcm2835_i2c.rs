//! The BCM2835 / BCM2711 BSC ("Broadcom Serial Controller") as an I2C
//! master, polled: the bus of the CM4 IO board's RTC and fan controller
//! (`crate::i2c`, docs/raspberry-pi.md). Found in the DTB (`BootInfo::rtc_i2c`): the
//! controller, and the pins its pin mux selects for the RTC's bus (I2C0
//! on GPIO 44/45), which [`Bsc::new`] switches to it.
//!
//! Transfers fit the 16-byte FIFO: a write (a register address, or the
//! address and its data; started, then fed), then a separate read. The BSC cannot send a
//! repeated start; both chips keep their register pointer across a stop.
//! No interrupts: a transfer of 12 bytes takes about 1.3 ms at 100 kHz,
//! and every wait is bounded ([`TIMEOUT`]).

use crate::mmio::Region;
use crate::platform::RtcI2cInfo;
use crate::timer;
use core::time::Duration;

const C: usize = 0x00;
const S: usize = 0x04;
const DLEN: usize = 0x08;
const A: usize = 0x0c;
const FIFO: usize = 0x10;
const DIV: usize = 0x14;
/// The registers [`Bsc`] uses (C to DIV; DEL and CLKT keep their reset values).
const REGS_LEN: usize = 0x20;

const C_I2CEN: u32 = 1 << 15;
const C_ST: u32 = 1 << 7;
/// Empties the FIFO.
const C_CLEAR: u32 = 0b11 << 4;
const C_READ: u32 = 1 << 0;

/// Clock stretch timeout, no acknowledge, transfer done: write 1 to clear.
const S_CLKT: u32 = 1 << 9;
const S_ERR: u32 = 1 << 8;
const S_RXD: u32 = 1 << 5;
/// The FIFO can take a byte.
const S_TXD: u32 = 1 << 4;
const S_DONE: u32 = 1 << 1;

/// SCL = core clock / DIV: 100 kHz at the CM4's 500 MHz core clock (what
/// Linux uses), slower when the core clock is lower, and below the RTC's
/// 400 kHz for any core clock under 2 GHz.
const DIVIDER: u32 = 5000;
const FIFO_LEN: usize = 16;
/// 16 bytes at 25 kHz (a 125 MHz core clock) take under 7 ms.
const TIMEOUT: Duration = Duration::from_millis(20);

/// The GPIO block's function select registers (3 bits a pin, 10 a register).
const GPFSEL: usize = 0x00;
/// What [`Bsc::new`] maps of the GPIO block: the six `GPFSEL` registers.
const GPIO_LEN: usize = 0x18;
/// `GPFSEL` code of a plain input.
const FSEL_INPUT: u8 = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// No acknowledge: no device at the address, or it refused a byte.
    Nack,
    /// A device held SCL low past the controller's limit.
    ClockStretch,
    /// The transfer did not finish within [`TIMEOUT`].
    Timeout,
    /// Fewer bytes arrived than asked for.
    Short,
    /// Empty, or longer than the FIFO.
    Length,
}

pub struct Bsc {
    regs: Region,
}

impl Bsc {
    /// The controller from the DTB, with the RTC bus's pins switched to it
    /// (the mux's other pins for it to inputs) and SCL at [`DIVIDER`].
    pub fn new(info: &RtcI2cInfo) -> Self {
        // SAFETY: the GPIO block from the DTB, mapped as device memory by
        // `mm::mmu::init` (`BootInfo::mmio`); nothing else in leatos drives
        // GPIO, and this Region is dropped at the end of `new`.
        let mut gpio = unsafe { Region::new(info.gpio.0, info.gpio.1.min(GPIO_LEN)) };
        for pin in info.other_pins.into_iter().flatten() {
            set_function(&mut gpio, pin, FSEL_INPUT);
        }
        for pin in info.pins {
            set_function(&mut gpio, pin, info.function);
        }
        // SAFETY: the BSC's registers from the DTB, mapped as device memory
        // by `mm::mmu::init` (`BootInfo::mmio`); owned by this `Bsc` alone
        // (`crate::i2c` keeps the only one).
        let mut regs = unsafe { Region::new(info.bsc.0, info.bsc.1.min(REGS_LEN)) };
        regs.write32(C, C_CLEAR);
        regs.write32(S, S_CLKT | S_ERR | S_DONE);
        regs.write32(DIV, DIVIDER);
        Self { regs }
    }

    /// Send `data` to the device at the 7-bit `addr`.
    pub fn write(&mut self, addr: u8, data: &[u8]) -> Result<(), Error> {
        if data.is_empty() || data.len() > FIFO_LEN {
            return Err(Error::Length);
        }
        self.setup(addr, data.len());
        // Started first, then fed (as Linux does): QEMU's model sends only
        // bytes written while the transfer is active.
        self.regs.write32(C, C_I2CEN | C_ST);
        let end = timer::uptime() + TIMEOUT;
        for &b in data {
            while self.regs.read32(S) & (S_TXD | S_ERR | S_CLKT) == 0 {
                if timer::uptime() > end {
                    return self.abort(Error::Timeout);
                }
                core::hint::spin_loop();
            }
            if self.regs.read32(S) & S_TXD == 0 {
                break; // failed: `wait` reports why
            }
            self.regs.write32(FIFO, u32::from(b));
        }
        self.wait()
    }

    /// Read `buf.len()` bytes from the device at the 7-bit `addr`.
    pub fn read(&mut self, addr: u8, buf: &mut [u8]) -> Result<(), Error> {
        if buf.is_empty() || buf.len() > FIFO_LEN {
            return Err(Error::Length);
        }
        self.setup(addr, buf.len());
        self.regs.write32(C, C_I2CEN | C_ST | C_READ);
        // Drained as bytes arrive (QEMU's model reports DONE only once the
        // last one is taken), then DONE.
        let end = timer::uptime() + TIMEOUT;
        for (i, b) in buf.iter_mut().enumerate() {
            loop {
                let st = self.regs.read32(S);
                if st & S_RXD != 0 {
                    break;
                }
                if st & S_ERR != 0 {
                    return self.abort(Error::Nack);
                }
                if st & S_CLKT != 0 {
                    return self.abort(Error::ClockStretch);
                }
                if st & S_DONE != 0 {
                    return self.abort(if i == 0 { Error::Nack } else { Error::Short });
                }
                if timer::uptime() > end {
                    return self.abort(Error::Timeout);
                }
                core::hint::spin_loop();
            }
            *b = self.regs.read32(FIFO) as u8;
        }
        self.wait()
    }

    /// An empty FIFO, cleared flags, the address and the length. `C` is
    /// written without `I2CEN`: in QEMU's model that alone starts a transfer.
    fn setup(&mut self, addr: u8, len: usize) {
        self.regs.write32(C, C_CLEAR);
        self.regs.write32(S, S_CLKT | S_ERR | S_DONE);
        self.regs.write32(A, u32::from(addr & 0x7f));
        self.regs.write32(DLEN, len as u32);
    }

    /// Until the transfer is done, or fails.
    fn wait(&mut self) -> Result<(), Error> {
        let end = timer::uptime() + TIMEOUT;
        let result = loop {
            let s = self.regs.read32(S);
            if s & S_ERR != 0 {
                break Err(Error::Nack);
            }
            if s & S_CLKT != 0 {
                break Err(Error::ClockStretch);
            }
            if s & S_DONE != 0 {
                break Ok(());
            }
            if timer::uptime() > end {
                break Err(Error::Timeout);
            }
            core::hint::spin_loop();
        };
        match result {
            Ok(()) => {
                self.regs.write32(S, S_CLKT | S_ERR | S_DONE);
                Ok(())
            }
            Err(e) => self.abort(e),
        }
    }

    /// Controller off, FIFO emptied, flags cleared.
    fn abort(&mut self, e: Error) -> Result<(), Error> {
        self.regs.write32(C, C_CLEAR);
        self.regs.write32(S, S_CLKT | S_ERR | S_DONE);
        Err(e)
    }
}

/// Set GPIO `pin`'s function (`GPFSEL` code), the other pins untouched.
fn set_function(gpio: &mut Region, pin: u8, function: u8) {
    let reg = GPFSEL + usize::from(pin / 10) * 4;
    let shift = u32::from(pin % 10) * 3;
    gpio.modify32(reg, |v| (v & !(0b111 << shift)) | (u32::from(function & 0b111) << shift));
}
