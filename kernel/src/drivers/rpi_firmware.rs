//! The Raspberry Pi's firmware through the VideoCore mailbox (DTB
//! `brcm,bcm2835-mbox`, the property channel 8; Linux
//! `rpi_firmware_property`): its revision at boot (the mailbox works), the
//! cores' full clock (the firmware lowers it after a minute otherwise), and
//! the one-shot tryboot flag before an orderly reboot when the firmware
//! started this boot by tryboot (`/chosen/bootloader/tryboot`), as Linux's
//! `reboot "0 tryboot"` sets it (`RPI_FIRMWARE_SET_REBOOT_FLAGS`). A board
//! whose default is another system (Raspberry Pi OS beside leatos, started
//! by `tryboot.txt`) so comes back to leatos after a reboot or an upgrade's;
//! the CLI's `reboot default` leaves the flag unset. A reset that is not
//! orderly (watchdog, fatal error) boots the firmware's default.
//!
//! One request at a time in a static buffer the VideoCore reads and writes
//! by DMA, which is not coherent: cleaned before, invalidated after; its
//! bus address through the mailbox bus's `dma-ranges`. Polled, bounded.

use crate::mmio::Region;
use crate::platform::PiFirmware;
use crate::println;
use crate::timer::Instant;
use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;
use spin::{Mutex, Once};

/// ARM's mailbox 0 (VideoCore → ARM): read, status; mailbox 1 (ARM →
/// VideoCore): write, status (Linux `bcm2835-mailbox.c`).
const MAIL0_READ: usize = 0x00;
const MAIL0_STATUS: usize = 0x18;
const MAIL1_WRITE: usize = 0x20;
const MAIL1_STATUS: usize = 0x38;
const REGS_LEN: usize = 0x40;
const FULL: u32 = 1 << 31;
const EMPTY: u32 = 1 << 30;
const CHANNEL_PROPERTY: u32 = 8;
/// Request / tag response bit.
const RESPONSE: u32 = 1 << 31;
const TAG_FIRMWARE_REVISION: u32 = 0x0000_0001;
const TAG_SET_REBOOT_FLAGS: u32 = 0x0003_8064;
const TAG_GET_MAX_CLOCK_RATE: u32 = 0x0003_0004;
const TAG_SET_CLOCK_RATE: u32 = 0x0003_8002;
const CLOCK_ARM: u32 = 3;
const REBOOT_FLAG_TRYBOOT: u32 = 1;
const TIMEOUT: Duration = Duration::from_millis(100);
/// Words of a request: size, code, tag, value size, tag code, up to 8
/// values, end tag.
const WORDS: usize = 16;

/// Whole cache lines (64 bytes on the Cortex-A72), nothing else in them.
#[repr(C, align(64))]
struct Buf([u32; WORDS]);

struct Mbox {
    regs: Region,
    dma: (u64, u64, u64),
    buf: Buf,
}

static MBOX: Once<Mutex<Mbox>> = Once::new();
/// The firmware started this boot by tryboot.
static TRYBOOT: AtomicBool = AtomicBool::new(false);
/// Cleared by `reboot default`.
static KEEP_TRYBOOT: AtomicBool = AtomicBool::new(true);

/// Set up the mailbox (`None`: no Raspberry Pi firmware) and ask the
/// firmware's revision. Needs the timer.
pub fn init(fw: Option<PiFirmware>) {
    let Some(fw) = fw else { return };
    if fw.mbox.1 < REGS_LEN {
        println!("  firmware        : mailbox registers too small ({:#x} bytes): not used", fw.mbox.1);
        return;
    }
    // SAFETY: the mailbox's registers from the device tree (size checked),
    // mapped as device memory by mm::mmu (BootInfo::mmio); only this module
    // touches them, once set up here.
    let regs = unsafe { Region::new(fw.mbox.0, REGS_LEN) };
    MBOX.call_once(|| Mutex::new(Mbox { regs, dma: fw.dma, buf: Buf([0; WORDS]) }));
    TRYBOOT.store(fw.tryboot == Some(true), Ordering::Relaxed);
    let started = match fw.tryboot {
        Some(true) => "started by tryboot: orderly reboots come back to it (CLI: reboot default)",
        Some(false) => "started normally",
        None => "boot mode not stated",
    };
    match property(TAG_FIRMWARE_REVISION, &[], 1) {
        Ok(r) => println!("  firmware        : Raspberry Pi mailbox, revision {}, {started}", r[0]),
        Err(e) => println!("  firmware        : Raspberry Pi mailbox: {e}; {started}"),
    }
    full_clock();
}

/// Ask for the cores' highest rate, once: the firmware runs them at it for
/// the first minute (`initial_turbo`) and then at the lowest, 600 of the
/// CM4's 1500 MHz, unless the system asks. It still throttles a hot chip.
fn full_clock() {
    if crate::config::cpu_clock_off() {
        println!("  cpu clock       : left to the firmware (cpu_clock=0)");
        return;
    }
    let set = property(TAG_GET_MAX_CLOCK_RATE, &[CLOCK_ARM], 2).and_then(|r| match r[1] {
        0 => Err("no highest rate stated"),
        // The last word 0: the firmware sets the voltage and turbo for it.
        max => property(TAG_SET_CLOCK_RATE, &[CLOCK_ARM, max, 0], 2).map(|r| (max, r[1])),
    });
    match set {
        Ok((max, got)) => println!(
            "  cpu clock       : asked the firmware for the full {} MHz, answer {} MHz",
            max / 1_000_000,
            got / 1_000_000
        ),
        Err(e) => println!("  cpu clock       : full rate not set ({e}): left to the firmware"),
    }
}

/// `reboot default`: the next orderly reboot boots the firmware's default.
/// Whether that differs from this boot (it was started by tryboot).
pub fn boot_default() -> bool {
    KEEP_TRYBOOT.store(false, Ordering::Relaxed);
    TRYBOOT.load(Ordering::Relaxed)
}

/// Right before an orderly reset: a boot the firmware started by tryboot
/// asks for tryboot again (unless `reboot default`).
pub fn before_reset() {
    if !TRYBOOT.load(Ordering::Relaxed) || !KEEP_TRYBOOT.load(Ordering::Relaxed) {
        return;
    }
    match property(TAG_SET_REBOOT_FLAGS, &[REBOOT_FLAG_TRYBOOT], 1) {
        Ok(_) => println!("  firmware        : tryboot flag set: the next boot is tryboot's again"),
        Err(e) => println!("  firmware        : tryboot flag not set ({e}): the next boot is the default"),
    }
}

/// One property tag: `values` in, `answer` words out.
fn property(tag: u32, values: &[u32], answer: usize) -> Result<[u32; 8], &'static str> {
    let m = MBOX.get().ok_or("no mailbox")?;
    let mut m = m.lock();
    let n = values.len().max(answer);
    if n > 8 {
        return Err("request too long");
    }
    let dma = m.dma;
    let Mbox { regs, buf, .. } = &mut *m;
    let w = &mut buf.0;
    w.fill(0);
    w[0] = ((6 + n) * 4) as u32;
    w[2] = tag;
    w[3] = (n * 4) as u32;
    w[5..5 + values.len()].copy_from_slice(values);
    let cpu = w.as_ptr() as u64;
    let (bus_base, cpu_base, len) = dma;
    if cpu < cpu_base || cpu + 64 > cpu_base + len {
        return Err("buffer outside the VideoCore's view of RAM");
    }
    let bus = bus_base + (cpu - cpu_base);
    crate::arch::cpu::dma_to_device(w.as_ptr().cast(), core::mem::size_of::<Buf>());
    wait_clear(regs, MAIL1_STATUS, FULL)?;
    regs.write32(MAIL1_WRITE, (bus as u32 & !0xf) | CHANNEL_PROPERTY);
    loop {
        wait_clear(regs, MAIL0_STATUS, EMPTY)?;
        if regs.read32(MAIL0_READ) & 0xf == CHANNEL_PROPERTY {
            break;
        }
    }
    crate::arch::cpu::dma_from_device(w.as_ptr().cast(), core::mem::size_of::<Buf>());
    // The VideoCore wrote the buffer: no value the compiler kept from
    // before may be used.
    let w = core::hint::black_box(w);
    if w[1] != RESPONSE {
        return Err("the firmware refused the request");
    }
    if w[4] & RESPONSE == 0 {
        return Err("the firmware did not answer the tag");
    }
    let mut out = [0u32; 8];
    out[..answer].copy_from_slice(&w[5..5 + answer]);
    Ok(out)
}

/// Wait until `bit` of register `reg` is clear.
fn wait_clear(regs: &mut Region, reg: usize, bit: u32) -> Result<(), &'static str> {
    let t0 = Instant::now();
    while regs.read32(reg) & bit != 0 {
        if t0.elapsed() > TIMEOUT {
            return Err("mailbox timeout");
        }
        core::hint::spin_loop();
    }
    Ok(())
}
