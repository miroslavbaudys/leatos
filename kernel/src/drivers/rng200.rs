//! The BCM2711's hardware random number generator (Broadcom `iproc-rng200`,
//! DTB `brcm,bcm2711-rng200`; the Raspberry Pi 4 / CM4). Started as Linux's
//! `bcm2711_rng200_init` does: the first 0x40000 bits are discarded
//! (`TOTAL_BIT_COUNT_THRESHOLD`), then the generator is enabled; 32-bit
//! words collect in a FIFO (`FIFO_COUNT` = words waiting).
//!
//! Only ever an extra input to `crate::entropy`, never waited for after the
//! boot: [`Rng200::take`] returns the words already in the FIFO. Checked
//! like the apu4's CCP TRNG: the master-fail lockout (the block's own
//! health test), a word repeated, all zeros or all ones switch it off for
//! the rest of the boot.

use crate::mmio::Region;

const CTRL: usize = 0x00;
const RNG_SOFT_RESET: usize = 0x04;
const RBG_SOFT_RESET: usize = 0x08;
const TOTAL_BIT_COUNT_THRESHOLD: usize = 0x10;
const INT_STATUS: usize = 0x18;
const FIFO_DATA: usize = 0x20;
const FIFO_COUNT: usize = 0x24;
const REGS_LEN: usize = 0x28;

/// `CTRL`: the generator's enable bits (Linux `RNG_CTRL_RNG_RBGEN_MASK`)
/// and the sample clock divider (bits 13–20; 3 as Linux sets it).
const CTRL_RBGEN: u32 = 0x1fff;
const CTRL_DIV_SHIFT: u32 = 13;
const CTRL_DIV: u32 = 3;
/// Bits discarded after the start ("less random", Linux).
const WARM_UP_BITS: u32 = 0x40000;
/// `FIFO_COUNT`: words waiting (bits 0–7); the full threshold (bits 8–15).
const FIFO_COUNT_MASK: u32 = 0xff;
const FIFO_THRESHOLD: u32 = 0x20 << 8;
/// `INT_STATUS`: the block's own health test locked it out.
const MASTER_FAIL_LOCKOUT: u32 = 1 << 31;

/// The first words may take the warm-up's time.
const FIRST_WORDS_MS: u64 = 1000;
/// Startup test: this many words, all valid and none repeated.
const STARTUP_WORDS: usize = 16;

pub struct Rng200 {
    regs: Region,
    last: u32,
    words: u64,
    failed: Option<alloc::string::String>,
}

/// The generator at `regs` (from the DTB), started and through its
/// startup test (a failed one is returned too, so its state is reported),
/// and the startup words, for the pool.
pub fn probe((base, len): (usize, usize)) -> Option<(Rng200, alloc::vec::Vec<u32>)> {
    if len < REGS_LEN {
        crate::println!("  rng200          : {base:#x}: register window too small ({len:#x})");
        return None;
    }
    // SAFETY: the RNG's registers from the device tree (size checked),
    // mapped as device memory by mm::mmu (BootInfo::mmio); this driver,
    // probed once, is their only user.
    let regs = unsafe { Region::new(base, REGS_LEN) };
    let mut r = Rng200 {
        regs,
        last: 0,
        words: 0,
        failed: None,
    };
    r.start();
    let start = crate::timer::uptime();
    let mut seen = alloc::vec::Vec::with_capacity(STARTUP_WORDS);
    while seen.len() < STARTUP_WORDS && r.failed.is_none() {
        if (crate::timer::uptime() - start).as_millis() >= u128::from(FIRST_WORDS_MS) {
            r.failed = Some(alloc::format!(
                "{} of {STARTUP_WORDS} words in {FIRST_WORDS_MS} ms",
                seen.len()
            ));
            break;
        }
        if let Some(v) = r.one() {
            if seen.contains(&v) {
                r.failed = Some("startup test: a word repeated".into());
            } else {
                seen.push(v);
            }
        }
    }
    let ms = (crate::timer::uptime() - start).as_millis();
    let sample: alloc::vec::Vec<_> =
        seen.iter().take(4).map(|v| alloc::format!("{v:08x}")).collect();
    crate::println!(
        "  rng200          : {base:#x}, {} words in {ms} ms, sample {}",
        seen.len(),
        sample.join(" ")
    );
    Some((r, seen))
}

impl Rng200 {
    fn start(&mut self) {
        self.regs.write32(CTRL, 0);
        // The soft resets are levels: set, then cleared, in Linux's order
        // (`iproc_rng200_restart`). Left set, the block stays in reset
        // and the FIFO empty (the first board boot).
        self.regs.write32(RBG_SOFT_RESET, 1);
        self.regs.write32(RNG_SOFT_RESET, 1);
        self.regs.write32(RNG_SOFT_RESET, 0);
        self.regs.write32(RBG_SOFT_RESET, 0);
        self.regs.write32(INT_STATUS, u32::MAX);
        self.regs.write32(TOTAL_BIT_COUNT_THRESHOLD, WARM_UP_BITS);
        self.regs.write32(FIFO_COUNT, FIFO_THRESHOLD);
        self.regs.write32(CTRL, (CTRL_DIV << CTRL_DIV_SHIFT) | CTRL_RBGEN);
    }

    pub fn words(&self) -> u64 {
        self.words
    }

    pub fn failure(&self) -> Option<&str> {
        self.failed.as_deref()
    }

    /// One checked word if the FIFO has one; `None` if it is empty or the
    /// source failed.
    fn one(&mut self) -> Option<u32> {
        if self.failed.is_some() {
            return None;
        }
        if self.regs.read32(INT_STATUS) & MASTER_FAIL_LOCKOUT != 0 {
            self.failed = Some(alloc::format!("master-fail lockout after {} words", self.words));
            return None;
        }
        if self.regs.read32(FIFO_COUNT) & FIFO_COUNT_MASK == 0 {
            return None;
        }
        let v = self.regs.read32(FIFO_DATA);
        if v == 0 || v == u32::MAX {
            self.failed = Some(alloc::format!("returned {v:#x}"));
            return None;
        }
        if self.words > 0 && v == self.last {
            self.failed = Some("the same word twice".into());
            return None;
        }
        self.last = v;
        self.words += 1;
        Some(v)
    }

    /// Up to `out.len()` words already in the FIFO (never waits); how many.
    pub fn take(&mut self, out: &mut [u32]) -> usize {
        let mut n = 0;
        while n < out.len() {
            match self.one() {
                Some(v) => {
                    out[n] = v;
                    n += 1;
                }
                None => break,
            }
        }
        n
    }
}
