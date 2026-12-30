//! The kernel's entropy pool (`auth::Pool`) for password salts, session
//! tokens, DNS ports and seeds. Everything mixed in goes through SHA-256:
//! the timer at boot and at every call, the boot arguments, the NICs' MAC
//! addresses, the arrival times of management requests, and every hardware
//! source there is:
//!
//! - the AMD CCP's TRNG on the apu4 (`drivers::ccp`): 64 checked words at
//!   boot, 4 more at every use;
//! - a virtio entropy device in a VM (`drivers::virtio_rng`, Proxmox
//!   `rng0`): its first fill at boot, then whatever fill the host has
//!   finished by each use (never waited for: Proxmox rate-limits it);
//! - the BCM2711's `iproc-rng200` on the Pi (`drivers::rng200`): 16
//!   checked words at boot, then up to 4 already in its FIFO at every use;
//! - the CPU's RDSEED / RDRAND (`arch::cpu::hw_random`), except on AMD
//!   family 15h/16h (Jaguar, whose RNGs have returned constants): 8 checked
//!   words at boot, 2 more at every use.
//!
//! Each is only ever one input and health-checked: a failing source is
//! switched off and makes the pool no weaker than the others. With none of
//! them (QEMU without `virtio-rng`), this is best effort (timing jitter at
//! nanosecond resolution).

use crate::drivers::ccp::CcpTrng;
use crate::drivers::rng200::Rng200;
use crate::drivers::virtio_rng::{self, Fill, VirtioRng};
use alloc::string::String;
use alloc::vec::Vec;
use alloc::format;
use spin::Mutex;

static POOL: Mutex<Option<auth::Pool>> = Mutex::new(None);
static HW: Mutex<Sources> = Mutex::new(Sources {
    ccp: None,
    rng200: None,
    virtio: None,
    cpu: None,
});

/// CCP words mixed in per use.
const CCP_WORDS_PER_USE: usize = 4;
/// rng200 words taken per use (those already in its FIFO).
const RNG200_WORDS_PER_USE: usize = 4;
/// CPU words at boot and per use.
const CPU_WORDS_AT_BOOT: usize = 8;
const CPU_WORDS_PER_USE: usize = 2;
/// Reads in a row without a value until the CPU's source counts as broken.
/// RDSEED is empty for a while whenever others use it much (all of a
/// host's virtual machines share it).
const CPU_EMPTY_MAX: u32 = 1000;

struct Sources {
    ccp: Option<CcpTrng>,
    rng200: Option<Rng200>,
    virtio: Option<VirtioRng>,
    cpu: Option<CpuRng>,
}

/// RDSEED / RDRAND with the CCP's checks: never 0 or all ones, never the
/// same value twice in a row.
struct CpuRng {
    name: &'static str,
    last: u64,
    words: u64,
    /// Reads without a value since the last one with.
    empty: u32,
    failed: Option<String>,
}

impl CpuRng {
    fn read(&mut self) -> Option<u64> {
        if self.failed.is_some() {
            return None;
        }
        let Some(v) = crate::arch::cpu::hw_random(self.name) else {
            self.empty += 1;
            if self.empty >= CPU_EMPTY_MAX {
                self.failed = Some(format!("no value in {CPU_EMPTY_MAX} reads after {} good ones", self.words));
            }
            return None;
        };
        self.empty = 0;
        if v == 0 || v == u64::MAX {
            self.failed = Some(format!("returned {v:#x}"));
            return None;
        }
        if self.words > 0 && v == self.last {
            self.failed = Some("the same value twice".into());
            return None;
        }
        self.last = v;
        self.words += 1;
        Some(v)
    }
}

/// The CCP (after its startup test): mix in what it gives and keep it.
pub fn add_ccp(mut t: CcpTrng) {
    let mut buf = Vec::new();
    for _ in 0..64 {
        match t.read() {
            Some(v) => buf.extend_from_slice(&v.to_le_bytes()),
            None => break,
        }
    }
    mix(&buf);
    HW.lock().ccp = Some(t);
}

/// The Pi's RNG (after its startup test) and its startup words.
pub fn add_rng200((r, words): (Rng200, Vec<u32>)) {
    let buf: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    mix(&buf);
    HW.lock().rng200 = Some(r);
}

/// The virtio entropy device and its first fill.
pub fn add_virtio((r, first): (VirtioRng, Option<Fill>)) {
    if let Some(f) = first {
        mix(f.bytes());
    }
    HW.lock().virtio = Some(r);
}

/// Reset the virtio entropy device (before a kexec, reboot or power-off):
/// its request in flight would otherwise be filled into memory that
/// belongs to the next kernel.
pub fn stop_virtio() {
    drop(HW.lock().virtio.take());
}

/// The CPU's instruction, if [`crate::arch::cpu::hw_random_source`] names one.
pub fn add_cpu() {
    let Some(name) = crate::arch::cpu::hw_random_source() else {
        return;
    };
    let mut c = CpuRng {
        name,
        last: 0,
        words: 0,
        empty: 0,
        failed: None,
    };
    let mut buf = Vec::new();
    for _ in 0..CPU_WORDS_AT_BOOT {
        match c.read() {
            Some(v) => buf.extend_from_slice(&v.to_le_bytes()),
            None => break,
        }
    }
    mix(&buf);
    HW.lock().cpu = Some(c);
}

fn describe(s: &Sources) -> String {
    let mut good = Vec::new();
    let mut off = Vec::new();
    if let Some(t) = &s.ccp {
        match t.failure() {
            None => good.push(format!(
                "AMD CCP TRNG ({} checked words, queue mask {:#x})",
                t.words(),
                t.queue_mask()
            )),
            Some(why) => off.push(format!("AMD CCP TRNG switched off ({why})")),
        }
    }
    if let Some(r) = &s.rng200 {
        match r.failure() {
            None => good.push(format!("iproc-rng200 ({} checked words)", r.words())),
            Some(why) => off.push(format!("iproc-rng200 switched off ({why})")),
        }
    }
    if let Some(r) = &s.virtio {
        match r.failure() {
            None => good.push(format!("virtio-rng ({} checked bytes)", r.bytes())),
            Some(why) => off.push(format!("virtio-rng switched off ({why})")),
        }
    }
    if let Some(c) = &s.cpu {
        match &c.failed {
            None => good.push(format!("{} ({} checked words)", c.name, c.words)),
            Some(why) => off.push(format!("{} switched off ({why})", c.name)),
        }
    }
    let mut out = if good.is_empty() {
        if off.is_empty() {
            "timing and boot data only (no hardware RNG)".into()
        } else {
            String::from("timing and boot data only")
        }
    } else {
        format!("{}, plus timing", good.join(", "))
    };
    for o in off {
        out.push_str("; ");
        out.push_str(&o);
    }
    out
}

/// Bytes the virtio device has given while healthy (`None` without one,
/// or once it failed): the self-test's check that fills keep coming.
pub fn virtio_bytes() -> Option<u64> {
    HW.lock().virtio.as_ref().filter(|r| r.failure().is_none()).map(VirtioRng::bytes)
}

/// The sources (boot log, status page).
pub fn status() -> String {
    describe(&HW.lock())
}

fn stir(pool: &mut auth::Pool, data: &[u8]) {
    pool.mix(&crate::timer::ticks().to_le_bytes());
    pool.mix(data);
}

/// Mix `data` (and the current time) into the pool.
pub fn mix(data: &[u8]) {
    let mut g = POOL.lock();
    let p = g.get_or_insert_with(|| auth::Pool::new(b"leatos entropy"));
    stir(p, data);
}

/// A random `u64` from the pool (seeds, port choices).
pub fn u64() -> u64 {
    with(|p| {
        let mut b = [0u8; 8];
        p.fill(&mut b);
        u64::from_le_bytes(b)
    })
}

/// Room for one use's fresh bytes from every source.
const FRESH_MAX: usize =
    4 * CCP_WORDS_PER_USE + 4 * RNG200_WORDS_PER_USE + virtio_rng::CHUNK + 8 * CPU_WORDS_PER_USE;

/// Fresh bytes from the healthy hardware sources into `out` (no
/// allocation: this runs per DNS query), none of them waited for longer
/// than a register read (the virtio device only if a fill is done).
fn fresh(s: &mut Sources, out: &mut [u8; FRESH_MAX]) -> usize {
    let mut n = 0;
    let mut put = |b: &[u8]| {
        out[n..n + b.len()].copy_from_slice(b);
        n += b.len();
    };
    if let Some(t) = s.ccp.as_mut() {
        for _ in 0..CCP_WORDS_PER_USE {
            match t.read() {
                Some(v) => put(&v.to_le_bytes()),
                None => break,
            }
        }
    }
    if let Some(r) = s.rng200.as_mut() {
        let mut w = [0u32; RNG200_WORDS_PER_USE];
        let k = r.take(&mut w);
        for v in &w[..k] {
            put(&v.to_le_bytes());
        }
    }
    if let Some(f) = s.virtio.as_mut().and_then(VirtioRng::take) {
        put(f.bytes());
    }
    if let Some(c) = s.cpu.as_mut() {
        for _ in 0..CPU_WORDS_PER_USE {
            match c.read() {
                Some(v) => put(&v.to_le_bytes()),
                None => break,
            }
        }
    }
    n
}

/// Use the pool (salts, tokens); the time, and fresh hardware bytes from
/// the healthy sources, are mixed in first.
pub fn with<R>(f: impl FnOnce(&mut auth::Pool) -> R) -> R {
    let mut buf = [0u8; FRESH_MAX];
    let n = fresh(&mut HW.lock(), &mut buf);
    let mut g = POOL.lock();
    let p = g.get_or_insert_with(|| auth::Pool::new(b"leatos entropy"));
    stir(p, b"use");
    p.mix(&buf[..n]);
    f(p)
}
