//! Each core's clock while it works, in MHz, shown beside its load
//! (`/api/status` `cpu.mhz`, the overview, the CLI's `status`).
//!
//! MHz = cycles / time awake, by the CPU's own cycle counter. x86_64
//! counts the time awake too (APERF / MPERF, `cpu::AWAKE_COUNTER`): the two
//! are read once a second. On Arm the executor reads the cycle counter
//! around each task run beside the timer ([`before_run`], [`after_run`]),
//! so whether it stops in `wfi` does not matter. Nothing waits or samples.
//!
//! A core's counter can be read only by that core: each works out its own
//! clock, after a task run, at most once a second. Off in virtual machines
//! (no counter, or not a real clock) and on CPUs without one.

use crate::arch::cpu;
use crate::smp::MAX_CORES;
use crate::{println, timer};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};

/// Written only by its core (so plain loads and stores do), but for `mhz`'s
/// readers.
struct Core {
    on: AtomicBool,
    /// When `mhz` was last worked out.
    since: AtomicU64,
    /// With [`cpu::AWAKE_COUNTER`]: the counters then. Else: the cycles and
    /// timer ticks of the task runs since.
    cycles: AtomicU64,
    awake: AtomicU64,
    /// 0: not known yet.
    mhz: AtomicU32,
}

static CORES: [Core; MAX_CORES] = [const {
    Core {
        on: AtomicBool::new(false),
        since: AtomicU64::new(0),
        cycles: AtomicU64::new(0),
        awake: AtomicU64::new(0),
        mhz: AtomicU32::new(0),
    }
}; MAX_CORES];

/// Not a virtual machine (set before the other cores start).
static WANTED: AtomicBool = AtomicBool::new(false);

/// On the boot core, before `smp::start`.
pub fn init(virtual_machine: bool) {
    if virtual_machine {
        return;
    }
    WANTED.store(true, Relaxed);
    init_core(0);
    if !CORES[0].on.load(Relaxed) {
        println!("  cpu clock       : not shown (the CPU has no cycle counter)");
        return;
    }
    // What it adds to every task run.
    const RUNS: u64 = 1000;
    let t0 = timer::Instant::now();
    for _ in 0..RUNS {
        let c = before_run(0);
        after_run(0, c, timer::ticks(), 0);
    }
    let both = t0.elapsed().as_nanos() as u64;
    let t0 = timer::Instant::now();
    for _ in 0..RUNS {
        core::hint::black_box(timer::ticks());
    }
    let ns = both.saturating_sub(t0.elapsed().as_nanos() as u64) / RUNS;
    println!("  cpu clock       : by the cores' cycle counters, {ns} ns per task run");
    init_core(0); // forget the trial runs
}

/// On each core, before it runs tasks.
pub fn init_core(core: usize) {
    if !WANTED.load(Relaxed) || !cpu::cycle_counter_init() {
        return;
    }
    let c = &CORES[core];
    c.since.store(timer::ticks(), Relaxed);
    let (cycles, awake) = if cpu::AWAKE_COUNTER { (cpu::cycles(), cpu::awake_ticks()) } else { (0, 0) };
    c.cycles.store(cycles, Relaxed);
    c.awake.store(awake, Relaxed);
    c.on.store(true, Relaxed);
}

/// Right after the timer is read at the start of a task run; its result
/// goes to [`after_run`].
#[inline]
pub fn before_run(core: usize) -> u64 {
    if !cpu::AWAKE_COUNTER && CORES[core].on.load(Relaxed) { cpu::cycles() } else { 0 }
}

/// Right after the timer is read (`now`) at the end of a task run that took
/// `ran` ticks.
#[inline]
pub fn after_run(core: usize, cycles_before: u64, now: u64, ran: u64) {
    let c = &CORES[core];
    if !c.on.load(Relaxed) {
        return;
    }
    if !cpu::AWAKE_COUNTER {
        let cycles = cpu::cycles().wrapping_sub(cycles_before);
        c.cycles.store(c.cycles.load(Relaxed) + cycles, Relaxed);
        c.awake.store(c.awake.load(Relaxed) + ran, Relaxed);
    }
    if now.saturating_sub(c.since.load(Relaxed)) >= timer::frequency() {
        work_out(c, now);
    }
}

#[cold]
fn work_out(c: &Core, now: u64) {
    let (mut cycles, mut awake) = (c.cycles.load(Relaxed), c.awake.load(Relaxed));
    let mut next = (0, 0);
    if cpu::AWAKE_COUNTER {
        next = (cpu::cycles(), cpu::awake_ticks());
        (cycles, awake) = (next.0.wrapping_sub(cycles), next.1.wrapping_sub(awake));
    }
    // Too little work to tell (an idle core): go on counting.
    let Some(mhz) = mhz(cycles, awake, timer::frequency()) else { return };
    c.mhz.store(mhz, Relaxed);
    c.cycles.store(next.0, Relaxed);
    c.awake.store(next.1, Relaxed);
    c.since.store(now, Relaxed);
}

/// `cycles` in `awake` ticks of a timer at `hz`; `None` below 20 µs.
pub fn mhz(cycles: u64, awake: u64, hz: u64) -> Option<u32> {
    if awake == 0 || awake < hz / 50_000 {
        return None;
    }
    let per_s = u128::from(cycles) * u128::from(hz) / u128::from(awake);
    Some(((per_s + 500_000) / 1_000_000) as u32)
}

/// Whether the clock is measured here.
#[cfg(feature = "smoke-test")]
pub fn counting() -> bool {
    CORES[0].on.load(Relaxed)
}

/// `core`'s clock over about the last second (longer on an idle core), if
/// known.
pub fn read(core: usize) -> Option<u32> {
    Some(CORES[core].mhz.load(Relaxed)).filter(|&m| m != 0)
}
