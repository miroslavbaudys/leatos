//! CPU load history for the management page: once a second, per core, how
//! much of the last second the core was busy, split into datapath polls, service
//! polls and the rest (IRQ handling, timers, the executor itself).
//!
//! "Datapath" is the datapath-priority tasks, the direction tasks
//! `dp_down` / `dp_up` (forwarding, CAKE); "service" is the
//! service-priority tasks, mainly `svc` (router stack, DHCP, DNS, web).
//!
//! The CPU temperature's history (`drivers::cputemp`) and the heap use
//! ([`memory_history`]) are sampled here too.
//!
//! The executor accounts the time ([`executor::cpu_ticks`]): idle = time
//! in `wfi`/`hlt` plus hybrid-idle spinning (waiting, not work), and the
//! duration of every task poll per priority. With the `idle-poll` feature
//! the core never idles, so it shows as fully busy (by design).

use crate::executor::{self, CpuTicks, Priority};
use crate::smp::{self, MAX_CORES};
use crate::timer;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use spin::Mutex;

/// Samples kept: 5 minutes at one per second.
pub const HISTORY: usize = 300;
pub const INTERVAL: Duration = Duration::from_secs(1);

/// One interval, in permille of its duration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sample {
    /// Everything but idle.
    pub busy: u16,
    pub datapath: u16,
    pub service: u16,
}

/// Sampler ticks since boot ([`tick`]): every history's samples are numbered
/// by the tick that took them, so a reader that has the samples up to tick n
/// asks for those after it (`/api/status?since=n`), whichever history it is
/// and however late it started (the temperature's).
static TICK: AtomicU64 = AtomicU64::new(0);

/// The last tick sampled (0: none yet).
pub fn tick() -> u64 {
    TICK.load(Ordering::Acquire)
}

/// The last [`HISTORY`] values of something sampled every [`INTERVAL`].
pub struct Ring<T: Copy> {
    buf: [T; HISTORY],
    /// Next slot to write.
    head: usize,
    len: usize,
    /// The tick of the newest sample.
    last: u64,
}

impl<T: Copy> Ring<T> {
    pub const fn new(zero: T) -> Self {
        Self {
            buf: [zero; HISTORY],
            head: 0,
            len: 0,
            last: 0,
        }
    }

    /// The sample taken at `tick`.
    pub fn push(&mut self, x: T, tick: u64) {
        self.buf[self.head] = x;
        self.head = (self.head + 1) % HISTORY;
        self.len = (self.len + 1).min(HISTORY);
        self.last = tick;
    }

    /// The samples taken after tick `since` up to tick `upto`, oldest first
    /// (0, `u64::MAX`: all). `upto` = the tick a reader reports, so a sample
    /// taken meanwhile comes with the next read, not twice.
    pub fn for_each_since(&self, since: u64, upto: u64, mut f: impl FnMut(T)) {
        // Newer than `upto`: left out (at most `len`).
        let skip = self.last.saturating_sub(upto).min(self.len as u64) as usize;
        let end = self.last.min(upto);
        let newer = end.saturating_sub(since).min((self.len - skip) as u64) as usize;
        let start = (self.head + 2 * HISTORY - skip - newer) % HISTORY;
        for i in 0..newer {
            f(self.buf[(start + i) % HISTORY]);
        }
    }
}

/// One history per core.
static HIST: [Mutex<Ring<Sample>>; MAX_CORES] = [const {
    Mutex::new(Ring::new(Sample {
        busy: 0,
        datapath: 0,
        service: 0,
    }))
}; MAX_CORES];

/// Heap in use, KiB.
static MEM: Mutex<Ring<u32>> = Mutex::new(Ring::new(0));

fn permille(part: u64, whole: u64) -> u16 {
    (part.min(whole) * 1000).checked_div(whole).unwrap_or(0) as u16
}

/// The load between two snapshots.
fn sample(a: &CpuTicks, b: &CpuTicks) -> Sample {
    let elapsed = b.at.saturating_sub(a.at);
    let idle = b.idle.saturating_sub(a.idle);
    Sample {
        busy: permille(elapsed.saturating_sub(idle), elapsed),
        datapath: permille(b.datapath.saturating_sub(a.datapath), elapsed),
        service: permille(b.service.saturating_sub(a.service), elapsed),
    }
}

/// `core`'s samples after tick `since` up to `upto`, oldest first.
pub fn history(core: usize, since: u64, upto: u64, f: impl FnMut(Sample)) {
    HIST[core].lock().for_each_since(since, upto, f);
}

/// Heap in use (KiB) per interval after tick `since` up to `upto`, oldest
/// first.
pub fn memory_history(since: u64, upto: u64, f: impl FnMut(u32)) {
    MEM.lock().for_each_since(since, upto, f);
}

/// The sampling task (service priority; it only takes a snapshot).
pub async fn sampler() {
    let mut last: [CpuTicks; MAX_CORES] = core::array::from_fn(executor::cpu_ticks);
    loop {
        timer::sleep(INTERVAL).await;
        // Published after every history has its sample: a reader at this
        // tick finds it in all of them.
        let t = TICK.load(Ordering::Relaxed) + 1;
        for (core, prev) in last.iter_mut().enumerate().take(smp::online()) {
            let now = executor::cpu_ticks(core);
            let s = sample(prev, &now);
            *prev = now;
            HIST[core].lock().push(s, t);
        }
        let (used, _) = crate::mm::heap::usage();
        MEM.lock().push((used >> 10) as u32, t);
        crate::drivers::cputemp::sample(t);
        crate::net::connection_quality::sample(t);
        TICK.store(t, Ordering::Release);
    }
}

pub fn spawn() {
    executor::spawn(Priority::Service, "cpuload", sampler());
}
