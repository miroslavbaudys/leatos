//! Multicore bring-up (docs/smp.md, roadmap M11).
//!
//! Core 0 boots alone. After the heap, MMU, interrupt controller and timer
//! are up, [`start`] starts up to [`MAX_CORES`] − 1 further cores (capped
//! by the boot argument `cores=N`) through the arch backend (aarch64: PSCI
//! `CPU_ON`; x86_64: INIT-SIPI-SIPI). Each enters [`secondary_main`] with
//! the MMU on and its own stacks (linker script: `__ap_stacks`, guard
//! pages unmapped), sets up its interrupt controller interface and timer,
//! and runs its own executor loop.
//!
//! Tasks are pinned to a core (`executor::spawn_on`); a wakeup for a task
//! on another core sends that core a wake IPI. [`stop_others`] halts the
//! other cores (panic, upgrade).

use crate::platform::BootInfo;
use crate::{arch, executor, irq, mm, println, timer};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::time::Duration;

/// Most cores leatos uses (the apu4 has 4).
pub const MAX_CORES: usize = 4;
/// See [`online`] and [`released`].
static ONLINE: AtomicUsize = AtomicUsize::new(1);
static RELEASED: AtomicUsize = AtomicUsize::new(1);
static STOP: AtomicBool = AtomicBool::new(false);
/// Cores that stopped for good ([`park`]): `fatal::enter` waits for them.
static PARKED: AtomicUsize = AtomicUsize::new(0);
/// Each core's microcode revision as it came up (bit 32 set = read), for
/// the boot line: Linux warns when cores differ, so this shows it too.
static MICROCODE: [AtomicU64; MAX_CORES] = [const { AtomicU64::new(0) }; MAX_CORES];

/// Note this core's microcode revision (before it counts as online).
fn record_microcode(core: usize) {
    if let (Some(rev), Some(slot)) = (arch::cpu::microcode_revision(), MICROCODE.get(core)) {
        slot.store(1 << 32 | u64::from(rev), Ordering::Release);
    }
}

/// `/api/status` `microcode`: `{"cpu":"…","levels":["0x…",…]}` (one per
/// online core, `null` where unread), or `null` without a CPU signature.
pub fn microcode_json() -> alloc::string::String {
    use core::fmt::Write;
    let Some(sig) = arch::cpu::cpu_signature() else {
        return "null".into();
    };
    let mut s = alloc::format!("{{\"cpu\":\"{sig}\",\"levels\":[");
    for (core, r) in MICROCODE[..online().min(MAX_CORES)].iter().enumerate() {
        let r = r.load(Ordering::Acquire);
        let sep = if core == 0 { "" } else { "," };
        let _ = if r == 0 {
            write!(s, "{sep}null")
        } else {
            write!(s, "{sep}\"{:#010x}\"", r as u32)
        };
    }
    s.push_str("]}");
    s
}

/// `microcode : <cpu>, patch level 0x… on all N cores` (or per core when
/// they differ). Nothing on CPUs without a readable revision (aarch64).
fn print_microcode(virtual_machine: bool) {
    let Some(sig) = arch::cpu::cpu_signature() else {
        return;
    };
    let n = online().min(MAX_CORES);
    let revs = || MICROCODE[..n].iter().map(|r| r.load(Ordering::Acquire));
    if revs().all(|r| r == 0) {
        return;
    }
    let vm = if virtual_machine { " (as the hypervisor reports it)" } else { "" };
    let first = revs().next().unwrap_or(0);
    if revs().all(|r| r == first) {
        println!(
            "  microcode       : {sig}, patch level {:#010x} on all {n} core(s){vm}",
            first as u32
        );
        return;
    }
    println!("  microcode       : {sig}, patch levels DIFFER across cores{vm}:");
    for (core, r) in revs().enumerate() {
        if r == 0 {
            println!("                    core {core}: unknown");
        } else {
            println!("                    core {core}: {:#010x}", r as u32);
        }
    }
}

// ---- Cross-core counter check (docs/proxmox.md step 2) ----------------
//
// Every core reads its own counter (x86_64: the TSC; aarch64: CNTVCT),
// and deadlines, the watchdog's 5 s check and the shaper compare values
// read on different cores. Real hardware and a well-behaved hypervisor
// keep the cores' counters in step; a KVM host whose vCPUs' TSCs differ
// does not (seen on a cloud VPS, 2026-11-30). So when a core comes up,
// core 0 plays ping-pong with it: core 0 reads `a`, posts an odd round
// number; the new core reads `b` on seeing it and answers; core 0 reads
// `c` on the answer. With the new core's counter = core 0's + d,
// a <= b - d <= c, so d lies in [b - c, b - a]; the tightest bounds over
// all rounds are kept. 0 inside them: the counters agree (to within the
// round trip). Logged at boot, never acted on.

/// Ping-pong rounds per core (each a cache line there and back).
const SYNC_ROUNDS: u64 = 1000;
/// Round number meaning "no check running": the new core stops answering.
const SYNC_DONE: u64 = u64::MAX;
/// How long a recheck's answer task waits for the next round: core 0 may be
/// busy forwarding, and this core has its own tasks. Then core 0 tries
/// again, [`RECHECK_TRIES`] times.
const ANSWER_PATIENCE: Duration = Duration::from_millis(2);
const RECHECK_TRIES: usize = 5;
static SYNC_SEQ: AtomicU64 = AtomicU64::new(SYNC_DONE);
static SYNC_TICKS: AtomicU64 = AtomicU64::new(0);
/// Rechecks at run time ([`recheck_counters`]): the core asked to answer,
/// and the core whose answer task is running (`usize::MAX`: none).
static SYNC_CORE: AtomicUsize = AtomicUsize::new(usize::MAX);
static SYNC_READY: AtomicUsize = AtomicUsize::new(usize::MAX);
/// The last recheck's verdict, for logging changes only: 0 none yet,
/// 1 agree, 2 differ.
static RECHECK_VERDICT: AtomicUsize = AtomicUsize::new(0);

/// Core 0's side, once the new core is online: bounds of the new core's
/// counter minus core 0's, in ticks, or `None` if it stopped answering.
fn counter_offset() -> Option<(i64, i64)> {
    let (mut lo, mut hi) = (i64::MIN, i64::MAX);
    let patience = arch::timer::frequency() / 100; // 10 ms per round
    for round in 0..SYNC_ROUNDS {
        let a = arch::timer::ticks_ordered();
        SYNC_SEQ.store(2 * round + 1, Ordering::Release);
        while SYNC_SEQ.load(Ordering::Acquire) != 2 * round + 2 {
            if arch::timer::ticks().wrapping_sub(a) > patience {
                SYNC_SEQ.store(SYNC_DONE, Ordering::Release);
                return None;
            }
            core::hint::spin_loop();
        }
        let c = arch::timer::ticks_ordered();
        let b = SYNC_TICKS.load(Ordering::Acquire);
        lo = lo.max(b.wrapping_sub(c) as i64);
        hi = hi.min(b.wrapping_sub(a) as i64);
    }
    SYNC_SEQ.store(SYNC_DONE, Ordering::Release);
    Some((lo, hi))
}

/// The new core's side (after it counts as online): answer every round
/// until core 0 is done. `counter_skew_ns=` shifts the answers (control).
/// `me`: a run-time recheck's answer task, which stops as soon as the
/// check is for another core (it started late), or when core 0 lets it wait
/// ([`ANSWER_PATIENCE`]).
fn answer_counter_check(me: Option<usize>) {
    let skew = (u128::from(crate::config::counter_skew_ns()) * u128::from(arch::timer::frequency())
        / 1_000_000_000) as u64;
    let patience = crate::timer::duration_to_ticks(ANSWER_PATIENCE);
    let mut since = arch::timer::ticks();
    loop {
        let s = SYNC_SEQ.load(Ordering::Acquire);
        if s == SYNC_DONE || me.is_some_and(|c| SYNC_CORE.load(Ordering::Acquire) != c) {
            return;
        }
        if s % 2 == 1 {
            SYNC_TICKS.store(
                arch::timer::ticks_ordered().wrapping_add(skew),
                Ordering::Release,
            );
            // Not a plain store: core 0 may have given up (SYNC_DONE) meanwhile.
            let _ = SYNC_SEQ.compare_exchange(s, s + 1, Ordering::AcqRel, Ordering::Acquire);
            since = arch::timer::ticks();
        } else if me.is_some() && arch::timer::ticks().wrapping_sub(since) > patience {
            // Unless the next round has just begun.
            if SYNC_SEQ.compare_exchange(s, SYNC_DONE, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                return;
            }
        }
        core::hint::spin_loop();
    }
}

/// Ticks (signed) as nanoseconds.
fn ticks_ns(t: i64) -> i64 {
    (i128::from(t) * 1_000_000_000 / i128::from(arch::timer::frequency().max(1))) as i64
}

/// `counter sync    : …`: whether every started core's counter agrees
/// with core 0's, and the bounds found (`label`: empty at boot).
fn print_counter_check(bounds: &[Option<(i64, i64)>]) {
    if let Some(line) = counter_check_line(bounds, "") {
        println!("{line}");
    }
}

/// The check's line, and whether every core agreed; `None` with one core.
fn counter_check_line(bounds: &[Option<(i64, i64)>], label: &str) -> Option<alloc::string::String> {
    let mut agree = true;
    let mut parts = alloc::vec::Vec::new();
    for (core, b) in bounds.iter().enumerate().skip(1) {
        match *b {
            Some((lo, hi)) => {
                let ok = lo <= 0 && 0 <= hi;
                agree &= ok;
                let (lo, hi) = (ticks_ns(lo), ticks_ns(hi));
                let verdict = match (ok, lo > hi) {
                    (true, _) => "",
                    (false, true) => " INCONSISTENT (the counter moved during the check)",
                    (false, false) if lo > 0 => " AHEAD",
                    (false, false) => " BEHIND",
                };
                parts.push(alloc::format!("core {core} {lo:+}..{hi:+} ns{verdict}"));
            }
            None => {
                agree = false;
                parts.push(alloc::format!("core {core} did not answer"));
            }
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(alloc::format!(
        "  counter sync    : {label}{} with core 0 ({}; {SYNC_ROUNDS} rounds each)",
        if agree { "all cores agree" } else { "cores DIFFER" },
        parts.join(", ")
    ))
}

/// Every core's counter checked against core 0's again, at run time
/// (docs/proxmox.md §5: whether a VM's TSCs keep agreeing over days, as
/// vCPUs move between host cores or the host suspends). Run on core 0, in
/// a task: each other core in turn gets a short answer task, and once it
/// runs, the boot check's ping-pong runs (about 0.1 ms per core there and
/// here, both spinning). `None` for a core whose task did not start
/// within a second, or that core 0, busy forwarding, never got to in time.
/// Only on core 0 (elsewhere: all `None`): an answer task on the caller's
/// own core would spin with the caller never polled.
pub async fn recheck_counters() -> [Option<(i64, i64)>; MAX_CORES] {
    let mut out = [None; MAX_CORES];
    if current() != 0 {
        return out;
    }
    for (core, slot) in out.iter_mut().enumerate().take(online().min(MAX_CORES)).skip(1) {
        for _ in 0..RECHECK_TRIES {
            SYNC_CORE.store(core, Ordering::Release);
            SYNC_SEQ.store(0, Ordering::Release);
            executor::spawn_on(core, executor::Priority::Service, "counter-check", async {
                // A task that ran late, for an earlier core, does nothing.
                let me = current();
                if SYNC_CORE.load(Ordering::Acquire) == me {
                    SYNC_READY.store(me, Ordering::Release);
                    answer_counter_check(Some(me));
                }
            });
            let deadline = timer::Instant::now().checked_add(Duration::from_secs(1));
            while SYNC_READY.load(Ordering::Acquire) != core
                && deadline.is_some_and(|d| timer::Instant::now() < d)
            {
                // Short: the other core spins from READY until the rounds.
                timer::sleep(Duration::from_micros(50)).await;
            }
            // Not when its task has given up meanwhile.
            if SYNC_READY.load(Ordering::Acquire) == core && SYNC_SEQ.load(Ordering::Acquire) != SYNC_DONE {
                *slot = counter_offset();
            }
            SYNC_SEQ.store(SYNC_DONE, Ordering::Release);
            SYNC_CORE.store(usize::MAX, Ordering::Release);
            SYNC_READY.store(usize::MAX, Ordering::Release);
            if slot.is_some() {
                break;
            }
            timer::sleep(Duration::from_millis(10)).await;
        }
    }
    out
}

/// Log a recheck: always with `force`, else only when the verdict
/// (agree / differ) changed since the last one.
pub fn log_recheck(bounds: &[Option<(i64, i64)>; MAX_CORES], label: &str, force: bool) {
    let n = online().min(MAX_CORES);
    // Core 0 had no time for a core: nothing learned about its counter.
    if !force && bounds[1..n].iter().any(Option::is_none) {
        return;
    }
    let agree = bounds[1..n].iter().all(|b| b.is_some_and(|(lo, hi)| lo <= 0 && 0 <= hi));
    let verdict = if agree { 1 } else { 2 };
    let before = RECHECK_VERDICT.swap(verdict, Ordering::AcqRel);
    if (force || before != verdict)
        && let Some(line) = counter_check_line(&bounds[..n], label)
    {
        println!("{line}");
    }
}

/// `counter_check_s=N` (default 3600, on aarch64 hardware 0: never): the hourly recheck on
/// core 0, logged when its verdict changes (the boot selftest logs the
/// first recheck).
pub fn spawn_recheck() {
    let secs = crate::config::counter_check_s();
    if online() < 2 || secs == 0 {
        return;
    }
    executor::spawn_on(0, executor::Priority::Service, "counter-recheck", async move {
        loop {
            timer::sleep(Duration::from_secs(secs)).await;
            let b = recheck_counters().await;
            log_recheck(&b, "recheck: ", false);
        }
    });
}

/// This core's index (0 = the boot core).
#[inline]
pub fn current() -> usize {
    arch::cpu::core_id()
}

/// Cores running (1 until [`start`]).
pub fn online() -> usize {
    ONLINE.load(Ordering::Acquire)
}

/// Cores let loose, whether they came online or not (1 until [`start`]).
/// More than [`online`]: one hangs somewhere, or is still on its way.
pub fn released() -> usize {
    RELEASED.load(Ordering::Acquire)
}

/// IRQ context: a wake IPI only needs to end `wfi`; a stop IPI halts.
fn on_ipi(_intid: u32) {
    if STOP.load(Ordering::Acquire) {
        // Not `halt`: in smoke builds that powers off, and the core that
        // stopped us may still be reporting or about to reset.
        park();
    }
}

/// Stop this core for good, counted in [`parked`].
pub fn park() -> ! {
    PARKED.fetch_add(1, Ordering::AcqRel);
    arch::cpu::park()
}

/// Cores stopped by [`park`] (a stop IPI or a second fatal report).
pub fn parked() -> usize {
    PARKED.load(Ordering::Acquire)
}

/// Counted by a core that `smp_lab_hang=1` hangs. The same kernel entered by
/// an upgrade has it at the same address, zeroed: if it still counts there,
/// the core was not stopped.
static LAB_HANG: AtomicU64 = AtomicU64::new(0);

fn lab_hang_check() {
    let before = LAB_HANG.load(Ordering::Relaxed);
    let end = timer::Instant::now().checked_add(Duration::from_millis(20));
    while end.is_some_and(|e| timer::Instant::now() < e) {
        core::hint::spin_loop();
    }
    let runs = LAB_HANG.load(Ordering::Relaxed) != before;
    println!("  smp             : lab: a core of the kernel before {}", if runs { "STILL RUNS" } else { "does not run" });
}

/// Start the other cores. Call once on core 0 after `irqchip::init` and
/// `timer::init_irq`, before tasks are spawned on other cores.
pub fn start(info: &BootInfo) {
    record_microcode(0);
    let ipi = arch::irqchip::IPI_INTID;
    irq::register(ipi, on_ipi, irq::new_event());
    arch::irqchip::enable(ipi, irq::Trigger::Edge);

    if crate::config::smp_lab_hang() {
        lab_hang_check();
    }
    let wanted = info
        .cpus
        .min(MAX_CORES)
        .min(crate::config::cores().unwrap_or(MAX_CORES))
        .max(1);
    let mut counters = [None; MAX_CORES];
    for (core, &hw_id) in info.cpu_ids.iter().enumerate().take(wanted).skip(1) {
        let (exc_top, stack_top) = mm::stacks::secondary(core);
        // Armed before the core starts: it answers until core 0 is done.
        SYNC_SEQ.store(0, Ordering::Release);
        if let Err(e) = arch::smp::start(core, hw_id, exc_top, stack_top) {
            SYNC_SEQ.store(SYNC_DONE, Ordering::Release);
            println!("  smp             : core {core} did not start: {e}");
            break;
        }
        RELEASED.store(core + 1, Ordering::Release);
        let deadline = timer::Instant::now()
            .checked_add(Duration::from_millis(500))
            .unwrap();
        while online() <= core {
            if timer::Instant::now() >= deadline {
                println!("  smp             : core {core} did not come online");
                break;
            }
            core::hint::spin_loop();
        }
        if online() <= core {
            SYNC_SEQ.store(SYNC_DONE, Ordering::Release);
            break;
        }
        counters[core] = counter_offset();
    }
    println!(
        "  smp             : {} of {} core(s) online{}",
        online(),
        info.cpus,
        if wanted < info.cpus.min(MAX_CORES) {
            " (cores= limit)"
        } else {
            ""
        }
    );
    print_microcode(info.virtual_machine);
    print_counter_check(&counters[..online().min(MAX_CORES)]);
}

/// Entry of every secondary core (called by the arch backend with the MMU
/// on, this core's stacks and exception vectors set, IRQs masked).
pub fn secondary_main(core: usize) -> ! {
    if core == 1 && crate::config::smp_lab_hang() {
        loop {
            LAB_HANG.fetch_add(1, Ordering::Relaxed);
        }
    }
    arch::irqchip::init_secondary();
    arch::irqchip::enable(arch::irqchip::IPI_INTID, irq::Trigger::Edge);
    timer::init_secondary();
    record_microcode(core);
    crate::cpuclock::init_core(core);
    ONLINE.fetch_add(1, Ordering::AcqRel);
    answer_counter_check(None);
    debug_assert_eq!(current(), core);
    irq::enable();
    executor::run()
}

/// Wake `core` from `wfi` (its executor then finds the queued task).
pub fn wake(core: usize) {
    if core != current() {
        arch::irqchip::send_ipi(core);
    }
}

/// Halt every other core (panic; before replacing the kernel in RAM).
pub fn stop_others() {
    STOP.store(true, Ordering::Release);
    let me = current();
    for core in 0..online() {
        if core != me {
            arch::irqchip::send_ipi(core);
        }
    }
}
