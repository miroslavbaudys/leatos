//! Watchdog (roadmap M8): a stuck core resets the machine instead of
//! leaving the router dead until someone power-cycles it.
//!
//! Two layers:
//!
//! 1. **Software, across cores.** Every online core runs a tiny
//!    `watchdog` task (`Priority::Datapath`, once per second: it must
//!    not be starved by a busy but yielding datapath) that records when
//!    it last ran and checks the others. A core not seen for [`STALL`]
//!    is stuck: in one task's poll (an endless loop, a deadlock), with
//!    interrupts masked, or without its timer. The checker reports the
//!    core and the task it is polling and resets (`fatal::die`).
//! 2. **Hardware** (`drivers::watchdog`: QEMU's i6300esb, the apu4's
//!    FCH timer, the Pi's PM block), petted by the checkers only while every core is fresh.
//!    It covers what the first layer cannot: all cores stuck, or one core
//!    only (`cores=1`).
//!
//! A checker that ran late itself ([`LATE`]) does not accuse anyone: the
//! whole machine was paused (a VM on a sleeping host), and everyone is late
//! together. Not only by [`STALL`]: another core may have run almost a
//! [`PERIOD`] before this one, so a shorter pause makes it stalled.
//!
//! The hardware timer is armed twice: early ([`arm_early`], right after
//! the probe, before the NICs are brought up or a kernel from the store
//! is entered), so a hang during the rest of the boot resets too; and
//! again in [`start`]. A probe never stops a timer the previous kernel
//! left running (in-RAM upgrade, kernel from the store), it reloads it.
//!
//! Boot arguments: `watchdog=0` turns both layers off (gdb),
//! `hw_watchdog=0` the hardware timer only, and
//! `watchdog_secs=N` sets the hardware timeout (default 30 s; cut to what
//! the timer can count: the Pi's 15 s).

use crate::drivers::watchdog::HwWatchdog;
use crate::executor::{self, Priority};
use crate::{config, fatal_println, println, smp, timer};
use alloc::boxed::Box;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::time::Duration;
use spin::Mutex;

/// A core not seen for this long is stuck.
pub const STALL: Duration = Duration::from_secs(5);
const PERIOD: Duration = Duration::from_secs(1);
/// A checker's own runs this far apart: the machine was paused.
const LATE: Duration = Duration::from_secs(2);
const CORES: usize = smp::MAX_CORES;

/// Per core: when its checker last ran (timer ticks; 0 = not yet).
static LAST_SEEN: [AtomicU64; CORES] = [const { AtomicU64::new(0) }; CORES];
static HW: Mutex<Option<Box<dyn HwWatchdog>>> = Mutex::new(None);
static FIRED: AtomicBool = AtomicBool::new(false);
/// `hw_watchdog=0` stopped the timer [`arm_early`] found.
static HW_OFF: AtomicBool = AtomicBool::new(false);

/// What the status page shows.
#[derive(Clone, Copy, Debug)]
pub struct Status {
    pub enabled: bool,
    pub hw: Option<&'static str>,
    pub hw_secs: u32,
    /// The previous reset was the hardware watchdog's.
    pub fired_last_boot: bool,
}

static STATUS: spin::Once<Status> = spin::Once::new();

pub fn status() -> Option<Status> {
    STATUS.get().copied()
}

/// Take the hardware timer right after its probe and arm it (unless
/// `watchdog=0`): nothing pets it until [`start`], so the rest of the boot
/// must take less than the timeout. From here on [`stop`] finds it.
pub fn arm_early(hw: Option<Box<dyn HwWatchdog>>) {
    let Some(mut w) = hw else { return };
    if !config::watchdog().hw {
        // A previous kernel may have left it running.
        w.stop();
        HW_OFF.store(true, Ordering::Relaxed);
        return;
    }
    *HW.lock() = Some(w);
    arm();
}

/// The full timeout again, for what comes next in the boot.
pub fn arm() {
    let cfg = config::watchdog();
    if cfg.enabled
        && let Some(w) = HW.lock().as_mut()
    {
        w.start(cfg.hw_secs.min(w.max_secs()));
    }
}

/// Arm the hardware watchdog (if any) again and start one checker per
/// online core. Call once, after the other tasks are spawned, just before
/// `executor::run`.
pub fn start() {
    let cfg = config::watchdog();
    let mut hw = HW.lock().take();
    let fired = hw.as_ref().is_some_and(|w| w.fired_last_boot());
    if let Some(w) = hw.as_mut() {
        // Only now: a loader that entered this kernel left it to us.
        w.clear_fired();
    }
    FIRED.store(fired, Ordering::Relaxed);
    let hw_secs = hw.as_ref().map_or(cfg.hw_secs, |w| cfg.hw_secs.min(w.max_secs()));
    let st = Status {
        enabled: cfg.enabled,
        hw: hw.as_ref().map(|w| w.name()),
        hw_secs,
        fired_last_boot: fired,
    };
    STATUS.call_once(|| st);
    let last = if fired {
        " (last reset: by the watchdog)"
    } else {
        ""
    };
    if !cfg.enabled {
        // The previous kernel may have left it running (the probe keeps it).
        if let Some(mut w) = hw {
            w.stop();
        }
        println!("  watchdog        : off (watchdog=0){last}");
        return;
    }
    let online = smp::online();
    match hw {
        Some(mut w) => {
            w.start(hw_secs);
            println!(
                "  watchdog        : {} {} s + cross-core check ({} core(s), stall {} s){last}",
                w.name(),
                hw_secs,
                online,
                STALL.as_secs()
            );
            *HW.lock() = Some(w);
        }
        None => println!(
            "  watchdog        : software only ({} core(s), stall {} s; {}){last}",
            online,
            STALL.as_secs(),
            if HW_OFF.load(Ordering::Relaxed) {
                "hardware timer off: hw_watchdog=0"
            } else {
                "no hardware timer"
            }
        ),
    }
    let now = timer::ticks();
    for (core, seen) in LAST_SEEN.iter().enumerate().take(online) {
        seen.store(now, Ordering::Relaxed);
        executor::spawn_on(core, Priority::Datapath, "watchdog", check(core));
    }
}

/// Stop the hardware timer before a deliberate reset or kernel switch,
/// so a slow firmware boot is not cut short. The software checkers die
/// with the cores.
pub fn stop() {
    // Never wait: this runs on the way down, maybe with a core stuck
    // while holding the lock.
    if let Some(mut hw) = HW.try_lock()
        && let Some(w) = hw.as_mut()
    {
        w.stop();
    }
}

/// Restart the hardware countdown now: right before entering a new kernel
/// in RAM, which then has the full timeout to boot and take over (its
/// probe reloads the timer, `start` arms it again). A new kernel that
/// hangs on the way is reset.
pub fn pet_now() {
    if let Some(mut hw) = HW.try_lock()
        && let Some(w) = hw.as_mut()
    {
        w.pet();
    }
}

async fn check(core: usize) {
    let stall = timer::duration_to_ticks(STALL);
    let pause = timer::duration_to_ticks(LATE);
    timer::sleep(Duration::from_millis(config::watchdog_stagger_ms() * core as u64)).await;
    loop {
        let now = timer::ticks();
        let mine = LAST_SEEN[core].swap(now, Ordering::AcqRel);
        // Paused as a whole (see the module docs): nobody is to blame.
        let i_was_late = now.saturating_sub(mine) > pause;
        let mut healthy = true;
        for (other, seen) in LAST_SEEN.iter().enumerate().take(smp::online()) {
            let seen = seen.load(Ordering::Acquire);
            if other == core || seen == 0 {
                continue;
            }
            let late = now.saturating_sub(seen);
            if late > stall {
                healthy = false;
                if !i_was_late {
                    stalled(other, late);
                }
            }
        }
        if healthy
            && let Some(mut hw) = HW.try_lock()
            && let Some(w) = hw.as_mut()
        {
            w.pet();
        }
        timer::sleep(PERIOD).await;
    }
}

fn stalled(core: usize, late_ticks: u64) -> ! {
    crate::fatal::enter();
    let late = timer::ticks_to_duration(late_ticks);
    fatal_println!(
        "\n!!! WATCHDOG: core {core} stalled for {}.{} s (in task \"{}\", noticed by core {})",
        late.as_secs(),
        late.subsec_millis() / 100,
        executor::polling(core).unwrap_or("-"),
        smp::current()
    );
    crate::fatal::die()
}
