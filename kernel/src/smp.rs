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
/// The wake/stop IPI: SGI 0 on aarch64, a fixed vector on x86_64.
static ONLINE: AtomicUsize = AtomicUsize::new(1);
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

/// This core's index (0 = the boot core).
#[inline]
pub fn current() -> usize {
    arch::cpu::core_id()
}

/// Cores running (1 until [`start`]).
pub fn online() -> usize {
    ONLINE.load(Ordering::Acquire)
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

/// Start the other cores. Call once on core 0 after `irqchip::init` and
/// `timer::init_irq`, before tasks are spawned on other cores.
pub fn start(info: &BootInfo) {
    record_microcode(0);
    let ipi = arch::irqchip::IPI_INTID;
    irq::register(ipi, on_ipi, irq::new_event());
    arch::irqchip::enable(ipi, irq::Trigger::Edge);

    let wanted = info
        .cpus
        .min(MAX_CORES)
        .min(crate::config::cores().unwrap_or(MAX_CORES))
        .max(1);
    for (core, &hw_id) in info.cpu_ids.iter().enumerate().take(wanted).skip(1) {
        let (exc_top, stack_top) = mm::stacks::secondary(core);
        if let Err(e) = arch::smp::start(core, hw_id, exc_top, stack_top) {
            println!("  smp             : core {core} did not start: {e}");
            break;
        }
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
            break;
        }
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
}

/// Entry of every secondary core (called by the arch backend with the MMU
/// on, this core's stacks and exception vectors set, IRQs masked).
pub fn secondary_main(core: usize) -> ! {
    arch::irqchip::init_secondary();
    arch::irqchip::enable(arch::irqchip::IPI_INTID, irq::Trigger::Edge);
    timer::init_secondary();
    record_microcode(core);
    ONLINE.fetch_add(1, Ordering::AcqRel);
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
