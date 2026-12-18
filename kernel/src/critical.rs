//! The global lock `critical-section` users need (no_std crates that cannot
//! bring their own). One user: `once_cell` in `primeorder`, which fills the
//! P-384 base point table (`proto_dot`) once, on the first TLS connection,
//! while holding it. Nothing of ours takes it: use `spin::Mutex`.
//!
//! The contract: exclusive on every core and against interrupts, and may be
//! nested. So: IRQs masked on this core, then a spin lock that knows its
//! owner.

use crate::arch::cpu;
use core::sync::atomic::{AtomicUsize, Ordering};

const FREE: usize = usize::MAX;
/// The core inside ([`cpu::core_id`]), or [`FREE`].
static OWNER: AtomicUsize = AtomicUsize::new(FREE);

/// What `release` has to undo.
const NESTED: u8 = 1;
const IRQS_WERE_ON: u8 = 2;

struct KernelLock;
critical_section::set_impl!(KernelLock);

// SAFETY: between `acquire` and the matching `release` IRQs are masked on
// this core and `OWNER` names it, which no other core can overwrite; a nested
// `acquire` changes nothing and its `release` neither. Acquire / Release
// orderings make the writes of one section visible to the next.
unsafe impl critical_section::Impl for KernelLock {
    unsafe fn acquire() -> u8 {
        let irqs = cpu::irqs_enabled();
        cpu::irq_disable();
        let me = cpu::core_id();
        // Only this core writes its own id, so a match cannot be stale.
        if OWNER.load(Ordering::Relaxed) == me {
            return NESTED;
        }
        while OWNER.compare_exchange_weak(FREE, me, Ordering::Acquire, Ordering::Relaxed).is_err() {
            core::hint::spin_loop();
        }
        if irqs { IRQS_WERE_ON } else { 0 }
    }

    unsafe fn release(state: u8) {
        if state & NESTED != 0 {
            return;
        }
        OWNER.store(FREE, Ordering::Release);
        if state & IRQS_WERE_ON != 0 {
            cpu::irq_enable();
        }
    }
}
