//! In-RAM upgrade (aarch64): enter a new kernel without firmware.
//! `crate::upgrade` validates and flattens the image into the staging
//! area; [`lay_out`] and [`enter`] then
//!
//! 1. builds Multiboot2 boot information (the command line, the memory
//!    map saved by [`save`] during discovery) in the scratch area and copies
//!    the trampoline (`kexec.S`) next to it,
//! 2. cleans the source and the scratch area to the point of coherency,
//!    turns the MMU and the caches off (this code is identity-mapped, so it
//!    runs on) and jumps to the trampoline, which cleans and invalidates the
//!    destination (by address, which needs the MMU off for the old kernel's
//!    unmapped guard pages), copies the image over the old kernel and enters it
//!    with x0 = the DTB (the one this kernel kept, `BootInfo::keep`),
//!    x1 = the boot information, x2 = the Multiboot2 magic.
//!
//! The other cores are powered off before (`smp::park_others`, PSCI
//! CPU_OFF): the new kernel starts them with CPU_ON. Devices must be quiet
//! (the caller drops the network interfaces first).

use boot_image::multiboot2::{self, MmapEntry};
use core::arch::asm;
use spin::Once;

pub const SUPPORTED: bool = true;

/// Why this machine cannot enter another kernel now, if it cannot: without
/// PSCI (the Raspberry Pi's own firmware, spin table) started cores cannot
/// be turned off, and they would run on in memory the next kernel
/// overwrites. With one core online (`cores=1`, or at boot: `kmain` starts
/// them after `upgrade::boot` there) the others still wait in the
/// firmware's spin table, so that works. Nor with a core that was started
/// but did not come online: only a core itself can turn off.
pub fn unavailable() -> Option<&'static str> {
    if crate::smp::released() > crate::smp::online() {
        return Some("a core hung while it started and cannot be stopped: reboot first");
    }
    (!super::power::has_psci() && crate::smp::online() > 1)
        .then_some("no PSCI to stop the other cores (spin table): boot with cores=1 or via UEFI")
}

const MAX_MMAP: usize = 64;

struct BootFacts {
    mmap: [MmapEntry; MAX_MMAP],
    mmap_len: usize,
    /// The DTB (start, length), passed on in x0 and never a load target.
    dtb: (u64, u64),
    /// RAM the firmware keeps ([`crate::platform::BootInfo::reserved`]).
    reserved: [Option<(usize, usize)>; crate::platform::MAX_RESERVED],
}

static FACTS: Once<BootFacts> = Once::new();

core::arch::global_asm!(include_str!("kexec.S"));

unsafe extern "C" {
    static kexec_blob_start: u8;
    static kexec_blob_end: u8;
}

/// During discovery: the memory map (from Multiboot2 info, or the DTB's
/// RAM region as one available entry), the DTB this kernel keeps and the
/// RAM the firmware does.
pub(super) fn save(
    mmap: &[MmapEntry],
    dtb: Option<(usize, usize)>,
    reserved: [Option<(usize, usize)>; crate::platform::MAX_RESERVED],
) {
    FACTS.call_once(|| {
        let n = mmap.len().min(MAX_MMAP);
        let mut f = BootFacts {
            mmap: [(0, 0, 0); MAX_MMAP],
            mmap_len: n,
            dtb: dtb.map_or((0, 0), |(a, l)| (a as u64, l as u64)),
            reserved,
        };
        f.mmap[..n].copy_from_slice(&mmap[..n]);
        f
    });
}

/// Is `[start, start + len)` inside one available region and clear of the
/// DTB and of what the firmware reserves?
pub fn is_free_ram(start: u64, len: u64) -> bool {
    FACTS.get().is_some_and(|f| {
        let reserved = f.reserved.iter().flatten().map(|&(a, l)| (a as u64, l as u64));
        core::iter::once(f.dtb)
            .chain(reserved)
            .all(|(a, l)| l == 0 || start + len <= a || a + l <= start)
            && f.mmap[..f.mmap_len]
                .iter()
                .any(|&(b, l, t)| t == 1 && b <= start && start + len <= b + l)
    })
}

const SCRATCH_TRAMPOLINE: usize = 0;
const SCRATCH_INFO: usize = 4096;
/// Scratch space [`lay_out`] needs (trampoline, boot information).
pub const SCRATCH_SIZE: usize = SCRATCH_INFO + 64 * 1024;

/// What [`enter`] needs, laid out by [`lay_out`].
pub struct Next {
    flat: (u64, u64),
    dst: u64,
    entry: u64,
    scratch: u64,
    dtb: u64,
}

/// Prepare to copy `flat` to physical `dst` and enter it at `entry` with
/// `cmdline`: all of the work that allocates, prints or takes a lock, while
/// the other cores still run. Leaves this core's interrupts off.
/// `scratch`: [`SCRATCH_SIZE`] bytes, page aligned, outside
/// `[dst, dst + flat.len())` and outside `flat`.
pub fn lay_out(flat: &[u8], dst: u64, entry: u64, cmdline: &str, scratch: &mut [u8]) -> Next {
    let base = scratch.as_ptr() as u64;
    assert!(scratch.len() >= SCRATCH_SIZE && base.is_multiple_of(4096));
    assert!(
        flat.as_ptr() as u64 > dst,
        "kexec: source must lie above the destination"
    );
    // kexec.S runs from the scratch area and copies over the destination:
    // the scratch (its own code) must survive the copy.
    assert!(
        base >= dst + flat.len() as u64 || base + SCRATCH_SIZE as u64 <= dst,
        "kexec: scratch inside the destination"
    );
    let facts = FACTS.get().expect("kexec: boot facts not saved");
    let info = multiboot2::build_info(cmdline, &facts.mmap[..facts.mmap_len], &[], None);
    assert!(
        info.len() <= SCRATCH_SIZE - SCRATCH_INFO,
        "kexec: boot info too large"
    );
    scratch[SCRATCH_INFO..SCRATCH_INFO + info.len()].copy_from_slice(&info);
    let (start, end) = (
        &raw const kexec_blob_start as usize,
        &raw const kexec_blob_end as usize,
    );
    assert!(end - start <= SCRATCH_INFO - SCRATCH_TRAMPOLINE);
    // SAFETY: the trampoline bytes between two labels in .rodata (kexec.S).
    let blob = unsafe { core::slice::from_raw_parts(start as *const u8, end - start) };
    scratch[SCRATCH_TRAMPOLINE..SCRATCH_TRAMPOLINE + blob.len()].copy_from_slice(blob);

    super::cpu::irq_disable();
    super::timer::stop();
    // kexec.S copies 16-byte pairs, then the tail by bytes, with the MMU
    // off (Device memory: a misaligned pair would fault). Both ends are page
    // aligned in practice (staging layout, load addresses); checked here.
    let len = flat.len() as u64;
    assert!(
        dst.is_multiple_of(16) && (flat.as_ptr() as u64).is_multiple_of(16),
        "kexec: source and destination must be 16-byte aligned"
    );
    crate::println!("  upgrade         : jumping to {entry:#x} ({} bytes at {dst:#x})", flat.len());
    Next { flat: (flat.as_ptr() as u64, len), dst, entry, scratch: base, dtb: facts.dtb.0 }
}

/// Copy and enter the kernel [`lay_out`] prepared. The other cores are
/// stopped, maybe holding locks: nothing here takes one.
pub fn enter(next: Next) -> ! {
    let Next { flat: (flat, len), dst, entry, scratch: base, dtb } = next;
    let ranges: [(u64, u64); 2] = [(flat, len), (base, SCRATCH_SIZE as u64)];
    // SAFETY: never returns. Both ranges (mapped) are cleaned and
    // invalidated to the point of coherency, so memory holds everything the
    // trampoline reads; it handles the destination itself (kexec.S). Then
    // the MMU and the caches go off: this code, the trampoline in
    // scratch, the source and the destination are identity-mapped (VA ==
    // PA), so execution continues at the same address. No stack is used
    // from the cache maintenance on. The other cores are off, interrupts
    // masked, devices quiet (module docs).
    unsafe {
        asm!(
            "mrs x9, ctr_el0",
            "ubfx x9, x9, #16, #4",
            "mov x10, #4",
            "lsl x10, x10, x9",          // D-cache line size
            "sub x11, x10, #1",
            "mov x12, #0",
            "10:",
            "add x15, x6, x12",
            "ldp x13, x14, [x15]",       // (start, length)
            "add x14, x13, x14",
            "bic x13, x13, x11",
            "11:",
            "dc civac, x13",
            "add x13, x13, x10",
            "cmp x13, x14",
            "b.lo 11b",
            "add x12, x12, #16",
            "cmp x12, #32",
            "b.lo 10b",
            "dsb sy",
            "mrs x9, sctlr_el1",
            "bic x9, x9, #1",            // M
            "bic x9, x9, #(1 << 2)",     // C
            "bic x9, x9, #(1 << 12)",    // I
            "msr sctlr_el1, x9",
            "isb",
            "ic ialluis",                // all cores (kexec.S does it again after the copy)
            "dsb ish",
            "isb",
            "br x7",
            in("x6") ranges.as_ptr(),
            in("x7") base + SCRATCH_TRAMPOLINE as u64,
            in("x0") flat,
            in("x1") dst,
            in("x2") len,
            in("x3") entry,
            in("x4") dtb,
            in("x5") base + SCRATCH_INFO as u64,
            // x9..x15: scratch; never returns, so nothing to declare.
            options(noreturn)
        )
    }
}
