//! The loader's unsafe operations: fresh firmware pages and physical
//! memory as slices, a counter for `efi_base=random`, `ExitBootServices`
//! and the jump into the kernel (x86_64 through `kexec.S`, aarch64 with the
//! MMU and caches off; docs/uefi-and-pie.md §3). One unsafe operation per
//! block, each with its reason.

use core::arch::asm;
use core::ptr::NonNull;
use uefi::boot;
use uefi::mem::memory_map::MemoryMapOwned;

// The kernel's in-RAM upgrade trampoline, the same source file: copy the
// image (here: length 0, it is loaded already), leave long mode, enter the
// kernel like a Multiboot2 loader.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(include_str!("../../kernel/src/arch/x86_64/kexec.S"), options(att_syntax));

#[cfg(target_arch = "x86_64")]
unsafe extern "C" {
    static kexec_blob_start: u8;
    static kexec_blob_end: u8;
}

/// The trampoline's bytes (position independent, run from a copy).
#[cfg(target_arch = "x86_64")]
pub fn trampoline() -> &'static [u8] {
    let start = &raw const kexec_blob_start;
    let len = &raw const kexec_blob_end as usize - start as usize;
    // SAFETY: the bytes between two labels of kexec.S in this image's
    // read-only data; never written.
    unsafe { core::slice::from_raw_parts(start, len) }
}

/// `len` bytes of pages the firmware just allocated for us, zeroed.
pub fn fresh_pages(p: NonNull<u8>, len: usize) -> &'static mut [u8] {
    // SAFETY: `allocate_pages` returned `len` bytes (whole pages) that
    // nothing else uses; the firmware identity-maps memory, so the pointer
    // is the physical address. Writing zeros initialises every byte.
    unsafe { p.as_ptr().write_bytes(0, len) };
    // SAFETY: the same `len` bytes, now initialised, never freed, and only
    // reachable through this one slice.
    unsafe { core::slice::from_raw_parts_mut(p.as_ptr(), len) }
}

/// Copy firmware memory at physical `addr` (identity-mapped) into `out`.
pub fn copy_from_phys(addr: u64, out: &mut [u8]) {
    // SAFETY: `addr` is a firmware table (the RSDP from the configuration
    // table) of at least `out.len()` bytes, readable while boot services
    // run; read as bytes, no alignment needed.
    unsafe { core::ptr::copy_nonoverlapping(addr as *const u8, out.as_mut_ptr(), out.len()) };
}

/// The timestamp counter: the seed for `efi_base=random` (a test option).
#[cfg(target_arch = "x86_64")]
pub fn tsc() -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: rdtsc reads a counter; no memory or flags are touched.
    unsafe { asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) };
    (u64::from(hi) << 32) | u64::from(lo)
}

/// Is the CPU in 5-level paging (CR4.LA57)?
#[cfg(target_arch = "x86_64")]
pub fn la57() -> bool {
    let cr4: u64;
    // SAFETY: UEFI runs in ring 0; reading CR4 has no side effects.
    unsafe { asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags)) };
    cr4 & (1 << 12) != 0
}

/// The virtual counter: the seed for `efi_base=random` (a test option).
#[cfg(target_arch = "aarch64")]
pub fn tsc() -> u64 {
    let v: u64;
    // SAFETY: reads a system register; no memory or flags are touched.
    unsafe { asm!("mrs {}, cntvct_el0", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

/// An address inside this loader's code.
#[cfg(target_arch = "x86_64")]
pub fn code_address() -> u64 {
    code_address as *const () as u64
}

/// Leave boot services; the returned map is the final one.
pub fn exit_boot_services() -> MemoryMapOwned {
    // SAFETY: the caller allocates nothing and calls no boot service
    // afterwards (main.rs: "No allocation, no firmware calls from here on");
    // everything it still uses was allocated as loader data, which stays.
    unsafe { boot::exit_boot_services(None) }
}

/// Stop (no console any more after `ExitBootServices`).
pub fn halt() -> ! {
    loop {
        // SAFETY: masks interrupts and halts this core; nothing else.
        #[cfg(target_arch = "x86_64")]
        unsafe { asm!("cli", "hlt", options(nomem, nostack)) };
        // SAFETY: masks interrupts and waits; nothing else.
        #[cfg(target_arch = "aarch64")]
        unsafe { asm!("msr daifset, #0xf", "wfi", options(nomem, nostack)) };
    }
}

/// Switch to the identity tables at `tables` and jump to the trampoline
/// copy at `tramp`, which enters `entry` with `info` (the kernel already
/// lies at `dst`: nothing to copy).
#[cfg(target_arch = "x86_64")]
pub fn enter(tables: u64, tramp: u64, dst: u64, entry: u64, info: u64) -> ! {
    // SAFETY: never returns. After ExitBootServices this core owns the
    // machine. The new tables identity-map 0..4 GiB without NX: this code
    // (checked below 4 GiB before), the trampoline, the kernel and the boot
    // information all lie there. Interrupts are masked first; the
    // trampoline uses its own GDT and stack.
    unsafe {
        asm!(
            "cli",
            "mov cr3, {pt}",
            "jmp {tramp}",
            pt = in(reg) tables,
            tramp = in(reg) tramp,
            in("rdi") dst,
            in("rsi") dst,
            in("rdx") 0u64,
            in("rcx") entry,
            in("r8") info,
            options(noreturn)
        )
    }
}

/// Enter the kernel at `entry` by the arm64 boot protocol plus leatos's
/// extension: the `ranges` (start, length: the kernel, the DTB, the boot
/// information) and this code cleaned to the point of coherency, the MMU
/// and the caches off at the current exception level (EL2 or EL1: the kernel
/// drops from EL2 itself), x0 = `dtb`, x1 = `info`, x2 = the Multiboot2 magic, x3 = 0.
#[cfg(target_arch = "aarch64")]
pub fn enter(ranges: [(u64, u64); 3], entry: u64, dtb: u64, info: u64) -> ! {
    // SAFETY: never returns. After ExitBootServices this core owns the
    // machine; UEFI maps memory identity (VA == PA), so this code keeps
    // running at the same address once the MMU is off, and the cleaned
    // ranges are what the kernel reads with its caches off. No stack is used
    // from the cache maintenance on; interrupts are masked first.
    unsafe {
        asm!(
            "msr daifset, #0xf",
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
            "cmp x12, #48",
            "b.lo 10b",
            // This code runs on with the caches off: the firmware's loader
            // cleaned it to the point of unification only (for the I-cache).
            "adr x13, 13f",
            "adr x14, 22f",
            "bic x13, x13, x11",
            "12:",
            "dc cvac, x13",
            "add x13, x13, x10",
            "cmp x13, x14",
            "b.lo 12b",
            "13:",
            "dsb sy",
            "mrs x9, CurrentEL",
            "cmp x9, #(2 << 2)",
            "b.ne 20f",
            "mrs x9, sctlr_el2",         // EL2
            "bic x9, x9, #1",
            "bic x9, x9, #(1 << 2)",
            "bic x9, x9, #(1 << 12)",
            "msr sctlr_el2, x9",
            "b 21f",
            "20:",
            "mrs x9, sctlr_el1",         // EL1
            "bic x9, x9, #1",
            "bic x9, x9, #(1 << 2)",
            "bic x9, x9, #(1 << 12)",
            "msr sctlr_el1, x9",
            "21:",
            "isb",
            "ic ialluis",                // all cores: the firmware's may hold stale lines
            "dsb ish",
            "isb",
            "movz w2, #0x6289",
            "movk w2, #0x36d7, lsl #16",
            "mov x3, #0",
            "br x7",
            "22:",
            in("x6") ranges.as_ptr(),
            in("x7") entry,
            in("x0") dtb,
            in("x1") info,
            // x2, x3, x9..x15: scratch; never returns, so nothing to declare.
            options(noreturn)
        )
    }
}
