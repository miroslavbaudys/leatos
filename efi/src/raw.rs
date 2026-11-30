//! The loader's unsafe operations: fresh firmware pages and physical
//! memory as slices, the timestamp counter, `ExitBootServices` and the jump
//! into the kernel through `kexec.S` (docs/uefi-and-pie.md §3). One unsafe
//! operation per block, each with its reason.

use core::arch::asm;
use core::ptr::NonNull;
use uefi::boot;
use uefi::mem::memory_map::MemoryMapOwned;

// The kernel's in-RAM upgrade trampoline, the same source file: copy the
// image (here: length 0, it is loaded already), leave long mode, enter the
// kernel like a Multiboot2 loader.
core::arch::global_asm!(include_str!("../../kernel/src/arch/x86_64/kexec.S"), options(att_syntax));

unsafe extern "C" {
    static kexec_blob_start: u8;
    static kexec_blob_end: u8;
}

/// The trampoline's bytes (position independent, run from a copy).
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
pub fn tsc() -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: rdtsc reads a counter; no memory or flags are touched.
    unsafe { asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) };
    (u64::from(hi) << 32) | u64::from(lo)
}

/// An address inside this loader's code.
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
        unsafe { asm!("cli", "hlt", options(nomem, nostack)) };
    }
}

/// Switch to the identity tables at `tables` and jump to the trampoline
/// copy at `tramp`, which enters `entry` with `info` (the kernel already
/// lies at `dst`: nothing to copy).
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
