//! aarch64 backend (QEMU `virt`: GICv3, generic timer, PL011, PSCI, DTB).

pub mod console;
pub mod cpu;
mod exceptions;
pub mod irqchip;
pub mod kbd;
pub mod kexec;
pub mod mmu;
pub mod power;
pub mod rtc;
pub mod smp;
pub mod timer;
pub mod watchdog;

use crate::platform::BootInfo;

core::arch::global_asm!(include_str!("boot.S"));

/// Entry point called from `boot.S` with the MMU on and a valid stack.
#[unsafe(no_mangle)]
extern "C" fn kernel_main(x0: usize) -> ! {
    crate::kmain(x0)
}

unsafe extern "C" {
    /// Written once by `boot.S`'s relocation pass, never again.
    static kernel_load_offset: i64;
}

/// Where the kernel runs minus where it was linked (`boot.S`'s relocation
/// offset, docs/uefi-and-pie.md).
pub fn load_offset() -> isize {
    // SAFETY: `boot.S` writes it before any Rust code runs and nothing
    // writes it afterwards, so this read never races a write.
    (unsafe { core::ptr::read(&raw const kernel_load_offset) }) as isize
}

/// Discover the machine from the device tree. `boot_arg` is `x0` at entry.
/// The boot map then covers the whole RAM bank as normal memory (boot.S
/// mapped only the kernel's and the DTB's GiB): the heap is set up on it
/// before `mm::mmu` builds the final map.
pub fn discover(boot_arg: usize) -> Result<BootInfo, &'static str> {
    // SAFETY: called once at boot; the DTB lies in RAM that stays mapped
    // (read-only) for the kernel's lifetime (QEMU puts it below the kernel).
    let info = unsafe { crate::platform::dtb::discover(boot_arg, crate::mm::sym::kernel_start()) }?;
    mmu::boot_map_ram(info.ram.0, info.ram.1);
    Ok(info)
}
