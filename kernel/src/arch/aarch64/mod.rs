//! aarch64 backend (QEMU `virt`: GICv3 or GICv2, generic timer, PL011, PSCI, DTB).

pub mod console;
pub mod cpu;
mod exceptions;
mod gicv2;
mod gicv3;
mod msi;
pub mod irqchip;
pub mod kbd;
pub mod kexec;
pub mod mmu;
pub mod pci;
pub mod power;
pub mod rtc;
pub mod serial2;
pub mod smp;
pub mod timer;
pub mod watchdog;

use crate::platform::BootInfo;
use core::sync::atomic::{AtomicUsize, Ordering};

core::arch::global_asm!(include_str!("boot.S"));
// memcpy and memmove for the whole kernel.
core::arch::global_asm!(include_str!("mem.S"));

/// Multiboot2 boot information passed in x1 (with the magic in x2) by
/// leatos-efi or kexec; 0 = none (QEMU, U-Boot: the DTB only).
static MB2_INFO: AtomicUsize = AtomicUsize::new(0);

/// Entry point called from `boot.S` with the MMU on and a valid stack:
/// x0 = DTB, x1 / x2 = Multiboot2 info and magic (or not).
#[unsafe(no_mangle)]
extern "C" fn kernel_main(x0: usize, x1: usize, x2: usize) -> ! {
    if x2 as u32 == crate::platform::multiboot2::MAGIC && x2 >> 32 == 0 {
        MB2_INFO.store(x1, Ordering::Relaxed);
    }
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
///
/// With Multiboot2 info (leatos-efi, kexec) the command line, the RAM
/// region (the available one holding the kernel, from the firmware's map
/// rather than the DTB's `/memory`) and the module come from it; the DTB
/// still describes the devices.
pub fn discover(boot_arg: usize) -> Result<BootInfo, &'static str> {
    use crate::mm::sym;
    use crate::platform::multiboot2;
    // SAFETY: called once at boot; the DTB lies in RAM that stays mapped
    // (read-only) for the kernel's lifetime (BootInfo::keep).
    let mut info = unsafe { crate::platform::dtb::discover(boot_arg, sym::kernel_start()) }?;
    smp::set_release(&info.cpu_release);
    let mb2 = MB2_INFO.load(Ordering::Relaxed);
    if mb2 != 0 {
        let si = multiboot2::parse(mb2, sym::kernel_start(), sym::kernel_end())?;
        info.bootargs = si.cmdline;
        info.ram = si.ram;
        // The firmware's map is the truth (UEFI keeps its own data in the
        // DTB's `/memory`): another bank only if the map has all of it as
        // free RAM, as after a kexec from a kernel the Pi's firmware started.
        info.ram_extra = crate::platform::free_banks(info.ram_extra, &si.mmap[..si.mmap_len]);
        info.module = si.module;
        info.firmware = ("dtb + multiboot2 info", info.firmware.1, info.firmware.2);
        kexec::save(&si.mmap[..si.mmap_len], info.keep, info.reserved);
    } else {
        let mut mmap = [(0, 0, 0); 1 + crate::platform::MAX_RAM_EXTRA];
        let banks = core::iter::once(info.ram).chain(info.ram_extra.into_iter().flatten());
        let mut n = 0;
        for ((s, l), e) in banks.zip(mmap.iter_mut()) {
            *e = (s as u64, l as u64, 1);
            n += 1;
        }
        kexec::save(&mmap[..n], info.keep, info.reserved);
    }
    mmu::boot_map_ram(info.ram.0, info.ram.1);
    for (s, l) in info.ram_extra.into_iter().flatten() {
        mmu::boot_map_ram(s, l);
    }
    Ok(info)
}
