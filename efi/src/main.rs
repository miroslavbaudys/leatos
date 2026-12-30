//! leatos-efi: the UEFI loader for the leatos kernel (docs/uefi-and-pie.md
//! §3), x86_64 and aarch64. Started by the firmware as
//! `\EFI\BOOT\BOOTX64.EFI` / `BOOTAA64.EFI` from the boot partition, it
//!
//! 1. reads `\boot\leatos` (the same kernel ELF Limine starts on BIOS),
//!    `\boot\cmdline` (one line) and, if present, `\boot\module` (the
//!    installer's image) from the partition it was loaded from,
//! 2. checks the kernel (`boot_image::parse`, a Multiboot2 header) and
//!    places it at the start of the largest free region below 4 GiB, or at
//!    its link address when that lies in it (`boot_image::efi::place`: the
//!    heap is the RAM after the kernel; `efi_base=0x...|random` on the
//!    command line for tests), and loads it there,
//! 3. collects the ACPI RSDP, the GOP framebuffer and (aarch64) the DTB,
//! 4. exits boot services, turns the firmware's memory map into at most 64
//!    Multiboot2 entries and builds the boot information without allocating,
//! 5. enters the kernel. x86_64: like a Multiboot2 loader, through
//!    `kexec.S`, the kernel's own in-RAM upgrade trampoline (32-bit
//!    protected mode, paging off, `eax` = magic, `ebx` = boot information).
//!    aarch64: by the arm64 boot protocol plus leatos's extension (MMU and
//!    caches off after cleaning the kernel, the DTB and the information to
//!    the point of coherency; x0 = DTB, x1 = boot information, x2 = magic).
//!
//! The kernel relocates itself when it is not at its link address. Runtime
//! services are not used. Everything before the jump is safe code; the
//! unsafe operations are in [`raw`].

#![no_std]
#![no_main]
#![deny(unsafe_code)]

extern crate alloc;

#[allow(unsafe_code)] // raw physical memory, firmware tables and the jump into the kernel
mod raw;

use alloc::format;
use alloc::string::String;
use boot_image::efi::{self, Place};
use boot_image::multiboot2::{self, Framebuffer, MmapEntry, Module};
use uefi::boot::{self, AllocateType, MemoryType};
use uefi::mem::memory_map::MemoryMap;
use uefi::proto::console::gop::{GraphicsOutput, PixelFormat};
use uefi::table::cfg::ConfigTableEntry;
use uefi::{cstr16, entry, println, Status};

/// The kernel and everything it is handed lie in [MIN_LOAD, MAX_LOAD): it
/// is entered in 32-bit mode and maps only the low 4 GiB at first.
const MIN_LOAD: u64 = 1 << 20;
const MAX_LOAD: u64 = 1 << 32;
#[cfg(target_arch = "x86_64")]
const MACHINE: u16 = boot_image::EM_X86_64;
#[cfg(target_arch = "aarch64")]
const MACHINE: u16 = boot_image::EM_AARCH64;
/// The device tree's configuration table entry (UEFI 2.10 §4.6.1.3).
#[cfg(target_arch = "aarch64")]
const DTB_GUID: uefi::Guid = uefi::guid!("b1b621d5-f19c-41a5-830b-d9152c69aae0");
const PAGE: usize = 4096;
/// Room for the boot information (64 map entries, the command line, ...).
const INFO_SIZE: usize = 64 * 1024;
/// UEFI memory map entries read; the kernel keeps 64 after merging.
const MAX_MAP: usize = 512;
const KERNEL_MAP: usize = 64;

#[entry]
fn main() -> Status {
    match run() {
        Ok(never) => match never {},
        Err(e) => {
            println!("leatos-efi: {e}");
            boot::stall(core::time::Duration::from_secs(10));
            Status::LOAD_ERROR
        }
    }
}

fn pages(len: usize) -> usize {
    len.div_ceil(PAGE)
}

/// `efi_base=` from the command line (the kernel ignores it).
fn place_wanted(cmdline: &str) -> Result<Place, String> {
    let Some(v) = cmdline.split_whitespace().find_map(|a| a.strip_prefix("efi_base=")) else {
        return Ok(Place::Default);
    };
    if v == "random" {
        return Ok(Place::Random(raw::tsc()));
    }
    v.strip_prefix("0x")
        .and_then(|h| u64::from_str_radix(h, 16).ok())
        .map(Place::At)
        .ok_or_else(|| format!("efi_base={v}: expected 0x<hex> or random"))
}

/// `cmdline` for the console: secrets masked as the kernel masks them
/// (`config::Redacted`: `mgmt_pass=`, `pppoe_pass=`).
fn redacted(cmdline: &str) -> String {
    let mut out = String::new();
    for kv in cmdline.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        match ["mgmt_pass=", "pppoe_pass="].iter().find(|k| kv.starts_with(*k)) {
            Some(k) => {
                out.push_str(k);
                out.push_str("***");
            }
            None => out.push_str(kv),
        }
    }
    out
}

/// The ACPI RSDP (ACPI 2.0 or 1.0), copied: 36 or 20 bytes.
fn rsdp() -> ([u8; 36], usize) {
    let found = uefi::system::with_config_table(|t| {
        let find = |g| t.iter().find(|e| e.guid == g).map(|e| e.address as u64);
        find(ConfigTableEntry::ACPI2_GUID)
            .map(|a| (a, 36))
            .or_else(|| find(ConfigTableEntry::ACPI_GUID).map(|a| (a, 20)))
    });
    let mut out = [0u8; 36];
    match found {
        Some((addr, len)) if addr != 0 => {
            raw::copy_from_phys(addr, &mut out[..len]);
            (out, len)
        }
        _ => (out, 0),
    }
}

/// The DTB the firmware installed: (address, size from its header).
#[cfg(target_arch = "aarch64")]
fn dtb() -> Result<(u64, u64), String> {
    let addr = uefi::system::with_config_table(|t| t.iter().find(|e| e.guid == DTB_GUID).map(|e| e.address as u64))
        .filter(|&a| a != 0)
        .ok_or("no device tree from the firmware (AAVMF: the machine without ACPI)")?;
    let mut head = [0u8; 8];
    raw::copy_from_phys(addr, &mut head);
    if head[..4] != [0xd0, 0x0d, 0xfe, 0xed] {
        return Err(format!("device tree at {addr:#x}: no FDT magic"));
    }
    Ok((addr, u64::from(u32::from_be_bytes([head[4], head[5], head[6], head[7]]))))
}

/// (position, size) of the lowest set bit run of `mask`.
fn field(mask: u32) -> (u8, u8) {
    if mask == 0 {
        return (0, 0);
    }
    (mask.trailing_zeros() as u8, (mask >> mask.trailing_zeros()).trailing_ones() as u8)
}

/// The GOP's current mode as Multiboot2 tag 8 (32 bits per pixel), if the
/// machine has a linear framebuffer.
fn framebuffer() -> Option<Framebuffer> {
    let handle = boot::get_handle_for_protocol::<GraphicsOutput>().ok()?;
    let mut gop = boot::open_protocol_exclusive::<GraphicsOutput>(handle).ok()?;
    let mode = gop.current_mode_info();
    let rgb = match mode.pixel_format() {
        PixelFormat::Rgb => [(0, 8), (8, 8), (16, 8)],
        PixelFormat::Bgr => [(16, 8), (8, 8), (0, 8)],
        PixelFormat::Bitmask => {
            let m = mode.pixel_bitmask()?;
            [field(m.red), field(m.green), field(m.blue)]
        }
        PixelFormat::BltOnly => return None,
    };
    let (width, height) = mode.resolution();
    Some(Framebuffer {
        addr: gop.frame_buffer().as_mut_ptr() as u64,
        pitch: (mode.stride() * 4) as u32,
        width: width as u32,
        height: height as u32,
        bpp: 32,
        kind: multiboot2::FB_RGB,
        rgb,
    })
}

/// Fresh pages below 4 GiB (anywhere, or at `at`), as a byte slice.
fn alloc_low(len: usize, at: Option<u64>) -> Result<&'static mut [u8], String> {
    let kind = match at {
        Some(a) => AllocateType::Address(a),
        None => AllocateType::MaxAddress(MAX_LOAD - 1),
    };
    let p = boot::allocate_pages(kind, MemoryType::LOADER_DATA, pages(len))
        .map_err(|e| format!("{len} bytes below 4 GiB: {e:?}"))?;
    Ok(raw::fresh_pages(p, pages(len) * PAGE))
}

/// A file that may be missing. One that is there but does not read is an
/// error: without its command line an installer would start as a router, and
/// a router might take another disk's store.
fn read_if_there(fs: &mut uefi::fs::FileSystem, path: &uefi::CStr16) -> Result<Option<alloc::vec::Vec<u8>>, String> {
    match fs.read(path) {
        Ok(b) => Ok(Some(b)),
        Err(uefi::fs::Error::Io(e)) if e.uefi_error.status() == Status::NOT_FOUND => Ok(None),
        Err(e) => Err(format!("{path}: {e:?}")),
    }
}

fn run() -> Result<core::convert::Infallible, String> {
    println!("leatos-efi: {}", env!("CARGO_PKG_VERSION"));
    // aarch64 turns the MMU off and runs on where it is.
    #[cfg(target_arch = "x86_64")]
    if raw::code_address() >= MAX_LOAD {
        return Err("loaded above 4 GiB: the jump needs the low identity map".into());
    }
    let fs = boot::get_image_file_system(boot::image_handle()).map_err(|e| format!("boot partition: {e:?}"))?;
    let mut fs = uefi::fs::FileSystem::new(fs);
    let elf = fs.read(cstr16!("\\boot\\leatos")).map_err(|e| format!("\\boot\\leatos: {e:?}"))?;
    let cmdline = String::from_utf8(read_if_there(&mut fs, cstr16!("\\boot\\cmdline"))?.unwrap_or_default())
        .map_err(|_| "\\boot\\cmdline: not UTF-8 text")?;
    let cmdline = cmdline.trim();
    if cmdline.len() > boot_image::MAX_CMDLINE {
        println!(
            "leatos-efi: WARNING: \\boot\\cmdline has {} bytes: the kernel ignores what is after the first {}",
            cmdline.len(),
            boot_image::MAX_CMDLINE
        );
    }
    let module = read_if_there(&mut fs, cstr16!("\\boot\\module"))?;

    let plan = boot_image::parse(&elf, MACHINE, MIN_LOAD, MAX_LOAD)
        .map_err(|e| format!("not a loadable kernel: {e:?}"))?;
    #[cfg(target_arch = "x86_64")]
    if multiboot2::find_header(&elf).is_none() {
        return Err("no Multiboot2 header in the kernel".into());
    }
    let want = place_wanted(cmdline)?;
    let map = boot::memory_map(MemoryType::LOADER_DATA).map_err(|e| format!("memory map: {e:?}"))?;
    let free: alloc::vec::Vec<(u64, u64)> = map
        .entries()
        .filter(|d| d.ty == MemoryType::CONVENTIONAL)
        .map(|d| (d.phys_start, d.page_count * PAGE as u64))
        .collect();
    drop(map);
    let linked = plan.lo;
    let plan = efi::place(&plan, &free, MIN_LOAD, MAX_LOAD, want)
        .ok_or_else(|| format!("no free place for the kernel ({want:?}, {} KiB)", plan.len() >> 10))?;
    let image = alloc_low(plan.len(), Some(plan.lo))?;
    plan.flatten(&elf, &mut image[..plan.len()]);
    drop(elf);

    let module = match module {
        Some(m) if !m.is_empty() => {
            let at = alloc_low(m.len(), None)?;
            at[..m.len()].copy_from_slice(&m);
            let start = at.as_ptr() as u64;
            Some(Module { start: start as u32, end: (start + m.len() as u64) as u32 })
        }
        _ => None,
    };
    let (rsdp, rsdp_len) = rsdp();
    let fb = framebuffer();
    #[cfg(target_arch = "aarch64")]
    let dtb = dtb()?;

    // x86_64: page tables, the trampoline and the boot information, below
    // 4 GiB; aarch64: the boot information.
    #[cfg(target_arch = "x86_64")]
    let (base, code, info) = {
        let tramp = raw::trampoline();
        let scratch = alloc_low(boot_image::x86::IDENTITY_TABLES + 3 * PAGE + INFO_SIZE, None)?;
        let base = scratch.as_ptr() as u64;
        let (tables, rest) = scratch.split_at_mut(boot_image::x86::IDENTITY_TABLES);
        let (level5, rest) = rest.split_at_mut(PAGE);
        let (code, info) = rest.split_at_mut(2 * PAGE);
        boot_image::x86::identity_map_4g(tables, base);
        // Firmware in 5-level paging: one more level on top (the kernel's
        // boot.S switches back to 4 levels once out of long mode).
        let base = if raw::la57() {
            println!("leatos-efi: firmware uses 5-level paging");
            boot_image::x86::identity_map_level5(level5, base);
            level5.as_ptr() as u64
        } else {
            base
        };
        code[..tramp.len()].copy_from_slice(tramp);
        (base, code.as_ptr() as u64, info)
    };
    #[cfg(target_arch = "aarch64")]
    let info = alloc_low(INFO_SIZE, None)?;

    println!(
        "leatos-efi: kernel {:#x}..{:#x} (linked at {linked:#x}), entry {:#x}; {}{}{}",
        plan.lo,
        plan.hi,
        plan.entry,
        if rsdp_len > 0 { "ACPI" } else { "no ACPI" },
        fb.map_or(String::new(), |f| format!(", framebuffer {}x{}", f.width, f.height)),
        module.map_or(String::new(), |m| format!(", module {} KiB", (m.end - m.start) >> 10)),
    );
    println!("leatos-efi: cmdline \"{}\"", redacted(cmdline));

    // No allocation, no firmware calls from here on.
    let map = raw::exit_boot_services();
    let mut entries: [MmapEntry; MAX_MAP] = [(0, 0, 0); MAX_MAP];
    let mut n = 0;
    for d in map.entries().take(MAX_MAP) {
        entries[n] = (d.phys_start, d.page_count * PAGE as u64, efi::mb2_type(d.ty.0));
        n += 1;
    }
    let n = efi::merge(&mut entries[..n]).min(KERNEL_MAP);
    let Some(_) = multiboot2::build_info_into(info, cmdline, &entries[..n], &rsdp[..rsdp_len], fb.as_ref(), module) else {
        raw::halt();
    };
    #[cfg(target_arch = "x86_64")]
    raw::enter(base, code, plan.lo, plan.entry, info.as_ptr() as u64);
    #[cfg(target_arch = "aarch64")]
    raw::enter(
        [(plan.lo, plan.len() as u64), dtb, (info.as_ptr() as u64, INFO_SIZE as u64)],
        plan.entry,
        dtb.0,
        info.as_ptr() as u64,
    );
}
