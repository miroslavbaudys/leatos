//! Kernel upgrades (docs/upgrades.md).
//!
//! **In RAM** (`POST /api/upgrade`): replace the running kernel with an
//! uploaded one without touching the boot medium. A power cycle boots the
//! boot partition's kernel again, so a bad upload is never fatal.
//!
//! **Persistent** (`POST /api/upgrade/persist`): the uploaded kernel is
//! written to the store's `images` area as a trial record, and the router
//! reboots. The kernel on the boot partition (Limine or `leatos-efi` starts
//! it; it is only ever replaced by reflashing) is the loader: at every boot, [`boot`]
//! looks at the `images` area and enters the current stored kernel with
//! `arch::kexec`, adding `image=<slot>:<seq>` to the command line:
//!
//! - a confirmed record: entered;
//! - a trial not yet booted: marked booted (one sector), then entered;
//! - a trial already marked booted: that kernel never confirmed (it
//!   panicked, hung into a watchdog reset, lost power, or nobody confirmed
//!   it within `trial_secs`): erased, and the previous record (or the
//!   boot partition's kernel itself) is used;
//! - nothing valid, `image=golden`, no store: the boot partition's kernel
//!   boots itself.
//!
//! The stored kernel confirms itself only through `POST
//! /api/upgrade/confirm` (it booted, has a network and serves the web
//! interface); without it, it reboots after `trial_secs` and the loader
//! rolls back. The hardware watchdog is armed before the jump.
//!
//! Staging area (`mm::heap::take_staging`, the top of the highest free gap
//! above the kernel, never part of the heap), split in three:
//!
//! ```text
//! [ uploaded ELF | flattened image (lo..hi) | scratch (arch::kexec) ]
//! ```
//!
//! [`prepare`] checks the ELF (`boot_image::parse`: this arch, loadable
//! segments between 1 MiB and the staging area, entry inside the image)
//! and its Multiboot2 header, picks the load address (the link address,
//! or for a position-independent kernel `kexec_base=`, [`choose_base`]),
//! then lays it out flat; [`exec`] hands over to `arch::kexec`, which
//! copies the flat image down to `lo` and enters it like a Multiboot2
//! loader.

use crate::arch;
use crate::drivers::watchdog::HwWatchdog;
use crate::executor::block_on;
use crate::store::{Store, describe, slot_name};
use crate::{config, println};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use boot_image::LoadPlan;
use config_store::{FLAG_BOOTED, FLAG_TRIAL, RecordHeader, Slot};
use spin::Once;

/// The store area holding kernels.
pub const AREA: &str = "images";
/// Record schema version of a stored kernel: the payload is the ELF.
pub const IMAGE_FORMAT: u32 = 1;

#[cfg(target_arch = "x86_64")]
const MACHINE: u16 = boot_image::EM_X86_64;
#[cfg(target_arch = "aarch64")]
const MACHINE: u16 = boot_image::EM_AARCH64;
/// Lowest load address accepted (below is firmware and BIOS data).
const MIN_LOAD: u64 = 1 << 20;
/// The next kernel ends below this: it is entered in 32-bit mode, and
/// `boot.S` identity-maps only 0..4 GiB.
const MAX_LOAD: u64 = 1 << 32;
/// `kexec_base=random` moves the kernel in steps of this (keeps any
/// alignment up to a 2 MiB page).
const RANDOM_STEP: u64 = 2 << 20;
const PAGE: usize = 4096;

/// A validated image, laid out and ready to enter.
pub struct Prepared {
    plan: LoadPlan,
    flat_at: usize,
    scratch_at: usize,
}

impl Prepared {
    pub fn describe(&self) -> String {
        format!(
            "load {:#x}..{:#x} ({} KiB), entry {:#x}",
            self.plan.lo,
            self.plan.hi,
            self.plan.len() >> 10,
            self.plan.entry
        )
    }
}

/// The largest upload that can still be laid out (half the staging area
/// for the file, the rest for the flat image and scratch).
pub fn max_image(staging: &[u8]) -> usize {
    staging.len() / 2
}

/// Validate `staging[..len]` and lay it out after itself.
pub fn prepare(staging: &mut [u8], len: usize) -> Result<Prepared, String> {
    if !arch::kexec::SUPPORTED {
        return Err("in-RAM upgrade is not supported on this architecture".into());
    }
    // Whether it can be entered now is the caller's check
    // (`arch::kexec::unavailable`): a kernel for the store is only checked.
    let base = staging.as_ptr() as u64;
    let elf = &staging[..len];
    let plan = boot_image::parse(elf, MACHINE, MIN_LOAD, base)
        .map_err(|e| format!("not a loadable kernel: {e:?}"))?;
    // x86_64 kernels are entered like a Multiboot2 loader would; aarch64
    // ones by the arm64 boot protocol (kexec.S), no header needed.
    if cfg!(target_arch = "x86_64") && boot_image::multiboot2::find_header(elf).is_none() {
        return Err("no Multiboot2 header in the first 32 KiB".into());
    }
    let plan = choose_base(plan, base.min(MAX_LOAD), config::kexec_base())?;
    let flat_at = len.next_multiple_of(PAGE);
    let scratch_at = (flat_at + plan.len()).next_multiple_of(PAGE);
    if scratch_at + arch::kexec::SCRATCH_SIZE > staging.len() {
        return Err(format!(
            "image too large: needs {} KiB of staging, have {} KiB",
            (scratch_at + arch::kexec::SCRATCH_SIZE) >> 10,
            staging.len() >> 10
        ));
    }
    let (elf, rest) = staging.split_at_mut(flat_at);
    plan.flatten(&elf[..len], &mut rest[..plan.len()]);
    Ok(Prepared {
        plan,
        flat_at,
        scratch_at,
    })
}

/// Where the next kernel goes, below `max` (the staging area, which holds
/// the copy source and the trampoline), always in RAM the firmware calls
/// available. Default: a position-independent kernel where this one runs
/// (the loader chose that place, with room for the heap after it: under
/// UEFI the free RAM at the link address can be a few MiB), else at the
/// link address, else the lowest free 2 MiB step; a kernel that is not
/// position independent only at its link address. `kexec_base=` moves a
/// position-independent kernel to an address or a random free step. Never
/// over the persistent log (`mm::heap::pstore_spot`).
/// Refusals keep the upgrade from happening.
fn choose_base(
    plan: LoadPlan,
    max: u64,
    want: Option<config::KexecBase>,
) -> Result<LoadPlan, String> {
    // Free RAM, and not the persistent log's place (the next kernel reads
    // the log there: `mm::heap::pstore_spot`).
    let pstore = crate::mm::heap::pstore_reserved();
    let free = |p: &LoadPlan| {
        arch::kexec::is_free_ram(p.lo, p.hi - p.lo)
            && pstore.is_none_or(|(at, len)| p.hi <= at as u64 || p.lo >= (at + len) as u64)
    };
    let refused = |e| format!("kexec_base: {e:?}");
    // 2 MiB steps above the link address that fit below `max`.
    let (lo, hi) = (plan.lo, plan.hi);
    let steps = move || (1..=max.saturating_sub(hi) / RANDOM_STEP).map(move |i| lo + i * RANDOM_STEP);
    match want {
        None if plan.relocatable => {
            let here = crate::mm::sym::kernel_start() as u64;
            core::iter::once(here)
                .chain([plan.lo])
                .chain(steps())
                .filter_map(|lo| plan.rebase(lo, MIN_LOAD, max).ok())
                .find(free)
                .ok_or_else(|| "no free RAM for the next kernel".into())
        }
        None if free(&plan) => Ok(plan),
        None => Err(format!("load address {:#x} is not free RAM (kernel not position independent)", plan.lo)),
        Some(_) if !plan.relocatable => {
            println!("  upgrade         : kexec_base= ignored: the kernel is not position independent");
            Ok(plan)
        }
        Some(config::KexecBase::At(lo)) => {
            let moved = plan.rebase(lo, MIN_LOAD, max).map_err(refused)?;
            if !free(&moved) {
                return Err(format!("kexec_base={lo:#x}: not available RAM"));
            }
            Ok(moved)
        }
        Some(config::KexecBase::Random) => {
            // Start at a random step and take the first in free RAM.
            let slots = steps().count() as u64;
            if slots == 0 {
                return Err("kexec_base=random: no room above the link address".into());
            }
            let first = (crate::entropy::u64() % slots) as usize;
            steps()
                .skip(first)
                .chain(steps().take(first))
                .filter_map(|lo| plan.rebase(lo, MIN_LOAD, max).ok())
                .find(free)
                .ok_or_else(|| "kexec_base=random: no free place".into())
        }
    }
}

/// Enter the prepared image. Devices must already be quiet: NICs dropped,
/// the store disk quiesced, bus mastering off (`pci::stop_bus_masters`).
pub fn exec(staging: &'static mut [u8], p: Prepared, cmdline: &str) -> ! {
    let (head, scratch) = staging.split_at_mut(p.scratch_at);
    let flat = &head[p.flat_at..p.flat_at + p.plan.len()];
    // The other cores must not run while the kernel is overwritten.
    crate::smp::stop_others();
    arch::smp::park_others();
    crate::watchdog::pet_now();
    arch::kexec::exec(flat, p.plan.lo, p.plan.entry, cmdline, scratch)
}

/// Stop devices before a kexec (the store disk, PCI bus mastering)?
/// `kexec_quiesce=0` skips it: the lab's negative control for the check
/// that the next kernel finds no bus master on (docs/upgrades.md §6).
pub fn quiesce_on() -> bool {
    config::arg_of("kexec_quiesce") != Some("0")
}

/// `cmdline` with `key=value` instead of any `key=...` it had.
pub fn with_arg(cmdline: &str, key: &str, value: &str) -> String {
    let mut out = String::new();
    for kv in cmdline.split_whitespace() {
        if kv.strip_prefix(key).is_some_and(|r| r.starts_with('=')) {
            continue;
        }
        out.push_str(kv);
        out.push(' ');
    }
    out.push_str(key);
    out.push('=');
    out.push_str(value);
    out
}

/// Where the running kernel came from (`/api/status` `image.source`).
static SOURCE: Once<String> = Once::new();
/// This boot's kernel is a trial from the store: its slot and header
/// (flags trial + booted). Confirm clears the flags.
static TRIAL: Once<(Slot, RecordHeader)> = Once::new();

pub fn source() -> &'static str {
    SOURCE.get().map_or("boot partition", |s| s.as_str())
}

/// The trial kernel this boot runs, if it is one.
pub fn trial() -> Option<(Slot, RecordHeader)> {
    TRIAL.get().copied()
}

fn set_source(s: String) {
    println!("  image           : {s}");
    SOURCE.call_once(|| s);
}

/// At boot, before `config::load`: enter the kernel stored on the disk if
/// there is one (never returns then), else note why this kernel runs.
/// `hw`: re-armed right before the jump, so the new kernel has the full
/// timeout to boot.
pub fn boot(store: Option<&mut Store>, pci: Option<&mut crate::pci::Pci>, hw: &mut Option<Box<dyn HwWatchdog>>) {
    match config::arg_of("image") {
        Some("golden") => {
            return set_source(String::from("boot partition (image=golden: stored kernels not used)"));
        }
        Some("ram") => return set_source(String::from("in-RAM upgrade")),
        Some(v) => return from_store(store, v),
        None => {}
    }
    if !arch::kexec::SUPPORTED {
        return set_source(String::from("boot partition"));
    }
    if let Some(why) = arch::kexec::unavailable() {
        return set_source(format!("boot partition (stored kernels not entered: {why})"));
    }
    let Some(store) = store else {
        return set_source(String::from("boot partition (no store)"));
    };
    let why = chain_load(store, pci, hw);
    set_source(format!("boot partition ({why})"));
}

/// This kernel was entered by the loader: `v` = `A:<seq>`. Find out
/// whether it is a trial (the loader marked it booted).
fn from_store(store: Option<&mut Store>, v: &str) {
    let parsed = v.split_once(':').and_then(|(s, q)| {
        let slot = match s {
            "A" => Slot::A,
            "B" => Slot::B,
            _ => return None,
        };
        Some((slot, q.parse::<u64>().ok()?))
    });
    let Some((slot, seq)) = parsed else {
        return set_source(format!("unknown (image={v})"));
    };
    let h = store.and_then(|st| block_on(st.header(AREA, slot)).ok().flatten());
    // The source stays true for the whole boot; whether it is still a
    // trial is `trial()` (cleared by a confirm), not part of this text.
    let what = match h {
        Some(h) if h.seq == seq && h.is_trial() => {
            TRIAL.call_once(|| (slot, h));
            println!(
                "  image           : trial kernel: confirm within {} s or it is rolled back",
                config::trial_secs()
            );
            ""
        }
        Some(h) if h.seq == seq => "",
        _ => ", record no longer in the store",
    };
    set_source(format!("store (slot {}, seq {seq}{what})", slot_name(slot)));
}

/// The loader. Returns why it did not jump.
fn chain_load(store: &mut Store, mut pci: Option<&mut crate::pci::Pci>, hw: &mut Option<Box<dyn HwWatchdog>>) -> String {
    let mut reverted: Option<u64> = None;
    let note = |r: Option<u64>| r.map(|s| format!(", trial seq {s} rolled back")).unwrap_or_default();
    loop {
        let (rec, state) = match block_on(store.read_current(AREA, IMAGE_FORMAT)) {
            Ok(r) => r,
            Err(e) => return format!("store: {e}{}", note(reverted)),
        };
        println!(
            "  store images    : slot A {}, slot B {}",
            describe(&state.a),
            describe(&state.b)
        );
        let Some(rec) = rec else {
            return format!("no kernel in the store{}", note(reverted));
        };
        let (h, slot) = (rec.header, rec.slot);
        let name = slot_name(slot);
        let erase = |why: &str, store: &mut Store| {
            println!("  image           : slot {name} seq {}: {why}: rolling back", h.seq);
            if let Err(e) = block_on(store.erase(AREA, slot)) {
                println!("  image           : erasing slot {name} failed: {e}");
            }
        };
        if h.is_trial() && h.flags & FLAG_BOOTED != 0 {
            if reverted.is_some() {
                return String::from("a failed trial kernel could not be erased");
            }
            erase("trial kernel never confirmed", store);
            reverted = Some(h.seq);
            continue;
        }
        let Some(staging) = crate::mm::heap::take_staging() else {
            return String::from("no staging area");
        };
        let len = rec.payload.len();
        let prepared = if len > max_image(staging) {
            Err(format!("{len} bytes: larger than the staging area allows"))
        } else {
            staging[..len].copy_from_slice(&rec.payload);
            prepare(staging, len)
        };
        let p = match prepared {
            Ok(p) => p,
            Err(e) => {
                crate::mm::heap::return_staging(staging);
                if !h.is_trial() || reverted.is_some() {
                    return format!("stored kernel slot {name} seq {} rejected: {e}", h.seq);
                }
                erase(&format!("rejected ({e})"), store);
                reverted = Some(h.seq);
                continue;
            }
        };
        drop(rec);
        if h.is_trial() {
            let marked = h.with_flags(FLAG_TRIAL | FLAG_BOOTED);
            if let Err(e) = block_on(store.rewrite_header(AREA, slot, marked)) {
                crate::mm::heap::return_staging(staging);
                if reverted.is_some() {
                    return format!("cannot mark the trial kernel booted ({e})");
                }
                erase(&format!("cannot mark it booted ({e})"), store);
                reverted = Some(h.seq);
                continue;
            }
        }
        let cmdline = with_arg(config::bootargs(), "image", &format!("{name}:{}", h.seq));
        println!(
            "  image           : entering the stored kernel (slot {name}, seq {}{}): {}{}",
            h.seq,
            if h.is_trial() { ", trial" } else { "" },
            p.describe(),
            note(reverted)
        );
        crate::watchdog::arm_early(hw);
        // Devices quiet before the next kernel takes the memory: the store
        // disk read the kernel and may still own DMA buffers, and the
        // firmware's or our own bus masters must not write into it.
        if quiesce_on() {
            store.quiesce();
            if let Some(pci) = pci.as_deref_mut() {
                pci.stop_bus_masters();
            }
        }
        exec(staging, p, &cmdline);
    }
}
