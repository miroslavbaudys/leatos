//! What the UEFI loader (`efi/`, docs/uefi-and-pie.md §3) decides, sans-IO:
//! the firmware's memory map as Multiboot2 entries ([`mb2_type`],
//! [`merge`]) and where the kernel goes ([`place`]).

use crate::LoadPlan;
use crate::multiboot2::MmapEntry;

/// UEFI memory types (UEFI 2.10 §7.2, `EFI_MEMORY_TYPE`).
pub const LOADER_CODE: u32 = 1;
pub const LOADER_DATA: u32 = 2;
pub const BOOT_SERVICES_CODE: u32 = 3;
pub const BOOT_SERVICES_DATA: u32 = 4;
pub const CONVENTIONAL: u32 = 7;
pub const UNUSABLE: u32 = 8;
pub const ACPI_RECLAIM: u32 = 9;
pub const ACPI_NVS: u32 = 10;

/// Multiboot2 memory types: available, reserved, ACPI reclaimable, NVS,
/// defective.
pub const MB2_AVAILABLE: u32 = 1;
pub const MB2_RESERVED: u32 = 2;
pub const MB2_ACPI: u32 = 3;
pub const MB2_NVS: u32 = 4;
pub const MB2_BAD: u32 = 5;

/// The Multiboot2 type of a UEFI memory type after `ExitBootServices`:
/// boot services and loader memory are free RAM then (the loader's own
/// data the kernel still needs, the boot information and the module, it
/// copies or carves out itself). Runtime services, MMIO, persistent and
/// unaccepted memory stay reserved.
pub fn mb2_type(efi: u32) -> u32 {
    match efi {
        LOADER_CODE | LOADER_DATA | BOOT_SERVICES_CODE | BOOT_SERVICES_DATA | CONVENTIONAL => {
            MB2_AVAILABLE
        }
        ACPI_RECLAIM => MB2_ACPI,
        ACPI_NVS => MB2_NVS,
        UNUSABLE => MB2_BAD,
        _ => MB2_RESERVED,
    }
}

/// Sort `map` by base and join neighbours of the same type that touch
/// (UEFI maps are long and fragmented; the kernel keeps 64 entries).
/// Returns the new length; empty entries are dropped.
pub fn merge(map: &mut [MmapEntry]) -> usize {
    map.sort_unstable_by_key(|e| e.0);
    let mut n = 0;
    for i in 0..map.len() {
        let e = map[i];
        if e.1 == 0 {
            continue;
        }
        if n > 0 {
            let last = &mut map[n - 1];
            if last.2 == e.2 && last.0.checked_add(last.1) == Some(e.0) {
                last.1 += e.1;
                continue;
            }
        }
        map[n] = e;
        n += 1;
    }
    n
}

/// Where the loader puts the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// The start of the largest free region, or the link address when it
    /// lies in that region already (BIOS-like maps). The kernel's heap is
    /// the free RAM after it in its region, so the region matters more than
    /// the address: under OVMF 1 MiB is free, but only up to 8 MiB.
    Default,
    /// This address (`efi_base=0x...`).
    At(u64),
    /// A 2 MiB step in the lower half of the largest free region, chosen by
    /// this random number, never the link address (`efi_base=random`: the
    /// test that the kernel runs anywhere, with room left for its heap).
    Random(u64),
}

const STEP: u64 = 2 << 20;

/// The kernel `plan` placed inside one of the `free` regions (base,
/// length: conventional memory before `ExitBootServices`), within
/// `[min, max)`. A kernel that is not position independent only goes to
/// its link address. None: no such place.
pub fn place(plan: &LoadPlan, free: &[(u64, u64)], min: u64, max: u64, want: Place) -> Option<LoadPlan> {
    let inside = |p: &LoadPlan, (b, l): (u64, u64)| b <= p.lo && b.checked_add(l).is_some_and(|e| p.hi <= e);
    let fits = |p: &LoadPlan| free.iter().any(|&r| inside(p, r));
    let at = |lo: u64| plan.rebase(lo, min, max).ok().filter(|p| fits(p));
    let linked = || Some(plan.clone()).filter(|p| p.lo >= min && p.hi <= max && fits(p));
    // The largest free region's part inside [min, max).
    let largest = free
        .iter()
        .map(|&(b, l)| {
            let s = b.max(min);
            (s, b.saturating_add(l).min(max).saturating_sub(s))
        })
        .max_by_key(|&(_, l)| l)?;
    // 2 MiB steps inside `region`, lowest first.
    let steps = |(b, l): (u64, u64)| {
        let first = b.div_ceil(STEP) * STEP;
        (0..).map(move |i| first + i * STEP).take_while(move |&lo| lo < b + l)
    };
    match want {
        Place::Default => linked()
            .filter(|p| inside(p, largest))
            .or_else(|| steps(largest).find_map(at))
            .or_else(linked),
        Place::At(lo) => at(lo),
        Place::Random(r) => {
            let half = (largest.0, largest.1 / 2);
            let ok = |lo: &u64| *lo != plan.lo && at(*lo).is_some();
            let n = steps(half).filter(ok).count() as u64;
            if n == 0 {
                return None;
            }
            steps(half).filter(ok).nth((r % n) as usize).and_then(at)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MIN_ALIGN, Segment};
    use alloc::vec;

    const MIB: u64 = 1 << 20;

    fn kernel(relocatable: bool) -> LoadPlan {
        LoadPlan {
            lo: MIB,
            hi: MIB + 10 * MIB,
            entry: MIB + 0x30,
            segments: vec![Segment { paddr: MIB, offset: 0x1000, filesz: 0x1000, memsz: 10 << 20 }],
            relocatable,
            align: MIN_ALIGN,
        }
    }

    #[test]
    fn types_after_exit_boot_services() {
        for t in [LOADER_CODE, LOADER_DATA, BOOT_SERVICES_CODE, BOOT_SERVICES_DATA, CONVENTIONAL] {
            assert_eq!(mb2_type(t), MB2_AVAILABLE);
        }
        assert_eq!(mb2_type(ACPI_RECLAIM), MB2_ACPI);
        assert_eq!(mb2_type(ACPI_NVS), MB2_NVS);
        assert_eq!(mb2_type(UNUSABLE), MB2_BAD);
        for t in [0, 5, 6, 11, 12, 13, 14, 15, 0x7000_0000, 0x8000_0001] {
            assert_eq!(mb2_type(t), MB2_RESERVED, "type {t}");
        }
    }

    #[test]
    fn merge_sorts_and_joins_touching_entries() {
        let mut m = vec![
            (0x3000, 0x1000, 1),
            (0x1000, 0x1000, 1),
            (0x2000, 0x1000, 1),
            (0x5000, 0x0, 1),
            (0x4000, 0x1000, 2),
            (0x6000, 0x1000, 1), // a gap before it: not joined
        ];
        let n = merge(&mut m);
        assert_eq!(&m[..n], &[(0x1000, 0x3000, 1), (0x4000, 0x1000, 2), (0x6000, 0x1000, 1)]);
        let mut empty: [MmapEntry; 0] = [];
        assert_eq!(merge(&mut empty), 0);
    }

    #[test]
    fn default_takes_the_largest_region() {
        let k = kernel(true);
        // BIOS-like: 1 MiB lies in the big region: the link address.
        let free = [(0, 0xa0000), (MIB, 200 * MIB)];
        assert_eq!(place(&k, &free, MIB, 1 << 32, Place::Default), Some(k.clone()));
        // OVMF-like: 1 MiB is free but small; the big region starts higher.
        let free = [(0, 0xa0000), (MIB, 7 * MIB), (9 * MIB, 200 * MIB)];
        let p = place(&k, &free, MIB, 1 << 32, Place::Default).unwrap();
        assert_eq!((p.lo, p.hi), (10 * MIB, 20 * MIB), "first 2 MiB step in the largest region");
        // Not relocatable: only the link address, even in a small region.
        let fixed = kernel(false);
        let free = [(0, 0xa0000), (MIB, 12 * MIB), (16 * MIB, 200 * MIB)];
        assert_eq!(place(&fixed, &free, MIB, 1 << 32, Place::Default), Some(fixed.clone()));
        assert_eq!(place(&fixed, &[(16 * MIB, 200 * MIB)], MIB, 1 << 32, Place::Default), None);
        // Nothing large enough anywhere.
        assert_eq!(place(&k, &[(0, 8 * MIB)], MIB, 1 << 32, Place::Default), None);
        // Only regions above 4 GiB: none.
        assert_eq!(place(&k, &[(1 << 32, 1 << 30)], MIB, 1 << 32, Place::Default), None);
    }

    #[test]
    fn fixed_and_random_places() {
        let k = kernel(true);
        let free = [(MIB, 64 * MIB)];
        assert_eq!(place(&k, &free, MIB, 1 << 32, Place::At(32 * MIB)).map(|p| p.lo), Some(32 * MIB));
        assert_eq!(place(&k, &free, MIB, 1 << 32, Place::At(60 * MIB)), None); // runs past the region
        assert_eq!(place(&k, &free, MIB, 1 << 32, Place::At(32 * MIB + 0x800)), None); // misaligned
        let mut seen = alloc::collections::BTreeSet::new();
        let big = [(MIB, 7 * MIB), (9 * MIB, 200 * MIB)];
        for r in 0..300 {
            let p = place(&k, &big, MIB, 1 << 32, Place::Random(r)).unwrap();
            assert!(p.lo != k.lo && p.lo.is_multiple_of(STEP), "{p:?}");
            assert!(p.lo >= 9 * MIB && p.lo < 9 * MIB + 100 * MIB, "lower half of the largest: {p:?}");
            seen.insert(p.lo);
        }
        assert!(seen.len() > 10, "random places vary: {seen:?}");
        // Above max: refused.
        assert_eq!(place(&k, &[(0x1_0000_0000, 64 * MIB)], MIB, 1 << 32, Place::Random(1)), None);
    }
}
