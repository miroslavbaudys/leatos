//! Kernel upload validation (`crates/boot-image`): the bytes of an
//! uploaded kernel (authenticated, but a corrupt image must be refused,
//! never crash the router). Checks: an accepted fixed (`ET_EXEC`) plan
//! lies inside the allowed range (a position-independent one only where
//! it is rebased to), its entry inside the image; flattening fits its length;
//! a rebased plan (position-independent kernels) is the same image moved:
//! inside the range, offsets and alignment kept, the same flat bytes; the
//! UEFI loader's placement lies inside a free region and the range (a
//! fixed kernel never moves) and its merged memory map is sorted, without
//! empty or touching entries of one type.
#![no_main]

use boot_image::efi::{self, Place};
use boot_image::place::{Room, Want, place};
use boot_image::{multiboot2, parse};
use libfuzzer_sys::fuzz_target;

const MIN: u64 = 0x10_0000;
const MAX: u64 = 0x1000_0000;

fuzz_target!(|data: &[u8]| {
    let _ = multiboot2::find_header(data);
    // A framebuffer tag parsed and passed on by kexec reads back the same.
    if let Some(fb) = multiboot2::Framebuffer::parse(data) {
        let info = multiboot2::build_info("", &[], &[], Some(&fb));
        let tag = &info[8 + 16 + 16..];
        assert_eq!(multiboot2::Framebuffer::parse(tag), Some(fb));
    }
    let crc = boot_image::crc32(0, data);
    // A memory map from the input's last bytes: (base, length, type).
    let mut map: Vec<multiboot2::MmapEntry> = data
        .rchunks_exact(9)
        .take(64)
        .map(|c| {
            let base = u64::from(u32::from_le_bytes([c[0], c[1], c[2], c[3]])) << 12;
            let len = u64::from(u32::from_le_bytes([c[4], c[5], c[6], c[7]])) << 12;
            (base, len, efi::mb2_type(u32::from(c[8] & 0x1f)))
        })
        .collect();
    let free: Vec<(u64, u64)> = map.iter().filter(|e| e.2 == efi::MB2_AVAILABLE).map(|e| (e.0, e.1)).collect();
    let n = efi::merge(&mut map);
    for w in map[..n].windows(2) {
        assert!(w[0].0 <= w[1].0, "sorted: {w:?}");
        assert!(!(w[0].2 == w[1].2 && w[0].0 + w[0].1 == w[1].0), "touching, same type: {w:?}");
    }
    assert!(map[..n].iter().all(|e| e.1 > 0));
    for machine in [62u16, 183] {
        if let Ok(plan) = parse(data, machine, MIN, MAX) {
            assert!(plan.lo <= plan.hi, "{plan:?}");
            assert!(plan.relocatable || MIN <= plan.lo && plan.hi <= MAX, "{plan:?}");
            assert!((plan.lo..plan.hi).contains(&plan.entry), "entry outside: {plan:?}");
            for s in &plan.segments {
                assert!(s.filesz <= s.memsz && s.offset + s.filesz <= data.len(), "{s:?}");
                assert!(plan.lo <= s.paddr && s.paddr + s.memsz as u64 <= plan.hi, "{s:?}");
            }
            let small = plan.len() <= 1 << 24;
            let mut out = vec![0u8; if small { plan.len() } else { 0 }];
            if small {
                plan.flatten(data, &mut out);
            }
            for want in [Place::Default, Place::Random(u64::from(crc)), Place::At(MIN + (u64::from(crc % 64) << 21))] {
                if let Some(p) = efi::place(&plan, &free, MIN, MAX, want) {
                    assert!(MIN <= p.lo && p.hi <= MAX, "{p:?}");
                    assert!(free.iter().any(|&(b, l)| b <= p.lo && p.hi <= b.saturating_add(l)), "{p:?} not in {free:?}");
                    assert_eq!(p.len(), plan.len());
                    assert!(plan.relocatable || p.lo == plan.lo, "a fixed kernel moved: {p:?}");
                }
            }
            // A kexec's placement: free, in the room, `Random` elsewhere.
            let here = MIN + (u64::from(crc >> 8 & 63) << 21);
            let is_free = |at: u64, len: u64| free.iter().any(|&(b, l)| b <= at && at + len <= b + l);
            let at = MIN + (u64::from(crc % 64) << 21);
            for want in [None, Some(Want::At(at)), Some(Want::Random(u64::from(crc)))] {
                if let Ok(p) = place(plan.clone(), Room { min: MIN, max: MAX, here }, want, is_free) {
                    assert!(is_free(p.lo, p.hi - p.lo) && p.len() == plan.len(), "{p:?}");
                    assert!(plan.relocatable || p.lo == plan.lo, "a fixed kernel moved: {p:?}");
                    assert!(!plan.relocatable || MIN <= p.lo && p.hi <= MAX, "{p:?}");
                    match want.filter(|_| plan.relocatable) {
                        Some(Want::At(at)) => assert_eq!(p.lo, at),
                        Some(Want::Random(_)) => assert!(p.lo != plan.lo && p.lo != here, "{p:?}"),
                        None => {}
                    }
                }
            }
            // Targets from the input: aligned, misaligned, out of range.
            let step = u64::from(crc % 512) << 12;
            for to in [MIN + step, MIN + step + 0x800, MAX - step, plan.lo] {
                let Ok(moved) = plan.rebase(to, MIN, MAX) else {
                    continue;
                };
                assert!(plan.relocatable && moved.relocatable, "{plan:?}");
                assert_eq!(moved.lo, to);
                assert!(MIN <= moved.lo && moved.hi <= MAX, "{moved:?}");
                assert_eq!(moved.len(), plan.len());
                assert_eq!(moved.entry - moved.lo, plan.entry - plan.lo);
                assert_eq!(moved.lo % plan.align, plan.lo % plan.align, "{moved:?}");
                for (m, s) in moved.segments.iter().zip(&plan.segments) {
                    assert_eq!(m.paddr - moved.lo, s.paddr - plan.lo);
                }
                if small {
                    let mut again = vec![0u8; moved.len()];
                    moved.flatten(data, &mut again);
                    assert_eq!(again, out);
                }
            }
        }
    }
});
