//! Kernel upload validation (`crates/boot-image`): the bytes of an
//! uploaded kernel (authenticated, but a corrupt image must be refused,
//! never crash the router). Checks: an accepted plan lies inside the
//! allowed range, its entry inside the image; flattening fits its length;
//! a rebased plan (position-independent kernels) is the same image moved:
//! inside the range, offsets and alignment kept, the same flat bytes.
#![no_main]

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
    for machine in [62u16, 183] {
        if let Ok(plan) = parse(data, machine, MIN, MAX) {
            assert!(MIN <= plan.lo && plan.lo <= plan.hi && plan.hi <= MAX, "{plan:?}");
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
