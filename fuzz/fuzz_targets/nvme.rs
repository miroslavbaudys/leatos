//! NVMe (`crates/nvme` → `crates/disk-health`): what a controller (or a
//! confused one) returns. The first byte picks which pages are present;
//! the rest is cut into Identify Controller (4096), SMART log (512) and
//! self-test log (564), short ones included; Identify Namespace, the
//! active namespace list and completion entries come from the same bytes.
//! Checks: no panic; temperatures plausible (−40..=125 °C); the disk fails
//! exactly when its critical warning is set, and then the verdict is
//! Failing; a namespace's block size is 0 or a power of two ≥ 512; a
//! completion ring only advances on its phase; PRPs, when given, describe
//! the buffer exactly (page-aligned entries, each the next page, the last
//! one inside the buffer).
#![no_main]

use disk_health::{Verdict, assess};
use libfuzzer_sys::fuzz_target;
use nvme::identify::{Namespace, active_namespaces};
use nvme::{CqRing, Prp, Prp2, Raw, report};

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else { return };
    let mut at = 0;
    let mut take = |bit: u8, len: usize| {
        if sel & (1 << bit) == 0 || at >= rest.len() {
            return None;
        }
        let part = &rest[at..rest.len().min(at + len)];
        at += part.len();
        Some(part)
    };
    let identify = take(0, 4096);
    let smart = take(1, 512);
    let self_test = take(2, 564);
    let r = report(&Raw { identify, smart, self_test });
    let h = &r.health;
    for t in [h.temperature_c, h.temperature_warn_c, h.temperature_crit_c].into_iter().flatten() {
        assert!((-40..=125).contains(&t), "temperature {t}");
    }
    if let Some(s) = &r.smart {
        assert_eq!(h.fails_now, Some(s.critical_warning != 0));
    }
    if h.fails_now == Some(true) {
        assert_eq!(assess(h).verdict, Verdict::Failing);
    }

    if let Some(n) = Namespace::parse(rest) {
        let b = n.format.block;
        assert!(b == 0 || (b.is_power_of_two() && b >= 512), "block {b}");
        assert!(!n.plain_512() || b == 512);
    }
    let _ = active_namespaces(rest);

    // Completions through a ring of 2..=9 entries.
    let mut ring = CqRing::new(u16::from(sel % 8) + 2);
    for c in rest.as_chunks::<16>().0.iter().take(64) {
        let before = ring;
        match ring.take(c) {
            Some(cqe) => {
                assert_eq!(cqe.phase, before.phase);
                assert_eq!(ring.head, (before.head + 1) % ring.entries);
                assert_eq!(ring.phase, before.phase ^ (ring.head == 0));
            }
            None => assert_eq!(ring, before),
        }
    }

    // PRPs for a buffer the bytes describe.
    if rest.len() >= 12 {
        let addr = u64::from_le_bytes(rest[0..8].try_into().unwrap());
        let len = usize::from(u16::from_le_bytes([rest[8], rest[9]])) * 64;
        let page = 4096usize << (rest[10] % 6);
        if let Ok(p) = Prp::for_buffer(addr, len, page) {
            // In u128: the last page of the address space ends at 2^64.
            let (a, page) = (u128::from(addr), page as u128);
            let end = a + len as u128;
            assert_eq!(p.prp1, addr);
            let pages: Vec<u64> = match p.prp2 {
                Prp2::None => Vec::new(),
                Prp2::Page(a) => vec![a],
                Prp2::List(l) => {
                    assert!(l.len() >= 2 && l.len() as u128 <= page / 8);
                    l
                }
            };
            let first_end = (a / page + 1) * page;
            let mut next = first_end;
            for p in &pages {
                assert_eq!(u128::from(*p), next);
                next += page;
            }
            assert!(next >= end, "buffer not covered");
            assert!(pages.last().is_none_or(|&p| u128::from(p) < end), "a page past the buffer");
            if pages.is_empty() {
                assert!(end <= first_end);
            }
        }
    }
});
