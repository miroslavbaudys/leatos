//! ATA health parsing (`crates/ata` → `crates/disk-health`): any sectors a
//! disk (or a confused one) returns. The first byte picks which parts are
//! present and the status; the rest is cut into 512-byte sectors, short
//! ones included. Checks: no panic; every stated temperature plausible
//! (−40..=125 °C); percentage used at most 255; the verdict is Failing
//! whenever the disk's own verdict says it fails; `rises` of a reading
//! against itself is empty.
#![no_main]

use ata::{Raw, Status, report};
use disk_health::{Verdict, assess, rises};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else { return };
    let mut chunks = rest.chunks(512);
    let mut next = |bit: u8| if sel & (1 << bit) != 0 { chunks.next() } else { None };
    let identify = next(0);
    let smart_data = next(1);
    let thresholds = next(2);
    let self_test_log = next(3);
    let phy_events = next(4);
    let pages: Vec<&[u8]> = chunks.by_ref().take(8).collect();
    let status = match sel >> 5 & 3 {
        0 => None,
        1 => Some(Status::Passed),
        2 => Some(Status::Failed),
        _ => Some(Status::Unknown),
    };
    let r = report(&Raw { identify, status, smart_data, thresholds, self_test_log, device_statistics: &pages, phy_events });
    let h = &r.health;
    for t in [h.temperature_c, h.temperature_max_c, h.temperature_warn_c].into_iter().flatten() {
        assert!((-40..=125).contains(&t), "temperature {t}");
    }
    assert!(h.percentage_used.is_none_or(|u| u <= 255));
    let a = assess(h);
    if h.fails_now == Some(true) {
        assert_eq!(a.verdict, Verdict::Failing);
    }
    if status == Some(Status::Failed) {
        assert_eq!(h.fails_now, Some(true));
    }
    assert!(rises(h, h).is_empty());
});
