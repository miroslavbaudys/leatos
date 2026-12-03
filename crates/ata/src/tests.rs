use super::*;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use disk_health::{Verdict, assess};

const QEMU: &str = include_str!("../tests/fixtures/qemu-ahci.txt");
const APU4: &str = include_str!("../tests/fixtures/apu4-g5rm3g032m.txt");

/// A fixture: `key hex` lines (one sector each), `status <word>`.
struct Fixture {
    parts: Vec<(String, Vec<u8>)>,
    status: Option<Status>,
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn load(text: &str) -> Fixture {
    let mut f = Fixture { parts: Vec::new(), status: None };
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let Some((k, v)) = line.split_once(' ') else { continue };
        match k {
            "status" => {
                f.status = Some(match v {
                    "passed" => Status::Passed,
                    "failed" => Status::Failed,
                    _ => Status::Unknown,
                })
            }
            "power_mode" => {}
            _ => f.parts.push((String::from(k), hex(v))),
        }
    }
    f
}

impl Fixture {
    fn get(&self, k: &str) -> Option<&[u8]> {
        self.parts.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_slice())
    }

    fn part_mut(&mut self, k: &str) -> &mut Vec<u8> {
        &mut self.parts.iter_mut().find(|(n, _)| n == k).unwrap().1
    }

    fn report(&self) -> Report {
        let pages: Vec<&[u8]> = self
            .parts
            .iter()
            .filter(|(n, _)| n.starts_with("device_statistics_"))
            .map(|(_, v)| v.as_slice())
            .collect();
        report(&Raw {
            identify: self.get("identify"),
            status: self.status,
            smart_data: self.get("smart_data"),
            thresholds: self.get("smart_thresholds"),
            self_test_log: self.get("smart_self_test_log"),
            device_statistics: &pages,
            phy_events: self.get("phy_event_counters"),
        })
    }
}

/// Make byte 511 the sector's checksum again.
fn fix_checksum(b: &mut [u8]) {
    b[511] = 0;
    b[511] = b.iter().fold(0u8, |a, &x| a.wrapping_add(x)).wrapping_neg();
}

/// The slot of attribute `id` in a SMART data sector.
fn slot(d: &[u8], id: u8) -> usize {
    (0..30).map(|i| 2 + 12 * i).find(|&o| d[o] == id).unwrap()
}

#[test]
fn qemu_ahci_disk() {
    let r = load(QEMU).report();
    let id = r.identity.as_ref().unwrap();
    assert_eq!(id.model, "QEMU HARDDISK");
    assert_eq!(id.serial, "QM00001");
    assert_eq!(id.sectors, 32 << 11);
    assert!(id.smart_supported && id.smart_enabled && !id.gpl);
    let s = r.smart.as_ref().unwrap();
    assert!(s.checksum_ok && s.thresholds_checksum_ok == Some(true));
    let ids: Vec<u8> = s.attributes.iter().map(|a| a.id).collect();
    assert_eq!(ids, vec![1, 3, 4, 5, 9, 12, 190]);
    let a = s.get(190).unwrap();
    assert_eq!((a.value, a.worst, a.threshold, a.raw_temp()), (69, 69, Some(50), 31));
    assert!(s.self_test_supported && s.error_logging);
    assert!(r.self_tests.is_empty());
    let h = &r.health;
    assert_eq!(h.fails_now, Some(false));
    assert_eq!(h.temperature_c, Some(31)); // from 190: QEMU has no 194
    assert_eq!(h.power_on_hours, Some(1));
    assert_eq!(h.power_cycles, Some(0));
    assert_eq!(h.media_errors, Some(0));
    assert_eq!((h.link_errors, h.percentage_used, h.bytes_written), (None, None, None));
    assert_eq!(assess(h).verdict, Verdict::Passed);
    assert!(assess(h).findings.is_empty());
}

#[test]
fn apu4_msata() {
    let r = load(APU4).report();
    let id = r.identity.as_ref().unwrap();
    assert_eq!((id.model.as_str(), id.firmware.as_str(), id.serial.as_str()), ("G5RM3G032-M", "2.71", "FIXTURE"));
    assert_eq!(id.sectors >> 11, 30533);
    assert_eq!((id.ssd, id.trim, id.gpl, id.sata_gen), (Some(true), true, true, Some(3)));
    assert_eq!(id.checksum_ok, Some(true));
    let s = r.smart.as_ref().unwrap();
    assert_eq!(s.attributes.len(), 22);
    assert!(s.checksum_ok);
    // Attribute 9 packs more above the hours.
    assert_eq!(s.get(9).unwrap().raw32(), 7);
    assert_ne!(s.get(9).unwrap().raw48(), 7);
    let h = &r.health;
    assert_eq!(h.fails_now, Some(false));
    // No sensor: 80h in Device Statistics and in 194.
    assert_eq!(r.stats.temp(log::TEMPERATURE, log::TEMP_NOW), Some(-128));
    assert_eq!(s.get(194).unwrap().raw_temp(), -128);
    assert_eq!((h.temperature_c, h.temperature_max_c), (None, None));
    assert_eq!(h.temperature_warn_c, Some(65));
    assert_eq!((h.percentage_used, h.used_estimated), (Some(0), false));
    assert_eq!((h.media_errors, h.link_errors), (Some(0), Some(0)));
    assert_eq!(h.unsafe_shutdowns, Some(18));
    assert_eq!((h.power_cycles, h.power_on_hours), (Some(22), Some(7)));
    assert_eq!(h.bytes_written, Some(481_746_308 * 512));
    assert_eq!(h.bytes_read, Some(430_517_998 * 512));
    assert!(r.self_tests.is_empty());
    assert_eq!(log::phy_errors(&r.phy), Some(0));
    // Link drops and COMRESETs at boot are not errors.
    assert!(r.phy.contains(&(0x009, 1)) && r.phy.contains(&(0x00a, 2)));
    let a = assess(h);
    assert_eq!(a.verdict, Verdict::Passed);
    assert_eq!(a.findings, vec![Finding::CountersDisagree { attribute: 241 }]);
}

#[test]
fn prefail_attribute_at_threshold_fails() {
    // QEMU's attribute 5 (pre-fail, threshold 36) drops to 30.
    let mut f = load(QEMU);
    let d = f.part_mut("smart_data");
    let o = slot(d, 5);
    d[o + 3] = 30;
    d[o + 4] = 30;
    fix_checksum(d);
    let r = f.report();
    assert_eq!(r.health.fails_now, Some(true)); // though RETURN STATUS passed
    let a = assess(&r.health);
    assert_eq!(a.verdict, Verdict::Failing);
    assert_eq!(a.findings, vec![Finding::DiskFails, Finding::AttributeAtThreshold { id: 5, prefail: true }]);
}

#[test]
fn old_age_attribute_and_past_failure_warn() {
    let mut f = load(QEMU);
    let d = f.part_mut("smart_data");
    // 4 (old age, flags 02h, threshold 20): now 15.
    let o = slot(d, 4);
    d[o + 3] = 15;
    d[o + 4] = 15;
    // 1 (pre-fail, threshold 6): worst 5, value back at 100.
    let o = slot(d, 1);
    d[o + 4] = 5;
    fix_checksum(d);
    let r = f.report();
    assert_eq!(r.health.fails_now, Some(false));
    let a = assess(&r.health);
    assert_eq!(a.verdict, Verdict::Warning);
    assert_eq!(
        a.findings,
        vec![Finding::AttributeFailedInPast { id: 1 }, Finding::AttributeAtThreshold { id: 4, prefail: false }]
    );
}

#[test]
fn status_failed_and_bad_checksum() {
    let mut f = load(QEMU);
    f.status = Some(Status::Failed);
    f.part_mut("smart_data")[100] ^= 1;
    let a = assess(&f.report().health);
    assert_eq!(a.verdict, Verdict::Failing);
    assert_eq!(a.findings, vec![Finding::DiskFails, Finding::BadChecksum]);
    // Unknown status: the attributes decide.
    f.status = Some(Status::Unknown);
    assert_eq!(f.report().health.fails_now, Some(false));
}

#[test]
fn self_test_log_newest_first() {
    let mut b = vec![0u8; 512];
    b[0] = 1;
    // Entry 1: short, passed at 10 h; entry 2: extended, read failure at
    // 20 h, LBA 0x1234. Newest = 2.
    b[2..6].copy_from_slice(&[1, 0x00, 10, 0]);
    b[26..35].copy_from_slice(&[2, 0x70, 20, 0, 0, 0x34, 0x12, 0, 0]);
    b[508] = 2;
    let t = log::self_tests(&b);
    assert_eq!(
        t,
        vec![
            SelfTestEntry { test: 2, result: 7, at_hours: 20, failing_lba: 0x1234 },
            SelfTestEntry { test: 1, result: 0, at_hours: 10, failing_lba: 0 }
        ]
    );
    let mut f = load(QEMU);
    f.parts.retain(|(k, _)| k != "smart_self_test_log");
    f.parts.push((String::from("smart_self_test_log"), b.clone()));
    let h = f.report().health;
    assert_eq!(h.last_self_test, Some(SelfTest { result: SelfTestResult::Failed(7), at_hours: Some(20) }));
    assert_eq!(assess(&h).verdict, Verdict::Warning);
    // Wrapped: newest is entry 1, then 21 (the oldest slot written last).
    b[508] = 1;
    b[2 + 24 * 20] = 4;
    let t = log::self_tests(&b);
    assert_eq!(t.iter().map(|e| e.test).collect::<Vec<_>>(), vec![1, 4, 2]);
    // A running test (byte 363 = F0h) wins over the log.
    let d = f.part_mut("smart_data");
    d[363] = 0xf3;
    fix_checksum(d);
    assert_eq!(f.report().health.last_self_test.unwrap().result, SelfTestResult::InProgress);
}

fn stats_page(page: u8, entries: &[(u16, u64)]) -> Vec<u8> {
    let mut b = vec![0u8; 512];
    b[0] = 1;
    b[2] = page;
    for &(off, v) in entries {
        let q = 3u64 << 62 | v;
        b[off as usize..off as usize + 8].copy_from_slice(&q.to_le_bytes());
    }
    b
}

#[test]
fn device_statistics_win_over_attributes() {
    let p5 = stats_page(5, &[(0x08, 45), (0x20, 61), (0x58, 70)]);
    let p7 = stats_page(7, &[(0x08, 93)]);
    let p1 = stats_page(1, &[(0x08, 5), (0x10, 1000), (0x18, 1 << 21)]);
    let pages = [p5.as_slice(), p7.as_slice(), p1.as_slice()];
    let f = load(QEMU);
    let r = report(&Raw {
        identify: f.get("identify"),
        status: Some(Status::Passed),
        smart_data: f.get("smart_data"),
        thresholds: f.get("smart_thresholds"),
        device_statistics: &pages,
        ..Raw::default()
    });
    let h = &r.health;
    assert_eq!((h.temperature_c, h.temperature_max_c, h.temperature_warn_c), (Some(45), Some(61), Some(70)));
    assert_eq!((h.percentage_used, h.used_estimated), (Some(93), false));
    assert_eq!((h.power_cycles, h.power_on_hours, h.bytes_written), (Some(5), Some(1000), Some(1 << 30)));
    assert_eq!(assess(h).findings, vec![Finding::WearHigh { used: 93 }]);
    // Supported but not valid: not used.
    let mut p = stats_page(5, &[]);
    p[8..16].copy_from_slice(&(1u64 << 63 | 45).to_le_bytes());
    let mut s = DeviceStats::default();
    s.add_page(&p);
    assert_eq!(s.get(5, 8), None);
}

#[test]
fn vendor_life_left_is_an_estimate() {
    // A 231 with value 80 (20 % used), and a 233 that must be ignored.
    let mut d = vec![0u8; 512];
    d[2..14].copy_from_slice(&[231, 0x13, 0, 80, 80, 0, 0, 0, 0, 0, 0, 0]);
    d[14..26].copy_from_slice(&[233, 0x32, 0, 0, 0, 64, 0, 0, 0, 0, 0, 0]);
    fix_checksum(&mut d);
    let h = report(&Raw { smart_data: Some(&d), ..Raw::default() }).health;
    assert_eq!((h.percentage_used, h.used_estimated), (Some(20), true));
    // No 231: 233 alone gives nothing.
    d[2] = 0;
    fix_checksum(&mut d);
    let h = report(&Raw { smart_data: Some(&d), ..Raw::default() }).health;
    assert_eq!(h.percentage_used, None);
}

#[test]
fn phy_errors_counted() {
    let mut b = vec![0u8; 512];
    let mut i = 4;
    for (id, v) in [(0x001u16, 0u16), (0x002, 3), (0x009, 4), (0x00a, 9), (0x00b, 2)] {
        b[i..i + 2].copy_from_slice(&(id | 1 << 12).to_le_bytes());
        b[i + 2..i + 4].copy_from_slice(&v.to_le_bytes());
        i += 4;
    }
    let c = log::phy_events(&b);
    assert_eq!(c.len(), 5);
    assert_eq!(log::phy_errors(&c), Some(5));
    let h = report(&Raw { phy_events: Some(&b), ..Raw::default() }).health;
    assert_eq!(assess(&h).findings, vec![Finding::LinkErrors { count: 5 }]);
    assert_eq!(log::phy_errors(&[]), None);
}

#[test]
fn write_counter_units() {
    // 59 GiB counted in GiB, 32 MiB units, sectors, GB: all agree.
    let bytes = 59u64 << 30;
    assert!(agrees(bytes, 59));
    assert!(agrees(bytes, 59 * 32));
    assert!(agrees(bytes, bytes / 512));
    assert!(agrees(63_350_000_000, 63));
    // The apu4's: 246.7 GB against 59 → no unit fits.
    assert!(!agrees(481_746_308 * 512, 59));
}

#[test]
fn short_and_empty_input() {
    let short = [0u8; 100];
    let pages: [&[u8]; 1] = [&short];
    let r = report(&Raw {
        identify: Some(&short),
        status: None,
        smart_data: Some(&short),
        thresholds: Some(&short),
        self_test_log: Some(&short),
        device_statistics: &pages,
        phy_events: Some(&short),
    });
    assert!(r.identity.is_none() && r.smart.is_none() && r.self_tests.is_empty() && r.phy.is_empty());
    assert_eq!(r.health, Health::default());
    assert_eq!(report(&Raw::default()).health, Health::default());
}
