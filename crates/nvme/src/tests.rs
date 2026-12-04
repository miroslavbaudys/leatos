use super::*;
use crate::command::*;
use crate::queue::PrpError;
use crate::regs::*;
use alloc::vec;
use disk_health::{Verdict, assess};

// ---- registers -------------------------------------------------------

#[test]
fn cap_fields_and_doorbells() {
    // QEMU's nvme: MQES 2047, CQR, TO 15 (7.5 s), DSTRD 0, CSS NVM, MPSMIN 0, MPSMAX 4.
    let cap: u64 = 0x7ff | 1 << 16 | 0xf << 24 | 1 << 37 | 4 << 52;
    let c = Cap::parse(cap);
    assert_eq!(c.max_queue_entries, 2048);
    assert!(c.contiguous_queues && c.nvm_command_set);
    assert_eq!(c.timeout_ms, 7500);
    assert_eq!((c.page_min, c.page_max), (4096, 65_536));
    assert_eq!((c.sq_doorbell(0), c.cq_doorbell(0), c.sq_doorbell(1), c.cq_doorbell(1)), (0x1000, 0x1004, 0x1008, 0x100c));
    // A stride of 16 bytes (DSTRD 2).
    let wide = Cap::parse(2 << 32);
    assert_eq!((wide.doorbell_stride, wide.cq_doorbell(1)), (16, 0x1030));
}

#[test]
fn cc_csts_aqa() {
    let cc = cc_enable(4096).unwrap();
    assert_eq!(cc, 0x0046_0001, "EN, CSS NVM, MPS 0, IOSQES 6, IOCQES 4");
    assert_eq!(cc_enable(16_384).unwrap() >> 7 & 0xf, 2);
    assert_eq!(cc_enable(3000), None);
    assert_eq!(cc_enable(2048), None);
    assert_eq!(cc | CC_SHN_NORMAL, 0x0046_4001);
    let s = Csts::parse(0b1001);
    assert!(s.ready && !s.fatal);
    assert_eq!(s.shutdown, Shutdown::Complete);
    assert_eq!(Csts::parse(0b0110).shutdown, Shutdown::Occurring);
    assert!(Csts::parse(2).fatal);
    assert!(Csts::absent(u32::MAX));
    assert_eq!(aqa(32, 32), Some(0x001f_001f));
    assert_eq!(aqa(1, 32), None);
    assert_eq!(aqa(32, 4097), None);
    assert_eq!(version(0x0001_0400), (1, 4, 0));
}

// ---- commands --------------------------------------------------------

fn dw(b: &[u8; 64], i: usize) -> u32 {
    u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap())
}

#[test]
fn command_layout() {
    let b = Command::identify(CNS_CONTROLLER, 0, 0x1234_5000).with_cid(7).bytes();
    assert_eq!(dw(&b, 0), 0x0007_0006);
    assert_eq!(u64::from_le_bytes(b[24..32].try_into().unwrap()), 0x1234_5000);
    assert_eq!(dw(&b, 10), 1);
    let b = Command::rw(true, 1, 0x1_0000_0002, 128, 0xa000, 0xb000).bytes();
    assert_eq!((b[0], dw(&b, 1), dw(&b, 10), dw(&b, 11), dw(&b, 12)), (NVM_WRITE, 1, 2, 1, 127));
    assert_eq!(u64::from_le_bytes(b[32..40].try_into().unwrap()), 0xb000);
    assert_eq!(dw(&Command::rw(false, 1, 0, 0, 0, 0).bytes(), 12), 0, "at least one block");
    // 512 bytes = 128 dwords: NUMD 127.
    let b = Command::get_log_page(LOG_SMART, NSID_ALL, 512, 0xc000, 0).bytes();
    assert_eq!((b[0], dw(&b, 1), dw(&b, 10), dw(&b, 11)), (ADMIN_GET_LOG_PAGE, NSID_ALL, 2 | 127 << 16, 0));
    // A long log: NUMD's upper half in CDW11.
    let b = Command::get_log_page(LOG_ERROR, NSID_ALL, 4 * 0x2_0000, 0, 0).bytes();
    assert_eq!((dw(&b, 10) >> 16, dw(&b, 11)), (0xffff, 1));
    let b = Command::create_cq(1, 64, 0xd000).bytes();
    assert_eq!((b[0], dw(&b, 10), dw(&b, 11)), (ADMIN_CREATE_CQ, 1 | 63 << 16, 1));
    let b = Command::create_sq(1, 64, 1, 0xe000).bytes();
    assert_eq!((b[0], dw(&b, 10), dw(&b, 11)), (ADMIN_CREATE_SQ, 1 | 63 << 16, 1 | 1 << 16));
    let b = Command::set_num_queues(1, 1).bytes();
    assert_eq!((b[0], dw(&b, 10), dw(&b, 11)), (ADMIN_SET_FEATURES, 7, 0));
    let b = Command::self_test(1).bytes();
    assert_eq!((b[0], dw(&b, 1), dw(&b, 10)), (ADMIN_SELF_TEST, NSID_ALL, 1));
    assert_eq!(Command::flush(1).bytes()[0], NVM_FLUSH);
}

// ---- completions, rings, PRPs ----------------------------------------

fn cqe(cid: u16, phase: bool, status: u16, sq_head: u16) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..4].copy_from_slice(&0x0001_0001u32.to_le_bytes());
    b[8..12].copy_from_slice(&u32::from(sq_head).to_le_bytes());
    let dw3 = u32::from(cid) | u32::from(phase) << 16 | u32::from(status) << 17;
    b[12..16].copy_from_slice(&dw3.to_le_bytes());
    b
}

#[test]
fn completions_and_status() {
    let c = Completion::parse(&cqe(5, true, 0, 9));
    assert_eq!((c.cid, c.phase, c.sq_head, c.dw0), (5, true, 9, 0x0001_0001));
    assert!(c.status.ok());
    // LBA out of range (SCT 0, SC 80h), DNR.
    let s = Completion::parse(&cqe(5, true, 0x80 | 1 << 14, 0)).status;
    assert!(!s.ok() && s.dnr);
    assert_eq!(alloc::format!("{s}"), "LBA out of range (do not retry)");
    // Unrecovered read error: media error type 2.
    let s = Status::from_bits(0x81 | 2 << 8);
    assert_eq!((s.sct, s.sc, alloc::format!("{s}").as_str()), (2, 0x81, "unrecovered read error"));
    assert_eq!(alloc::format!("{}", Status::from_bits(0x7f | 7 << 8)), "status type 7 code 0x7f");
}

#[test]
fn rings_wrap_and_flip_phase() {
    let mut sq = SqRing::new(4);
    assert_eq!([sq.push(), sq.push(), sq.push(), sq.push()], [(0, 1), (1, 2), (2, 3), (3, 0)]);
    let mut cq = CqRing::new(2);
    assert_eq!(cq.take(&cqe(1, false, 0, 0)), None, "stale entry of the zeroed queue");
    assert_eq!(cq.take(&cqe(1, true, 0, 0)).map(|c| c.cid), Some(1));
    assert_eq!(cq.take(&cqe(2, true, 0, 0)).map(|c| c.cid), Some(2));
    assert_eq!((cq.head, cq.phase), (0, false), "wrapped: phase flipped");
    assert_eq!(cq.take(&cqe(1, true, 0, 0)), None, "the old round's entry");
    assert_eq!(cq.take(&cqe(3, false, 0, 0)).map(|c| c.cid), Some(3));
}

#[test]
fn prps() {
    const P: usize = 4096;
    assert_eq!(Prp::for_buffer(0x10_0000, 4096, P), Ok(Prp { prp1: 0x10_0000, prp2: Prp2::None }));
    assert_eq!(Prp::for_buffer(0x10_0200, 512, P).unwrap().prp2, Prp2::None);
    // Crossing into a second page.
    assert_eq!(Prp::for_buffer(0x10_0e00, 1024, P).unwrap().prp2, Prp2::Page(0x10_1000));
    assert_eq!(Prp::for_buffer(0x10_0000, 8192, P).unwrap().prp2, Prp2::Page(0x10_1000));
    // 64 KiB, the largest request: a list of 15.
    let Prp2::List(l) = Prp::for_buffer(0x10_0000, 65_536, P).unwrap().prp2 else { panic!() };
    assert_eq!((l.len(), l[0], l[14]), (15, 0x10_1000, 0x10_f000));
    // Unaligned start: one more page.
    let Prp2::List(l) = Prp::for_buffer(0x10_0800, 65_536, P).unwrap().prp2 else { panic!() };
    assert_eq!(l.len(), 16);
    assert_eq!(Prp::for_buffer(0, 0, P), Err(PrpError::Invalid));
    assert_eq!(Prp::for_buffer(2, 512, P), Err(PrpError::Invalid));
    assert_eq!(Prp::for_buffer(0, 512, 3000), Err(PrpError::Invalid));
    assert!(Prp::for_buffer(0, 513 * 4096, P).is_ok(), "512 entries fill one list page");
    assert_eq!(Prp::for_buffer(0, 514 * 4096, P), Err(PrpError::TooLong));
    assert_eq!(Prp::for_buffer(u64::MAX - 100, 512, P), Err(PrpError::Invalid));
    // In the last page of the address space (found by the fuzzer).
    let last = u64::MAX - 4095;
    assert_eq!(Prp::for_buffer(last, 4092, P).unwrap().prp2, Prp2::None);
    assert_eq!(Prp::for_buffer(last - 4096, 8188, P).unwrap().prp2, Prp2::Page(last));
}

// ---- identify --------------------------------------------------------

fn put(b: &mut [u8], o: usize, v: &[u8]) {
    b[o..o + v.len()].copy_from_slice(v);
}

/// An Identify Controller page like QEMU's (`hw/nvme/ctrl.c`).
fn qemu_controller() -> Vec<u8> {
    let mut b = vec![0u8; 4096];
    put(&mut b, 0, &0x1b36u16.to_le_bytes());
    put(&mut b, 4, b"leatos-nvme         ");
    put(&mut b, 24, b"QEMU NVMe Ctrl                          ");
    put(&mut b, 64, b"11.1.3  ");
    b[77] = 7;
    put(&mut b, 80, &0x0001_0400u32.to_le_bytes());
    put(&mut b, 256, &0x000au16.to_le_bytes()); // format, namespace management: no self-test
    put(&mut b, 266, &343u16.to_le_bytes());
    put(&mut b, 268, &373u16.to_le_bytes());
    put(&mut b, 516, &256u32.to_le_bytes());
    b[525] = 1;
    b
}

fn namespace(blocks: u64, formats: &[(u16, u8)], flbas: u8) -> Vec<u8> {
    let mut b = vec![0u8; 4096];
    put(&mut b, 0, &blocks.to_le_bytes());
    put(&mut b, 8, &blocks.to_le_bytes());
    b[25] = formats.len() as u8 - 1;
    b[26] = flbas;
    for (i, &(ms, lbads)) in formats.iter().enumerate() {
        put(&mut b, 128 + 4 * i, &ms.to_le_bytes());
        b[128 + 4 * i + 2] = lbads;
    }
    b
}

#[test]
fn identify_controller() {
    let c = Controller::parse(&qemu_controller()).unwrap();
    assert_eq!((c.vendor, c.serial.as_str(), c.model.as_str(), c.firmware.as_str()), (0x1b36, "leatos-nvme", "QEMU NVMe Ctrl", "11.1.3"));
    assert_eq!((c.warn_temp_c, c.crit_temp_c), (Some(70), Some(100)));
    assert_eq!(c.max_transfer(4096), Some(512 * 1024));
    assert!(c.write_cache && !c.self_test());
    assert_eq!((c.namespaces, c.version), (256, 0x0001_0400));
    let mut nolimit = qemu_controller();
    nolimit[77] = 0;
    put(&mut nolimit, 266, &0u16.to_le_bytes());
    let c = Controller::parse(&nolimit).unwrap();
    assert_eq!((c.max_transfer(4096), c.warn_temp_c), (None, None));
    assert_eq!(Controller::parse(&[0u8; 4095]), None);
}

#[test]
fn identify_namespace_formats() {
    // QEMU's default: 512 bytes, plus a 4 KiB format.
    let n = Namespace::parse(&namespace(131_072, &[(0, 9), (0, 12)], 0)).unwrap();
    assert_eq!((n.size, n.format, n.plain_512()), (131_072, LbaFormat { metadata: 0, block: 512 }, true));
    let n = Namespace::parse(&namespace(16_384, &[(0, 9), (0, 12)], 1)).unwrap();
    assert_eq!((n.format.block, n.plain_512()), (4096, false));
    // 512 with 8 bytes of metadata: not plain.
    let n = Namespace::parse(&namespace(8, &[(8, 9)], 0x10)).unwrap();
    assert!(!n.plain_512() && n.extended);
    // More than 16 formats: FLBAS bits 6:5 extend the index.
    let many: Vec<(u16, u8)> = (0..20).map(|i| (0, if i == 17 { 12 } else { 9 })).collect();
    let n = Namespace::parse(&namespace(8, &many, 1 | 1 << 5)).unwrap();
    assert_eq!((n.formats.len(), n.format.block), (20, 4096));
    // Inactive (all zero), an index past the table, LBADS below 9.
    assert_eq!(Namespace::parse(&[0u8; 4096]), None);
    assert_eq!(Namespace::parse(&namespace(8, &[(0, 9)], 3)), None);
    assert_eq!(Namespace::parse(&namespace(8, &[(0, 4)], 0)).unwrap().format.block, 0);
    let mut list = vec![0u8; 4096];
    put(&mut list, 0, &1u32.to_le_bytes());
    put(&mut list, 4, &3u32.to_le_bytes());
    assert_eq!(identify::active_namespaces(&list), vec![1, 3]);
}

// ---- logs and health -------------------------------------------------

/// A SMART log like QEMU's: 323 K, spare 0 / 0, power-on hours 1.
fn smart(warning: u8, written_units: u128, media: u128) -> Vec<u8> {
    let mut b = vec![0u8; 512];
    b[0] = warning;
    put(&mut b, 1, &323u16.to_le_bytes());
    put(&mut b, 32, &7u128.to_le_bytes());
    put(&mut b, 48, &written_units.to_le_bytes());
    put(&mut b, 112, &3u128.to_le_bytes());
    put(&mut b, 128, &1u128.to_le_bytes());
    put(&mut b, 144, &2u128.to_le_bytes());
    put(&mut b, 160, &media.to_le_bytes());
    b
}

#[test]
fn qemu_like_health_passes() {
    let (id, s) = (qemu_controller(), smart(0, 20, 0));
    let r = report(&Raw { identify: Some(&id), smart: Some(&s), self_test: None });
    let h = &r.health;
    assert_eq!(h.fails_now, Some(false));
    assert_eq!((h.temperature_c, h.temperature_warn_c, h.temperature_crit_c), (Some(50), Some(70), Some(100)));
    assert_eq!((h.spare_pct, h.spare_threshold_pct, h.percentage_used), (Some(0), Some(0), Some(0)));
    assert_eq!((h.bytes_written, h.bytes_read), (Some(20 * 512_000), Some(7 * 512_000)));
    assert_eq!((h.power_cycles, h.power_on_hours, h.unsafe_shutdowns), (Some(3), Some(1), Some(2)));
    assert_eq!(h.temperature_max_c, None, "NVMe states no highest temperature");
    assert_eq!(assess(h).verdict, Verdict::Passed, "spare 0 of threshold 0 is not low");
}

#[test]
fn critical_warnings_fail() {
    for (bit, finding) in [(log::WARN_READ_ONLY, Some(Finding::ReadOnly)), (log::WARN_RELIABILITY, Some(Finding::ReliabilityDegraded)), (log::WARN_SPARE, None), (log::WARN_TEMPERATURE, None)] {
        let s = smart(bit, 0, 0);
        let r = report(&Raw { smart: Some(&s), ..Default::default() });
        let a = assess(&r.health);
        assert_eq!((r.health.fails_now, a.verdict), (Some(true), Verdict::Failing), "bit {bit:#x}");
        assert!(a.findings.contains(&Finding::DiskFails));
        if let Some(f) = finding {
            assert!(a.findings.contains(&f), "{bit:#x}: {:?}", a.findings);
        }
    }
    // Media errors: a warning.
    let s = smart(0, 0, 4);
    let a = assess(&report(&Raw { smart: Some(&s), ..Default::default() }).health);
    assert_eq!((a.verdict, a.findings.as_slice()), (Verdict::Warning, &[Finding::MediaErrors { count: 4 }][..]));
}

#[test]
fn odd_values_are_not_readings() {
    let mut s = smart(0, u128::MAX, 0);
    put(&mut s, 1, &0u16.to_le_bytes()); // no temperature
    s[5] = 255;
    let r = report(&Raw { smart: Some(&s), ..Default::default() });
    assert_eq!(r.health.temperature_c, None);
    assert_eq!(r.health.bytes_written, Some(u64::MAX), "saturated");
    assert_eq!(r.health.percentage_used, Some(255));
    put(&mut s, 1, &1000u16.to_le_bytes()); // 727 °C
    assert_eq!(report(&Raw { smart: Some(&s), ..Default::default() }).health.temperature_c, None);
    assert_eq!(report(&Raw { smart: Some(&s[..511]), ..Default::default() }).smart, None);
}

fn self_test_log(current: u8, entries: &[(u8, u8, u64)]) -> Vec<u8> {
    let mut b = vec![0u8; 564];
    b[0] = current;
    for i in 0..20 {
        b[4 + 28 * i] = 0x0f; // unused
    }
    for (i, &(code, result, hours)) in entries.iter().enumerate() {
        let o = 4 + 28 * i;
        b[o] = code << 4 | result;
        put(&mut b, o + 4, &hours.to_le_bytes());
    }
    b
}

#[test]
fn self_test_results() {
    let r = |log: &[u8]| report(&Raw { self_test: Some(log), ..Default::default() }).health.last_self_test;
    assert_eq!(r(&self_test_log(0, &[])), None);
    assert_eq!(r(&self_test_log(0, &[(1, 0, 42), (2, 7, 10)])), Some(SelfTest { result: SelfTestResult::Passed, at_hours: Some(42) }));
    assert_eq!(r(&self_test_log(0, &[(2, 7, 50)])).unwrap().result, SelfTestResult::Failed(7));
    assert_eq!(r(&self_test_log(0, &[(1, 2, 50)])).unwrap().result, SelfTestResult::Aborted);
    assert_eq!(r(&self_test_log(1, &[(1, 0, 50)])).unwrap().result, SelfTestResult::InProgress);
    let failed = self_test_log(0, &[(2, 6, 50)]);
    let a = assess(&report(&Raw { self_test: Some(&failed), ..Default::default() }).health);
    assert_eq!(a.findings, vec![Finding::SelfTestFailed { code: 6 }]);
    let l = SelfTestLog::parse(&self_test_log(0, &[(1, 0, 1), (2, 0, 2)])).unwrap();
    assert_eq!(l.entries.len(), 2);
    assert_eq!(SelfTestLog::parse(&[0u8; 563]), None);
}
