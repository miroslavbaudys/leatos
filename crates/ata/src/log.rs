//! Logs: the SMART self-test log (06h), Device Statistics (GP log 04h)
//! and the SATA Phy Event Counters (GP log 11h).

use alloc::vec::Vec;

/// One self-test log entry, newest first in [`self_tests`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelfTestEntry {
    /// LBA low of the command: 1 short, 2 extended, 3 conveyance, 4
    /// selective; 81h–84h the captive forms.
    pub test: u8,
    /// High nibble of the status: 0 passed, 1 aborted by the host, 2
    /// interrupted by a reset, 3–8 failed (fatal, unknown element,
    /// electrical, servo, read, handling), Fh running.
    pub result: u8,
    pub at_hours: u16,
    /// LBA of the first failure (failed tests only).
    pub failing_lba: u32,
}

/// The SMART self-test log, newest first: from the entry byte 508 points
/// at (1-based), backwards through the 21 circular entries; empty ones
/// skipped. Empty if `b` is short or no test ran.
pub fn self_tests(b: &[u8]) -> Vec<SelfTestEntry> {
    let mut out = Vec::new();
    if b.len() < 512 {
        return out;
    }
    let newest = b[508] as usize;
    if newest == 0 || newest > 21 {
        return out;
    }
    for k in 0..21 {
        let i = (newest - 1 + 21 - k) % 21;
        let e = &b[2 + 24 * i..2 + 24 * (i + 1)];
        if e.iter().all(|&x| x == 0) {
            continue;
        }
        out.push(SelfTestEntry {
            test: e[0],
            result: e[1] >> 4,
            at_hours: u16::from_le_bytes([e[2], e[3]]),
            failing_lba: u32::from_le_bytes([e[5], e[6], e[7], e[8]]),
        });
    }
    out
}

/// Device Statistics entries: (page, offset in the page, the raw qword).
/// Bit 63 = supported, 62 = valid; the value is bits 55:0.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceStats {
    pub entries: Vec<(u8, u16, u64)>,
}

impl DeviceStats {
    /// Add one page as read; its header (revision, page number) says which
    /// page it is. A short page, or page 0 (the list), adds nothing.
    pub fn add_page(&mut self, b: &[u8]) {
        if b.len() < 512 {
            return;
        }
        let page = b[2];
        if page == 0 {
            return;
        }
        for off in (8..512).step_by(8) {
            let q = u64::from_le_bytes(b[off..off + 8].try_into().unwrap_or([0; 8]));
            if q >> 63 != 0 {
                self.entries.push((page, off as u16, q));
            }
        }
    }

    /// A supported and valid statistic's value.
    pub fn get(&self, page: u8, offset: u16) -> Option<u64> {
        let &(_, _, q) = self.entries.iter().find(|&&(p, o, _)| p == page && o == offset)?;
        (q >> 62 & 1 != 0).then_some(q & 0x00ff_ffff_ffff_ffff)
    }

    /// A temperature statistic (signed byte, °C).
    pub fn temp(&self, page: u8, offset: u16) -> Option<i16> {
        self.get(page, offset).map(|v| v as u8 as i8 as i16)
    }
}

// Device Statistics fields (ACS-4 §9.10).
pub const GENERAL: u8 = 1;
pub const POWER_ON_RESETS: u16 = 0x08;
pub const POWER_ON_HOURS: u16 = 0x10;
pub const SECTORS_WRITTEN: u16 = 0x18;
pub const SECTORS_READ: u16 = 0x28;
pub const TEMPERATURE: u8 = 5;
pub const TEMP_NOW: u16 = 0x08;
pub const TEMP_HIGHEST: u16 = 0x20;
pub const TEMP_SPEC_MAX: u16 = 0x58;
pub const SSD: u8 = 7;
pub const PERCENTAGE_USED: u16 = 0x08;

/// The SATA Phy Event Counters (since power-on): (counter ID, value).
/// From byte 4: a word with the ID in bits 11:0 and the value's size in
/// words in bits 14:12, then the value; ID 0 ends the list.
pub fn phy_events(b: &[u8]) -> Vec<(u16, u64)> {
    let mut out = Vec::new();
    if b.len() < 512 {
        return out;
    }
    let mut i = 4;
    while i + 2 <= 511 {
        let hdr = u16::from_le_bytes([b[i], b[i + 1]]);
        let id = hdr & 0xfff;
        let len = 2 * ((hdr >> 12) & 7) as usize;
        if id == 0 || len == 0 || len > 8 || i + 2 + len > 511 {
            break;
        }
        let v = b[i + 2..i + 2 + len].iter().rev().fold(0u64, |a, &x| a << 8 | x as u64);
        out.push((id, v));
        i += 2 + len;
    }
    out
}

/// Interface errors among the Phy counters: ICRC command failures (001h),
/// R_ERR on any data FIS (002h, else 003h + 004h) and on any non-data FIS
/// (005h, else 006h + 007h), CRC and other errors within H2D FISes (00Bh,
/// 00Dh). Not counted: retries (008h), link drops (009h) and COMRESETs
/// (00Ah), which every boot has.
pub fn phy_errors(counters: &[(u16, u64)]) -> Option<u64> {
    if counters.is_empty() {
        return None;
    }
    let c = |id: u16| counters.iter().find(|&&(i, _)| i == id).map(|&(_, v)| v);
    let sum = |ids: &[u16]| ids.iter().filter_map(|&i| c(i)).fold(0u64, u64::saturating_add);
    let data = c(0x002).unwrap_or_else(|| sum(&[0x003, 0x004]));
    let non_data = c(0x005).unwrap_or_else(|| sum(&[0x006, 0x007]));
    Some(sum(&[0x001, 0x00b, 0x00d]).saturating_add(data).saturating_add(non_data))
}
