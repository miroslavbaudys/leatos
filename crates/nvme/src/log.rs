//! The SMART / Health Information log (02h, 512 bytes) and the Device
//! Self-test log (06h, 564 bytes): NVMe base spec §5.16.

use alloc::vec::Vec;

pub const SMART_LEN: usize = 512;
pub const SELF_TEST_LEN: usize = 564;

/// Critical warning bits.
pub const WARN_SPARE: u8 = 1 << 0;
pub const WARN_TEMPERATURE: u8 = 1 << 1;
pub const WARN_RELIABILITY: u8 = 1 << 2;
pub const WARN_READ_ONLY: u8 = 1 << 3;
pub const WARN_VOLATILE_BACKUP: u8 = 1 << 4;
pub const WARN_PMR: u8 = 1 << 5;

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().expect("8 bytes"))
}
/// A 16-byte counter, saturated to 64 bits (2^64 data units is more than
/// any disk will write).
fn le128(b: &[u8], o: usize) -> u64 {
    let v = u128::from_le_bytes(b[o..o + 16].try_into().expect("16 bytes"));
    u64::try_from(v).unwrap_or(u64::MAX)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SmartLog {
    pub critical_warning: u8,
    /// Composite temperature, kelvin (0 = not reported).
    pub temperature_k: u16,
    pub spare_pct: u8,
    pub spare_threshold_pct: u8,
    /// May exceed 100 (up to 255).
    pub percentage_used: u8,
    /// Units of 1000 × 512 bytes.
    pub data_units_read: u64,
    pub data_units_written: u64,
    pub host_reads: u64,
    pub host_writes: u64,
    /// Minutes.
    pub busy_time: u64,
    pub power_cycles: u64,
    pub power_on_hours: u64,
    pub unsafe_shutdowns: u64,
    pub media_errors: u64,
    pub error_log_entries: u64,
    /// Minutes above the warning / critical composite temperature.
    pub warn_temp_minutes: u32,
    pub crit_temp_minutes: u32,
    /// Temperature sensors 1–8, kelvin; 0 = not implemented.
    pub sensors_k: [u16; 8],
}

impl SmartLog {
    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < SMART_LEN {
            return None;
        }
        let mut sensors_k = [0u16; 8];
        for (i, s) in sensors_k.iter_mut().enumerate() {
            *s = le16(b, 200 + 2 * i);
        }
        Some(SmartLog {
            critical_warning: b[0],
            temperature_k: le16(b, 1),
            spare_pct: b[3],
            spare_threshold_pct: b[4],
            percentage_used: b[5],
            data_units_read: le128(b, 32),
            data_units_written: le128(b, 48),
            host_reads: le128(b, 64),
            host_writes: le128(b, 80),
            busy_time: le128(b, 96),
            power_cycles: le128(b, 112),
            power_on_hours: le128(b, 128),
            unsafe_shutdowns: le128(b, 144),
            media_errors: le128(b, 160),
            error_log_entries: le128(b, 176),
            warn_temp_minutes: le32(b, 192),
            crit_temp_minutes: le32(b, 196),
            sensors_k,
        })
    }
}

/// One Device Self-test log entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelfTestEntry {
    /// 1 short, 2 extended, 0xE vendor.
    pub code: u8,
    /// 0 passed, 1–4, 8, 9 aborted, 5–7 failed (§5.16.1.7).
    pub result: u8,
    /// The failing segment for result 7.
    pub segment: u8,
    /// Power-on hours when it ended.
    pub power_on_hours: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SelfTestLog {
    /// The test running now (0 = none) and how far it is, %.
    pub current: u8,
    pub current_pct: u8,
    /// Newest first; unused entries (result 0xF) left out.
    pub entries: Vec<SelfTestEntry>,
}

impl SelfTestLog {
    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < SELF_TEST_LEN {
            return None;
        }
        let entries = (0..20)
            .map(|i| &b[4 + 28 * i..4 + 28 * (i + 1)])
            .filter(|e| e[0] & 0xf != 0xf)
            .map(|e| SelfTestEntry {
                code: e[0] >> 4,
                result: e[0] & 0xf,
                segment: e[1],
                power_on_hours: le64(e, 4),
            })
            .collect();
        Some(SelfTestLog { current: b[0] & 0xf, current_pct: b[1] & 0x7f, entries })
    }
}
