//! SMART READ DATA and READ THRESHOLDS (one sector each; the attribute
//! layout is the de facto one every vendor uses, the meanings are not).

use alloc::vec::Vec;

/// Slots in a SMART data sector: 30 attributes of 12 bytes from byte 2.
const SLOTS: usize = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attribute {
    pub id: u8,
    pub flags: u16,
    /// Normalised value and the worst ever (vendor scale, usually 1–253).
    pub value: u8,
    pub worst: u8,
    /// Vendor-specific: see [`Attribute::raw48`] / [`Attribute::raw32`].
    pub raw: [u8; 6],
    /// From READ THRESHOLDS; 0 = never trips.
    pub threshold: Option<u8>,
}

impl Attribute {
    /// Flag bit 0: failing it means the disk is about to fail.
    pub fn prefail(&self) -> bool {
        self.flags & 1 != 0
    }

    pub fn raw48(&self) -> u64 {
        self.raw.iter().rev().fold(0u64, |a, &b| a << 8 | b as u64)
    }

    /// The low 32 bits: many vendors pack more into the rest (the apu4's
    /// mSATA keeps the hours of attribute 9 here and something else above).
    pub fn raw32(&self) -> u64 {
        self.raw48() & 0xffff_ffff
    }

    /// The low byte as a signed temperature (194, 190).
    pub fn raw_temp(&self) -> i16 {
        self.raw[0] as i8 as i16
    }

    /// The common name of `id`, where the meaning is shared by most
    /// vendors.
    pub fn name(&self) -> Option<&'static str> {
        name(self.id)
    }

    /// The value (`now`) or the worst ever is at or below a non-zero
    /// threshold. FDh–FFh are not real thresholds (smartctl).
    pub fn at_threshold(&self, now: bool) -> bool {
        let v = if now { self.value } else { self.worst };
        matches!(self.threshold, Some(t @ 1..=0xfc) if v <= t)
    }
}

pub fn name(id: u8) -> Option<&'static str> {
    Some(match id {
        1 => "Raw read error rate",
        3 => "Spin-up time",
        4 => "Start/stop count",
        5 => "Reallocated sectors",
        7 => "Seek error rate",
        9 => "Power-on hours",
        10 => "Spin retry count",
        12 => "Power cycles",
        170 => "Reserved blocks",
        171 => "Program fail count",
        172 => "Erase fail count",
        173 => "Wear levelling count",
        174 => "Unexpected power loss",
        177 => "Wear range delta",
        181 => "Program fail count",
        182 => "Erase fail count",
        183 => "Runtime bad blocks",
        184 => "End-to-end errors",
        187 => "Reported uncorrectable",
        188 => "Command timeouts",
        190 => "Airflow temperature",
        192 => "Power-off retracts / unsafe shutdowns",
        194 => "Temperature",
        195 => "ECC recovered",
        196 => "Reallocation events",
        197 => "Pending sectors",
        198 => "Offline uncorrectable",
        199 => "Interface CRC errors",
        231 => "SSD life left",
        232 => "Available reserved space",
        241 => "Host writes",
        242 => "Host reads",
        _ => return None,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmartData {
    pub attributes: Vec<Attribute>,
    /// Byte 511 makes the sector sum to 0.
    pub checksum_ok: bool,
    /// The thresholds sector's checksum, if it was given.
    pub thresholds_checksum_ok: Option<bool>,
    /// Byte 362.
    pub offline_status: u8,
    /// Byte 363: result (high nibble, Fh = running) and % left.
    pub self_test_status: u8,
    /// Byte 370 bit 0. Not proof the log is readable (the apu4's mSATA
    /// claims it and refuses log 01h).
    pub error_logging: bool,
    /// Byte 367 bit 4.
    pub self_test_supported: bool,
    /// Recommended polling times, minutes (bytes 372, 373 / 375–376).
    pub short_test_minutes: u8,
    pub extended_test_minutes: u16,
}

fn sums_to_zero(b: &[u8]) -> bool {
    b.iter().fold(0u8, |a, &x| a.wrapping_add(x)) == 0
}

/// `data` and, if read, `thresholds`; `None` if `data` is shorter than a
/// sector. Thresholds are matched by attribute ID, not slot.
pub fn parse(data: &[u8], thresholds: Option<&[u8]>) -> Option<SmartData> {
    if data.len() < 512 {
        return None;
    }
    let d = &data[..512];
    let th = thresholds.filter(|t| t.len() >= 512).map(|t| &t[..512]);
    let threshold_of = |id: u8| {
        th.and_then(|t| (0..SLOTS).map(|i| &t[2 + 12 * i..]).find(|s| s[0] == id).map(|s| s[1]))
    };
    let mut attributes = Vec::new();
    for i in 0..SLOTS {
        let s = &d[2 + 12 * i..2 + 12 * (i + 1)];
        if s[0] == 0 {
            continue;
        }
        let mut raw = [0u8; 6];
        raw.copy_from_slice(&s[5..11]);
        attributes.push(Attribute {
            id: s[0],
            flags: u16::from_le_bytes([s[1], s[2]]),
            value: s[3],
            worst: s[4],
            raw,
            threshold: threshold_of(s[0]),
        });
    }
    let extended = match d[373] {
        0xff => u16::from_le_bytes([d[375], d[376]]),
        m => m as u16,
    };
    Some(SmartData {
        attributes,
        checksum_ok: sums_to_zero(d),
        thresholds_checksum_ok: th.map(sums_to_zero),
        offline_status: d[362],
        self_test_status: d[363],
        error_logging: d[370] & 1 != 0,
        self_test_supported: d[367] & (1 << 4) != 0,
        short_test_minutes: d[372],
        extended_test_minutes: extended,
    })
}

impl SmartData {
    pub fn get(&self, id: u8) -> Option<&Attribute> {
        self.attributes.iter().find(|a| a.id == id)
    }
}
