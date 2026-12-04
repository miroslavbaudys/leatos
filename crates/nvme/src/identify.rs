//! Identify Controller and Identify Namespace (4096 bytes each, NVMe
//! base spec §5.17): what the driver and the health page need.

use alloc::string::String;
use alloc::vec::Vec;

pub const IDENTIFY_LEN: usize = 4096;

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().expect("8 bytes"))
}

/// An ASCII field, trailing spaces and NULs cut, anything else shown as '?'.
fn text(b: &[u8]) -> String {
    let s: String = b.iter().map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '?' }).collect();
    String::from(s.trim_end_matches([' ', '?']))
}

/// A temperature threshold in kelvin as °C; 0 = not reported.
fn kelvin(k: u16) -> Option<i16> {
    (k != 0).then(|| i16::try_from(i32::from(k) - 273).unwrap_or(i16::MAX))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Controller {
    pub vendor: u16,
    pub serial: String,
    pub model: String,
    pub firmware: String,
    /// Maximum Data Transfer Size: 2^MDTS memory pages (of CAP.MPSMIN);
    /// 0 = no limit.
    pub mdts: u8,
    pub controller_id: u16,
    /// NVMe version the controller states (VER; 0 before 1.2).
    pub version: u32,
    /// Optional Admin Command Support.
    pub oacs: u16,
    /// Log Page Attributes.
    pub lpa: u8,
    /// Warning and critical composite temperature thresholds, °C.
    pub warn_temp_c: Option<i16>,
    pub crit_temp_c: Option<i16>,
    /// Number of namespaces (the highest NSID).
    pub namespaces: u32,
    /// Optional NVM Command Support.
    pub oncs: u16,
    /// A volatile write cache is present (FLUSH matters).
    pub write_cache: bool,
}

impl Controller {
    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < IDENTIFY_LEN {
            return None;
        }
        Some(Controller {
            vendor: le16(b, 0),
            serial: text(&b[4..24]),
            model: text(&b[24..64]),
            firmware: text(&b[64..72]),
            mdts: b[77],
            controller_id: le16(b, 78),
            version: le32(b, 80),
            oacs: le16(b, 256),
            lpa: b[261],
            warn_temp_c: kelvin(le16(b, 266)),
            crit_temp_c: kelvin(le16(b, 268)),
            namespaces: le32(b, 516),
            oncs: le16(b, 520),
            write_cache: b[525] & 1 != 0,
        })
    }

    /// Device Self-test is supported (OACS bit 4).
    pub fn self_test(&self) -> bool {
        self.oacs & 1 << 4 != 0
    }

    /// The largest transfer, bytes, with memory pages of `page_min` bytes
    /// (CAP.MPSMIN); `None` = no limit.
    pub fn max_transfer(&self, page_min: usize) -> Option<usize> {
        (self.mdts != 0).then(|| page_min.checked_shl(u32::from(self.mdts)).unwrap_or(usize::MAX))
    }
}

/// One LBA format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LbaFormat {
    /// Metadata bytes per block.
    pub metadata: u16,
    /// Bytes per block (2^LBADS; 0 if LBADS is below 9: not usable).
    pub block: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Namespace {
    /// Size, blocks.
    pub size: u64,
    pub capacity: u64,
    pub used: u64,
    /// The format in use.
    pub format: LbaFormat,
    /// Metadata at the end of each block (extended LBA) rather than apart.
    pub extended: bool,
    pub formats: Vec<LbaFormat>,
}

impl Namespace {
    /// `None` for a short page, an inactive namespace (all zero) or a
    /// format index past the table.
    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < IDENTIFY_LEN {
            return None;
        }
        let size = le64(b, 0);
        if size == 0 {
            return None;
        }
        let count = usize::from(b[25]) + 1;
        let formats: Vec<LbaFormat> = (0..count.min(64))
            .map(|i| {
                let o = 128 + 4 * i;
                let lbads = b[o + 2];
                LbaFormat {
                    metadata: le16(b, o),
                    block: if (9..32).contains(&lbads) { 1 << lbads } else { 0 },
                }
            })
            .collect();
        // FLBAS: bits 3:0, and bits 6:5 above them when there are more than 16.
        let flbas = b[26];
        let index = usize::from(flbas & 0xf) | if count > 16 { usize::from(flbas >> 5 & 3) << 4 } else { 0 };
        let format = *formats.get(index)?;
        Some(Namespace {
            size,
            capacity: le64(b, 8),
            used: le64(b, 16),
            format,
            extended: flbas & 0x10 != 0,
            formats,
        })
    }

    /// 512-byte blocks without metadata: what the store and the
    /// installer can use as they are (docs/disk-health.md §3).
    pub fn plain_512(&self) -> bool {
        self.format.block == 512 && self.format.metadata == 0
    }
}

/// Active Namespace ID list (CNS 02h): the NSIDs in it, ascending, up to
/// the first 0.
pub fn active_namespaces(b: &[u8]) -> Vec<u32> {
    b.as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .take_while(|&n| n != 0)
        .collect()
}
