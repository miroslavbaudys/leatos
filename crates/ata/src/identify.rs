//! IDENTIFY DEVICE (ATA8-ACS / ACS-4 §7.12.7): what the health report
//! needs of it.

use alloc::string::String;

/// Word `i` of a 512-byte IDENTIFY sector.
fn word(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[2 * i], b[2 * i + 1]])
}

/// Words 83, 84, 86, 87 hold something only when bits 15:14 are 01.
fn checked(w: u16) -> u16 {
    if w & 0xc000 == 0x4000 { w } else { 0 }
}

/// Words 82, 85 (and 76) hold something only when not 0 / FFFFh.
fn set(w: u16) -> u16 {
    if w == 0 || w == 0xffff { 0 } else { w }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub model: String,
    pub serial: String,
    pub firmware: String,
    /// User-addressable sectors (LBA48 or LBA28 count).
    pub sectors: u64,
    pub lba48: bool,
    /// Word 217 = 1: no rotation (an SSD); `None` if not reported.
    pub ssd: Option<bool>,
    pub trim: bool,
    pub smart_supported: bool,
    pub smart_enabled: bool,
    /// General Purpose Logging (READ LOG EXT).
    pub gpl: bool,
    pub self_test: bool,
    /// Negotiated SATA generation: 1 = 1.5, 2 = 3, 3 = 6 Gb/s.
    pub sata_gen: Option<u8>,
    /// Word 255's integrity checksum, when the disk has one (A5h).
    pub checksum_ok: Option<bool>,
}

/// An ATA string: two characters per word, the first in the high byte.
fn text(b: &[u8], from: usize, to: usize) -> String {
    let s: String = (from..to)
        .flat_map(|i| [(word(b, i) >> 8) as u8, word(b, i) as u8])
        .map(|c| if c.is_ascii_graphic() || c == b' ' { c as char } else { '?' })
        .collect();
    String::from(s.trim())
}

/// `None` if `b` is shorter than a sector.
pub fn parse(b: &[u8]) -> Option<Identity> {
    if b.len() < 512 {
        return None;
    }
    let b = &b[..512];
    let w = |i| word(b, i);
    let lba48 = checked(w(83)) & (1 << 10) != 0;
    let sectors = if lba48 {
        (0..4).fold(0u64, |acc, i| acc | (w(100 + i) as u64) << (16 * i))
    } else {
        w(60) as u64 | (w(61) as u64) << 16
    };
    let rotation = w(217);
    let sata_gen = match (set(w(76)), (w(77) >> 1) & 7) {
        (0, _) | (_, 0) => None,
        (_, g) => Some(g as u8),
    };
    let checksum_ok = (w(255) & 0xff == 0xa5).then(|| b.iter().fold(0u8, |a, &x| a.wrapping_add(x)) == 0);
    Some(Identity {
        model: text(b, 27, 47),
        serial: text(b, 10, 20),
        firmware: text(b, 23, 27),
        sectors,
        lba48,
        ssd: match rotation {
            1 => Some(true),
            0 | 0xffff => None,
            _ => Some(false),
        },
        trim: w(169) & 1 != 0,
        smart_supported: set(w(82)) & 1 != 0,
        smart_enabled: set(w(85)) & 1 != 0,
        gpl: checked(w(84)) & (1 << 5) != 0,
        self_test: checked(w(84)) & (1 << 1) != 0,
        sata_gen,
        checksum_ok,
    })
}
