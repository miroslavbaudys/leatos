//! Snappy's raw format (github.com/google/snappy, `format_description.txt`):
//! the length as a varint, then literals and copies of what came before. A
//! USW Flex compresses its reports with it (firmware 7.6.11, 2026).

use crate::packet::Error;
use alloc::vec::Vec;

/// At most `max` bytes; exactly as many as the data says.
pub fn decompress(src: &[u8], max: usize) -> Result<Vec<u8>, Error> {
    let (mut len, mut at) = (0u64, 0);
    loop {
        let b = *src.get(at).ok_or(Error::Malformed)?;
        if at >= 5 {
            return Err(Error::Malformed);
        }
        len |= u64::from(b & 0x7f) << (7 * at);
        at += 1;
        if b & 0x80 == 0 {
            break;
        }
    }
    let len = usize::try_from(len).map_err(|_| Error::TooLarge)?;
    if len > max {
        return Err(Error::TooLarge);
    }
    // At best 64 bytes from 3: no memory for a length that cannot be true.
    if len > src.len() * 22 {
        return Err(Error::Malformed);
    }
    let mut out = Vec::with_capacity(len);
    let mut rest = src.get(at..).unwrap_or_default();
    // The next `n` bytes, little endian.
    fn number(rest: &mut &[u8], n: usize) -> Result<usize, Error> {
        let (b, r) = rest.split_at_checked(n).ok_or(Error::Malformed)?;
        *rest = r;
        Ok(b.iter().rev().fold(0, |v, &b| v << 8 | usize::from(b)))
    }
    while !rest.is_empty() {
        let tag = number(&mut rest, 1)?;
        let (n, back) = match tag & 3 {
            0 => {
                let n = match tag >> 2 {
                    n @ 0..60 => n,
                    n => number(&mut rest, n - 59)?,
                };
                let (lit, r) = rest.split_at_checked(n + 1).ok_or(Error::Malformed)?;
                if lit.len() > len - out.len() {
                    return Err(Error::Malformed);
                }
                out.extend_from_slice(lit);
                rest = r;
                continue;
            }
            1 => ((tag >> 2 & 7) + 4, (tag >> 5) << 8 | number(&mut rest, 1)?),
            2 => ((tag >> 2) + 1, number(&mut rest, 2)?),
            _ => ((tag >> 2) + 1, number(&mut rest, 4)?),
        };
        if back == 0 || back > out.len() || n > len - out.len() {
            return Err(Error::Malformed);
        }
        // Byte by byte: a copy may read what it writes.
        for i in out.len() - back..out.len() - back + n {
            out.push(out[i]);
        }
    }
    if out.len() == len { Ok(out) } else { Err(Error::Malformed) }
}

/// For tests and tools, as a device does: not well compressed, with literals
/// and copies of each kind but the one with 4 bytes.
pub fn compress(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut n = data.len();
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
    let literal = |out: &mut Vec<u8>, lit: &[u8]| {
        for l in lit.chunks(0x1_0000) {
            match l.len() - 1 {
                n @ 0..60 => out.push((n as u8) << 2),
                n @ 60..256 => out.extend([60 << 2, n as u8]),
                n => out.extend([61 << 2, n as u8, (n >> 8) as u8]),
            }
            out.extend_from_slice(l);
        }
    };
    // Where four bytes with this hash were last, plus one.
    let mut last = alloc::vec![0usize; 4096];
    let (mut at, mut from) = (0, 0);
    while let Some(four) = data.get(at..at + 4) {
        let h = four.iter().fold(0u32, |h, &b| (h ^ u32::from(b)).wrapping_mul(0x0100_0193)) as usize >> 7 & 4095;
        let before = core::mem::replace(&mut last[h], at + 1);
        if before == 0 || at + 1 - before > 0xffff || data.get(before - 1..before + 3) != Some(four) {
            at += 1;
            continue;
        }
        let back = at + 1 - before;
        let same = (0..64).take_while(|i| at + i < data.len() && data[at + i] == data[at + i - back]).count();
        literal(&mut out, &data[from..at]);
        if same < 12 && back < 2048 {
            out.extend([1 | (same as u8 - 4) << 2 | ((back >> 8) as u8) << 5, back as u8]);
        } else {
            out.extend([2 | (same as u8 - 1) << 2, back as u8, (back >> 8) as u8]);
        }
        at += same;
        from = at;
    }
    literal(&mut out, &data[from..]);
    out
}
