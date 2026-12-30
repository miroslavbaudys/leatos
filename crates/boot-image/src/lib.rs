//! Kernel images for the in-RAM upgrade (`kernel/src/upgrade.rs`): a new
//! leatos kernel arrives as an ELF file, is checked and laid out flat
//! here, and the arch backend copies it into place and enters it the way
//! a Multiboot2 loader would.
//!
//! - [`parse`]: validate an ELF64 executable (machine, loadable segments,
//!   entry point) into a [`LoadPlan`]
//! - [`LoadPlan::rebase`]: move a position-independent kernel (`ET_DYN`,
//!   docs/uefi-and-pie.md) to another load address; it relocates itself
//! - [`LoadPlan::flatten`]: the memory image `[lo, hi)` (file bytes +
//!   zeroed `.bss`), ready for one `memmove`
//! - [`multiboot2`]: find the header in an image; build boot information
//! - [`efi`]: the UEFI loader's decisions (memory map, where the kernel goes)
//! - [`ram`]: free RAM, the staging area and the persistent log in it
//! - [`x86`]: identity page tables for entering a kernel from long mode
//! - [`crc32`]: integrity check of an upload
//!
//! `#![no_std]` + `alloc`, sans-IO, no unsafe: bytes in, plans and bytes out.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

/// The longest command line the kernel keeps, in bytes: it cuts a longer one
/// at a space and says so; the loaders and `build-image.sh` warn or refuse.
pub const MAX_CMDLINE: usize = 1024;

pub mod efi;
pub mod multiboot2;
pub mod place;
pub mod ram;
pub mod x86;

use alloc::vec::Vec;

pub const EM_X86_64: u16 = 0x3e;
pub const EM_AARCH64: u16 = 0xb7;
const PT_LOAD: u32 = 1;
const ET_EXEC: u16 = 2;
/// A position-independent kernel (docs/uefi-and-pie.md): loadable at its
/// link address or, with [`LoadPlan::rebase`], elsewhere; it relocates
/// itself.
const ET_DYN: u16 = 3;
/// Smallest alignment a rebased image keeps (one page), whatever its
/// program headers say.
pub const MIN_ALIGN: u64 = 4096;
const MAX_SEGMENTS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    NotElf64,
    WrongMachine(u16),
    NotExecutable,
    BadProgramHeaders,
    NoLoadableSegment,
    /// A segment lies outside the allowed physical range.
    SegmentOutOfRange { paddr: u64, memsz: u64 },
    SegmentOutsideFile,
    EntryOutsideImage(u64),
    TooManySegments,
    /// [`LoadPlan::rebase`] of an image that is not position independent.
    NotRelocatable,
    /// [`LoadPlan::rebase`] by an offset that breaks the image's alignment.
    Misaligned { lo: u64, align: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    /// Physical load address.
    pub paddr: u64,
    pub offset: usize,
    pub filesz: usize,
    pub memsz: usize,
}

/// Where the image goes: `[lo, hi)` physical, entered at `entry`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadPlan {
    pub lo: u64,
    pub hi: u64,
    pub entry: u64,
    pub segments: Vec<Segment>,
    /// `ET_DYN`: may be moved with [`LoadPlan::rebase`].
    pub relocatable: bool,
    /// The largest `p_align` of the loadable segments, at least
    /// [`MIN_ALIGN`]: a move must be a multiple of it.
    pub align: u64,
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// Validate a little-endian ELF64 executable (`ET_EXEC`, or `ET_DYN`: a
/// position-independent kernel) for `machine`. An `ET_EXEC` kernel's
/// loadable segments must all lie inside `[min_addr, max_addr)`
/// (physical); a position-independent one's link addresses are not where
/// it goes (a Pi's RAM below 1 GiB, linked at 0x4020_0000): [`LoadPlan::rebase`]
/// checks the place it is moved to.
pub fn parse(elf: &[u8], machine: u16, min_addr: u64, max_addr: u64) -> Result<LoadPlan, Error> {
    // e_ident: magic, ELFCLASS64 (2), ELFDATA2LSB (1).
    if elf.len() < 64 || elf[..4] != *b"\x7fELF" || elf[4] != 2 || elf[5] != 1 {
        return Err(Error::NotElf64);
    }
    let m = u16_at(elf, 18).ok_or(Error::NotElf64)?;
    if m != machine {
        return Err(Error::WrongMachine(m));
    }
    let relocatable = match u16_at(elf, 16) {
        Some(ET_EXEC) => false,
        Some(ET_DYN) => true,
        _ => return Err(Error::NotExecutable),
    };
    let entry = u64_at(elf, 24).ok_or(Error::NotElf64)?;
    let phoff = u64_at(elf, 32).ok_or(Error::BadProgramHeaders)? as usize;
    let phentsize = u16_at(elf, 54).ok_or(Error::BadProgramHeaders)? as usize;
    let phnum = u16_at(elf, 56).ok_or(Error::BadProgramHeaders)? as usize;
    if phentsize < 56 || phnum == 0 {
        return Err(Error::BadProgramHeaders);
    }
    let end = phnum
        .checked_mul(phentsize)
        .and_then(|n| n.checked_add(phoff))
        .ok_or(Error::BadProgramHeaders)?;
    if end > elf.len() {
        return Err(Error::BadProgramHeaders);
    }
    let mut segments = Vec::new();
    let mut align = MIN_ALIGN;
    for i in 0..phnum {
        let ph = &elf[phoff + i * phentsize..phoff + (i + 1) * phentsize];
        if u32_at(ph, 0) != Some(PT_LOAD) {
            continue;
        }
        let offset = u64_at(ph, 8).ok_or(Error::BadProgramHeaders)?;
        let paddr = u64_at(ph, 24).ok_or(Error::BadProgramHeaders)?;
        let filesz = u64_at(ph, 32).ok_or(Error::BadProgramHeaders)?;
        let memsz = u64_at(ph, 40).ok_or(Error::BadProgramHeaders)?;
        if memsz == 0 {
            continue;
        }
        if filesz > memsz || offset.checked_add(filesz).is_none_or(|e| e > elf.len() as u64) {
            return Err(Error::SegmentOutsideFile);
        }
        let seg_end = paddr.checked_add(memsz);
        if seg_end.is_none() || !relocatable && (paddr < min_addr || seg_end.is_some_and(|e| e > max_addr)) {
            return Err(Error::SegmentOutOfRange { paddr, memsz });
        }
        if segments.len() == MAX_SEGMENTS {
            return Err(Error::TooManySegments);
        }
        // p_align: 0 or 1 = none, else a power of two (ELF); anything else
        // or absurdly large is refused rather than trusted.
        let a = u64_at(ph, 48).ok_or(Error::BadProgramHeaders)?;
        if a > 1 && (!a.is_power_of_two() || a > 1 << 30) {
            return Err(Error::BadProgramHeaders);
        }
        align = align.max(a);
        segments.push(Segment {
            paddr,
            offset: offset as usize,
            filesz: filesz as usize,
            memsz: memsz as usize,
        });
    }
    let lo = segments.iter().map(|s| s.paddr).min().ok_or(Error::NoLoadableSegment)?;
    let hi = segments.iter().map(|s| s.paddr + s.memsz as u64).max().unwrap_or(lo);
    // The entry must be inside a segment that has file contents.
    if !segments
        .iter()
        .any(|s| entry >= s.paddr && entry < s.paddr + s.filesz as u64)
    {
        return Err(Error::EntryOutsideImage(entry));
    }
    Ok(LoadPlan {
        lo,
        hi,
        entry,
        segments,
        relocatable,
        align,
    })
}

impl LoadPlan {
    pub fn len(&self) -> usize {
        (self.hi - self.lo) as usize
    }

    pub fn is_empty(&self) -> bool {
        self.hi == self.lo
    }

    /// The same image loaded at `lo` instead: every segment and the entry
    /// moved by the same offset. Only for a position-independent image
    /// (it applies its own relocations when it starts), only by a multiple
    /// of its alignment, and the moved image must lie in
    /// `[min_addr, max_addr)` like [`parse`] requires.
    pub fn rebase(&self, lo: u64, min_addr: u64, max_addr: u64) -> Result<LoadPlan, Error> {
        if !self.relocatable {
            return Err(Error::NotRelocatable);
        }
        if lo % self.align != self.lo % self.align {
            return Err(Error::Misaligned { lo, align: self.align });
        }
        let len = self.hi - self.lo;
        let hi = lo.checked_add(len);
        if lo < min_addr || hi.is_none_or(|h| h > max_addr) {
            return Err(Error::SegmentOutOfRange { paddr: lo, memsz: len });
        }
        let at = |a: u64| a - self.lo + lo;
        Ok(LoadPlan {
            lo,
            hi: lo + len,
            entry: at(self.entry),
            segments: self
                .segments
                .iter()
                .map(|s| Segment { paddr: at(s.paddr), ..*s })
                .collect(),
            relocatable: true,
            align: self.align,
        })
    }

    /// Write the memory image of `elf` into `out` (exactly [`Self::len`]
    /// bytes): segment contents at `paddr - lo`, everything else zero
    /// (gaps between segments and `.bss`).
    pub fn flatten(&self, elf: &[u8], out: &mut [u8]) {
        assert_eq!(out.len(), self.len(), "flatten: wrong output size");
        out.fill(0);
        for s in &self.segments {
            let at = (s.paddr - self.lo) as usize;
            out[at..at + s.filesz].copy_from_slice(&elf[s.offset..s.offset + s.filesz]);
        }
    }
}

/// `CRC_TABLES[k][b]`: the CRC state after byte `b` and `k` zero bytes.
static CRC_TABLES: [[u32; 256]; 8] = crc_tables();

const fn crc_tables() -> [[u32; 256]; 8] {
    let mut t = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            c = if c & 1 != 0 { c >> 1 ^ 0xedb8_8320 } else { c >> 1 };
            bit += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut k = 1;
    while k < 8 {
        let mut i = 0;
        while i < 256 {
            let c = t[k - 1][i];
            t[k][i] = c >> 8 ^ t[0][(c & 0xff) as usize];
            i += 1;
        }
        k += 1;
    }
    t
}

/// CRC-32 (IEEE 802.3, as `crc32`/zlib); incremental: pass the previous
/// result as `crc` (start with 0). Eight bytes a step from tables: the
/// store checks whole kernel slots (6 MB) in the services task.
pub fn crc32(crc: u32, data: &[u8]) -> u32 {
    let t = &CRC_TABLES;
    let mut c = !crc;
    let (words, rest) = data.as_chunks::<8>();
    for w in words {
        let [a, b, d, e] = (c ^ u32::from_le_bytes([w[0], w[1], w[2], w[3]])).to_le_bytes();
        c = t[7][a as usize]
            ^ t[6][b as usize]
            ^ t[5][d as usize]
            ^ t[4][e as usize]
            ^ t[3][w[4] as usize]
            ^ t[2][w[5] as usize]
            ^ t[1][w[6] as usize]
            ^ t[0][w[7] as usize];
    }
    for &b in rest {
        c = c >> 8 ^ t[0][((c ^ u32::from(b)) & 0xff) as usize];
    }
    !c
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// A minimal ELF64 with the given (paddr, file bytes, memsz) segments.
    pub(crate) fn elf(machine: u16, entry: u64, segs: &[(u64, &[u8], u64)]) -> Vec<u8> {
        let phoff = 64;
        let data_start = phoff + 56 * segs.len();
        let mut f = vec![0u8; data_start];
        f[..4].copy_from_slice(b"\x7fELF");
        f[4] = 2;
        f[5] = 1;
        f[6] = 1;
        f[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        f[18..20].copy_from_slice(&machine.to_le_bytes());
        f[24..32].copy_from_slice(&entry.to_le_bytes());
        f[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
        f[54..56].copy_from_slice(&56u16.to_le_bytes());
        f[56..58].copy_from_slice(&(segs.len() as u16).to_le_bytes());
        for (i, (paddr, bytes, memsz)) in segs.iter().enumerate() {
            let off = f.len() as u64;
            f.extend_from_slice(bytes);
            let ph = phoff + i * 56;
            f[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            f[ph + 8..ph + 16].copy_from_slice(&off.to_le_bytes());
            f[ph + 16..ph + 24].copy_from_slice(&paddr.to_le_bytes());
            f[ph + 24..ph + 32].copy_from_slice(&paddr.to_le_bytes());
            f[ph + 32..ph + 40].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
            f[ph + 40..ph + 48].copy_from_slice(&memsz.to_le_bytes());
        }
        f
    }

    const MIB: u64 = 1 << 20;

    #[test]
    fn parses_and_flattens_with_gap_and_bss() {
        let f = elf(EM_X86_64, MIB, &[(MIB, b"code", 4), (MIB + 0x1000, b"data", 0x10)]);
        let p = parse(&f, EM_X86_64, MIB, 16 * MIB).unwrap();
        assert_eq!((p.lo, p.hi, p.entry), (MIB, MIB + 0x1010, MIB));
        let mut out = vec![0xaa; p.len()];
        p.flatten(&f, &mut out);
        assert_eq!(&out[..4], b"code");
        assert!(out[4..0x1000].iter().all(|&b| b == 0), "gap zeroed");
        assert_eq!(&out[0x1000..0x1004], b"data");
        assert!(out[0x1004..].iter().all(|&b| b == 0), "bss zeroed");
    }

    #[test]
    fn rejects_bad_images() {
        let good = elf(EM_X86_64, MIB, &[(MIB, b"code", 4)]);
        assert_eq!(parse(&good[..10], EM_X86_64, 0, u64::MAX), Err(Error::NotElf64));
        assert_eq!(parse(&good, EM_AARCH64, 0, u64::MAX), Err(Error::WrongMachine(EM_X86_64)));
        assert!(matches!(
            parse(&good, EM_X86_64, 2 * MIB, u64::MAX),
            Err(Error::SegmentOutOfRange { .. })
        ));
        assert!(matches!(
            parse(&good, EM_X86_64, 0, MIB + 2),
            Err(Error::SegmentOutOfRange { .. })
        ));
        let bad_entry = elf(EM_X86_64, 5 * MIB, &[(MIB, b"code", 4)]);
        assert_eq!(parse(&bad_entry, EM_X86_64, 0, u64::MAX), Err(Error::EntryOutsideImage(5 * MIB)));
        let mut truncated = good.clone();
        truncated.truncate(good.len() - 2);
        assert_eq!(parse(&truncated, EM_X86_64, 0, u64::MAX), Err(Error::SegmentOutsideFile));
        let mut pie = good.clone();
        pie[16] = 3; // ET_DYN: a position-independent kernel, same layout
        let (p, g) = (parse(&pie, EM_X86_64, 0, u64::MAX).unwrap(), parse(&good, EM_X86_64, 0, u64::MAX).unwrap());
        assert!(p.relocatable && !g.relocatable);
        assert_eq!((p.lo, p.hi, p.entry, &p.segments), (g.lo, g.hi, g.entry, &g.segments));
        // Linked outside the range: only where it is moved to counts
        // (rebase), the link address does not.
        assert!(parse(&pie, EM_X86_64, 2 * MIB, u64::MAX).is_ok());
        assert!(parse(&pie, EM_X86_64, 0, MIB + 2).is_ok());
        for t in [1u8, 4] {
            // ET_REL, ET_CORE
            let mut no_exec = good.clone();
            no_exec[16] = t;
            assert_eq!(parse(&no_exec, EM_X86_64, 0, u64::MAX), Err(Error::NotExecutable));
        }
    }

    #[test]
    fn rebase_moves_only_relocatable_images() {
        const MIB: u64 = 1 << 20;
        let mut f = elf(EM_X86_64, MIB + 2, &[(MIB, b"code", 4), (MIB + 0x3000, b"da", 0x2000)]);
        let fixed = parse(&f, EM_X86_64, MIB, 64 * MIB).unwrap();
        assert_eq!(fixed.rebase(16 * MIB, MIB, 64 * MIB), Err(Error::NotRelocatable));

        f[16] = 3; // ET_DYN
        let pie = parse(&f, EM_X86_64, MIB, 64 * MIB).unwrap();
        assert_eq!(pie.align, MIN_ALIGN);
        let moved = pie.rebase(17 * MIB, MIB, 64 * MIB).unwrap();
        assert_eq!((moved.lo, moved.hi, moved.entry), (17 * MIB, 17 * MIB + 0x5000, 17 * MIB + 2));
        assert_eq!(moved.segments[1].paddr, 17 * MIB + 0x3000);
        assert_eq!(moved.segments[1].memsz, pie.segments[1].memsz);
        // Same bytes, just elsewhere.
        let (mut a, mut b) = (vec![0u8; pie.len()], vec![0u8; moved.len()]);
        pie.flatten(&f, &mut a);
        moved.flatten(&f, &mut b);
        assert_eq!(a, b);
        // Back to where it was linked: identical.
        assert_eq!(moved.rebase(MIB, MIB, 64 * MIB).unwrap(), pie);

        assert_eq!(pie.rebase(17 * MIB + 0x800, MIB, 64 * MIB), Err(Error::Misaligned { lo: 17 * MIB + 0x800, align: MIN_ALIGN }));
        assert!(matches!(pie.rebase(64 * MIB - 0x4000, MIB, 64 * MIB), Err(Error::SegmentOutOfRange { .. })));
        assert!(matches!(pie.rebase(0, MIB, 64 * MIB), Err(Error::SegmentOutOfRange { .. })));
        assert!(matches!(pie.rebase(!0xfff, 0, u64::MAX), Err(Error::SegmentOutOfRange { .. })));
    }

    #[test]
    fn segment_alignment_is_kept() {
        const MIB: u64 = 1 << 20;
        let mut f = elf(EM_X86_64, MIB, &[(MIB, b"code", 4)]);
        f[16] = 3;
        let p_align = 64 + 48;
        f[p_align..p_align + 8].copy_from_slice(&(2 * MIB).to_le_bytes());
        let pie = parse(&f, EM_X86_64, MIB, 64 * MIB).unwrap();
        assert_eq!(pie.align, 2 * MIB);
        assert!(pie.rebase(5 * MIB, MIB, 64 * MIB).is_ok()); // offset 4 MiB
        assert!(matches!(pie.rebase(4 * MIB, MIB, 64 * MIB), Err(Error::Misaligned { .. })));
        f[p_align..p_align + 8].copy_from_slice(&3u64.to_le_bytes());
        assert_eq!(parse(&f, EM_X86_64, MIB, 64 * MIB), Err(Error::BadProgramHeaders));
    }

    #[test]
    fn crc32_matches_reference() {
        assert_eq!(crc32(0, b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(crc32(0, b"12345"), b"6789"), 0xcbf4_3926);
        assert_eq!(crc32(0, b""), 0);
    }

    /// The tables against the bitwise definition: every length around the
    /// 8-byte step, and every split point.
    #[test]
    fn crc32_matches_the_bitwise_one() {
        fn bitwise(data: &[u8]) -> u32 {
            let mut c = !0u32;
            for &b in data {
                c ^= u32::from(b);
                for _ in 0..8 {
                    c = if c & 1 != 0 { c >> 1 ^ 0xedb8_8320 } else { c >> 1 };
                }
            }
            !c
        }
        let data: Vec<u8> = (0..300u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        for n in 0..data.len() {
            assert_eq!(crc32(0, &data[..n]), bitwise(&data[..n]), "length {n}");
            assert_eq!(crc32(crc32(0, &data[..n]), &data[n..]), bitwise(&data), "split at {n}");
        }
    }
}
