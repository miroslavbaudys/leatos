//! x86_64 page tables for entering a kernel from long mode (the in-RAM
//! upgrade's `kexec` and the UEFI loader both jump through `kexec.S`).

/// Bytes [`identity_map_4g`] writes: PML4, PDPT and 4 page directories.
pub const IDENTITY_TABLES: usize = 6 * 4096;

/// Identity map of 0..4 GiB with 2 MiB pages, present, writable and
/// executable (no NX), into `tables` (at least [`IDENTITY_TABLES`] bytes,
/// at physical address `base`, 4 KiB aligned). CR3 = `base`.
pub fn identity_map_4g(tables: &mut [u8], base: u64) {
    let tables = &mut tables[..IDENTITY_TABLES];
    tables.fill(0);
    let put = |t: &mut [u8], i: usize, v: u64| t[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    put(tables, 0, (base + 0x1000) | 3); // PML4[0] -> PDPT
    for i in 0..4 {
        put(&mut tables[0x1000..], i, (base + 0x2000 + i as u64 * 0x1000) | 3);
    }
    for i in 0..2048 {
        put(&mut tables[0x2000..], i, ((i as u64) << 21) | 0x83);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn maps_low_4_gib_identity() {
        let mut t = vec![0xffu8; IDENTITY_TABLES + 8];
        identity_map_4g(&mut t, 0x10_0000);
        let at = |o: usize| u64::from_le_bytes(t[o..o + 8].try_into().unwrap());
        assert_eq!(at(0), 0x10_1000 | 3);
        assert_eq!(at(8), 0, "PML4[1] empty");
        assert_eq!(at(0x1000 + 3 * 8), 0x10_5000 | 3);
        assert_eq!(at(0x2000), 0x83);
        assert_eq!(at(0x2000 + 2047 * 8), (2047 << 21) | 0x83);
        assert_eq!(t[IDENTITY_TABLES], 0xff, "nothing past the tables");
    }
}
