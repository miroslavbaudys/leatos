//! Master Boot Record: find the store partition and the data partition.

use crate::SECTOR;

/// MBR partition type of the leatos store ("non-FS data").
pub const STORE_PARTITION_TYPE: u8 = 0xda;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Partition {
    /// 0..=3, the primary partition entry.
    pub index: u8,
    pub kind: u8,
    pub first_lba: u32,
    pub sectors: u32,
}

/// The four primary partition entries (`None` for unused ones), or `None`
/// if `mbr` is not a boot sector (`55 aa` signature).
pub fn partitions(mbr: &[u8]) -> Option<[Option<Partition>; 4]> {
    if mbr.len() < SECTOR || mbr[510..512] != [0x55, 0xaa] {
        return None;
    }
    let mut out = [None; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        let e = &mbr[446 + 16 * i..446 + 16 * (i + 1)];
        let p = Partition {
            index: i as u8,
            kind: e[4],
            first_lba: crate::le32(e, 8),
            sectors: crate::le32(e, 12),
        };
        if p.kind != 0 && p.sectors != 0 && p.first_lba != 0 {
            *slot = Some(p);
        }
    }
    Some(out)
}

/// The first primary partition of type [`STORE_PARTITION_TYPE`].
pub fn find_store(mbr: &[u8]) -> Option<Partition> {
    partitions(mbr)?
        .into_iter()
        .flatten()
        .find(|p| p.kind == STORE_PARTITION_TYPE)
}

/// The data partition (docs/data-partition.md §2): the first entry of
/// type [`STORE_PARTITION_TYPE`] after the store's, starting at or after
/// the store's end. Its header still has to name the store's ID.
pub fn find_data(mbr: &[u8]) -> Option<Partition> {
    let parts = partitions(mbr)?;
    let store = find_store(mbr)?;
    let store_end = store.first_lba as u64 + store.sectors as u64;
    parts
        .into_iter()
        .flatten()
        .filter(|p| p.index > store.index && p.kind == STORE_PARTITION_TYPE)
        .find(|p| p.first_lba as u64 >= store_end)
}

/// `mbr` with primary entry `index` (0..=3) set to an LBA-only partition
/// (CHS fields "use LBA", not bootable), the other entries and the boot
/// code unchanged; `None` if `mbr` is not a boot sector or `index` > 3.
pub fn with_partition(mbr: &[u8], index: u8, kind: u8, first_lba: u32, sectors: u32) -> Option<[u8; SECTOR]> {
    partitions(mbr)?;
    if index > 3 {
        return None;
    }
    let mut out = [0; SECTOR];
    out.copy_from_slice(&mbr[..SECTOR]);
    let e = &mut out[446 + 16 * index as usize..446 + 16 * (index as usize + 1)];
    e[0] = 0;
    e[1..4].copy_from_slice(&[0xfe, 0xff, 0xff]);
    e[4] = kind;
    e[5..8].copy_from_slice(&[0xfe, 0xff, 0xff]);
    e[8..12].copy_from_slice(&first_lba.to_le_bytes());
    e[12..16].copy_from_slice(&sectors.to_le_bytes());
    Some(out)
}
