//! The data partition (docs/data-partition.md): p3, after the store, for
//! things too big or written too often for the store (the blocklist set,
//! the log). Expendable: the router runs without it.
//!
//! - [`DataLayout`]: the header, in two copies (sectors 0 and 1); the
//!   valid copy with the higher generation wins, and a rewrite goes to the
//!   other copy, so a torn write never loses both.
//! - Blob areas ([`AreaKind::Blob`]): two slots holding the store's
//!   records unchanged ([`DataArea::blob`] gives the store's [`Area`], so
//!   [`AreaState`](crate::AreaState) reads and plans them).
//! - Ring areas ([`AreaKind::Ring`], [`Ring`]): append-only batches in
//!   1 MiB blocks, oldest block reused first. [`RingScan`] finds the
//!   newest block from each block's first sector, [`walk_block`] the
//!   batches in a block, [`RingHead::find`] where the next batch goes,
//!   [`RingHead::plan_append`] the writes.

use crate::{Area, Error, SECTOR, crc32, le16, le32, le64, seal_sector, sector_crc_ok};
use alloc::vec;
use alloc::vec::Vec;

pub const DATA_MAGIC: [u8; 8] = *b"LEATDATA";
pub const DATA_LAYOUT_VERSION: u16 = 1;
pub const DATA_MAX_AREAS: usize = 16;
const AREAS_AT: usize = 24;
const AREA_LEN: usize = 16;
const STORE_ID_AT: usize = AREAS_AT + AREA_LEN * DATA_MAX_AREAS; // 280
const KINDS_AT: usize = 288;
const GENERATION_AT: usize = 304;
const FORMAT_ID_AT: usize = 312;

/// Sectors per ring block: 1 MiB.
pub const BLOCK_SECTORS: u32 = 2048;
/// Smallest partition used: 16 MiB.
pub const DATA_MIN_SECTORS: u64 = 16 << 11;
/// From this size on, [`DataLayout::standard`] uses its full sizes.
const FULL_SECTORS: u64 = 256 << 11;
/// The area of the traffic history (docs/traffic.md): two slots of 2 MiB.
pub const TRAFFIC_AREA: &str = "traffic";
pub const TRAFFIC_SLOT_SECTORS: u32 = 2 * BLOCK_SECTORS;
/// The area of the Wi-Fi clients' history (docs/unifi-devices.md §23), as big.
pub const CLIENTS_AREA: &str = "clients";
pub const CLIENTS_SLOT_SECTORS: u32 = 2 * BLOCK_SECTORS;
/// The area of how busy the Wi-Fi channels were (docs/unifi-devices.md §28):
/// two slots of 1 MiB.
pub const AIR_AREA: &str = "air";
pub const AIR_SLOT_SECTORS: u32 = BLOCK_SECTORS;
/// The area of what went through the UniFi devices (docs/unifi-devices.md
/// §31): two slots of 3 MiB.
pub const FLOWS_AREA: &str = "flows";
pub const FLOWS_SLOT_SECTORS: u32 = 3 * BLOCK_SECTORS;
/// The first area starts at 1 MiB; sectors 0 and 1 hold the header.
const FIRST_AREA: u32 = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AreaKind {
    /// Two slots of the store's records: things replaced whole.
    Blob,
    /// Append-only batches: logs, metrics.
    Ring,
}

impl AreaKind {
    fn code(self) -> u8 {
        match self {
            AreaKind::Blob => 1,
            AreaKind::Ring => 2,
        }
    }

    fn from_code(c: u8) -> Option<Self> {
        match c {
            1 => Some(AreaKind::Blob),
            2 => Some(AreaKind::Ring),
            _ => None,
        }
    }
}

/// One area of the data partition. The header's size field is the slot
/// size for a blob (as in the store) and the whole size for a ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataArea {
    pub kind: AreaKind,
    /// Name and first sector; `slot_sectors` is the header's size field.
    area: Area,
}

impl DataArea {
    /// A blob: two slots of `slot_sectors` each, from `first`.
    pub fn blob(name: &str, first: u32, slot_sectors: u32) -> Result<Self, Error> {
        Ok(DataArea { kind: AreaKind::Blob, area: Area::new(name, first, slot_sectors)? })
    }

    /// A ring of `sectors` (whole blocks, at least two) from `first`.
    pub fn ring(name: &str, first: u32, sectors: u32) -> Result<Self, Error> {
        Ok(DataArea { kind: AreaKind::Ring, area: Area::new(name, first, sectors)? })
    }

    /// The same area from sector `first` on.
    pub(crate) fn at(&self, first: u32) -> Self {
        let mut a = *self;
        a.area.first = first;
        a
    }

    pub fn name(&self) -> &str {
        self.area.name()
    }

    pub fn first(&self) -> u32 {
        self.area.first
    }

    /// Sectors it takes.
    pub fn sectors(&self) -> u64 {
        match self.kind {
            AreaKind::Blob => 2 * self.area.slot_sectors as u64,
            AreaKind::Ring => self.area.slot_sectors as u64,
        }
    }

    /// One past its last sector.
    pub fn end(&self) -> u64 {
        self.area.first as u64 + self.sectors()
    }

    /// As a store area (slots A and B), for a blob.
    pub fn as_blob(&self) -> Option<&Area> {
        (self.kind == AreaKind::Blob).then_some(&self.area)
    }

    /// As a ring of the format `format_id`, for a ring.
    fn as_ring(&self, format_id: u64) -> Option<Ring> {
        (self.kind == AreaKind::Ring).then(|| Ring {
            name: *self.area.name_bytes(),
            format_id,
            first: self.area.first,
            blocks: self.area.slot_sectors / BLOCK_SECTORS,
        })
    }
}

/// The header of a data partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataLayout {
    /// Partition size in sectors when formatted.
    pub sectors: u64,
    areas: Vec<DataArea>,
    /// The store this partition belongs to (its [`Layout::id`](crate::Layout::id)).
    pub store_id: u64,
    /// Higher = newer copy of the header.
    pub generation: u64,
    /// Which format this is: random, new each time the partition is
    /// formatted ([`DataLayout::with_format_id`]), and in every batch of
    /// its rings. 0: formatted before there was one, or only planned.
    pub format_id: u64,
}

impl DataLayout {
    /// A layout with these areas, checked: names unique, every area after
    /// the header sectors and inside the partition, no overlaps, slots of
    /// at least two sectors, rings of whole blocks (at least two).
    pub fn new(sectors: u64, areas: &[DataArea], store_id: u64) -> Result<Self, Error> {
        if areas.len() > DATA_MAX_AREAS {
            return Err(Error::TooManyAreas(areas.len()));
        }
        for (i, a) in areas.iter().enumerate() {
            match a.kind {
                AreaKind::Blob if a.area.slot_sectors < 2 => return Err(Error::SlotTooSmall),
                AreaKind::Ring if a.area.slot_sectors % BLOCK_SECTORS != 0 || a.area.slot_sectors < 2 * BLOCK_SECTORS => {
                    return Err(Error::BadRingSize);
                }
                _ => {}
            }
            if a.area.first < 2 || a.end() > sectors {
                return Err(Error::AreaOutOfRange);
            }
            for b in &areas[..i] {
                if a.area.name_bytes() == b.area.name_bytes() {
                    return Err(Error::DuplicateArea);
                }
                if (a.first() as u64) < b.end() && (b.first() as u64) < a.end() {
                    return Err(Error::AreasOverlap);
                }
            }
        }
        Ok(DataLayout { sectors, areas: areas.to_vec(), store_id, generation: 1, format_id: 0 })
    }

    /// The layout as it is written by a format: with this format's own
    /// random ID, so its rings take no batch an earlier format left.
    pub fn with_format_id(self, random: u64) -> Self {
        DataLayout { format_id: random.max(1), ..self }
    }

    /// The default areas (docs/data-partition.md §3.4): `blocklst`, a blob
    /// of 2 × 64 MiB, `log`, a ring of up to 1 GiB, `traffic` and `clients`,
    /// blobs of 2 × 2 MiB, `air`, one of 2 × 1 MiB; under 256 MiB each
    /// `blocklst` slot gets a quarter, the ring what is left, and there is no
    /// `clients` or `air`. The rest of a big partition stays free for later
    /// areas.
    pub fn standard(sectors: u64, store_id: u64) -> Result<Self, Error> {
        if sectors < DATA_MIN_SECTORS {
            return Err(Error::PartitionTooSmall { need: DATA_MIN_SECTORS, have: sectors });
        }
        // u32 sector numbers: 2 TiB, the MBR's limit anyway.
        let usable = (sectors.min(u32::MAX as u64) - FIRST_AREA as u64) / BLOCK_SECTORS as u64;
        let traffic = u64::from(2 * TRAFFIC_SLOT_SECTORS / BLOCK_SECTORS);
        let clients = u64::from(2 * CLIENTS_SLOT_SECTORS / BLOCK_SECTORS);
        let air = u64::from(2 * AIR_SLOT_SECTORS / BLOCK_SECTORS);
        let flows = u64::from(2 * FLOWS_SLOT_SECTORS / BLOCK_SECTORS);
        let (slot_blocks, ring_blocks) = if sectors >= FULL_SECTORS {
            (64, (usable - 128 - traffic - clients - air - flows).min(1024))
        } else {
            let slot = usable / 4;
            (slot, usable - 2 * slot - traffic)
        };
        let slot = slot_blocks as u32 * BLOCK_SECTORS;
        let l = DataLayout::new(
            sectors,
            &[
                DataArea::blob("blocklst", FIRST_AREA, slot)?,
                DataArea::ring("log", FIRST_AREA + 2 * slot, ring_blocks as u32 * BLOCK_SECTORS)?,
            ],
            store_id,
        )?
        .with_blob(TRAFFIC_AREA, TRAFFIC_SLOT_SECTORS)?;
        if sectors < FULL_SECTORS {
            return Ok(l);
        }
        l.with_blob(CLIENTS_AREA, CLIENTS_SLOT_SECTORS)?.with_blob(AIR_AREA, AIR_SLOT_SECTORS)?.with_blob(FLOWS_AREA, FLOWS_SLOT_SECTORS)
    }

    /// This layout and one more blob area, in the room after the last one
    /// (1 MiB aligned); the others stay where they are. For a partition in
    /// use the new header goes where [`Self::rewrite`] says.
    pub fn with_blob(&self, name: &str, slot_sectors: u32) -> Result<Self, Error> {
        let end = self.areas.iter().map(DataArea::end).max().unwrap_or(FIRST_AREA.into());
        let first = u32::try_from(end.next_multiple_of(BLOCK_SECTORS.into())).map_err(|_| Error::AreaOutOfRange)?;
        let mut areas = self.areas.clone();
        areas.push(DataArea::blob(name, first, slot_sectors)?);
        let new = Self::new(self.sectors, &areas, self.store_id)?;
        Ok(DataLayout { generation: self.generation, format_id: self.format_id, ..new })
    }

    pub fn areas(&self) -> &[DataArea] {
        &self.areas
    }

    pub fn area(&self, name: &str) -> Option<&DataArea> {
        self.areas.iter().find(|a| a.name() == name)
    }

    /// The ring area `name`.
    pub fn ring(&self, name: &str) -> Option<Ring> {
        self.area(name)?.as_ring(self.format_id)
    }

    /// Sectors after the last area (room for later areas).
    pub fn free_sectors(&self) -> u64 {
        let end = self.areas.iter().map(DataArea::end).max().unwrap_or(FIRST_AREA as u64);
        self.sectors.saturating_sub(end)
    }

    /// Parse one copy of the header, of a partition `partition_sectors`
    /// long (smaller than when formatted is an error, larger is fine).
    pub fn parse_copy(sector: &[u8], partition_sectors: u64) -> Result<Self, Error> {
        if sector.len() < SECTOR {
            return Err(Error::Short);
        }
        let s = &sector[..SECTOR];
        if s[..8] != DATA_MAGIC {
            return Err(Error::BadMagic);
        }
        if !sector_crc_ok(s) {
            return Err(Error::BadChecksum);
        }
        let version = le16(s, 8);
        if version != DATA_LAYOUT_VERSION {
            return Err(Error::UnsupportedLayout(version));
        }
        let sector_size = le16(s, 10);
        if sector_size as usize != SECTOR {
            return Err(Error::UnsupportedSectorSize(sector_size));
        }
        let count = le16(s, 12) as usize;
        if count > DATA_MAX_AREAS {
            return Err(Error::TooManyAreas(count));
        }
        let sectors = le64(s, 16);
        if sectors > partition_sectors {
            return Err(Error::PartitionTooSmall { need: sectors, have: partition_sectors });
        }
        let mut areas = Vec::with_capacity(count);
        for i in 0..count {
            let e = &s[AREAS_AT + AREA_LEN * i..AREAS_AT + AREA_LEN * (i + 1)];
            let mut name = [0; 8];
            name.copy_from_slice(&e[..8]);
            let area = Area::from_raw(name, le32(e, 8), le32(e, 12))?;
            let kind = AreaKind::from_code(s[KINDS_AT + i]).ok_or(Error::BadAreaKind)?;
            areas.push(DataArea { kind, area });
        }
        let mut l = DataLayout::new(sectors, &areas, le64(s, STORE_ID_AT))?;
        l.generation = le64(s, GENERATION_AT);
        l.format_id = le64(s, FORMAT_ID_AT);
        Ok(l)
    }

    /// The header from both copies (sectors 0 and 1): the valid one with
    /// the higher generation (copy 0 on a tie), and which copy that is.
    /// With neither valid, copy 0's error.
    pub fn parse(copy0: &[u8], copy1: &[u8], partition_sectors: u64) -> Result<(Self, u64), Error> {
        let a = DataLayout::parse_copy(copy0, partition_sectors);
        let b = DataLayout::parse_copy(copy1, partition_sectors);
        match (a, b) {
            (Ok(a), Ok(b)) if b.generation > a.generation => Ok((b, 1)),
            (Ok(a), _) => Ok((a, 0)),
            (Err(_), Ok(b)) => Ok((b, 1)),
            (Err(e), Err(_)) => Err(e),
        }
    }

    /// One header sector.
    pub fn encode(&self) -> [u8; SECTOR] {
        let mut s = [0; SECTOR];
        s[..8].copy_from_slice(&DATA_MAGIC);
        s[8..10].copy_from_slice(&DATA_LAYOUT_VERSION.to_le_bytes());
        s[10..12].copy_from_slice(&(SECTOR as u16).to_le_bytes());
        s[12..14].copy_from_slice(&(self.areas.len() as u16).to_le_bytes());
        s[16..24].copy_from_slice(&self.sectors.to_le_bytes());
        for (i, a) in self.areas.iter().enumerate() {
            let e = &mut s[AREAS_AT + AREA_LEN * i..AREAS_AT + AREA_LEN * (i + 1)];
            e[..8].copy_from_slice(a.area.name_bytes());
            e[8..12].copy_from_slice(&a.area.first.to_le_bytes());
            e[12..16].copy_from_slice(&a.area.slot_sectors.to_le_bytes());
            s[KINDS_AT + i] = a.kind.code();
        }
        s[STORE_ID_AT..STORE_ID_AT + 8].copy_from_slice(&self.store_id.to_le_bytes());
        s[GENERATION_AT..GENERATION_AT + 8].copy_from_slice(&self.generation.to_le_bytes());
        s[FORMAT_ID_AT..FORMAT_ID_AT + 8].copy_from_slice(&self.format_id.to_le_bytes());
        seal_sector(&mut s);
        s
    }

    /// A new version of the header (areas added): `self` with the next
    /// generation, to write at the returned sector, the copy that is not
    /// `current` (the one [`DataLayout::parse`] chose).
    pub fn rewrite(&self, current: u64) -> (u64, [u8; SECTOR]) {
        let mut next = self.clone();
        next.generation = self.generation.saturating_add(1);
        (1 - current.min(1), next.encode())
    }
}

// ------------------------------------------------ creating and formatting

/// Sectors at the disk's end left out of a new data partition: where a
/// stale GPT's backup lies (the installer zeroes them).
pub const DISK_TAIL_SECTORS: u64 = 33;

/// Why a data partition is not created (docs/data-partition.md §5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateRefusal {
    /// Sector 0 is not an MBR.
    NoMbr,
    /// The MBR has no store partition.
    NoStore,
    /// A protective MBR (type 0xee): a GPT disk, not leatos's layout.
    Gpt,
    /// MBR entry (1-based) after the store's is in use.
    EntryInUse(u8),
    /// The store is the fourth entry: none left.
    NoFreeEntry,
    /// The free space after the last partition (sectors) is under the
    /// minimum.
    TooSmall { have: u64 },
}

impl core::fmt::Display for CreateRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CreateRefusal::NoMbr => f.write_str("sector 0 is not an MBR"),
            CreateRefusal::NoStore => f.write_str("the MBR has no store partition"),
            CreateRefusal::Gpt => f.write_str("a GPT disk (protective MBR)"),
            CreateRefusal::EntryInUse(n) => write!(f, "MBR entry {n} is in use"),
            CreateRefusal::NoFreeEntry => f.write_str("no MBR entry after the store's"),
            CreateRefusal::TooSmall { have } => write!(
                f,
                "{} MiB free after the last partition, at least {} MiB needed",
                have >> 11,
                DATA_MIN_SECTORS >> 11
            ),
        }
    }
}

/// A new data partition: where it goes, its MBR sector and its format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatePlan {
    /// MBR entry (0-based): the one after the store's.
    pub index: u8,
    pub first_lba: u32,
    pub sectors: u32,
    /// Sector 0 with the new entry (the rest unchanged).
    pub mbr: [u8; SECTOR],
    pub layout: DataLayout,
}

/// Plan a data partition on a disk of `disk_sectors` whose sector 0 is
/// `mbr` (docs/data-partition.md §5.2): the entry after the store's,
/// every later entry empty, from the end of the last partition (1 MiB
/// aligned) to the disk's end less [`DISK_TAIL_SECTORS`] (1 MiB aligned,
/// at most 2 TiB from the disk's start: the MBR's limit), at least
/// [`DATA_MIN_SECTORS`], with the standard areas bound to `store_id`.
pub fn plan_create(mbr: &[u8], disk_sectors: u64, store_id: u64) -> Result<CreatePlan, CreateRefusal> {
    let parts = crate::mbr::partitions(mbr).ok_or(CreateRefusal::NoMbr)?;
    if parts.iter().flatten().any(|p| p.kind == 0xee) {
        return Err(CreateRefusal::Gpt);
    }
    let store = crate::mbr::find_store(mbr).ok_or(CreateRefusal::NoStore)?;
    if store.index == 3 {
        return Err(CreateRefusal::NoFreeEntry);
    }
    if let Some(p) = parts.iter().flatten().find(|p| p.index > store.index) {
        return Err(CreateRefusal::EntryInUse(p.index + 1));
    }
    let align = BLOCK_SECTORS as u64;
    let used_end = parts.iter().flatten().map(|p| p.first_lba as u64 + p.sectors as u64).max().unwrap_or(0);
    let first = used_end.div_ceil(align) * align;
    let end = disk_sectors.saturating_sub(DISK_TAIL_SECTORS).min(u32::MAX as u64) / align * align;
    let have = end.saturating_sub(first);
    if have < DATA_MIN_SECTORS || first > u32::MAX as u64 {
        return Err(CreateRefusal::TooSmall { have });
    }
    let layout = DataLayout::standard(have, store_id).map_err(|_| CreateRefusal::TooSmall { have })?;
    let index = store.index + 1;
    let mbr = crate::mbr::with_partition(mbr, index, crate::mbr::STORE_PARTITION_TYPE, first as u32, have as u32)
        .ok_or(CreateRefusal::NoMbr)?;
    Ok(CreatePlan { index, first_lba: first as u32, sectors: have as u32, mbr, layout })
}

/// The standard layout for a partition being formatted again: one
/// generation above the header it has (`old`, if valid), so no stale copy
/// can win over it.
pub fn reformat_layout(sectors: u64, store_id: u64, old: Option<&DataLayout>) -> Result<DataLayout, Error> {
    let mut l = DataLayout::standard(sectors, store_id)?;
    l.generation = old.map_or(1, |o| o.generation.saturating_add(1));
    Ok(l)
}

/// The sectors (partition-relative) to zero before the header is written:
/// each blob slot's header sector and each ring block's first sector, so
/// nothing an earlier format left there is read as a record or a batch.
/// The batches deeper in a block stay; the layout's `format_id` keeps them
/// out.
pub fn format_zero_lbas(layout: &DataLayout) -> Vec<u64> {
    let mut out = Vec::new();
    for a in layout.areas() {
        if let Some(b) = a.as_blob() {
            out.extend([crate::Slot::A, crate::Slot::B].map(|s| b.slot_lba(s)));
        }
        if let Some(r) = a.as_ring(layout.format_id) {
            out.extend((0..r.blocks).map(|b| r.block_lba(b)));
        }
    }
    out
}

// ---------------------------------------------------------------- rings

pub const BATCH_MAGIC: [u8; 4] = *b"RLOG";
const BATCH_FORMAT: u16 = 1;
/// Where a batch header has its [`Ring::format_id`].
const FORMAT_AT: usize = 32;

/// A ring area: `blocks` blocks of [`BLOCK_SECTORS`] from `first`
/// (relative to the data partition).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ring {
    name: [u8; 8],
    /// The layout's: a batch with another one is not of this ring.
    pub format_id: u64,
    pub first: u32,
    pub blocks: u32,
}

impl Ring {
    /// First sector of block `b`.
    pub fn block_lba(&self, b: u32) -> u64 {
        self.first as u64 + b as u64 * BLOCK_SECTORS as u64
    }

    /// Largest batch payload: a block less its header sector.
    pub const fn max_payload() -> usize {
        (BLOCK_SECTORS as usize - 1) * SECTOR
    }
}

/// The header sector of a batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchHeader {
    /// One more than the batch before it.
    pub seq: u64,
    pub len: u32,
    /// CRC-32 of the payload.
    pub crc: u32,
}

impl BatchHeader {
    /// A header sector of `ring`: magic, format, area name, the partition's
    /// format ID, header CRC and a payload that fits a block.
    pub fn parse(ring: &Ring, sector: &[u8]) -> Result<Self, Error> {
        if sector.len() < SECTOR {
            return Err(Error::Short);
        }
        let s = &sector[..SECTOR];
        if s[..4] != BATCH_MAGIC || le16(s, 4) != BATCH_FORMAT || s[8..16] != ring.name || le64(s, FORMAT_AT) != ring.format_id {
            return Err(Error::BadMagic);
        }
        if !sector_crc_ok(s) {
            return Err(Error::BadChecksum);
        }
        let h = BatchHeader { seq: le64(s, 16), len: le32(s, 24), crc: le32(s, 28) };
        if h.seq == u64::MAX {
            return Err(Error::LastSequence);
        }
        if h.len as usize > Ring::max_payload() {
            return Err(Error::PayloadTooLarge { len: h.len as usize, max: Ring::max_payload() });
        }
        Ok(h)
    }

    pub fn encode(&self, ring: &Ring) -> [u8; SECTOR] {
        let mut s = [0; SECTOR];
        s[..4].copy_from_slice(&BATCH_MAGIC);
        s[4..6].copy_from_slice(&BATCH_FORMAT.to_le_bytes());
        s[8..16].copy_from_slice(&ring.name);
        s[16..24].copy_from_slice(&self.seq.to_le_bytes());
        s[24..28].copy_from_slice(&self.len.to_le_bytes());
        s[28..32].copy_from_slice(&self.crc.to_le_bytes());
        s[FORMAT_AT..FORMAT_AT + 8].copy_from_slice(&ring.format_id.to_le_bytes());
        seal_sector(&mut s);
        s
    }

    /// Sectors the batch takes: header and payload.
    pub fn sectors(&self) -> u32 {
        1 + self.len.div_ceil(SECTOR as u32)
    }
}

/// A whole batch at the start of `bytes` (header and payload), if valid.
pub fn check_batch(ring: &Ring, bytes: &[u8]) -> Option<BatchHeader> {
    let h = BatchHeader::parse(ring, bytes).ok()?;
    let p = bytes.get(SECTOR..SECTOR + h.len as usize)?;
    (crc32(p) == h.crc).then_some(h)
}

/// The batches of one block, from its start: each valid, inside the
/// block, and one `seq` after the one before. `block` is the block's bytes
/// (or a prefix: the walk stops where they end). Gives (offset in
/// sectors, header), oldest first.
pub fn walk_block(ring: &Ring, block: &[u8]) -> Vec<(u32, BatchHeader)> {
    let mut out: Vec<(u32, BatchHeader)> = Vec::new();
    let mut offset = 0u32;
    while offset < BLOCK_SECTORS {
        let at = offset as usize * SECTOR;
        let Some(h) = block.get(at..).and_then(|b| check_batch(ring, b)) else { break };
        if out.last().is_some_and(|(_, p)| p.seq.checked_add(1) != Some(h.seq)) || offset + h.sectors() > BLOCK_SECTORS {
            break;
        }
        out.push((offset, h));
        offset += h.sectors();
    }
    out
}

/// The first sector of every block, seen at boot: which block is newest,
/// and the order to read them in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingScan {
    /// Per block: the `seq` of a valid batch header at its start (the
    /// payload is not checked here).
    heads: Vec<Option<u64>>,
}

impl RingScan {
    pub fn new(ring: &Ring) -> Self {
        RingScan { heads: vec![None; ring.blocks as usize] }
    }

    /// The first sector of block `b`.
    pub fn block(&mut self, ring: &Ring, b: u32, first_sector: &[u8]) {
        if let Some(h) = self.heads.get_mut(b as usize) {
            *h = BatchHeader::parse(ring, first_sector).ok().map(|x| x.seq);
        }
    }

    pub fn head_seq(&self, b: u32) -> Option<u64> {
        self.heads.get(b as usize).copied().flatten()
    }

    /// The block with the newest first batch (`None`: an empty ring).
    pub fn newest(&self) -> Option<u32> {
        self.heads
            .iter()
            .enumerate()
            .filter_map(|(b, s)| Some((b as u32, (*s)?)))
            .max_by_key(|&(b, s)| (s, core::cmp::Reverse(b)))
            .map(|(b, _)| b)
    }

    /// Blocks to read, newest first: the newest block, then each earlier
    /// one while its first batch is older than the one after it (a block
    /// from an older lap, or never written, ends the list).
    pub fn read_order(&self) -> Vec<u32> {
        let Some(newest) = self.newest() else { return Vec::new() };
        let n = self.heads.len() as u32;
        let mut out = vec![newest];
        let mut after = self.heads[newest as usize].unwrap_or(0);
        let mut b = newest;
        for _ in 1..n {
            b = (b + n - 1) % n;
            match self.heads[b as usize] {
                Some(s) if s < after => {
                    out.push(b);
                    after = s;
                }
                _ => break,
            }
        }
        out
    }
}

/// Reading a ring back, newest block first: [`RingRead::next_block`]
/// names the block to read, [`RingRead::take`] gets its
/// [`walk_block`] and gives the batches to use (oldest first). Blocks
/// chain: a block's last batch is followed by the next block's first one.
/// A block that does not (the oldest, partly overwritten by a torn write
/// as its next lap began) ends the reading, so what is read back is one
/// unbroken run of `seq`s.
#[derive(Clone, Debug)]
pub struct RingRead {
    order: Vec<u32>,
    at: usize,
    /// The first `seq` of the newer block (or the newest block's head:
    /// its first batch can be torn).
    expect: Option<u64>,
}

impl RingRead {
    pub fn new(scan: &RingScan) -> Self {
        RingRead { order: scan.read_order(), at: 0, expect: None }
    }

    pub fn next_block(&self) -> Option<u32> {
        self.order.get(self.at).copied()
    }

    /// The walk of [`next_block`](Self::next_block): its batches, oldest
    /// first, or `None` once the reading is over.
    pub fn take(&mut self, scan: &RingScan, walk: Vec<(u32, BatchHeader)>) -> Option<Vec<(u32, BatchHeader)>> {
        let b = self.next_block()?;
        if let Some(e) = self.expect
            && walk.last().map(|(_, h)| h.seq.checked_add(1)) != Some(Some(e))
        {
            self.at = self.order.len();
            return None;
        }
        self.expect = walk.first().map(|(_, h)| h.seq).or(scan.head_seq(b));
        self.at += 1;
        Some(walk)
    }

    /// Pass over [`next_block`](Self::next_block) without reading it (a
    /// page of newer batches already shown): the older block must chain to
    /// its first batch as the scan saw it.
    pub fn skip(&mut self, scan: &RingScan) {
        if let Some(b) = self.next_block() {
            self.expect = scan.head_seq(b);
            self.at += 1;
        }
    }
}

/// Where the next batch goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingHead {
    pub block: u32,
    /// Sectors into the block.
    pub offset: u32,
    pub next_seq: u64,
}

impl RingHead {
    /// The head after a scan: right after the last good batch of the newest
    /// block (`newest_walk` = [`walk_block`] of it). A newest block whose
    /// first batch does not check out (a header written, its payload torn)
    /// is written again from its start, with that batch's `seq`.
    pub fn find(scan: &RingScan, newest_walk: &[(u32, BatchHeader)]) -> Self {
        let Some(b) = scan.newest() else { return RingHead { block: 0, offset: 0, next_seq: 1 } };
        match newest_walk.last() {
            Some((off, h)) => RingHead { block: b, offset: off + h.sectors(), next_seq: h.seq.saturating_add(1) },
            None => RingHead { block: b, offset: 0, next_seq: scan.head_seq(b).unwrap_or(1) },
        }
    }

    /// Plan appending `payload` as one batch: into this block if it fits,
    /// else at the start of the next (the oldest data).
    pub fn plan_append(&self, ring: &Ring, payload: &[u8]) -> Result<AppendPlan, Error> {
        if payload.len() > Ring::max_payload() {
            return Err(Error::PayloadTooLarge { len: payload.len(), max: Ring::max_payload() });
        }
        if self.next_seq == u64::MAX {
            return Err(Error::LastSequence);
        }
        let h = BatchHeader { seq: self.next_seq, len: payload.len() as u32, crc: crc32(payload) };
        let (block, offset) = if self.offset + h.sectors() > BLOCK_SECTORS {
            ((self.block + 1) % ring.blocks.max(1), 0)
        } else {
            (self.block % ring.blocks.max(1), self.offset)
        };
        let lba = ring.block_lba(block) + offset as u64;
        let mut data = vec![0; (h.sectors() as usize - 1) * SECTOR];
        data[..payload.len()].copy_from_slice(payload);
        Ok(AppendPlan {
            block,
            offset,
            header: h,
            payload_lba: lba + 1,
            payload: data,
            header_lba: lba,
            header_sector: h.encode(ring),
            next: RingHead { block, offset: offset + h.sectors(), next_seq: h.seq + 1 },
        })
    }
}

/// The writes for one batch, relative to the data partition: the payload
/// at `payload_lba`, then the header sector at `header_lba` (a torn
/// write then never leaves a valid header over a partial payload), then
/// [`next`](Self::next) is the head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppendPlan {
    pub block: u32,
    pub offset: u32,
    pub header: BatchHeader,
    pub payload_lba: u64,
    /// Padded with zeros to whole sectors.
    pub payload: Vec<u8>,
    pub header_lba: u64,
    pub header_sector: [u8; SECTOR],
    pub next: RingHead,
}
