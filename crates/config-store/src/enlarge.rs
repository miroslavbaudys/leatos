//! A bigger store on a disk in use (docs/upgrades.md §8): the store partition grows to
//! [`STORE_SECTORS`] into the start of the data partition behind it, so that a kernel slot holds
//! 31 MiB instead of 7.
//!
//! Next to nothing moves. The store's areas stay where they are, only `images` (the last one) gets
//! bigger slots: slot A starts at the same sector, slot B's record is copied. The data partition
//! starts later; its areas keep their sectors on the disk, only their numbers in its header change.
//! An area where the store grows into (`blocklst`, nearly empty) gets a new place in the free room at
//! the end, its records copied.
//!
//! [`plan`] gives [`Phase`]s: each is written, flushed and read back before the next. Until the MBR
//! is written, only sectors nothing uses change; the MBR (both partitions at once) and then the
//! store's header are one sector each. So whatever is cut off, the disk is as before or as after,
//! and running it again finishes it.

use crate::data::{AreaKind, BLOCK_SECTORS, DATA_MIN_SECTORS, DataLayout};
use crate::{Area, Layout, SECTOR, Slot, mbr};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

/// The store partition of an install since 2026-12-26: 64 MiB.
pub const STORE_SECTORS: u64 = 64 << 11;

/// One change, in sectors of the disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Copy { from: u64, to: u64, sectors: u64 },
    Write { lba: u64, sector: Box<[u8; SECTOR]> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Phase {
    pub what: &'static str,
    pub ops: Vec<Op>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub phases: Vec<Phase>,
    /// The store's layout after it.
    pub store: Layout,
    /// The data partition after it: its first sector and layout; `None`:
    /// there is none, or it stays as it is.
    pub data: Option<(u64, DataLayout)>,
}

/// Why it is not done; nothing was written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The store has this size already.
    Already,
    NoStore,
    /// The disk ends too early.
    DiskTooSmall,
    /// Partition n (1-based) is in the way.
    InTheWay(u8),
    /// The store's areas are not laid out as expected.
    Layout,
    /// This area of the data partition is in the way and cannot be moved.
    Area(String),
    /// No free room at the data partition's end for the area to move.
    NoRoom(String),
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Refusal::Already => f.write_str("the store is 64 MiB already"),
            Refusal::NoStore => f.write_str("no store partition"),
            Refusal::DiskTooSmall => f.write_str("the disk is too small"),
            Refusal::InTheWay(n) => write!(f, "partition {n} is in the way"),
            Refusal::Layout => f.write_str("the store is not laid out as expected"),
            Refusal::Area(a) => write!(f, "the data partition's area {a} is in the way and cannot be moved"),
            Refusal::NoRoom(a) => write!(f, "no free room in the data partition to move its area {a} to"),
        }
    }
}

/// Sectors a slot's record takes with its header; 0: no record.
pub type Used = [u64; 2];
/// The data partition in use, and what the slots of a blob area hold, by name.
pub type Data<'a> = (&'a DataLayout, &'a dyn Fn(&str) -> Used);

/// What to do. `store` and `images` are the store's layout and what its
/// kernel slots hold.
pub fn plan(
    sector0: &[u8],
    disk_sectors: u64,
    store: &Layout,
    images: Used,
    data: Option<Data<'_>>,
) -> Result<Plan, Refusal> {
    let parts = mbr::partitions(sector0).ok_or(Refusal::NoStore)?;
    let part = mbr::find_store(sector0).ok_or(Refusal::NoStore)?;
    if store.sectors >= STORE_SECTORS {
        return Err(Refusal::Already);
    }
    let base = u64::from(part.first_lba);
    // One bigger than its layout: cut off after the MBR.
    let size = u64::from(part.sectors).max(STORE_SECTORS);
    let end = base + size;
    if end > disk_sectors {
        return Err(Refusal::DiskTooSmall);
    }

    // The store: `images` is the last area and takes the rest.
    let old = *store.area("images").ok_or(Refusal::Layout)?;
    if store.areas().iter().any(|a| a.name() != "images" && a.end() > u64::from(old.first)) {
        return Err(Refusal::Layout);
    }
    let slot = ((STORE_SECTORS - u64::from(old.first)) / 2) & !7;
    let new = Area::new("images", old.first, slot as u32).map_err(|_| Refusal::Layout)?;
    let areas: Vec<Area> = store.areas().iter().map(|a| if a.name() == "images" { new } else { *a }).collect();
    let layout = Layout::new(STORE_SECTORS, &areas).map_err(|_| Refusal::Layout)?.with_id(store.id());
    let mut copies = Vec::new();
    move_slot(&mut copies, base + old.slot_lba(Slot::B), base + new.slot_lba(Slot::B), images[1]);
    // What is in use now and must not be written over.
    let mut live = vec![(base, base + u64::from(old.first))];
    live.extend([Slot::A, Slot::B].iter().zip(images).map(|(s, n)| (base + old.slot_lba(*s), base + old.slot_lba(*s) + n)));

    let mut sector = *sector0.first_chunk::<SECTOR>().ok_or(Refusal::NoStore)?;
    let used = mbr::find_data(sector0).filter(|_| data.is_some());
    for p in parts.iter().flatten().filter(|p| p.index != part.index && Some(p.index) != used.map(|u| u.index)) {
        if u64::from(p.first_lba) < end && u64::from(p.first_lba) + u64::from(p.sectors) > base {
            return Err(Refusal::InTheWay(p.index + 1));
        }
    }
    let mut headers = Vec::new();
    let mut moved = None;
    if let (Some(p), Some((l, records))) = (used, data)
        && u64::from(p.first_lba) < end
    {
        let shift = end - u64::from(p.first_lba);
        let left = l.sectors.min(u64::from(p.sectors)).saturating_sub(shift);
        if shift % u64::from(BLOCK_SECTORS) != 0 || left < DATA_MIN_SECTORS {
            return Err(Refusal::InTheWay(p.index + 1));
        }
        let at = u64::from(p.first_lba);
        live.push((at, at + 2));
        // First those that stay: the others go behind them.
        let stays = |first: u32| u64::from(first) >= shift + 2;
        // Behind the last area, and behind the new header.
        let last = l.areas().iter().map(|a| a.end()).max().unwrap_or(0);
        let mut free = last.next_multiple_of(BLOCK_SECTORS.into()).max(shift + u64::from(BLOCK_SECTORS));
        let mut areas = Vec::new();
        for a in l.areas() {
            let name = || String::from(a.name());
            if stays(a.first()) {
                live.push((at + u64::from(a.first()), at + a.end()));
                areas.push(a.at((u64::from(a.first()) - shift) as u32));
                continue;
            }
            let (AreaKind::Blob, Some(old)) = (a.kind, a.as_blob()) else { return Err(Refusal::Area(name())) };
            if free + a.sectors() > l.sectors {
                return Err(Refusal::NoRoom(name()));
            }
            let n = a.at((free - shift) as u32);
            let new = *n.as_blob().ok_or(Refusal::Layout)?;
            for (s, len) in [Slot::A, Slot::B].into_iter().zip(records(a.name())) {
                live.push((at + old.slot_lba(s), at + old.slot_lba(s) + len));
                move_slot(&mut copies, at + old.slot_lba(s), end + new.slot_lba(s), len);
            }
            free += a.sectors();
            areas.push(n);
        }
        let mut new = DataLayout::new(l.sectors - shift, &areas, l.store_id).map_err(|_| Refusal::Layout)?;
        new.generation = l.generation.saturating_add(1);
        new.format_id = l.format_id;
        headers = (0..2).map(|i| Op::Write { lba: end + i, sector: Box::new(new.encode()) }).collect();
        sector = mbr::with_partition(&sector, p.index, p.kind, end as u32, p.sectors - shift as u32).ok_or(Refusal::NoStore)?;
        moved = Some((end, new));
    }
    for op in copies.iter().chain(&headers) {
        let (lba, n) = match op {
            Op::Copy { to, sectors, .. } => (*to, *sectors),
            Op::Write { lba, .. } => (*lba, 1),
        };
        // A blocklist set that fills its slot reaches into the new places.
        if live.iter().any(|&(a, b)| lba < b && a < lba + n) {
            return Err(Refusal::Area(String::from("blocklst")));
        }
    }

    let mut phases = vec![Phase { what: "records copied", ops: copies }];
    if !headers.is_empty() {
        phases.push(Phase { what: "data partition's new header", ops: headers });
    }
    if u64::from(part.sectors) < size {
        let sector = with_size(&sector, part.index, size as u32);
        phases.push(Phase { what: "partition table", ops: vec![Op::Write { lba: 0, sector: Box::new(sector) }] });
    }
    phases.push(Phase { what: "store header", ops: vec![Op::Write { lba: base, sector: Box::new(layout.encode()) }] });
    Ok(Plan { phases, store: layout, data: moved })
}

/// The record at `from` to `to`, or what is there made no record.
fn move_slot(ops: &mut Vec<Op>, from: u64, to: u64, used: u64) {
    ops.push(match used {
        0 => Op::Write { lba: to, sector: Box::new([0; SECTOR]) },
        sectors => Op::Copy { from, to, sectors },
    });
}

/// Entry `index` with another length, all else as it is.
fn with_size(sector0: &[u8; SECTOR], index: u8, sectors: u32) -> [u8; SECTOR] {
    let mut out = *sector0;
    let at = 446 + 16 * usize::from(index) + 12;
    out[at..at + 4].copy_from_slice(&sectors.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::{DataArea, plan_create};
    use crate::{AreaState, RecordHeader, check_slot};
    use alloc::collections::BTreeMap;

    const MIB: u64 = 2048;

    /// A disk of which only what was written is kept.
    #[derive(Clone, Default)]
    struct Disk(BTreeMap<u64, [u8; SECTOR]>);

    impl Disk {
        fn read(&self, lba: u64, n: u64) -> Vec<u8> {
            (lba..lba + n).flat_map(|l| self.0.get(&l).copied().unwrap_or([0xa5; SECTOR])).collect()
        }
        fn write(&mut self, lba: u64, b: &[u8]) {
            for (i, s) in b.chunks(SECTOR).enumerate() {
                self.0.insert(lba + i as u64, s.try_into().unwrap());
            }
        }
        fn put(&mut self, base: u64, area: &Area, slot: Slot, seq: u64, payload: &[u8]) {
            let crc = crate::crc32(payload);
            let h = RecordHeader { seq, version: 1, len: payload.len() as u32, crc, flags: 0 };
            let mut b = h.encode(area).to_vec();
            b.extend(payload);
            b.resize(b.len().next_multiple_of(SECTOR), 0);
            self.write(base + area.slot_lba(slot), &b);
        }
        fn slot(&self, base: u64, area: &Area, slot: Slot) -> Vec<u8> {
            let lba = base + area.slot_lba(slot);
            let n = RecordHeader::parse(area, &self.read(lba, 1)).map_or(0, |h| h.payload_sectors());
            self.read(lba, 1 + n)
        }
        /// Both slots, the current record's payload.
        fn area(&self, base: u64, area: &Area) -> (AreaState, Vec<u8>) {
            let s = [Slot::A, Slot::B].map(|s| self.slot(base, area, s));
            let st = AreaState::from_slots(area, &s[0], &s[1]);
            let i = st.current(u32::MAX).map(|(s, h)| (s.index(), h.len as usize));
            (st, i.map_or(Vec::new(), |(i, n)| s[i][SECTOR..SECTOR + n].to_vec()))
        }
        fn store(&self) -> (u64, Layout) {
            let p = mbr::find_store(&self.read(0, 1)).unwrap();
            let base = u64::from(p.first_lba);
            (base, Layout::parse(&self.read(base, 1), p.sectors.into()).unwrap())
        }
        fn data(&self) -> Option<(u64, DataLayout)> {
            let p = mbr::find_data(&self.read(0, 1))?;
            let base = u64::from(p.first_lba);
            Some((base, DataLayout::parse(&self.read(base, 1), &self.read(base + 1, 1), p.sectors.into()).unwrap().0))
        }
        /// All a kernel reads: each area's records, the ring's place on the disk.
        fn seen(&self) -> Vec<(String, AreaState, Vec<u8>, u64)> {
            let (base, l) = self.store();
            let mut out: Vec<_> = l.areas().iter().map(|a| (a.name().into(), self.area(base, a), 0)).collect();
            if let Some((base, d)) = self.data() {
                assert_eq!(d.store_id, l.id());
                out.extend(d.areas().iter().map(|a| match a.as_blob() {
                    Some(b) => (a.name().into(), self.area(base, b), 0),
                    None => (a.name().into(), (AreaState::from_slots(l.area("images").unwrap(), &[], &[]), Vec::new()), base + u64::from(a.first())),
                }));
            }
            out.into_iter().map(|(n, (s, p), at)| (n, s, p, at)).collect()
        }
        fn used(&self, base: u64, area: &Area) -> Used {
            [Slot::A, Slot::B].map(|s| match check_slot(area, &self.slot(base, area, s)) {
                crate::SlotState::Valid(h) => 1 + h.payload_sectors(),
                _ => 0,
            })
        }
        fn plan(&self, sectors: u64) -> Result<Plan, Refusal> {
            let (base, l) = self.store();
            let images = self.used(base, l.area("images").unwrap());
            let d = self.data();
            let records = |n: &str| d.as_ref().map_or([0; 2], |(at, d)| self.used(*at, d.area(n).unwrap().as_blob().unwrap()));
            plan(&self.read(0, 1), sectors, &l, images, d.as_ref().map(|(_, d)| (d, &records as _)))
        }
        /// Sector by sector, as `Op`s say: each step a disk a power cut may leave.
        fn steps(&self, p: &Plan) -> Vec<(u64, [u8; SECTOR])> {
            let mut out = Vec::new();
            for op in p.phases.iter().flat_map(|p| &p.ops) {
                match op {
                    Op::Write { lba, sector } => out.push((*lba, **sector)),
                    Op::Copy { from, to, sectors } => {
                        out.extend((0..*sectors).map(|i| (to + i, self.read(from + i, 1).try_into().unwrap())));
                    }
                }
            }
            out
        }
    }

    const DISK: u64 = 30_000 * MIB;

    fn text(n: usize, seed: u8) -> Vec<u8> {
        (0..n).map(|i| (i as u8).wrapping_mul(31) ^ seed).collect()
    }

    /// As the routers installed until 2026-12-26: a store at 64 MiB of 16.
    fn installed(data: bool) -> Disk {
        let mut d = Disk::default();
        let mut m = [0u8; SECTOR];
        m[510..].copy_from_slice(&[0x55, 0xaa]);
        let m = mbr::with_partition(&m, 0, 0x0c, 2048, 63 * 2048).unwrap();
        let mut m = mbr::with_partition(&m, 1, mbr::STORE_PARTITION_TYPE, 64 * 2048, 16 * 2048).unwrap();
        let base = 64 * MIB;
        let l = Layout::standard(16 * MIB).unwrap().with_id(7).with_area("unifi", 64).unwrap();
        d.write(base, &l.encode());
        d.put(base, l.area("config").unwrap(), Slot::A, 4, b"old");
        d.put(base, l.area("config").unwrap(), Slot::B, 5, b"new");
        d.put(base, l.area("unifi").unwrap(), Slot::A, 1, b"keys");
        d.put(base, l.area("images").unwrap(), Slot::A, 9, &text(5000, 1));
        d.put(base, l.area("images").unwrap(), Slot::B, 8, &text(7000, 2));
        if data {
            let p = plan_create(&m, DISK, 7).unwrap();
            m = p.mbr;
            let at = u64::from(p.first_lba);
            let header = p.layout.clone().with_format_id(77).encode();
            d.write(at, &header);
            d.write(at + 1, &header);
            for (i, a) in p.layout.areas().iter().enumerate() {
                let Some(b) = a.as_blob() else { continue };
                d.put(at, b, Slot::A, 3, &text(3000, i as u8));
                if i != 2 {
                    d.put(at, b, Slot::B, 2, &text(2000, i as u8));
                }
            }
        }
        d.write(0, &m);
        d
    }

    /// Cut off after any sector, what is read is what was there; then it can
    /// be finished, and a kernel of 30 MiB fits.
    #[test]
    fn a_power_cut_anywhere_loses_nothing() {
        for data in [true, false] {
            let mut d = installed(data);
            let before = d.seen();
            let p = d.plan(DISK).unwrap();
            assert_eq!(p.phases.len(), if data { 4 } else { 3 });
            let steps = d.steps(&p);
            assert!(steps.len() < 100);
            for (i, (lba, sector)) in steps.iter().enumerate() {
                d.write(*lba, sector);
                assert_eq!(d.seen(), before, "after sector {i}");
                if i + 1 == steps.len() {
                    break;
                }
                // Run again from here.
                let mut again = d.clone();
                let p = again.plan(DISK).unwrap();
                for (lba, sector) in again.steps(&p) {
                    again.write(lba, &sector);
                    assert_eq!(again.seen(), before);
                }
                assert_eq!(again.plan(DISK), Err(Refusal::Already));
            }
            let (_, l) = d.store();
            assert_eq!((l.sectors, l.area("images").unwrap().max_payload()), (STORE_SECTORS, (31 << 20) - SECTOR));
            assert_eq!((l.clone(), l.id()), (p.store.clone(), 7));
            assert_eq!(d.data(), p.data);
            if let Some((at, l)) = d.data() {
                assert_eq!((at, l.sectors), (128 * MIB, DISK / MIB * MIB - MIB - 128 * MIB));
                assert_eq!(l.format_id, 77, "the log stays readable");
            }
        }
    }

    /// The test above sees a loss: without the copies the fallback kernel and
    /// the blocklist are gone.
    #[test]
    fn a_phase_left_out_is_seen() {
        let mut d = installed(true);
        let before = d.seen();
        let mut p = d.plan(DISK).unwrap();
        p.phases.remove(0);
        for (lba, sector) in d.steps(&p) {
            d.write(lba, &sector);
        }
        let lost: Vec<_> = d.seen().into_iter().zip(before).filter(|(a, b)| a != b).map(|(a, _)| a.0).collect();
        assert_eq!(lost, ["images", "blocklst"]);
    }

    #[test]
    fn refused() {
        let d = installed(true);
        assert_eq!(installed(false).plan(100 * MIB), Err(Refusal::DiskTooSmall));
        // Someone else's partition behind the store.
        let mut other = installed(false);
        let m = mbr::with_partition(&other.read(0, 1), 2, 0x83, 100 * 2048, 2048).unwrap();
        other.write(0, &m);
        assert_eq!(other.plan(DISK), Err(Refusal::InTheWay(3)));
        // A data partition that is there but not in use.
        let (_, l) = d.store();
        assert_eq!(plan(&d.read(0, 1), DISK, &l, [0; 2], None), Err(Refusal::InTheWay(3)));
        let (_, data) = d.data().unwrap();
        let with = |l2: &DataLayout, used: Used| plan(&d.read(0, 1), DISK, &l, [9, 9], Some((l2, &|_| used)));
        // A blocklist set of 20 MiB lies where kernel slot B begins.
        assert_eq!(with(&data, [20 * MIB, 0]), Err(Refusal::Area("blocklst".into())));
        assert!(with(&data, [0, 60 * MIB]).is_ok());
        // Full: nowhere to move it to. A ring is not moved.
        let full = DataLayout::new(1025 * MIB, &[data.areas()[0], DataArea::ring("log", 129 * 2048, 896 * 2048).unwrap()], 7).unwrap();
        assert_eq!(with(&full, [9, 0]), Err(Refusal::NoRoom("blocklst".into())));
        // Nothing but one small area in the way: behind the new header.
        let small = DataLayout::new(1025 * MIB, &[DataArea::blob("blocklst", 2048, 2048).unwrap()], 7).unwrap();
        assert_eq!(with(&small, [9, 9]).unwrap().data.unwrap().1.areas()[0].first(), 2048);
        let ring = DataLayout::new(1025 * MIB, &[DataArea::ring("log", 2048, 896 * 2048).unwrap()], 7).unwrap();
        assert_eq!(with(&ring, [9, 0]), Err(Refusal::Area("log".into())));
    }
}
