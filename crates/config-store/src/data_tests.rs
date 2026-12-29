use crate::data::*;
use crate::{AreaState, Error, SECTOR, Slot, SlotState, mbr};
use alloc::vec;
use alloc::vec::Vec;

const MIB: u64 = 2048;

#[test]
fn standard_sizes() {
    // (partition, blob slot, ring) in MiB.
    for (part, slot, ring) in [(16, 3, 5), (100, 24, 47), (255, 63, 124), (256, 64, 111), (512, 64, 367), (30_000, 64, 1024)] {
        let l = DataLayout::standard(part * MIB, 7).unwrap();
        let b = l.area("blocklst").unwrap();
        let r = l.area("log").unwrap();
        assert_eq!((b.kind, b.first(), b.sectors()), (AreaKind::Blob, 2048, 2 * slot * MIB), "{part} MiB");
        assert_eq!((r.kind, r.first() as u64, r.sectors()), (AreaKind::Ring, MIB + 2 * slot * MIB, ring * MIB), "{part} MiB");
        let t = l.area(TRAFFIC_AREA).unwrap();
        assert_eq!((t.kind, t.first() as u64, t.sectors()), (AreaKind::Blob, r.end(), 4 * MIB), "{part} MiB");
        let c = l.area(CLIENTS_AREA).map(|c| (c.kind, c.first() as u64, c.sectors()));
        assert_eq!(c, (part >= 256).then_some((AreaKind::Blob, t.end(), 4 * MIB)), "{part} MiB");
        let a = l.area(AIR_AREA).map(|a| (a.kind, a.first() as u64, a.sectors()));
        assert_eq!(a, (part >= 256).then_some((AreaKind::Blob, t.end() + 4 * MIB, 2 * MIB)), "{part} MiB");
        let f = l.area(FLOWS_AREA).map(|f| (f.kind, f.first() as u64, f.sectors()));
        assert_eq!(f, (part >= 256).then_some((AreaKind::Blob, t.end() + 6 * MIB, 6 * MIB)), "{part} MiB");
        assert!(l.areas().iter().all(|a| a.end() <= part * MIB));
        assert_eq!(l.store_id, 7);
        let (p, copy) = DataLayout::parse(&l.encode(), &l.encode(), part * MIB).unwrap();
        assert_eq!((p, copy), (l, 0));
    }
    // A big disk keeps the rest free; past 2 TiB, sector numbers cap it.
    let l = DataLayout::standard(30_000 * MIB, 1).unwrap();
    assert_eq!(l.free_sectors(), (30_000 - 1 - 128 - 1024 - 16) * MIB);
    assert!(DataLayout::standard(u32::MAX as u64 * 4, 1).is_ok());
    assert_eq!(
        DataLayout::standard(16 * MIB - 1, 1),
        Err(Error::PartitionTooSmall { need: 16 * MIB, have: 16 * MIB - 1 })
    );
}

#[test]
fn an_area_is_added_behind_the_others() {
    // As made before there was a traffic area.
    let full = DataLayout::standard(2_000 * MIB, 7).unwrap();
    let mut old = DataLayout::new(full.sectors, &full.areas()[..2], 7).unwrap();
    old.generation = 5;
    old.format_id = 0x1234;
    let new = old.with_blob(TRAFFIC_AREA, TRAFFIC_SLOT_SECTORS).unwrap();
    assert_eq!(new.areas(), &full.areas()[..3]);
    // Written over the copy not in use, it wins; torn, the old one stays.
    let (lba, s) = new.rewrite(0);
    assert_eq!(lba, 1);
    let (p, copy) = DataLayout::parse(&old.encode(), &s, full.sectors).unwrap();
    assert_eq!((p.generation, copy, p.areas()), (6, 1, &full.areas()[..3]));
    assert_eq!(p.format_id, 0x1234, "its rings stay readable");
    let (p, _) = DataLayout::parse(&old.encode(), &s[..100], full.sectors).unwrap();
    assert_eq!(p, old);
    // Twice, or without room: refused.
    assert_eq!(new.with_blob(TRAFFIC_AREA, 4096), Err(Error::DuplicateArea));
    let end = old.sectors - old.free_sectors();
    let tight = DataLayout::new(end + 4 * MIB - 1, old.areas(), 7).unwrap();
    assert_eq!(tight.with_blob(TRAFFIC_AREA, TRAFFIC_SLOT_SECTORS), Err(Error::AreaOutOfRange));
}

#[test]
fn header_copies_and_generations() {
    let l = DataLayout::standard(64 * MIB, 9).unwrap();
    let s1 = l.encode();
    // A rewrite (areas added) goes to the copy not in use, one generation up.
    let (lba, s2) = l.rewrite(0);
    assert_eq!(lba, 1);
    let (p, copy) = DataLayout::parse(&s1, &s2, 64 * MIB).unwrap();
    assert_eq!((p.generation, copy), (2, 1));
    let (lba, s3) = p.rewrite(1);
    assert_eq!(lba, 0);
    let (p, copy) = DataLayout::parse(&s3, &s2, 64 * MIB).unwrap();
    assert_eq!((p.generation, copy), (3, 0));
    // A torn rewrite (bad CRC) leaves the other copy in charge.
    let mut torn = s3;
    torn[100] ^= 1;
    let (p, copy) = DataLayout::parse(&torn, &s2, 64 * MIB).unwrap();
    assert_eq!((p.generation, copy), (2, 1));
    // Neither copy: copy 0's error.
    assert_eq!(DataLayout::parse(&torn, &[0; SECTOR], 64 * MIB), Err(Error::BadChecksum));
    assert_eq!(DataLayout::parse(&[0; SECTOR], &[0; SECTOR], 64 * MIB), Err(Error::BadMagic));
    // The store's header is not a data header, nor the other way round.
    let store = crate::Layout::standard(32 * MIB).unwrap().encode();
    assert_eq!(DataLayout::parse_copy(&store, 64 * MIB), Err(Error::BadMagic));
    assert_eq!(crate::Layout::parse(&s1, 64 * MIB), Err(Error::BadMagic));
    // A smaller partition than formatted is refused.
    assert!(matches!(DataLayout::parse_copy(&s1, 64 * MIB - 1), Err(Error::PartitionTooSmall { .. })));
}

#[test]
fn layout_refusals() {
    let ring = |first, n| DataArea::ring("log", first, n).unwrap();
    let blob = |first, n| DataArea::blob("set", first, n).unwrap();
    let new = |a: &[DataArea]| DataLayout::new(64 * MIB, a, 1);
    assert!(new(&[ring(2048, 2 * 2048), blob(6 * 2048, 8)]).is_ok());
    assert_eq!(new(&[ring(2048, 2048)]), Err(Error::BadRingSize), "one block");
    assert_eq!(new(&[ring(2048, 2 * 2048 + 1)]), Err(Error::BadRingSize), "not whole blocks");
    assert_eq!(new(&[blob(2048, 1)]), Err(Error::SlotTooSmall));
    assert_eq!(new(&[blob(1, 8)]), Err(Error::AreaOutOfRange), "over the header copies");
    assert_eq!(new(&[blob(64 * 2048 - 8, 8)]), Err(Error::AreaOutOfRange), "past the end");
    assert_eq!(new(&[ring(2048, 2 * 2048), blob(4095, 8)]), Err(Error::AreasOverlap));
    assert_eq!(new(&[blob(2048, 8), blob(4096, 8)]), Err(Error::DuplicateArea));
    // An unknown kind code in the header.
    let mut s = new(&[blob(2048, 8)]).unwrap().encode();
    s[288] = 3;
    let c = crate::crc32(&s[..508]);
    s[508..].copy_from_slice(&c.to_le_bytes());
    assert_eq!(DataLayout::parse_copy(&s, 64 * MIB), Err(Error::BadAreaKind));
}

#[test]
fn blob_areas_hold_store_records() {
    let l = DataLayout::standard(16 * MIB, 1).unwrap();
    let a = *l.area("blocklst").unwrap().as_blob().unwrap();
    assert!(l.area("log").unwrap().as_blob().is_none());
    let empty = AreaState::from_slots(&a, &[], &[]);
    let plan = empty.plan_write(&a, None, 1, b"the set").unwrap();
    let mut slot = plan.header_sector.to_vec();
    slot.extend_from_slice(&plan.payload);
    let st = AreaState::from_slots(&a, &slot, &[]);
    assert!(matches!(st.a, SlotState::Valid(_)));
    assert_eq!(st.current(1).map(|c| c.0), Some(Slot::A));
}

/// A ring in RAM, written through the plans like the kernel does.
struct RamRing {
    ring: Ring,
    bytes: Vec<u8>,
}

impl RamRing {
    fn layout(blocks: u32) -> DataLayout {
        DataLayout::new(2048 + blocks as u64 * MIB, &[DataArea::ring("log", 2048, blocks * BLOCK_SECTORS).unwrap()], 1).unwrap()
    }

    fn new(blocks: u32) -> Self {
        let ring = Self::layout(blocks).ring("log").unwrap();
        RamRing { ring, bytes: vec![0; blocks as usize * BLOCK_SECTORS as usize * SECTOR] }
    }

    fn at(&self, lba: u64) -> usize {
        (lba - self.ring.first as u64) as usize * SECTOR
    }

    fn write(&mut self, lba: u64, data: &[u8]) {
        let at = self.at(lba);
        self.bytes[at..at + data.len()].copy_from_slice(data);
    }

    fn block(&self, b: u32) -> &[u8] {
        let at = self.at(self.ring.block_lba(b));
        &self.bytes[at..at + BLOCK_SECTORS as usize * SECTOR]
    }

    fn scan(&self) -> RingScan {
        let mut s = RingScan::new(&self.ring);
        for b in 0..self.ring.blocks {
            s.block(&self.ring, b, &self.block(b)[..SECTOR]);
        }
        s
    }

    /// The head as found at boot.
    fn head(&self) -> RingHead {
        let s = self.scan();
        let walk = s.newest().map(|b| walk_block(&self.ring, self.block(b))).unwrap_or_default();
        RingHead::find(&s, &walk)
    }

    fn append(&mut self, head: RingHead, payload: &[u8]) -> RingHead {
        let p = head.plan_append(&self.ring, payload).unwrap();
        self.write(p.payload_lba, &p.payload);
        self.write(p.header_lba, &p.header_sector);
        p.next
    }

    /// The partition formatted again.
    fn format(&mut self, format_id: u64) {
        let l = Self::layout(self.ring.blocks).with_format_id(format_id);
        for lba in format_zero_lbas(&l) {
            self.write(lba, &[0; SECTOR]);
        }
        self.ring = l.ring("log").unwrap();
    }

    /// Every batch, newest first: (seq, payload).
    fn read_back(&self) -> Vec<(u64, Vec<u8>)> {
        let scan = self.scan();
        let mut rd = RingRead::new(&scan);
        let mut out = Vec::new();
        while let Some(b) = rd.next_block() {
            let blk = self.block(b);
            let Some(walk) = rd.take(&scan, walk_block(&self.ring, blk)) else { break };
            for (off, h) in walk.into_iter().rev() {
                let at = (off as usize + 1) * SECTOR;
                out.push((h.seq, blk[at..at + h.len as usize].to_vec()));
            }
        }
        out
    }
}

fn payload(seq: u64, len: usize) -> Vec<u8> {
    (0..len).map(|i| (seq as usize * 31 + i) as u8).collect()
}

#[test]
fn ring_appends_wrap_and_read_back() {
    let mut r = RamRing::new(3);
    assert_eq!(r.head(), RingHead { block: 0, offset: 0, next_seq: 1 });
    assert!(r.read_back().is_empty());
    // 300 KiB batches: three per block; 20 of them wrap the 3 blocks twice.
    let len = 300 * 1024;
    let mut head = r.head();
    for seq in 1..=20u64 {
        head = r.append(head, &payload(seq, len));
        // What a reboot would find is where the writer is.
        assert_eq!(r.head(), head, "after batch {seq}");
    }
    // A block holds 3 batches (601 sectors each): 1-3 went to block 0,
    // 4-6 to 1, 7-9 to 2, 10-12 to 0 again, and so on; 19 started block 0's
    // third lap and took 10-12 with it. Left: 13-15, 16-18, 19-20.
    let got = r.read_back();
    let seqs: Vec<u64> = got.iter().map(|(s, _)| *s).collect();
    assert_eq!(seqs, (13..=20).rev().collect::<Vec<_>>());
    for (s, p) in &got {
        assert_eq!(*p, payload(*s, len));
    }
}

#[test]
fn a_reading_can_skip_newer_blocks() {
    let mut r = RamRing::new(3);
    let mut head = r.head();
    for seq in 1..=20u64 {
        head = r.append(head, &payload(seq, 300 * 1024));
    }
    // Blocks newest first: 19-20, 16-18, 13-15. Skip the newest.
    let scan = r.scan();
    let mut rd = RingRead::new(&scan);
    rd.skip(&scan);
    let mut seqs = Vec::new();
    while let Some(b) = rd.next_block() {
        let Some(walk) = rd.take(&scan, walk_block(&r.ring, r.block(b))) else { break };
        seqs.extend(walk.iter().rev().map(|(_, h)| h.seq));
    }
    assert_eq!(seqs, (13..=18).rev().collect::<Vec<_>>());
}

#[test]
fn a_full_block_moves_on_and_a_max_batch_fits() {
    let mut r = RamRing::new(2);
    let mut head = r.head();
    head = r.append(head, &payload(1, Ring::max_payload()));
    assert_eq!((head.block, head.offset), (0, BLOCK_SECTORS));
    head = r.append(head, b"x");
    assert_eq!((head.block, head.offset, head.next_seq), (1, 2, 3));
    assert_eq!(r.head(), head);
    assert!(head.plan_append(&r.ring, &vec![0; Ring::max_payload() + 1]).is_err());
    let seqs: Vec<u64> = r.read_back().iter().map(|(s, _)| *s).collect();
    assert_eq!(seqs, [2, 1]);
}

#[test]
fn torn_writes_lose_only_the_batch_being_written() {
    let mut r = RamRing::new(2);
    let mut head = r.head();
    for seq in 1..=4 {
        head = r.append(head, &payload(seq, 1000));
    }
    // Payload written, header not: invisible, the head stays.
    let p = head.plan_append(&r.ring, &payload(5, 1000)).unwrap();
    r.write(p.payload_lba, &p.payload);
    assert_eq!(r.head(), head);
    // Header written over a torn payload (a disk that reorders): dropped.
    let mut half = p.payload.clone();
    half[10] ^= 0xff;
    r.write(p.payload_lba, &half);
    r.write(p.header_lba, &p.header_sector);
    assert_eq!(r.head(), head, "the walk stops before it");
    assert_eq!(r.read_back().len(), 4);
    // The next batch takes its place and seq.
    head = r.append(r.head(), &payload(5, 1000));
    assert_eq!(head.next_seq, 6);
    let seqs: Vec<u64> = r.read_back().iter().map(|(s, _)| *s).collect();
    assert_eq!(seqs, [5, 4, 3, 2, 1]);
}

#[test]
fn a_torn_first_batch_of_a_reused_block() {
    let mut r = RamRing::new(2);
    let big = 600 * 1024; // one per block
    let mut head = r.head();
    for seq in 1..=3 {
        head = r.append(head, &payload(seq, big));
    }
    // Block 0 holds 3 (second lap), block 1 holds 2. Batch 4 goes to block
    // 1's start; its header lands, its payload is torn.
    let p = head.plan_append(&r.ring, &payload(4, big)).unwrap();
    assert_eq!((p.block, p.offset), (1, 0));
    let mut torn = p.payload.clone();
    torn.truncate(1024);
    r.write(p.payload_lba, &torn);
    r.write(p.header_lba, &p.header_sector);
    // Block 1 looks newest but holds nothing valid: it is written again
    // from its start, with seq 4; block 0's batch 3 is still read back.
    let found = r.head();
    assert_eq!(found, RingHead { block: 1, offset: 0, next_seq: 4 });
    let seqs: Vec<u64> = r.read_back().iter().map(|(s, _)| *s).collect();
    assert_eq!(seqs, [3]);
    r.append(found, &payload(4, big));
    let seqs: Vec<u64> = r.read_back().iter().map(|(s, _)| *s).collect();
    assert_eq!(seqs, [4, 3]);
}

#[test]
fn stale_batches_of_an_older_lap_are_not_read() {
    let mut r = RamRing::new(2);
    let mut head = r.head();
    // Lap 1: block 0 gets 10 small batches.
    for seq in 1..=10 {
        head = r.append(head, &payload(seq, 100));
    }
    // Fill block 0, then block 1, then come back to block 0 with one
    // batch: block 0 still holds lap-1 batches after it.
    head = r.append(head, &payload(11, (BLOCK_SECTORS as usize - 20 - 2) * SECTOR));
    head = r.append(head, &payload(12, 600 * 1024));
    head = r.append(head, &payload(13, 600 * 1024));
    assert_eq!(head.block, 0, "back in block 0");
    assert_eq!(r.head(), head);
    let seqs: Vec<u64> = r.read_back().iter().map(|(s, _)| *s).collect();
    assert_eq!(seqs, [13, 12], "no lap-1 batch after 13");
}

#[test]
fn garbage_does_not_confuse_the_reader() {
    let mut r = RamRing::new(3);
    for (i, b) in r.bytes.iter_mut().enumerate() {
        *b = (i * 7 + i / 513) as u8;
    }
    let head = r.head();
    assert_eq!(head, RingHead { block: 0, offset: 0, next_seq: 1 });
    r.append(head, b"first");
    assert_eq!(r.read_back(), [(1, b"first".to_vec())]);
}

#[test]
fn data_partition_in_the_mbr() {
    let mut m = [0u8; SECTOR];
    m[510] = 0x55;
    m[511] = 0xaa;
    let m = mbr::with_partition(&m, 0, 0x0c, 2048, 63 * 2048).unwrap();
    let m = mbr::with_partition(&m, 1, mbr::STORE_PARTITION_TYPE, 64 * 2048, 16 * 2048).unwrap();
    assert_eq!(mbr::find_data(&m), None, "no p3 yet");
    let m3 = mbr::with_partition(&m, 2, mbr::STORE_PARTITION_TYPE, 80 * 2048, 1000 * 2048).unwrap();
    let d = mbr::find_data(&m3).unwrap();
    assert_eq!((d.index, d.first_lba, d.sectors), (2, 80 * 2048, 1000 * 2048));
    // The store is still the first 0xda entry, as old kernels find it.
    assert_eq!(mbr::find_store(&m3).unwrap().index, 1);
    // Entries 0 and 1 and the signature are kept; CHS says "use LBA".
    assert_eq!(m3[446..478], m[446..478]);
    assert_eq!(m3[510..], [0x55, 0xaa]);
    assert_eq!(m3[478..482], [0, 0xfe, 0xff, 0xff]);
    // An entry overlapping the store is not the data partition.
    let bad = mbr::with_partition(&m, 2, mbr::STORE_PARTITION_TYPE, 70 * 2048, 100).unwrap();
    assert_eq!(mbr::find_data(&bad), None);
    assert_eq!(mbr::with_partition(&m, 4, 0xda, 1, 1), None);
    assert_eq!(mbr::with_partition(&[0; SECTOR], 2, 0xda, 1, 1), None);
}

#[test]
fn a_damaged_oldest_block_ends_the_reading() {
    // Found by the fuzzer: block 0 holds 1 (empty) and 2, block 1 holds 3
    // and 4; batch 5 does not fit block 1 and its torn payload lands at
    // block 0 over batch 2. Batch 1 is intact but stray: the reading stops
    // at the broken chain instead of listing 5, 4, 3, 1.
    let mut r = RamRing::new(2);
    let mut head = r.head();
    for (seq, len) in [(1, 0), (2, 61_815), (3, 1_044_990), (4, 369)] {
        head = r.append(head, &payload(seq, len));
    }
    let p = head.plan_append(&r.ring, &payload(5, 96_780)).unwrap();
    assert_eq!((p.block, p.offset), (0, 0));
    r.write(p.payload_lba, &p.payload);
    head = r.append(r.head(), &payload(5, 0));
    assert_eq!(head.block, 1);
    let seqs: Vec<u64> = r.read_back().iter().map(|(s, _)| *s).collect();
    assert_eq!(seqs, [5, 4, 3]);
}

/// An apu4-like disk: p1 boot 0x0c 1 MiB..64 MiB, p2 store 64..80 MiB.
fn apu_mbr() -> [u8; SECTOR] {
    let mut m = [0u8; SECTOR];
    m[510] = 0x55;
    m[511] = 0xaa;
    let m = mbr::with_partition(&m, 0, 0x0c, 2048, 63 * 2048).unwrap();
    mbr::with_partition(&m, 1, mbr::STORE_PARTITION_TYPE, 64 * 2048, 16 * 2048).unwrap()
}

#[test]
fn plan_create_fills_the_rest_of_the_disk() {
    let m = apu_mbr();
    // 30 GB mSATA (an odd size): from 80 MiB to the end less 33, 1 MiB aligned.
    let disk = 58_626_288u64;
    let p = plan_create(&m, disk, 9).unwrap();
    assert_eq!((p.index, p.first_lba), (2, 80 * 2048));
    let end = p.first_lba as u64 + p.sectors as u64;
    assert_eq!(end % 2048, 0);
    assert!(end <= disk - DISK_TAIL_SECTORS && end + 2048 > disk - DISK_TAIL_SECTORS);
    // The new MBR: p1 and p2 unchanged, p3 found as the data partition.
    assert_eq!(p.mbr[..478], m[..478]);
    assert_eq!(p.mbr[510..], [0x55, 0xaa]);
    let d = mbr::find_data(&p.mbr).unwrap();
    assert_eq!((d.index, d.first_lba, d.sectors), (2, p.first_lba, p.sectors));
    assert_eq!(p.layout, DataLayout::standard(p.sectors as u64, 9).unwrap());
    assert_eq!(p.layout.area("log").unwrap().sectors(), 1024 * MIB);
    // Just enough room, and one MiB less.
    let small = (80 + 16 + 1) * MIB + DISK_TAIL_SECTORS;
    assert_eq!(plan_create(&m, small, 9).unwrap().sectors as u64, 17 * MIB);
    assert_eq!(plan_create(&m, 96 * MIB + 32, 9), Err(CreateRefusal::TooSmall { have: 15 * MIB }));
    // Past 2 TiB the partition ends at the MBR's limit.
    let p = plan_create(&m, 8 << 31, 9).unwrap();
    assert_eq!(p.first_lba as u64 + p.sectors as u64, (u32::MAX as u64) / 2048 * 2048);
}

#[test]
fn plan_create_refusals() {
    let m = apu_mbr();
    let disk = 1000 * MIB;
    assert_eq!(plan_create(&[0; SECTOR], disk, 1), Err(CreateRefusal::NoMbr));
    let mut no_store = [0u8; SECTOR];
    no_store[510..].copy_from_slice(&[0x55, 0xaa]);
    assert_eq!(plan_create(&no_store, disk, 1), Err(CreateRefusal::NoStore));
    // A data partition already there, or any later entry in use.
    let with3 = plan_create(&m, disk, 1).unwrap().mbr;
    assert_eq!(plan_create(&with3, disk, 1), Err(CreateRefusal::EntryInUse(3)));
    let with4 = mbr::with_partition(&m, 3, 0x83, 200 * MIB as u32, 100).unwrap();
    assert_eq!(plan_create(&with4, disk, 1), Err(CreateRefusal::EntryInUse(4)));
    // The store as the fourth entry.
    let mut last = [0u8; SECTOR];
    last[510..].copy_from_slice(&[0x55, 0xaa]);
    let last = mbr::with_partition(&last, 3, mbr::STORE_PARTITION_TYPE, 2048, 16 * 2048).unwrap();
    assert_eq!(plan_create(&last, disk, 1), Err(CreateRefusal::NoFreeEntry));
    let gpt = mbr::with_partition(&no_store, 0, 0xee, 1, u32::MAX).unwrap();
    assert_eq!(plan_create(&gpt, disk, 1), Err(CreateRefusal::Gpt));
    // A partition before the store's entry but placed after it: the free
    // space starts after that one.
    let mut odd = [0u8; SECTOR];
    odd[510..].copy_from_slice(&[0x55, 0xaa]);
    let odd = mbr::with_partition(&odd, 0, 0x0c, 500 * MIB as u32, 100 * MIB as u32).unwrap();
    let odd = mbr::with_partition(&odd, 1, mbr::STORE_PARTITION_TYPE, 2048, 16 * 2048).unwrap();
    assert_eq!(plan_create(&odd, disk, 1).unwrap().first_lba as u64, 600 * MIB);
}

#[test]
fn a_format_clears_what_an_earlier_one_left() {
    let mut r = RamRing::new(4);
    let mut head = r.head();
    for seq in 1..=6 {
        head = r.append(head, &payload(seq, 300_000));
    }
    assert!(!r.read_back().is_empty());
    let layout = DataLayout::new(
        2048 + r.ring.blocks as u64 * MIB,
        &[DataArea::ring("log", 2048, r.ring.blocks * BLOCK_SECTORS).unwrap()],
        1,
    )
    .unwrap();
    let zero = format_zero_lbas(&layout);
    assert_eq!(zero.len(), r.ring.blocks as usize);
    for lba in zero {
        // The RamRing's LBAs are the ring's own (its first = 2048).
        r.write(lba, &[0; SECTOR]);
    }
    assert!(r.read_back().is_empty(), "nothing of the old ring is read");
    assert_eq!(r.head(), RingHead { block: 0, offset: 0, next_seq: 1 });
    // A format again: one generation above the old header.
    let old = DataLayout::standard(100 * MIB, 1).unwrap();
    assert_eq!(reformat_layout(100 * MIB, 1, Some(&old)).unwrap().generation, 2);
    assert_eq!(reformat_layout(100 * MIB, 1, None).unwrap().generation, 1);
}

/// The newest batch after a format ends exactly where an old one did, and
/// the old one after it has the next `seq`: it must not be read.
#[test]
fn batches_from_before_a_format_never_come_back() {
    for appended in 1..=5 {
        let mut r = RamRing::new(3);
        let mut head = r.head();
        // Three batches a block, the last two in block 1.
        for seq in 1..=5 {
            head = r.append(head, &payload(seq, 300_000));
        }
        r.format(5);
        let mut head = r.head();
        assert_eq!(head, RingHead { block: 0, offset: 0, next_seq: 1 });
        for seq in 1..=appended {
            head = r.append(head, &payload(100 + seq, 300_000));
        }
        let new: Vec<_> = (1..=appended).rev().map(|seq| (seq, payload(100 + seq, 300_000))).collect();
        assert!(r.read_back() == new, "{appended} new: read {:?}", r.read_back().iter().map(|b| b.0).collect::<Vec<_>>());
        assert_eq!(r.head(), head, "the head after a restart");
    }
}

/// A partition formatted before there was a format ID has 0 in its header
/// and its batches (bytes that were zero): read as before.
#[test]
fn a_ring_without_a_format_id_stays_readable() {
    let l = RamRing::layout(2);
    assert_eq!(l.encode()[312..320], [0; 8]);
    let mut r = RamRing::new(2);
    let head = r.head();
    let head = r.append(head, &payload(1, 1000));
    assert_eq!(r.block(0)[32..40], [0; 8]);
    assert_eq!((r.head(), r.read_back().len()), (head, 1));
    // An ID is never 0, and is read back from the header.
    assert_eq!(l.clone().with_format_id(0).format_id, 1);
    let l = l.with_format_id(77);
    assert_eq!(DataLayout::parse_copy(&l.encode(), l.sectors), Ok(l));
}
