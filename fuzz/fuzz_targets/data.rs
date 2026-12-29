//! The data partition (`config_store::data`, docs/data-partition.md):
//! what the kernel reads from p3 at boot. Checks:
//!
//! - any two header copies: what parses encodes back to itself, keeps its
//!   areas inside the partition, and `standard` layouts parse back;
//! - any MBR: `find_data` gives an entry after the store, never the store;
//!   `plan_create` (any disk size) gives a partition after every other,
//!   inside the disk and 2 TiB, aligned, with only its own entry changed,
//!   that `find_data` then finds, and a layout that fits it;
//! - a ring written through the plans, with torn writes (payload only,
//!   header over a damaged payload, a prefix of the payload) and boots
//!   (head found again from the disk), compared with a model: the head
//!   found is where the writer was (after a clean append), reading back
//!   gives contiguous `seq`s, newest first, ending at the last good batch,
//!   each with its payload, every batch of the newest `blocks - 1` blocks,
//!   and nothing the model says is gone, nor (`Format`) anything from
//!   before the partition was formatted again;
//! - `enlarge::plan` ([`enlarge`]);
//! - a ring starting from arbitrary bytes: no panic, and a batch appended
//!   after the boot is the first one read back.
#![no_main]

use arbitrary::Arbitrary;
use config_store::data::{BLOCK_SECTORS, DataArea, DataLayout, Ring, RingHead, RingRead, RingScan, format_zero_lbas, walk_block};
use config_store::{SECTOR, mbr};
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;

/// `config_store::enlarge::plan` on disks of many shapes: a store of 16 to 47 MiB, a data
/// partition with areas of any size and place, kernels and records of any length. What is planned
/// before the partition table is written touches nothing in use; after it, the partitions do not
/// overlap, no area is lost, and one that was not copied is where it was.
fn enlarge(shape: &[u8], sectors: u64) {
    use config_store::enlarge::{Op, STORE_SECTORS, plan};
    let mut bytes = shape.iter().copied();
    let mut next = move || u64::from(bytes.next().unwrap_or(0));
    const MIB: u64 = 2048;
    let disk = if next() % 4 == 0 { sectors % (4000 * MIB) } else { (200 + 16 * next()) * MIB };
    let (base, size) = ((1 + next() % 70) * MIB, (16 + next() % 32) * MIB);
    let gap = if next() % 4 == 0 { next() % 60 * MIB + next() % 2 } else { 0 };
    let at = base + size + gap;
    let len = disk.saturating_sub(at + MIB) / MIB * MIB;
    let store = config_store::Layout::standard(size).unwrap().with_id(3);
    let mut areas = Vec::new();
    let mut from = if next() % 8 == 0 { 2 } else { MIB };
    for n in 0..next() % 6 {
        let (name, mib) = (format!("a{n}"), 2 + next());
        areas.push(if next() % 3 == 0 {
            DataArea::ring(&name, from as u32, (mib * MIB) as u32).unwrap()
        } else {
            DataArea::blob(&name, from as u32, (mib * MIB / 2) as u32).unwrap()
        });
        from += (mib + next() % 3) * MIB;
    }
    let Ok(data) = DataLayout::new(len, &areas, 3) else { return };
    let mut m = [0; SECTOR];
    m[510..].copy_from_slice(&[0x55, 0xaa]);
    let m = mbr::with_partition(&m, 1, mbr::STORE_PARTITION_TYPE, base as u32, size as u32).unwrap();
    let m = mbr::with_partition(&m, 2, mbr::STORE_PARTITION_TYPE, at as u32, len as u32).unwrap();
    let old = *store.area("images").unwrap();
    let slot = |area: &config_store::Area, n: u64, i: u64| (n * n * 7 + i) % (u64::from(area.slot_sectors) + 1);
    let images = [slot(&old, next(), 1), slot(&old, next(), 2)];
    let (ra, rb) = (next(), next());
    let used = |name: &str| {
        let a = data.area(name).unwrap().as_blob().unwrap();
        [slot(a, ra, 0), slot(a, rb, 3)]
    };
    let Ok(p) = plan(&m, disk, &store, images, Some((&data, &used))) else { return };
    // In use before: what no step but the last ones may touch.
    let mut live = vec![(0, 1), (base, base + u64::from(old.first)), (at, at + 2)];
    let two = |b: u64, a: &config_store::Area, u: [u64; 2]| [(b + a.first as u64, u[0]), (b + a.first as u64 + a.slot_sectors as u64, u[1])].map(|(l, n)| (l, l + n));
    live.extend(two(base, &old, images));
    for a in data.areas() {
        match a.as_blob() {
            Some(b) => live.extend(two(at, b, used(a.name()))),
            None => live.push((at + a.first() as u64, at + a.end())),
        }
    }
    let mut mbr_now = m;
    let mut before = true;
    for ph in &p.phases {
        before &= !matches!(&ph.ops[..], [Op::Write { lba: 0, .. }]);
        for op in &ph.ops {
            let (lba, n) = match op {
                Op::Copy { to, sectors, .. } => (*to, *sectors),
                Op::Write { lba, .. } => (*lba, 1),
            };
            assert!(lba + n <= disk);
            assert!(!before || live.iter().all(|&(a, b)| lba >= b || lba + n <= a), "{lba} {n} {live:?}");
            if let Op::Write { lba: 0, sector } = op {
                mbr_now = **sector;
            }
        }
    }
    let s = mbr::find_store(&mbr_now).unwrap();
    assert!(u64::from(s.first_lba) == base && u64::from(s.sectors) >= STORE_SECTORS && p.store.sectors == STORE_SECTORS);
    let d = mbr::find_data(&mbr_now).expect("the data partition is behind the store");
    assert!(u64::from(d.first_lba) + u64::from(d.sectors) == at + len);
    let Some((start, new)) = &p.data else {
        assert_eq!(u64::from(d.first_lba), at);
        return;
    };
    assert_eq!((u64::from(d.first_lba), new.areas().len()), (*start, data.areas().len()));
    for (a, b) in data.areas().iter().zip(new.areas()) {
        assert!(a.name() == b.name() && a.kind == b.kind && a.sectors() == b.sectors() && start + b.end() <= at + len);
        let same = at + u64::from(a.first()) == start + u64::from(b.first());
        assert!(same || a.as_blob().is_some());
    }
}

#[derive(Arbitrary, Debug)]
enum Op {
    Append { len: u32, fill: u8 },
    /// The payload (or `keep` sectors of it), no header; then a boot.
    TornNoHeader { len: u32, fill: u8, keep: u16 },
    /// A damaged payload under a written header; then a boot.
    TornHeader { len: u32, fill: u8, at: u32 },
    Boot,
    /// The partition formatted again: nothing written before is read any more.
    Format,
}

#[derive(Arbitrary, Debug)]
struct Input {
    copy0: Vec<u8>,
    copy1: Vec<u8>,
    sectors: u64,
    mbr: Vec<u8>,
    blocks: u8,
    /// Bytes put at sectors of the ring before anything (garbage mode).
    garbage: Vec<(u16, Vec<u8>)>,
    ops: Vec<Op>,
}

struct Disk {
    ring: Ring,
    bytes: Vec<u8>,
}

impl Disk {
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
    fn boot(&self) -> RingHead {
        let s = self.scan();
        let walk = s.newest().map(|b| walk_block(&self.ring, self.block(b))).unwrap_or_default();
        RingHead::find(&s, &walk)
    }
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

fn payload(len: u32, fill: u8, seq: u64) -> Vec<u8> {
    // Small mostly, sometimes up to a whole block.
    let len = if len & 0x8000_0000 != 0 { len as usize % (Ring::max_payload() + 1) } else { len as usize % 4096 };
    (0..len).map(|i| fill.wrapping_add((i as u64 ^ seq) as u8)).collect()
}

/// Batches as the model knows them: seq → (block, payload), and per block
/// the seq that started its current lap.
#[derive(Default)]
struct Model {
    batches: BTreeMap<u64, (u32, Vec<u8>)>,
    lap: BTreeMap<u32, u64>,
    last: Option<u64>,
    /// Payloads tried for a seq by torn writes.
    tries: BTreeMap<u64, Vec<Vec<u8>>>,
}

impl Model {
    fn append(&mut self, p: &config_store::data::AppendPlan, data: Vec<u8>) {
        if p.offset == 0 {
            self.lap.insert(p.block, p.header.seq);
        }
        self.batches.insert(p.header.seq, (p.block, data));
        self.last = Some(p.header.seq);
    }

    /// After a torn write and a boot: the batch is gone, unless what is on
    /// disk happens to make one whole (a header left by an earlier torn try
    /// with the same seq, over a payload that matches it): then it must be
    /// exactly one of the tries for that seq.
    fn after_torn(&mut self, d: &Disk, head: RingHead, p: &config_store::data::AppendPlan, data: Vec<u8>) {
        let tries = self.tries.entry(p.header.seq).or_default();
        tries.push(data);
        if head.next_seq == p.header.seq + 1 {
            let got = d.read_back();
            let (seq, payload) = got.first().expect("the torn batch is read back");
            assert_eq!(*seq, p.header.seq);
            assert!(tries.contains(payload), "a torn batch that checks out is one that was tried");
            let payload = payload.clone();
            self.append(p, payload);
        } else {
            assert_eq!(head.next_seq, p.header.seq, "a torn batch is dropped");
        }
    }

    fn current(&self, seq: u64) -> bool {
        self.batches.get(&seq).is_some_and(|(b, _)| self.lap.get(b).is_some_and(|&l| seq >= l))
    }

    fn check(&self, d: &Disk) {
        let got = d.read_back();
        let Some(last) = self.last else {
            assert!(got.is_empty(), "nothing written, {} read", got.len());
            return;
        };
        assert_eq!(got.first().map(|g| g.0), Some(last), "newest read back");
        for w in got.windows(2) {
            assert_eq!(w[0].0, w[1].0 + 1, "contiguous");
        }
        for (seq, p) in &got {
            assert!(self.current(*seq), "batch {seq} read back but gone");
            assert_eq!(&self.batches[seq].1, p, "payload of {seq}");
        }
        // Every current batch of the newest blocks - 1 blocks (by lap).
        let mut laps: Vec<(u64, u32)> = self.lap.iter().map(|(b, s)| (*s, *b)).collect();
        laps.sort_unstable_by(|a, b| b.cmp(a));
        let keep: Vec<u32> = laps.iter().take(d.ring.blocks as usize - 1).map(|x| x.1).collect();
        let n = got.len() as u64;
        for (seq, (b, _)) in &self.batches {
            if keep.contains(b) && self.current(*seq) {
                assert!(*seq <= last && last - *seq < n, "batch {seq} of block {b} lost");
            }
        }
    }
}

fuzz_target!(|i: Input| {
    // A log batch's payload (any bytes): parsed and rendered without a
    // panic; a parsed header's own line parses to the same.
    {
        let (info, _) = config_store::logfmt::parse(&i.copy0);
        if let Some(info) = info {
            let line = info.line();
            assert_eq!(config_store::logfmt::parse(line.as_bytes()).0.map(|j| j.line()), Some(line.clone()));
        }
        let mut out = String::new();
        config_store::logfmt::render(&i.copy0, &mut out);
        let _ = config_store::logfmt::describe(1, &i.copy0);
    }
    // Headers.
    if let Ok((l, _)) = DataLayout::parse(&i.copy0, &i.copy1, i.sectors) {
        assert!(l.sectors <= i.sectors);
        for a in l.areas() {
            assert!(a.end() <= l.sectors);
        }
        assert_eq!(DataLayout::parse_copy(&l.encode(), i.sectors), Ok(l));
    }
    if let Ok(l) = DataLayout::standard(i.sectors, 1) {
        assert_eq!(DataLayout::parse_copy(&l.encode(), i.sectors), Ok(l));
    }
    // MBR.
    if let Some(d) = mbr::find_data(&i.mbr) {
        let s = mbr::find_store(&i.mbr).expect("a data partition only with a store");
        assert!(d.index > s.index && d.first_lba as u64 >= s.first_lba as u64 + s.sectors as u64);
    }

    if let Ok(p) = config_store::data::plan_create(&i.mbr, i.sectors, 5) {
        let parts = mbr::partitions(&i.mbr).unwrap();
        let (first, end) = (p.first_lba as u64, p.first_lba as u64 + p.sectors as u64);
        for q in parts.iter().flatten() {
            assert!(q.index < p.index && q.first_lba as u64 + q.sectors as u64 <= first, "{q:?} {p:?}");
        }
        assert!(end <= i.sectors - config_store::data::DISK_TAIL_SECTORS && end <= u32::MAX as u64);
        assert!(first % 2048 == 0 && end % 2048 == 0 && p.sectors as u64 >= config_store::data::DATA_MIN_SECTORS);
        let e = 446 + 16 * p.index as usize;
        assert!(p.mbr[..e] == i.mbr[..e] && p.mbr[e + 16..] == i.mbr[e + 16..SECTOR]);
        let d = mbr::find_data(&p.mbr).expect("the new partition is found");
        assert_eq!((d.index, d.first_lba, d.sectors), (p.index, p.first_lba, p.sectors));
        assert!(p.layout.areas().iter().all(|a| a.end() <= p.sectors as u64));
        assert_eq!(DataLayout::parse_copy(&p.layout.encode(), p.sectors as u64), Ok(p.layout));
    }

    enlarge(&i.copy1, i.sectors);
    if i.garbage.is_empty() && i.ops.is_empty() {
        return; // many more shapes for `enlarge`
    }

    // A ring of 2-4 blocks.
    let blocks = 2 + (i.blocks % 3) as u32;
    let mut l = DataLayout::new(2048 + blocks as u64 * 2048, &[DataArea::ring("log", 2048, blocks * BLOCK_SECTORS).unwrap()], 1).unwrap();
    let mut ring = l.ring("log").unwrap();
    let mut d = Disk { ring, bytes: vec![0; blocks as usize * BLOCK_SECTORS as usize * SECTOR] };
    let garbage = !i.garbage.is_empty();
    for (sector, bytes) in &i.garbage {
        let at = (*sector as usize % (blocks * BLOCK_SECTORS) as usize) * SECTOR;
        let n = bytes.len().min(d.bytes.len() - at);
        d.bytes[at..at + n].copy_from_slice(&bytes[..n]);
    }
    let mut head = d.boot();
    let _ = d.read_back();
    if garbage {
        // Arbitrary contents: one append must come back first.
        let Ok(p) = head.plan_append(&ring, b"after garbage") else { return };
        d.write(p.payload_lba, &p.payload);
        d.write(p.header_lba, &p.header_sector);
        assert_eq!(d.boot(), p.next);
        assert_eq!(d.read_back().first(), Some(&(p.header.seq, b"after garbage".to_vec())));
        return;
    }
    let mut m = Model::default();
    for op in i.ops.iter().take(64) {
        match op {
            Op::Append { len, fill } => {
                let data = payload(*len, *fill, head.next_seq);
                let p = head.plan_append(&ring, &data).unwrap();
                d.write(p.payload_lba, &p.payload);
                d.write(p.header_lba, &p.header_sector);
                m.append(&p, data);
                head = p.next;
                assert_eq!(d.boot(), head, "a boot finds the writer's head");
            }
            Op::TornNoHeader { len, fill, keep } => {
                let data = payload(*len, *fill, head.next_seq);
                let p = head.plan_append(&ring, &data).unwrap();
                let n = (*keep as usize * SECTOR).min(p.payload.len());
                d.write(p.payload_lba, &p.payload[..n]);
                head = d.boot();
                m.after_torn(&d, head, &p, data);
                m.check(&d);
            }
            Op::TornHeader { len, fill, at } => {
                let data = payload(*len, *fill, head.next_seq);
                if data.is_empty() {
                    continue;
                }
                let p = head.plan_append(&ring, &data).unwrap();
                let mut bad = p.payload.clone();
                let data = data.clone();
                bad[*at as usize % data.len()] ^= 0x5a;
                d.write(p.payload_lba, &bad);
                d.write(p.header_lba, &p.header_sector);
                head = d.boot();
                m.after_torn(&d, head, &p, data);
                m.check(&d);
            }
            Op::Boot => {
                head = d.boot();
                m.check(&d);
            }
            Op::Format => {
                let id = l.format_id + 1;
                l = l.with_format_id(id);
                for lba in format_zero_lbas(&l) {
                    d.write(lba, &[0; SECTOR]);
                }
                ring = l.ring("log").unwrap();
                d.ring = ring;
                m = Model::default();
                head = d.boot();
                assert_eq!(head, RingHead { block: 0, offset: 0, next_seq: 1 });
            }
        }
    }
    m.check(&d);
});
