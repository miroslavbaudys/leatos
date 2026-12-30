//! `leatstore`: host tool for leatos store partitions
//! (docs/config-and-storage.md). The kernel never formats a store; this
//! tool (called by the QEMU and image scripts) does.
//!
//! ```text
//! leatstore create <img> [--mib N] [--data-mib M]
//!                                       new disk image: MBR + one store partition, formatted
//!                                       (--data-mib: and a data partition after it, formatted)
//! leatstore format <img> [--force]        format the image's 0xda partition (standard layout)
//! leatstore show <img>                    layout, store ID and slot states
//! leatstore id <img>                      the store ID (16 hex digits) for `store_id=`
//! leatstore put <img> <area> <file> [--raw] [--version N] [--trial] [--keep-password]
//!                                       write a record (config: validated unless --raw;
//!                                       --trial: as an unconfirmed trial; --keep-password:
//!                                       a config without a web password takes the one of
//!                                       the store's current config)
//! leatstore set-password <img> <file>     the web password in <file> (one line, 8–128
//!                                       characters), as a hash, into the store's config
//!                                       (none stored: the defaults)
//! leatstore get <img> <area>              current record's payload to stdout
//! leatstore backup <img> <out>            the store's config and leases as a full backup
//!                                       (docs/backup.md; holds secrets: mode 600)
//! leatstore restore <img> <file>          a full backup's config and leases into the store
//! leatstore corrupt <img> <area> [--slot A|B]
//!                                       flip a payload byte (default: of the current record)
//! leatstore hash <password>               a mgmt.password_hash value
//! leatstore wg-key                        a new WireGuard private key and its public key
//! leatstore install-image <raw> <out>     installer image of a raw disk image (docs/install.md)
//! leatstore data format <img> [--force]   format the data partition (docs/data-partition.md);
//!                                         --no-traffic: without the traffic area, as before
//!                                         there was one
//! leatstore data traffic <img>            the saved traffic history's size (docs/traffic.md)
//! leatstore data show <img>               its header, areas, blob slots and ring heads
//! leatstore data blocklist <img>          the saved blocklist set (docs/data-partition.md §6)
//! leatstore data batches <img> [--text]   the log ring's batches, oldest first (§7): seq,
//!                                          image sector, length, first line; with --text each
//!                                          one's log as `log disk` shows it
//! leatstore data blocklist-put <img> <url> <file> [--etag E]
//! leatstore data put <img> <area> <version> <file>
//!                                       save a set of one list read from <file> (hosts or
//!                                       adblock lines) as if downloaded from <url>, new key
//! ```
//!
//! Writes follow the kernel's order (payload, then header), through the
//! same `config-store` plan.

#![forbid(unsafe_code)]

use config_store::{
    AreaState, Layout, RecordHeader, SECTOR, STANDARD_MIN_SECTORS, Slot, SlotState, check_slot, mbr,
};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::process::ExitCode;

/// The store partition starts at 1 MiB (as partitioning tools align).
const FIRST_LBA: u64 = 2048;

type Result<T> = std::result::Result<T, String>;

struct Img {
    file: File,
    /// Store partition: first sector on the disk, length.
    base: u64,
    sectors: u64,
}

impl Img {
    fn open(path: &str) -> Result<Img> {
        Img::open_part(path, false)
    }

    /// The data partition (the 0xda entry after the store's).
    fn open_data(path: &str) -> Result<Img> {
        Img::open_part(path, true)
    }

    fn open_part(path: &str, data: bool) -> Result<Img> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("{path}: {e}"))?;
        let mut m = [0; SECTOR];
        file.read_exact(&mut m)
            .map_err(|e| format!("{path}: reading the MBR: {e}"))?;
        let p = if data {
            mbr::find_data(&m).ok_or(format!("{path}: no data partition after the store"))?
        } else {
            mbr::find_store(&m).ok_or(format!(
                "{path}: no partition of type {:#04x}",
                mbr::STORE_PARTITION_TYPE
            ))?
        };
        // A disk has no length here (and on macOS no end to seek to): its
        // reads fail where it ends.
        let meta = file.metadata().map_err(|e| e.to_string())?;
        if meta.is_file() && p.first_lba as u64 + p.sectors as u64 > meta.len() / SECTOR as u64 {
            return Err(format!("{path}: partition {} extends past the image", p.index + 1));
        }
        Ok(Img {
            file,
            base: p.first_lba as u64,
            sectors: p.sectors as u64,
        })
    }

    fn seek(&mut self, lba: u64, sectors: u64) -> Result<()> {
        if lba + sectors > self.sectors {
            return Err(format!("sector {lba}+{sectors} outside the partition"));
        }
        self.file
            .seek(SeekFrom::Start((self.base + lba) * SECTOR as u64))
            .map(drop)
            .map_err(|e| e.to_string())
    }

    fn read(&mut self, lba: u64, sectors: u64) -> Result<Vec<u8>> {
        self.seek(lba, sectors)?;
        let mut v = vec![0; sectors as usize * SECTOR];
        self.file.read_exact(&mut v).map_err(|e| e.to_string())?;
        Ok(v)
    }

    fn write(&mut self, lba: u64, data: &[u8]) -> Result<()> {
        self.seek(lba, data.len().div_ceil(SECTOR) as u64)?;
        self.file.write_all(data).map_err(|e| e.to_string())?;
        match self.file.sync_data() {
            // macOS has no such sync for a disk: it writes the rest out when
            // the disk is closed.
            Err(e) if e.raw_os_error() == Some(ENOTTY) && !self.file.metadata().is_ok_and(|m| m.is_file()) => Ok(()),
            r => r.map_err(|e| e.to_string()),
        }
    }

    fn layout(&mut self) -> Result<Layout> {
        let s = self.read(0, 1)?;
        Layout::parse(&s, self.sectors).map_err(|e| format!("store header: {e:?} (not formatted?)"))
    }

    /// Both slots of an area, each read through its payload.
    fn slots(&mut self, area: &config_store::Area) -> Result<[Vec<u8>; 2]> {
        let mut out = [Vec::new(), Vec::new()];
        for (i, slot) in [Slot::A, Slot::B].into_iter().enumerate() {
            let lba = area.slot_lba(slot);
            let mut buf = self.read(lba, 1)?;
            if let Ok(h) = RecordHeader::parse(area, &buf) {
                buf.extend(self.read(lba + 1, h.payload_sectors())?);
            }
            out[i] = buf;
        }
        Ok(out)
    }
}

fn area_of(layout: &Layout, name: &str) -> Result<config_store::Area> {
    layout
        .area(name)
        .copied()
        .ok_or(format!("no area '{name}'"))
}

/// "Inappropriate ioctl for device", on macOS and Linux.
const ENOTTY: i32 = 25;

/// A fresh image: zeros, an MBR with one store partition, formatted; with
/// `data_mib`, a data partition of that size after it (entry 2), formatted.
/// A file that holds something is replaced only with `force`.
fn create(path: &str, mib: u64, data_mib: Option<u64>, force: bool) -> Result<()> {
    let sectors = mib << 11;
    if sectors < FIRST_LBA + STANDARD_MIN_SECTORS {
        return Err(format!(
            "--mib must be at least {}",
            (FIRST_LBA + STANDARD_MIN_SECTORS) >> 11
        ));
    }
    let data_sectors = data_mib.unwrap_or(0) << 11;
    if data_mib.is_some() && data_sectors < config_store::data::DATA_MIN_SECTORS {
        return Err(format!("--data-mib must be at least {}", config_store::data::DATA_MIN_SECTORS >> 11));
    }
    if !force && std::fs::metadata(path).is_ok_and(|m| !m.is_file() || m.len() > 0) {
        return Err(format!("{path}: exists already (--force replaces it and everything in it)"));
    }
    let mut f = File::create(path).map_err(|e| format!("{path}: {e}"))?;
    f.set_len((sectors + data_sectors) * SECTOR as u64)
        .map_err(|e| e.to_string())?;
    let mut m = [0u8; SECTOR];
    let e = &mut m[446..462];
    e[4] = mbr::STORE_PARTITION_TYPE;
    // CHS fields: "use LBA" (0xfe 0xff 0xff), as for large disks.
    e[1..4].copy_from_slice(&[0xfe, 0xff, 0xff]);
    e[5..8].copy_from_slice(&[0xfe, 0xff, 0xff]);
    e[8..12].copy_from_slice(&(FIRST_LBA as u32).to_le_bytes());
    e[12..16].copy_from_slice(&((sectors - FIRST_LBA) as u32).to_le_bytes());
    m[510] = 0x55;
    m[511] = 0xaa;
    if data_mib.is_some() {
        m = mbr::with_partition(&m, 1, mbr::STORE_PARTITION_TYPE, sectors as u32, data_sectors as u32)
            .ok_or("MBR")?;
    }
    f.write_all(&m).map_err(|e| e.to_string())?;
    drop(f);
    format(path, false)?;
    if data_mib.is_some() {
        data_format(path, false, false)?;
    }
    Ok(())
}

/// A random, non-zero ID.
fn random_id() -> Result<u64> {
    loop {
        let mut b = [0u8; 8];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut b))
            .map_err(|e| format!("/dev/urandom: {e}"))?;
        let id = u64::from_le_bytes(b);
        if id != 0 {
            return Ok(id);
        }
    }
}

/// Format the data partition: the standard areas, bound to the store's
/// ID, both header copies; slot headers and every ring block's first
/// sector cleared, and a new format ID, so nothing of an earlier format
/// reappears.
fn data_format(path: &str, force: bool, no_traffic: bool) -> Result<()> {
    use config_store::data::DataLayout;
    let id = Img::open(path)?.layout()?.id();
    let mut img = Img::open_data(path)?;
    let (h0, h1) = (img.read(0, 1)?, img.read(1, 1)?);
    if !force && DataLayout::parse(&h0, &h1, img.sectors).is_ok() {
        return Err(format!("{path}: data partition already formatted (use --force to erase it)"));
    }
    let old = DataLayout::parse(&h0, &h1, img.sectors).ok().map(|(l, _)| l);
    let mut layout = config_store::data::reformat_layout(img.sectors, id, old.as_ref()).map_err(|e| format!("{e:?}"))?;
    if no_traffic {
        let areas: Vec<_> =
            layout.areas().iter().filter(|a| a.name() != config_store::data::TRAFFIC_AREA).copied().collect();
        let generation = layout.generation;
        layout = DataLayout::new(img.sectors, &areas, id).map_err(|e| format!("{e:?}"))?;
        layout.generation = generation;
    }
    let layout = layout.with_format_id(random_id()?);
    for lba in config_store::data::format_zero_lbas(&layout) {
        img.write(lba, &[0; SECTOR])?;
    }
    let h = layout.encode();
    img.write(0, &h)?;
    img.write(1, &h)?;
    println!(
        "{path}: data partition formatted, {} MiB at LBA {}, store {id:016x}",
        img.sectors >> 11,
        img.base
    );
    Ok(())
}

/// The data partition and one of its blob areas.
fn data_blob(path: &str, name: &str) -> Result<(Img, config_store::Area)> {
    use config_store::data::DataLayout;
    let mut img = Img::open_data(path)?;
    let (h0, h1) = (img.read(0, 1)?, img.read(1, 1)?);
    let (layout, _) = DataLayout::parse(&h0, &h1, img.sectors).map_err(|e| format!("data header: {e:?}"))?;
    let a = layout
        .area(name)
        .and_then(|a| a.as_blob().copied())
        .ok_or(format!("the data partition has no {name} area"))?;
    Ok((img, a))
}

/// The `log` ring's batches, oldest first: `seq S lba L len N: first line`
/// (L counts from the image's start), with `--text` each payload after it.
fn data_batches(path: &str, text: bool) -> Result<()> {
    use config_store::data::{DataLayout, RingRead, RingScan, walk_block};
    let mut img = Img::open_data(path)?;
    let (h0, h1) = (img.read(0, 1)?, img.read(1, 1)?);
    let (layout, _) = DataLayout::parse(&h0, &h1, img.sectors).map_err(|e| format!("data header: {e:?}"))?;
    let r = layout
        .ring("log")
        .ok_or_else(|| String::from("no log ring"))?;
    let mut scan = RingScan::new(&r);
    for b in 0..r.blocks {
        scan.block(&r, b, &img.read(r.block_lba(b), 1)?);
    }
    let mut rd = RingRead::new(&scan);
    let mut all = Vec::new();
    while let Some(b) = rd.next_block() {
        let blk = img.read(r.block_lba(b), config_store::data::BLOCK_SECTORS as u64)?;
        let Some(walk) = rd.take(&scan, walk_block(&r, &blk)) else { break };
        for (off, h) in walk.into_iter().rev() {
            let at = (off as usize + 1) * SECTOR;
            all.push((h.seq, img.base + r.block_lba(b) + off as u64, blk[at..at + h.len as usize].to_vec()));
        }
    }
    for (seq, lba, p) in all.iter().rev() {
        let first = String::from_utf8_lossy(p.split(|&c| c == b'\n').next().unwrap_or(&[])).into_owned();
        println!("seq {seq} lba {lba} len {}: {first}", p.len());
        if text {
            let mut out = String::new();
            config_store::logfmt::render(p, &mut out);
            print!("{out}");
        }
    }
    Ok(())
}

fn data_blocklist(path: &str) -> Result<()> {
    let (mut img, a) = data_blob(path, "blocklst")?;
    let [sa, sb] = img.slots(&a)?;
    let st = AreaState::from_slots(&a, &sa, &sb);
    let Some((slot, h)) = st.current(u32::MAX) else {
        println!("blocklst: no saved set");
        return Ok(());
    };
    let rec = if slot == Slot::A { &sa } else { &sb };
    let payload = &rec[SECTOR..SECTOR + h.len as usize];
    let s = proto_dns::block_saved::decode(payload)
        .ok_or(format!("blocklst: slot {slot:?} seq {} ({} bytes) does not decode", h.seq, h.len))?;
    println!("blocklst: slot {slot:?} seq {}, version {}, {} bytes, {} list(s)", h.seq, h.version, h.len, s.lists.len());
    for l in &s.lists {
        println!(
            "  {}: {} entries ({} blocked, {} allowed, {} ignored), {} body bytes, fetched {}, etag {}, last-modified {}",
            l.url,
            l.list.len(),
            l.list.stats.blocked,
            l.list.stats.allowed,
            l.list.stats.ignored,
            l.bytes,
            l.fetched_unix,
            l.etag.as_deref().unwrap_or("-"),
            l.last_modified.as_deref().unwrap_or("-")
        );
    }
    Ok(())
}

fn data_traffic(path: &str) -> Result<()> {
    let (mut img, a) = data_blob(path, config_store::data::TRAFFIC_AREA)?;
    let [sa, sb] = img.slots(&a)?;
    if [&sa, &sb].iter().all(|s| s.iter().all(|&b| b == 0)) {
        println!("traffic: empty (all zeros)");
        return Ok(());
    }
    let st = AreaState::from_slots(&a, &sa, &sb);
    let Some((slot, h)) = st.current(traffic::saved::VERSION) else {
        println!("traffic: no saved history");
        return Ok(());
    };
    let rec = if slot == Slot::A { &sa } else { &sb };
    let b = traffic::Book::restore(&rec[SECTOR..SECTOR + h.len as usize])
        .ok_or(format!("traffic: slot {slot:?} seq {} ({} bytes) does not read", h.seq, h.len))?;
    let (rows, hours) = b.size();
    println!("traffic: slot {slot:?} seq {}, {} bytes, {hours} hours, {rows} rows", h.seq, h.len);
    Ok(())
}

/// Any payload into a blob area, as the router's next record (for tests).
fn data_put(path: &str, area: &str, version: &str, file: &str) -> Result<()> {
    let payload = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    let version = version.parse().map_err(|_| format!("{version}: not a version"))?;
    let (mut img, a) = data_blob(path, area)?;
    let [sa, sb] = img.slots(&a)?;
    let st = AreaState::from_slots(&a, &sa, &sb);
    let current = st.current(u32::MAX).map(|(s, _)| s);
    let plan = st.plan_write(&a, current, version, &payload).map_err(|e| format!("{e:?}"))?;
    if !plan.payload.is_empty() {
        img.write(plan.payload_lba, &plan.payload)?;
    }
    img.write(plan.header_lba, &plan.header_sector)?;
    println!("{area}: wrote slot {:?}, seq {}, {} bytes", plan.slot, plan.header.seq, plan.header.len);
    Ok(())
}

fn data_blocklist_put(path: &str, url: &str, file: &str, etag: Option<&str>) -> Result<()> {
    use proto_dns::block::{HashKey, ListBuilder, MAX_ENTRIES};
    use proto_dns::block_saved::{SaveList, encode};
    let text = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    let mut key = [0u8; 16];
    std::io::Read::read_exact(
        &mut File::open("/dev/urandom").map_err(|e| format!("/dev/urandom: {e}"))?,
        &mut key,
    )
    .map_err(|e| format!("/dev/urandom: {e}"))?;
    let key = HashKey::new(key);
    let mut b = ListBuilder::new(key, MAX_ENTRIES);
    b.feed(&text).map_err(|_| format!("{file}: more than {MAX_ENTRIES} entries"))?;
    let list = std::sync::Arc::new(b.finish().map_err(|_| format!("{file}: more than {MAX_ENTRIES} entries"))?);
    let payload = encode(
        &key,
        vec![SaveList {
            url: url.into(),
            etag: etag.map(String::from),
            last_modified: None,
            fetched_unix: 0,
            bytes: text.len() as u64,
            list: list.clone(),
        }],
    );
    let (mut img, a) = data_blob(path, "blocklst")?;
    let [sa, sb] = img.slots(&a)?;
    let st = AreaState::from_slots(&a, &sa, &sb);
    let current = st.current(u32::MAX).map(|(s, _)| s);
    let plan = st.plan_write(&a, current, 1, &payload).map_err(|e| format!("{e:?}"))?;
    if !plan.payload.is_empty() {
        img.write(plan.payload_lba, &plan.payload)?;
    }
    img.write(plan.header_lba, &plan.header_sector)?;
    println!(
        "blocklst: wrote slot {:?}, seq {}, {} bytes: {url}, {} entries",
        plan.slot,
        plan.header.seq,
        plan.header.len,
        list.len()
    );
    Ok(())
}

fn data_show(path: &str) -> Result<()> {
    use config_store::data::{DataLayout, RingHead, RingRead, RingScan, walk_block};
    let store_id = Img::open(path)?.layout()?.id();
    let mut img = Img::open_data(path)?;
    let (h0, h1) = (img.read(0, 1)?, img.read(1, 1)?);
    let (layout, copy) =
        DataLayout::parse(&h0, &h1, img.sectors).map_err(|e| format!("data header: {e:?} (not formatted?)"))?;
    println!(
        "data: LBA {}, {} sectors, header copy {copy} generation {}, store {:016x}{}, {} MiB free",
        img.base,
        img.sectors,
        layout.generation,
        layout.store_id,
        if layout.store_id == store_id { "" } else { " (NOT this image's store)" },
        layout.free_sectors() >> 11
    );
    for a in layout.areas() {
        if let Some(b) = a.as_blob() {
            let [sa, sb] = img.slots(b)?;
            let st = AreaState::from_slots(b, &sa, &sb);
            println!(
                "  {:8} blob first {:8} slot {:8} sectors   A: {}   B: {}",
                a.name(),
                a.first(),
                b.slot_sectors,
                describe(&st.a),
                describe(&st.b)
            );
        }
        if let Some(r) = layout.ring(a.name()) {
            let mut scan = RingScan::new(&r);
            for b in 0..r.blocks {
                scan.block(&r, b, &img.read(r.block_lba(b), 1)?);
            }
            let (mut batches, mut bytes) = (0u64, 0u64);
            let newest_walk = match scan.newest() {
                Some(b) => walk_block(&r, &img.read(r.block_lba(b), config_store::data::BLOCK_SECTORS as u64)?),
                None => Vec::new(),
            };
            let mut rd = RingRead::new(&scan);
            while let Some(b) = rd.next_block() {
                let walk = walk_block(&r, &img.read(r.block_lba(b), config_store::data::BLOCK_SECTORS as u64)?);
                let Some(walk) = rd.take(&scan, walk) else { break };
                batches += walk.len() as u64;
                bytes += walk.iter().map(|(_, h)| h.len as u64).sum::<u64>();
            }
            let head = RingHead::find(&scan, &newest_walk);
            println!(
                "  {:8} ring first {:8} {} blocks   {batches} batches, {bytes} bytes; next: block {} sector {} seq {}",
                a.name(),
                a.first(),
                r.blocks,
                head.block,
                head.offset,
                head.next_seq
            );
        }
    }
    Ok(())
}

/// Write the standard layout and clear every slot header, so records of
/// an earlier format cannot reappear.
fn format(path: &str, force: bool) -> Result<()> {
    let mut img = Img::open(path)?;
    if !force && img.layout().is_ok() {
        return Err(format!(
            "{path}: already formatted (use --force to erase it)"
        ));
    }
    // A random, non-zero store ID (docs/install.md §3.5): the boot
    // partition names it in `store_id=`.
    let id = random_id()?;
    let layout = Layout::standard(img.sectors).map_err(|e| format!("{e:?}"))?.with_id(id);
    for a in layout.areas() {
        for s in [Slot::A, Slot::B] {
            img.write(a.slot_lba(s), &[0; SECTOR])?;
        }
    }
    img.write(0, &layout.encode())?;
    println!(
        "{path}: store formatted, {} MiB at LBA {}, id {id:016x}",
        img.sectors >> 11,
        img.base
    );
    Ok(())
}

/// The store ID as `store_id=` takes it (16 hex digits; 0 = none).
fn id(path: &str) -> Result<()> {
    let mut img = Img::open(path)?;
    println!("{:016x}", img.layout()?.id());
    Ok(())
}

fn describe(s: &SlotState) -> String {
    match s {
        SlotState::Empty => "empty".into(),
        SlotState::Corrupt => "corrupt".into(),
        SlotState::Unreadable => "unreadable".into(),
        SlotState::Valid(h) => format!(
            "seq {} version {} {} bytes{}{}",
            h.seq,
            h.version,
            h.len,
            if h.flags & config_store::FLAG_TRIAL != 0 {
                " trial"
            } else {
                ""
            },
            if h.flags & config_store::FLAG_BOOTED != 0 {
                " booted"
            } else {
                ""
            },
        ),
    }
}

fn show(path: &str) -> Result<()> {
    let mut img = Img::open(path)?;
    let layout = img.layout()?;
    let id = match layout.id() {
        0 => String::from("none"),
        id => format!("{id:016x}"),
    };
    println!("store: LBA {}, {} sectors, id {id}", img.base, img.sectors);
    for a in layout.areas() {
        let [sa, sb] = img.slots(a)?;
        let st = AreaState::from_slots(a, &sa, &sb);
        println!(
            "  {:8} first {:6} slot {:6} sectors   A: {}   B: {}",
            a.name(),
            a.first,
            a.slot_sectors,
            describe(&st.a),
            describe(&st.b)
        );
    }
    Ok(())
}

/// The area `name`, made in the store's free room if it is one of those
/// that come with their first record (the UniFi devices' keys, the clients
/// kept away from an access point).
fn area_or_new(img: &mut Img, name: &str) -> Result<config_store::Area> {
    use unifi_control::{away, saved};
    let layout = img.layout()?;
    let sectors = match name {
        saved::AREA => saved::SLOT_SECTORS,
        away::AREA => away::SLOT_SECTORS,
        _ => 0,
    };
    if sectors == 0 || layout.area(name).is_some() {
        return area_of(&layout, name);
    }
    let new = layout.with_area(name, sectors).map_err(|e| format!("{name}: {e:?}"))?;
    let a = area_of(&new, name)?;
    for slot in [Slot::A, Slot::B] {
        img.write(a.slot_lba(slot), &[0; SECTOR])?;
    }
    img.write(0, &new.encode())?;
    Ok(a)
}

fn put(path: &str, area: &str, file: &str, raw: bool, version: Option<u32>, trial: bool) -> Result<()> {
    let payload = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    put_bytes(path, area, file, payload, raw, version, trial)
}

/// [`put`] of `payload`; `file` is its name in error messages. A config's
/// UniFi SSH password gets its hash and access points in a mesh their link,
/// as in a save on the router, which uses nothing else.
fn put_bytes(
    path: &str,
    area: &str,
    file: &str,
    mut payload: Vec<u8>,
    raw: bool,
    version: Option<u32>,
    trial: bool,
) -> Result<()> {
    let mut doc_version = 1;
    if area == "config" && !raw {
        let text = std::str::from_utf8(&payload).map_err(|_| format!("{file}: not UTF-8"))?;
        let mut c = config::parse(text).map_err(|e| format!("{file}: {e}"))?;
        // A password in clear would be stored as is: the router hashes it.
        if c.mgmt.password.is_some() {
            return Err(format!(
                "{file}: mgmt.password is clear text: set it on the router (CLI or web), or give mgmt.password_hash"
            ));
        }
        // The router would make one at its next save; a stored config must
        // be complete.
        if c.wireguard.as_ref().is_some_and(|w| w.private_key.as_deref().unwrap_or("").is_empty()) {
            return Err(format!(
                "{file}: wireguard.private_key is missing: give one (`leatstore wg-key`), or set up WireGuard on the router"
            ));
        }
        // The kernel refuses a stored config with settings it does not
        // implement yet, and a save with entries that can never work:
        // refuse both here already.
        let mut unsupported = c.unsupported();
        unsupported.extend(c.unusable());
        if !unsupported.is_empty() {
            let list: Vec<String> = unsupported.iter().map(|i| i.to_string()).collect();
            return Err(format!("{file}: {}", list.join("; ")));
        }
        let given = c.clone();
        let mut pool = os_pool()?;
        c.hash_new_password(&config::Config::default(), &mut pool);
        c.generate_mesh(&mut pool);
        if c != given {
            payload = c.to_stored().map_err(|e| format!("{file}: {e}"))?.into_bytes();
        }
        // The header names the schema version, so older kernels skip it.
        doc_version = config::VERSION;
    }
    let version = version.unwrap_or(doc_version);
    let mut img = Img::open(path)?;
    let a = area_or_new(&mut img, area)?;
    let [sa, sb] = img.slots(&a)?;
    let st = AreaState::from_slots(&a, &sa, &sb);
    // An unconfirmed trial is what a new config replaces, not the good one.
    let current = match confirmed_slot(&st) {
        Some((s, _)) if area == "config" => Some(s),
        _ => st.current(u32::MAX).map(|(s, _)| s),
    };
    let plan = st
        .plan_write(&a, current, version, &payload)
        .map_err(|e| format!("{e:?}"))?;
    // --trial: an unconfirmed trial, as a save that needs one leaves it.
    let plan = if trial { plan.with_flags(&a, config_store::FLAG_TRIAL) } else { plan };
    if !plan.payload.is_empty() {
        img.write(plan.payload_lba, &plan.payload)?;
    }
    img.write(plan.header_lba, &plan.header_sector)?;
    println!(
        "{area}: wrote slot {:?}, seq {}, {} bytes",
        plan.slot, plan.header.seq, plan.header.len
    );
    Ok(())
}

fn get(path: &str, area: &str) -> Result<()> {
    let mut img = Img::open(path)?;
    let layout = img.layout()?;
    let a = area_of(&layout, area)?;
    let [sa, sb] = img.slots(&a)?;
    let st = AreaState::from_slots(&a, &sa, &sb);
    let (slot, h) = st
        .current(u32::MAX)
        .ok_or(format!("{area}: no valid record"))?;
    let buf = if slot == Slot::A { sa } else { sb };
    eprintln!(
        "{area}: slot {slot:?}, seq {}, version {}, flags {}",
        h.seq, h.version, h.flags
    );
    std::io::stdout()
        .write_all(&buf[SECTOR..SECTOR + h.len as usize])
        .map_err(|e| e.to_string())
}

/// An area's current record: its version and payload.
fn current_record(img: &mut Img, layout: &Layout, area: &str) -> Result<Option<(u32, Vec<u8>)>> {
    let a = area_of(layout, area)?;
    let [sa, sb] = img.slots(&a)?;
    Ok(AreaState::from_slots(&a, &sa, &sb).current(u32::MAX).map(|(slot, h)| {
        let buf = if slot == Slot::A { sa } else { sb };
        (h.version, buf[SECTOR..SECTOR + h.len as usize].to_vec())
    }))
}

/// The current record, or the one before it if that is an unconfirmed
/// trial: what the router goes back to. `None`: only a trial, or nothing.
fn confirmed_slot(st: &AreaState) -> Option<(Slot, RecordHeader)> {
    let (slot, h) = st.current(u32::MAX)?;
    if !h.is_trial() {
        return Some((slot, h));
    }
    let other = slot.other();
    st.slot(other).valid().filter(|h| !h.is_trial()).map(|h| (other, *h))
}

/// The store's config (`None`: no valid record). Never an unconfirmed
/// trial: it may be the one that locked its user out.
fn confirmed_config(img: &mut Img, layout: &Layout) -> Result<Option<config::Config>> {
    let a = area_of(layout, "config")?;
    let [sa, sb] = img.slots(&a)?;
    let st = AreaState::from_slots(&a, &sa, &sb);
    let Some((newest, _)) = st.current(u32::MAX) else { return Ok(None) };
    let (slot, h) = confirmed_slot(&st).ok_or(
        "config: the store holds only an unconfirmed trial: confirm it on the router, or `put` a config",
    )?;
    if slot != newest {
        println!("config: slot {newest:?} is an unconfirmed trial: using the confirmed one in slot {slot:?}");
    }
    let buf = if slot == Slot::A { sa } else { sb };
    let text = std::str::from_utf8(&buf[SECTOR..SECTOR + h.len as usize]).map_err(|_| "config: not UTF-8")?;
    config::parse(text).map(Some).map_err(|e| format!("config: {e}"))
}

/// [`confirmed_config`] of the store in `path`.
fn current_config(path: &str) -> Result<Option<config::Config>> {
    let mut img = Img::open(path)?;
    let layout = img.layout()?;
    confirmed_config(&mut img, &layout)
}

/// `put <img> config <file> --keep-password`: a config without a web
/// password takes the current one's, so the router is never left without.
fn put_config_keeping_password(path: &str, file: &str, trial: bool) -> Result<()> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    let mut c = config::parse(&text).map_err(|e| format!("{file}: {e}"))?;
    let old = current_config(path)?.and_then(|c| c.mgmt.password_hash);
    let payload = if c.mgmt.password_hash.is_none() && old.is_some() {
        println!("config: the web password of the store's current config kept");
        c.mgmt.password_hash = old;
        c.to_stored().map_err(|e| e.to_string())?
    } else {
        text
    };
    put_bytes(path, "config", file, payload.into_bytes(), false, None, trial)
}

/// The web password, as the System page sets it: only its hash is stored,
/// and it can be changed there (a `mgmt_pass=` boot argument could not).
fn set_password(path: &str, file: &str) -> Result<()> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    let mut c = current_config(path)?.unwrap_or_default();
    c.mgmt.password = None;
    c.mgmt.password_hash = Some(hash_of(text.trim_end_matches(['\r', '\n']))?);
    let toml = c.to_stored().map_err(|e| e.to_string())?;
    put_bytes(path, "config", "the config with the password", toml.into_bytes(), false, None, false)
}

/// The UniFi devices' keys in the store.
fn saved_unifi(img: &mut Img, layout: &Layout) -> Result<Vec<unifi_control::Saved>> {
    use unifi_control::saved;
    if layout.area(saved::AREA).is_none() {
        return Ok(Vec::new());
    }
    match current_record(img, layout, saved::AREA)? {
        Some((v, data)) => saved::decode(v, &data).ok_or("unifi: an unreadable record".into()),
        None => Ok(Vec::new()),
    }
}

/// What `GET /api/backup` gives on the router, from its disk (or the image
/// of it). The derived IPv6 ULA prefix is not known here (it comes from the
/// WAN's MAC): only a configured one is in the file.
fn backup_image(path: &str, out: &str) -> Result<()> {
    use proto_dhcp::v4::persist;
    use std::os::unix::fs::OpenOptionsExt;
    let mut img = Img::open(path)?;
    let layout = img.layout()?;
    let config = confirmed_config(&mut img, &layout)?.ok_or("config: no valid record")?;
    let (leases, wan_prefix) = match current_record(&mut img, &layout, "leases")? {
        Some((v, data)) => persist::decode_version(v, &data).map_err(|e| format!("leases: {e}"))?,
        None => (Vec::new(), None),
    };
    let unifi = saved_unifi(&mut img, &layout)?;
    let b = backup::Backup {
        build: "leatstore".into(),
        arch: String::new(),
        created: None,
        wan_prefix,
        leases,
        unifi,
        config,
    };
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out)
        .and_then(|mut f| f.write_all(b.to_toml().as_bytes()))
        .map_err(|e| format!("{out}: {e}"))?;
    println!("{out}: config and {} leases (holds secrets: keep it private)", b.lease_count());
    Ok(())
}

/// As `POST /api/restore?then=poweroff`: every record, confirmed. UniFi
/// keys are added to the store's, whose own stay; a backup without a web
/// password keeps the store's.
fn restore_image(path: &str, file: &str) -> Result<()> {
    use proto_dhcp::v4::persist;
    use unifi_control::{MAX_DEVICES, saved};
    let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    let mut b = backup::Backup::parse(&text).map_err(|e| format!("{file}: {e}"))?;
    let (old, mut devices) = {
        let mut img = Img::open(path)?;
        let layout = img.layout()?;
        // A broken store is what a restore repairs: its config may be unreadable.
        let old = confirmed_config(&mut img, &layout).unwrap_or_else(|e| {
            println!("{e}: nothing kept of it");
            None
        });
        let devices = if b.unifi.is_empty() { Vec::new() } else { saved_unifi(&mut img, &layout)? };
        (old, devices)
    };
    let new: Vec<_> = b.unifi.iter().filter(|n| devices.iter().all(|d| d.mac != n.mac)).cloned().collect();
    devices.extend(new);
    if devices.len() > MAX_DEVICES {
        return Err(format!("{file}: with the store's own, more than {MAX_DEVICES} UniFi devices"));
    }
    let m = &mut b.config.mgmt;
    if m.password_hash.is_none() && m.password.is_none() {
        m.password_hash = old.and_then(|c| c.mgmt.password_hash);
        if m.password_hash.is_some() {
            println!("config: the backup has no web password: the store's stays");
        }
    }
    // The config first: it is checked, and a refused one changes nothing.
    let config = b.config.to_stored().map_err(|e| format!("{file}: {e}"))?;
    put_bytes(path, "config", file, config.into_bytes(), false, None, false)?;
    let (version, leases) = persist::encode_record(&b.leases, b.wan_prefix, None);
    put_bytes(path, "leases", file, leases, true, Some(version), false)?;
    if !b.unifi.is_empty() {
        put_bytes(path, saved::AREA, file, saved::encode(&devices), true, Some(saved::FORMAT), false)?;
    }
    if b.fitting() < b.lease_count() {
        println!("warning: {} of {} leases do not fit the config", b.lease_count() - b.fitting(), b.lease_count());
    }
    Ok(())
}

fn corrupt(path: &str, area: &str, slot: Option<Slot>) -> Result<()> {
    let mut img = Img::open(path)?;
    let layout = img.layout()?;
    let a = area_of(&layout, area)?;
    let [sa, sb] = img.slots(&a)?;
    let st = AreaState::from_slots(&a, &sa, &sb);
    let slot = match slot {
        Some(s) => s,
        None => {
            st.current(u32::MAX)
                .ok_or(format!("{area}: no valid record"))?
                .0
        }
    };
    let h = st
        .slot(slot)
        .valid()
        .copied()
        .ok_or(format!("{area}: slot {slot:?} holds no valid record"))?;
    if h.len == 0 {
        return Err(format!("{area}: slot {slot:?} has an empty payload"));
    }
    let lba = a.slot_lba(slot) + 1;
    let mut s = img.read(lba, 1)?;
    s[0] ^= 0x01;
    img.write(lba, &s)?;
    let check = check_slot(&a, &img.read(a.slot_lba(slot), 1 + h.payload_sectors())?);
    println!(
        "{area}: slot {slot:?} payload byte 0 flipped, now {}",
        describe(&check)
    );
    Ok(())
}

/// A randomness pool seeded from the OS.
fn os_pool() -> Result<auth::Pool> {
    let mut seed = [0u8; 32];
    std::io::Read::read_exact(
        &mut std::fs::File::open("/dev/urandom").map_err(|e| format!("/dev/urandom: {e}"))?,
        &mut seed,
    )
    .map_err(|e| format!("/dev/urandom: {e}"))?;
    Ok(auth::Pool::new(&seed))
}

/// `mgmt.password_hash` for a config file (salt from the OS).
fn hash(password: &str) -> Result<()> {
    println!("{}", hash_of(password)?);
    Ok(())
}

fn hash_of(password: &str) -> Result<String> {
    if !(8..=128).contains(&password.chars().count()) {
        return Err("the password must be 8–128 characters".into());
    }
    if password.chars().any(char::is_control) {
        return Err("the password must be one line, without control characters".into());
    }
    let mut pool = os_pool()?;
    Ok(auth::hash_password(password, &mut pool, auth::ITERATIONS))
}

/// A WireGuard key pair for a config file, made the way the router makes
/// one (`Config::generate_wireguard_key`): the private key for
/// `wireguard.private_key` (keep it secret), the public key for the peers.
fn wg_key() -> Result<()> {
    let mut c = config::Config {
        wireguard: Some(config::Wireguard::default()),
        ..config::Config::default()
    };
    c.generate_wireguard_key(&mut os_pool()?);
    let private = c.wireguard.as_ref().and_then(|w| w.private_key.clone()).unwrap_or_default();
    let public = c.wireguard_public_key().ok_or("no key")?;
    println!("private_key = \"{private}\"");
    println!("# public key: {public}");
    Ok(())
}

/// Turn a raw disk image into an install image (docs/install.md §3.3) and
/// check that it plans back to exactly the raw image.
fn install_image(raw: &str, out: &str) -> Result<()> {
    let bytes = std::fs::read(raw).map_err(|e| format!("{raw}: {e}"))?;
    let built = install_image::build(&bytes);
    let img = install_image::parse(&built).map_err(|e| format!("built image: {e}"))?;
    let mut disk = vec![0xa5u8; img.sectors() as usize * install_image::SECTOR];
    for p in img.plan(img.sectors(), 128).ok_or("built image: no plan")? {
        let at = p.lba() as usize * install_image::SECTOR;
        let len = p.sectors() as usize * install_image::SECTOR;
        match p {
            install_image::Piece::Data { data, .. } => disk[at..at + len].copy_from_slice(data),
            install_image::Piece::Zero { .. } => disk[at..at + len].fill(0),
        }
    }
    disk.truncate(bytes.len());
    if disk != bytes {
        return Err("built image does not reproduce the raw image".into());
    }
    std::fs::write(out, &built).map_err(|e| format!("{out}: {e}"))?;
    let hex: String = img.sha256().iter().map(|b| format!("{b:02x}")).collect();
    println!(
        "{out}: {} extents, {} KiB of data for a {} MiB image, sha256 {hex}",
        img.extents().count(),
        img.data_len() >> 10,
        img.sectors() >> 11
    );
    Ok(())
}

fn usage() -> String {
    "usage: leatstore create <img> [--mib N] [--data-mib M] [--force] | format <img> [--force] | show <img> | id <img> | \
     put <img> <area> <file> [--raw] [--version N] [--trial] [--keep-password] | get <img> <area> | \
     set-password <img> <file> | backup <img> <out> | restore <img> <file> | \
     corrupt <img> <area> [--slot A|B] | hash <password> | wg-key | install-image <raw img> <out> | \
     data format <img> [--force] | data show <img> | data blocklist <img> | data batches <img> [--text] | \
     data blocklist-put <img> <url> <file> [--etag E] | data put <img> <area> <version> <file> | data traffic <img>"
        .into()
}

fn run(args: &[String]) -> Result<()> {
    let flag = |name: &str| args.iter().any(|a| a == name);
    let opt = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .map(String::as_str)
    };
    // Every option is one the command has, with its value: a mistyped one
    // must not write something else than was asked for.
    let (mut pos, mut given): (Vec<&str>, Vec<&str>) = (Vec::new(), Vec::new());
    let mut it = args.iter().map(String::as_str);
    while let Some(a) = it.next() {
        if !a.starts_with("--") {
            pos.push(a);
            continue;
        }
        given.push(a);
        if matches!(a, "--mib" | "--data-mib" | "--version" | "--slot" | "--etag")
            && it.next().is_none_or(|v| v.starts_with("--"))
        {
            return Err(format!("{a}: its value is missing"));
        }
    }
    let known: &[&str] = match pos.as_slice() {
        ["create", ..] => &["--mib", "--data-mib", "--force"],
        ["format", ..] => &["--force"],
        ["put", _, "config", ..] if flag("--keep-password") => &["--keep-password", "--trial"],
        ["put", ..] => &["--raw", "--version", "--trial"],
        ["corrupt", ..] => &["--slot"],
        ["data", "format", ..] => &["--force", "--no-traffic"],
        ["data", "batches", ..] => &["--text"],
        ["data", "blocklist-put", ..] => &["--etag"],
        _ => &[],
    };
    if let Some(a) = given.iter().find(|a| !known.contains(a)) {
        return Err(format!("{a}: not an option here\n{}", usage()));
    }
    let num = |name: &str| -> Result<Option<u64>> {
        opt(name)
            .map(|v| v.parse().map_err(|_| format!("{name}: not a number")))
            .transpose()
    };
    match pos.as_slice() {
        ["create", img] => create(img, num("--mib")?.unwrap_or(17), num("--data-mib")?, flag("--force")),
        ["data", "format", img] => data_format(img, flag("--force"), flag("--no-traffic")),
        ["data", "show", img] => data_show(img),
        ["data", "traffic", img] => data_traffic(img),
        ["data", "blocklist", img] => data_blocklist(img),
        ["data", "batches", img] => data_batches(img, flag("--text")),
        ["data", "put", img, area, version, file] => data_put(img, area, version, file),
        ["data", "blocklist-put", img, url, file] => data_blocklist_put(img, url, file, opt("--etag")),
        ["format", img] => format(img, flag("--force")),
        ["show", img] => show(img),
        ["id", img] => id(img),
        ["put", img, "config", file] if flag("--keep-password") => {
            put_config_keeping_password(img, file, flag("--trial"))
        }
        ["set-password", img, file] => set_password(img, file),
        ["put", img, area, file] => put(
            img,
            area,
            file,
            flag("--raw"),
            num("--version")?.map(|v| u32::try_from(v).map_err(|_| "--version: too large")).transpose()?,
            flag("--trial"),
        ),
        ["get", img, area] => get(img, area),
        ["backup", img, out] => backup_image(img, out),
        ["restore", img, file] => restore_image(img, file),
        ["hash", password] => hash(password),
        ["wg-key"] => wg_key(),
        ["install-image", raw, out] => install_image(raw, out),
        ["corrupt", img, area] => {
            let slot = match opt("--slot") {
                None => None,
                Some("A" | "a") => Some(Slot::A),
                Some("B" | "b") => Some(Slot::B),
                Some(s) => return Err(format!("--slot {s}: A or B")),
            };
            corrupt(img, area, slot)
        }
        _ => Err(usage()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("leatstore: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> String {
        let d = std::env::temp_dir().join(format!("leatstore-test-{}-{name}", std::process::id()));
        d.to_string_lossy().into_owned()
    }

    fn current(path: &str) -> Option<(Slot, RecordHeader)> {
        let mut img = Img::open(path).unwrap();
        let l = img.layout().unwrap();
        let a = area_of(&l, "config").unwrap();
        let [sa, sb] = img.slots(&a).unwrap();
        AreaState::from_slots(&a, &sa, &sb).current(u32::MAX)
    }

    #[test]
    fn create_put_corrupt_reformat() {
        let img = tmp("img");
        let toml = tmp("toml");
        std::fs::write(&toml, "version = 2\n[[network]]\nname = \"lan\"\nipv4 = \"10.20.0.1/24\"\n").unwrap();
        create(&img, 17, None, true).unwrap();
        assert!(format(&img, false).is_err(), "refuses to reformat");
        assert_eq!(current(&img), None);
        put(&img, "config", &toml, false, None, false).unwrap();
        put(&img, "config", &toml, false, None, false).unwrap();
        let (slot, h) = current(&img).unwrap();
        assert_eq!((slot, h.seq, h.version), (Slot::B, 2, config::VERSION));
        corrupt(&img, "config", None).unwrap();
        // The newer record is broken: the older one is current again.
        let (slot, h) = current(&img).unwrap();
        assert_eq!((slot, h.seq), (Slot::A, 1));
        // Invalid config is refused unless --raw.
        std::fs::write(&toml, "version = 2\nbogus = 3\n").unwrap();
        assert!(put(&img, "config", &toml, false, None, false).is_err());
        // So is a version 1 document.
        std::fs::write(&toml, "version = 1\n[lan]\nipv4 = \"10.20.0.1/24\"\n").unwrap();
        assert!(put(&img, "config", &toml, false, None, false).unwrap_err().contains("no longer supported"));
        put(&img, "config", &toml, true, None, false).unwrap();
        format(&img, true).unwrap();
        assert_eq!(current(&img), None, "format clears old records");
        let _ = std::fs::remove_file(&img);
        let _ = std::fs::remove_file(&toml);
    }

    #[test]
    fn web_password() {
        let (img, pass, toml) = (tmp("pw-img"), tmp("pw-pass"), tmp("pw-toml"));
        let hash = || current_config(&img).unwrap().unwrap().mgmt.password_hash;
        create(&img, 17, None, true).unwrap();
        std::fs::write(&pass, "short\n").unwrap();
        assert!(set_password(&img, &pass).unwrap_err().contains("8–128"));
        assert_eq!(current(&img), None, "a refused one writes nothing");
        // Into an empty store: the defaults with the password (without the file's newline).
        std::fs::write(&pass, "first-pass\n").unwrap();
        set_password(&img, &pass).unwrap();
        assert!(auth::verify("first-pass", &hash().unwrap()));
        let mut c = current_config(&img).unwrap().unwrap();
        c.mgmt.password_hash = None;
        assert_eq!(c, config::Config::default());
        // Into a config: the rest stays, its old password goes.
        std::fs::write(&toml, "version = 2\n[[network]]\nname = \"lan\"\nipv4 = \"10.20.0.1/24\"\n").unwrap();
        let kept = hash();
        put_config_keeping_password(&img, &toml, false).unwrap();
        assert_eq!(hash(), kept, "--keep-password");
        std::fs::write(&pass, "second-pass").unwrap();
        set_password(&img, &pass).unwrap();
        assert!(auth::verify("second-pass", &hash().unwrap()) && !auth::verify("first-pass", &hash().unwrap()));
        assert_eq!(current_config(&img).unwrap().unwrap().networks[0].ipv4.to_string(), "10.20.0.1/24");
        // A config with its own keeps it; a plain put of one without drops it.
        let own = hash_of("own-password").unwrap();
        let text = std::fs::read_to_string(&toml).unwrap();
        std::fs::write(&toml, format!("{text}[mgmt]\npassword_hash = \"{own}\"\n")).unwrap();
        put_config_keeping_password(&img, &toml, false).unwrap();
        assert_eq!(hash(), Some(own));
        std::fs::write(&toml, text).unwrap();
        put(&img, "config", &toml, false, None, false).unwrap();
        assert_eq!(hash(), None);
        for f in [&img, &pass, &toml] {
            let _ = std::fs::remove_file(f);
        }
    }

    #[test]
    fn backup_and_restore() {
        let (a, b, f, g) = (tmp("bk-a"), tmp("bk-b"), tmp("bk-f"), tmp("bk-g"));
        for p in [&f, &g] {
            let _ = std::fs::remove_file(p);
        }
        let text = "[backup]\nformat = 1\nwan_prefix = \"2001:db8::/60\"\n\
            [[unifi_device]]\nmac = \"02:00:00:00:00:08\"\nkey = \"000102030405060708090a0b0c0d0e0f\"\nconfirmed = true\n\
            [[lease]]\nnetwork = \"lan\"\nmac = \"52:54:00:00:00:10\"\nip = \"10.20.0.120\"\nhostname = \"pc\"\n\
            [config]\nversion = 2\n[[config.network]]\nname = \"lan\"\nipv4 = \"10.20.0.1/24\"\n";
        std::fs::write(&f, text).unwrap();
        create(&a, 17, None, true).unwrap();
        assert!(backup_image(&a, &g).unwrap_err().contains("no valid record"));
        restore_image(&a, &f).unwrap();
        backup_image(&a, &g).unwrap();
        let out = backup::Backup::parse(&std::fs::read_to_string(&g).unwrap()).unwrap();
        let want = backup::Backup::parse(text).unwrap();
        assert_eq!(
            (&out.config, &out.leases, &out.unifi, out.wan_prefix),
            (&want.config, &want.leases, &want.unifi, want.wan_prefix)
        );
        assert_eq!(out.unifi.len(), 1);
        assert!(backup_image(&a, &g).is_err(), "never overwrites a backup");
        // A refused config changes nothing.
        create(&b, 17, None, true).unwrap();
        std::fs::write(&f, text.replace("10.20.0.1/24", "10.20.0.1/99")).unwrap();
        assert!(restore_image(&b, &f).is_err());
        assert_eq!(current(&b), None);
        for p in [&a, &b, &f, &g] {
            let _ = std::fs::remove_file(p);
        }
    }

    /// A command line, as typed.
    fn cmd(args: &[&str]) -> Result<()> {
        run(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>())
    }

    const LAN: &str = "[[network]]\nname = \"lan\"\nipv4 = \"10.20.0.1/24\"\n";

    /// A new store with `config` in it, and a file `<name>-f` for the test.
    fn store_with(name: &str, config: &str) -> (String, String) {
        let (img, f) = (tmp(name), tmp(&format!("{name}-f")));
        let _ = std::fs::remove_file(&img);
        cmd(&["create", &img]).unwrap();
        std::fs::write(&f, config).unwrap();
        cmd(&["put", &img, "config", &f]).unwrap();
        (img, f)
    }

    fn stored(path: &str, area: &str) -> Option<(u32, Vec<u8>)> {
        let mut img = Img::open(path).unwrap();
        let l = img.layout().unwrap();
        current_record(&mut img, &l, area).unwrap()
    }

    #[test]
    fn restore_keeps_what_the_store_has() {
        use proto_dhcp::v4::persist;
        let hash = hash_of("the-old-one").unwrap();
        let (img, f) = store_with("rk", &format!("version = 2\n{LAN}[mgmt]\npassword_hash = \"{hash}\"\n"));
        let backup = |mac: &str, key: &str| {
            format!(
                "[backup]\nformat = 1\n[[unifi_device]]\nmac = \"{mac}\"\nkey = \"{key}\"\nconfirmed = true\n\
                 [[lease]]\nnetwork = \"lan\"\nmac = \"52:54:00:00:00:10\"\nip = \"10.20.0.120\"\nsecs = 86400\n\
                 [config]\nversion = 2\n{}",
                LAN.replace("[[network]]", "[[config.network]]")
            )
        };
        let (k1, k2) = ("000102030405060708090a0b0c0d0e0f", "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        for (mac, key) in [("02:00:00:00:00:0a", k1), ("02:00:00:00:00:0b", k1), ("02:00:00:00:00:0a", k2)] {
            std::fs::write(&f, backup(mac, key)).unwrap();
            cmd(&["restore", &img, &f]).unwrap();
        }
        let (v, data) = stored(&img, "unifi").unwrap();
        let devices = unifi_control::saved::decode(v, &data).unwrap();
        let macs: Vec<u8> = devices.iter().map(|d| d.mac[5]).collect();
        assert_eq!(macs, [0x0a, 0x0b], "keys are added, none goes");
        assert_eq!(devices[0].key.bytes()[0], 0, "the store's own key is the newer one");
        let (v, data) = stored(&img, "leases").unwrap();
        let (nets, _) = persist::decode_version(v, &data).unwrap();
        assert_eq!(nets[0].leases[0].secs, Some(86400), "the lease's own time");
        let c = current_config(&img).unwrap().unwrap();
        assert_eq!(c.mgmt.password_hash, Some(hash), "a backup without a web password keeps the store's");
        for p in [&img, &f] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn an_unconfirmed_trial_is_not_made_permanent() {
        let (img, f) = store_with("tr", &format!("version = 2\n{LAN}"));
        let (pass, out) = (tmp("tr-pass"), tmp("tr-out"));
        let _ = std::fs::remove_file(&out);
        let lan = || current_config(&img).unwrap().unwrap().networks[0].ipv4.to_string();
        std::fs::write(&f, format!("version = 2\n{}", LAN.replace("10.20.", "10.99."))).unwrap();
        cmd(&["put", &img, "config", &f, "--trial"]).unwrap();
        cmd(&["backup", &img, &out]).unwrap();
        let b = backup::Backup::parse(&std::fs::read_to_string(&out).unwrap()).unwrap();
        assert_eq!(b.config.networks[0].ipv4.to_string(), "10.20.0.1/24", "backup: the confirmed one");
        std::fs::write(&pass, "a-new-password\n").unwrap();
        cmd(&["set-password", &img, &pass]).unwrap();
        assert_eq!(lan(), "10.20.0.1/24", "set-password: the confirmed one");
        assert!(!current(&img).unwrap().1.is_trial());
        // Only a trial: nothing to go back to, so nothing is guessed.
        cmd(&["format", &img, "--force"]).unwrap();
        cmd(&["put", &img, "config", &f, "--trial"]).unwrap();
        assert!(cmd(&["set-password", &img, &pass]).unwrap_err().contains("trial"));
        for p in [&img, &f, &pass, &out] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn unknown_options_are_refused() {
        let (img, f) = store_with("op", &format!("version = 2\n{LAN}"));
        let before = std::fs::read(&img).unwrap();
        for bad in [
            &["put", &img, "config", &f, "--trail"][..],
            &["put", &img, "config", &f, "--keep-pasword"],
            &["put", &img, "config", &f, "--raw", "--version"],
            &["put", &img, "config", &f, "--version", "--raw"],
            &["put", &img, "config", &f, "--force"],
            &["format", &img, "--forse"],
            &["corrupt", &img, "config", "--slot"],
            &["corrupt", &img, "config", "--trial"],
        ] {
            assert!(cmd(bad).is_err(), "{bad:?}");
            assert!(std::fs::read(&img).unwrap() == before, "{bad:?} wrote");
        }
        for p in [&img, &f] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn create_replaces_a_file_only_with_force() {
        let (img, f) = store_with("cr", &format!("version = 2\n{LAN}"));
        assert!(cmd(&["create", &img, "--data-mib", "8"]).unwrap_err().contains("at least"));
        assert!(current(&img).is_some(), "a refused size leaves the file alone");
        assert!(cmd(&["create", &img]).is_err());
        assert!(current(&img).is_some());
        cmd(&["create", &img, "--force"]).unwrap();
        assert_eq!(current(&img), None);
        // An empty file (mktemp) holds nothing to lose.
        std::fs::write(&img, "").unwrap();
        cmd(&["create", &img]).unwrap();
        for p in [&img, &f] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn a_password_nobody_can_type_is_refused() {
        let (img, f) = store_with("pl", &format!("version = 2\n{LAN}"));
        std::fs::write(&f, "my-password\n# router, 2026\n").unwrap();
        assert!(cmd(&["set-password", &img, &f]).is_err());
        assert!(cmd(&["hash", "my\tpassword"]).is_err());
        std::fs::write(&f, "my-password\r\n").unwrap();
        cmd(&["set-password", &img, &f]).unwrap();
        for p in [&img, &f] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn unifi_secrets_are_made_as_the_router_makes_them() {
        let (img, f) = store_with("us", &format!("version = 2\n{LAN}[unifi]\nssh_password = \"my-switch-pass\"\n"));
        let unifi = || current_config(&img).unwrap().unwrap().unifi;
        let h = unifi().ssh_password_hash.expect("a hash");
        assert!(auth::crypt::verify("my-switch-pass", &h));
        // Complete already: stored as it is, byte for byte.
        let (_, first) = stored(&img, "config").unwrap();
        std::fs::write(&f, &first).unwrap();
        cmd(&["put", &img, "config", &f]).unwrap();
        assert!(stored(&img, "config").unwrap().1 == first);
        // The link between access points: made once one needs it.
        let ap = "[unifi]\ncountry = \"SK\"\n[[unifi.device]]\nmac = \"02:00:00:00:00:0a\"\nmesh_parent = true\n";
        std::fs::write(&f, format!("version = 2\n{LAN}{ap}")).unwrap();
        cmd(&["put", &img, "config", &f]).unwrap();
        assert!(unifi().mesh.is_some_and(|m| m.password.is_some()));
        for p in [&img, &f] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn data_partition() {
        use config_store::data::DataLayout;
        let img = tmp("data");
        // No data partition: refused.
        create(&img, 17, None, true).unwrap();
        assert!(data_show(&img).unwrap_err().contains("no data partition"));
        create(&img, 17, Some(20), true).unwrap();
        let id = Img::open(&img).unwrap().layout().unwrap().id();
        let mut d = Img::open_data(&img).unwrap();
        assert_eq!((d.base, d.sectors), (17 << 11, 20 << 11));
        let (l, _) = DataLayout::parse(&d.read(0, 1).unwrap(), &d.read(1, 1).unwrap(), d.sectors).unwrap();
        assert_eq!(l.store_id, id);
        assert!(l.area("blocklst").is_some() && l.area("log").is_some());
        data_show(&img).unwrap();
        assert!(data_format(&img, false, false).is_err(), "refuses to reformat");
        data_traffic(&img).unwrap();
        data_format(&img, true, true).unwrap();
        assert!(data_traffic(&img).unwrap_err().contains("no traffic area"));
        data_format(&img, true, false).unwrap();
        // A broken header copy 0: copy 1 still holds it.
        let mut s = d.read(0, 1).unwrap();
        s[40] ^= 1;
        d.write(0, &s).unwrap();
        data_show(&img).unwrap();
        // Both broken: not formatted.
        d.write(1, &s).unwrap();
        assert!(data_show(&img).unwrap_err().contains("BadChecksum"));
        // The store is untouched by all of it.
        assert_eq!(Img::open(&img).unwrap().layout().unwrap().id(), id);
        let _ = std::fs::remove_file(&img);
    }
}
