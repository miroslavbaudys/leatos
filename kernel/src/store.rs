//! The persistent store (docs/config-and-storage.md): the raw MBR
//! partition of type 0xda on a block device, holding A/B records per area.
//!
//! The format, slot choice and write plan are in `crates/config-store`;
//! this module only moves sectors between it and the disk
//! (`drivers::Disk`: virtio-blk in QEMU, an SD card or an AHCI (m)SATA disk
//! on the apu4 and in VMs). Reads at boot run through
//! `executor::block_on`; writes run in the services task and yield while
//! the disk works, so they never block the datapath.
//!
//! **Safety rules:** a disk is used only if its MBR has a 0xda partition
//! **and** that partition starts with a valid store header. The kernel
//! never formats (only `leatstore`, the host tool, does), and every access is
//! checked to lie inside the partition.
//!
//! The **data partition** (docs/data-partition.md, M22) on the same disk
//! is used only if it lies on the disk, a header copy is valid, and the
//! header names this store's ID; else the store works as without it.
//! Blob areas hold the store's records ([`Store::data_read_current`],
//! [`Store::data_write_record`]), ring areas append-only batches
//! ([`Store::ring_append`], [`Store::ring_read`]).

use crate::drivers::{DISK_MAX_SECTORS as MAX_REQUEST_SECTORS, Disk, DiskError};
use crate::executor::block_on;
use crate::pci::Pci;
use crate::println;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use config_store::data::{
    BLOCK_SECTORS, BatchHeader, CreatePlan, CreateRefusal, DataLayout, Ring, RingHead, RingRead, RingScan,
    format_zero_lbas, plan_create, reformat_layout, walk_block,
};
use config_store::enlarge::{self, Op};
use config_store::{Area, AreaState, Layout, RecordHeader, SECTOR, Slot, SlotState, mbr};

#[derive(Debug)]
pub enum Error {
    Disk(DiskError),
    /// The area does not exist in this store's layout.
    NoArea(&'static str),
    Plan(config_store::Error),
    /// A sector range outside the store partition (a bug: never sent).
    OutOfRange,
    /// The record read back after a write is not the one written.
    Verify,
    /// No usable data partition.
    NoData,
    /// `enlarge_stop=N`: stopped after step N (a test's power cut).
    Stopped(usize),
    /// The disk is not as it was when the plan was shown.
    Changed,
    /// The disk is write-protected (an SD card's switch).
    ReadOnly,
    /// This, after a new record's header went out, and it could not be
    /// taken back.
    MaybeStored(Box<Error>),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Disk(e) => write!(f, "disk error ({e})"),
            Error::NoArea(a) => write!(f, "store has no area '{a}'"),
            Error::Plan(e) => write!(f, "{e:?}"),
            Error::OutOfRange => f.write_str("access outside the store partition"),
            Error::Verify => f.write_str("read-back after the write does not match"),
            Error::NoData => f.write_str("no data partition in use"),
            Error::Stopped(n) => write!(f, "stopped after step {n} (enlarge_stop)"),
            Error::Changed => f.write_str("the disk changed since the plan was shown: run the command again"),
            Error::ReadOnly => f.write_str("the disk is write-protected"),
            Error::MaybeStored(e) => write!(f, "{e}; it may be in use after a restart all the same"),
        }
    }
}

impl From<DiskError> for Error {
    fn from(e: DiskError) -> Self {
        Error::Disk(e)
    }
}

fn crc(b: &[u8]) -> u32 {
    boot_image::crc32(0, b)
}

/// The current record of an area.
pub struct Record {
    pub slot: Slot,
    pub header: RecordHeader,
    pub payload: Vec<u8>,
}

pub struct Store {
    disk: Disk,
    /// First sector of the partition on the disk, and its length.
    base: u64,
    sectors: u64,
    layout: Layout,
    data: Option<DataPart>,
    /// What the probe found about the data partition, for the log.
    data_note: String,
}

/// The data partition in use.
pub struct DataPart {
    /// MBR entry (0-based).
    pub index: u8,
    base: u64,
    pub sectors: u64,
    pub layout: DataLayout,
    /// Which header copy is current.
    pub copy: u64,
    /// Rings scanned since boot: where the next batch goes and each
    /// block's first `seq`, kept up to date by appends (so the status and
    /// a reading need no scan).
    heads: Vec<(&'static str, RingInfo, RingScan)>,
}

/// Requests that may fail in one look at a ring ([`Store::read_lossy`]).
const MAX_BAD: u32 = 8;

/// Which partition an access is for.
#[derive(Clone, Copy)]
enum Part {
    Store,
    Data,
    /// A data partition being created or formatted: first sector, length.
    At(u64, u64),
}

/// Formatting the data partition again (`storage data format`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormatPlan {
    pub index: u8,
    pub first_lba: u64,
    pub sectors: u64,
    /// The header it has now, if a copy is valid (its store ID may be
    /// another store's).
    pub old: Option<DataLayout>,
    pub layout: DataLayout,
}

/// A ring after its scan: the newest block, the head, the blocks in use.
#[derive(Clone, Copy, Debug)]
pub struct RingInfo {
    pub blocks: u32,
    pub in_use: u32,
    pub head: RingHead,
}

/// What [`open`] found on each block device (for `/api/status`).
static PROBES: spin::Mutex<Vec<String>> = spin::Mutex::new(Vec::new());

/// One line per block device: model, size, partitions, and whether it
/// holds the store (or why not).
pub fn probes() -> Vec<String> {
    PROBES.lock().clone()
}

/// Find the store: a block device (virtio-blk, SD card, SATA disk, the
/// CM4's eMMC from the device tree) with
/// a store partition and a valid store header. With `store_id=` (the boot
/// partition passes it, docs/install.md §3.5) only the store with that ID,
/// none if no disk has it; without, the first found, with a warning when
/// there are several. Logs what it finds on every block device.
pub fn open(mut pci: Option<&mut Pci>, emmc: Option<crate::platform::EmmcInfo>) -> Option<Store> {
    let devs: Vec<_> = pci.as_ref().map(|p| p.devices.clone()).unwrap_or_default();
    let mut found: Vec<(String, Store)> = Vec::new();
    let mut disks = Vec::new();
    for dev in devs {
        // Not a block device: no disks. AHCI: one per port with a device.
        if let Some(pci) = pci.as_deref_mut() {
            disks.extend(block_on(Disk::open(pci, &dev)));
        }
    }
    if let Some(e) = emmc {
        disks.push(block_on(Disk::open_platform(e)));
    }
    {
        for (name, disk) in disks {
            let line = match disk {
                Err(e) => format!("{name}: {e}"),
                Ok(mut disk) => {
                    crate::disk_health::read_at_boot(&name, &mut disk);
                    let what = disk.describe();
                    match probe(disk) {
                        Ok((s, parts)) => {
                            let names: Vec<_> = s.layout.areas().iter().map(|a| a.name()).collect();
                            let l = format!(
                                "{name} {what}, {parts}: store at LBA {}, {} MiB, areas {}, id {}; {}",
                                s.base,
                                s.sectors >> 11,
                                names.join(", "),
                                id_text(s.id()),
                                s.data_note
                            );
                            found.push((name, s));
                            l
                        }
                        Err((why, _)) => format!("{name} {what}: {why}, not used"),
                    }
                }
            };
            println!("  store           : {line}");
            PROBES.lock().push(line);
        }
    }
    if PROBES.lock().is_empty() {
        println!("  store           : none (no block device)");
    }
    let note = |line: String| {
        println!("  store           : {line}");
        PROBES.lock().push(line);
    };
    match crate::config::arg_of("store_id") {
        Some(want) => {
            let Some(id) = u64::from_str_radix(want, 16).ok().filter(|&i| i != 0) else {
                note(format!("store_id={want} is not a store ID (hex, not 0): no store used"));
                return None;
            };
            let n = found.iter().filter(|(_, s)| s.id() == id).count();
            let Some(i) = found.iter().position(|(_, s)| s.id() == id) else {
                note(format!("store_id={want} matches no disk's store: no store used"));
                return None;
            };
            let (name, s) = found.swap_remove(i);
            crate::disk_health::mark_store(&name);
            let also = if n > 1 { format!(" (WARNING: {} disks have this ID)", n) } else { String::new() };
            note(format!("using {name} (store_id={want}){also}"));
            Some(s)
        }
        None => {
            // One that can be written first; else in the order found.
            found.sort_by_key(|(_, s)| s.readonly());
            if found.len() > 1 {
                note(format!(
                    "WARNING: {} stores found, using the first ({}); the boot partition should \
                     pass store_id= (docs/install.md §3.5)",
                    found.len(),
                    found[0].0
                ));
            }
            if let Some((name, _)) = found.first() {
                crate::disk_health::mark_store(name);
            }
            (!found.is_empty()).then(|| found.swap_remove(0).1)
        }
    }
}

/// A store ID for the log: 16 hex digits, or "none" (formatted before IDs).
pub fn id_text(id: u64) -> String {
    if id == 0 { String::from("none") } else { format!("{id:016x}") }
}

/// The MBR's partitions for the log: `p1 0x0c 64 MiB, p2 0xda 16 MiB`.
pub fn partitions(mbr: &[u8]) -> String {
    match mbr::partitions(mbr) {
        None => String::from("no MBR"),
        Some(ps) => {
            let v: Vec<_> = ps
                .iter()
                .flatten()
                .map(|p| format!("p{} {:#04x} {} MiB", p.index + 1, p.kind, p.sectors >> 11))
                .collect();
            if v.is_empty() {
                String::from("MBR without partitions")
            } else {
                v.join(", ")
            }
        }
    }
}

/// Why [`probe`] found no store.
pub enum NoStore {
    /// The disk has none, or one that is not valid.
    None(String),
    /// The disk did not read: there may be one.
    Unread(String),
}

impl core::fmt::Display for NoStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (Self::None(why) | Self::Unread(why)) = self;
        f.write_str(why)
    }
}

/// The store on `disk`, with its partitions for the log; else why not,
/// and the disk back (the installer probes a disk it then writes).
pub fn probe(mut disk: Disk) -> Result<(Store, String), (NoStore, Disk)> {
    let mbr = match block_on(disk.read(0, 1)) {
        Ok(m) => m,
        Err(e) => return Err((NoStore::Unread(format!("reading the MBR: {e}")), disk)),
    };
    let parts = partitions(&mbr);
    let Some(part) = mbr::find_store(&mbr) else {
        let why = format!(
            "{parts}; no store partition (type {:#04x})",
            mbr::STORE_PARTITION_TYPE
        );
        return Err((NoStore::None(why), disk));
    };
    let (base, sectors) = (part.first_lba as u64, part.sectors as u64);
    if base + sectors > disk.capacity() {
        return Err((NoStore::None(format!("{parts}; store partition extends past the disk")), disk));
    }
    let hdr = match block_on(disk.read(base, 1)) {
        Ok(h) => h,
        Err(e) => return Err((NoStore::Unread(format!("reading the store header: {e}")), disk)),
    };
    let layout = match Layout::parse(&hdr, sectors) {
        Ok(l) => l,
        Err(e) => {
            let why = format!("{parts}; store header invalid ({e:?}): not formatted");
            return Err((NoStore::None(why), disk));
        }
    };
    // A write-protected disk still has this router's settings: read them.
    let ro = if disk.readonly() { " (write-protected: nothing can be saved)" } else { "" };
    let (data, data_note) = block_on(probe_data(&mut disk, &mbr, layout.id()));
    Ok((
        Store {
            disk,
            base,
            sectors,
            layout,
            data,
            data_note,
        },
        format!("{parts}{ro}"),
    ))
}

/// The data partition's two header copies. One that does not read is all
/// zeros, which is no header; the error if neither does.
async fn data_header(disk: &mut Disk, base: u64) -> Result<Vec<u8>, DiskError> {
    let (a, b) = (disk.read(base, 1).await, disk.read(base + 1, 1).await);
    if let (Err(_), Err(e)) = (&a, b.as_ref()) {
        println!("  data            : neither header copy reads ({e})");
        return b;
    }
    let mut out = a.unwrap_or_else(|_| alloc::vec![0; SECTOR]);
    out.extend(b.unwrap_or_else(|_| alloc::vec![0; SECTOR]));
    Ok(out)
}

/// The data partition after the store (docs/data-partition.md §2), if it
/// can be used: on the disk, a valid header copy, this store's ID. Never
/// written here: a partition that fails a check is left as it is.
async fn probe_data(disk: &mut Disk, mbr: &[u8], store_id: u64) -> (Option<DataPart>, String) {
    let Some(p) = mbr::find_data(mbr) else {
        return (None, String::from("no data partition"));
    };
    let n = p.index + 1;
    let (base, sectors) = (p.first_lba as u64, p.sectors as u64);
    if base + sectors > disk.capacity() {
        return (None, format!("data partition p{n} extends past the disk: not used"));
    }
    if disk.readonly() {
        return (None, format!("data partition p{n}: write-protected: not used"));
    }
    let copies = match data_header(disk, base).await {
        Ok(c) => c,
        Err(e) => return (None, format!("data partition p{n}: reading its header: {e}: not used")),
    };
    let (layout, copy) = match DataLayout::parse(&copies[..SECTOR], &copies[SECTOR..], sectors) {
        Ok(x) => x,
        Err(e) => return (None, format!("data partition p{n}: header invalid ({e:?}): not formatted, not used")),
    };
    if layout.store_id != store_id {
        return (
            None,
            format!("data partition p{n} belongs to store {}, not this one: not used", id_text(layout.store_id)),
        );
    }
    let areas: Vec<String> = layout
        .areas()
        .iter()
        .map(|a| match a.as_blob() {
            Some(b) => format!("{} (2 x {} MiB)", a.name(), b.slot_sectors >> 11),
            None => format!("{} (ring {} MiB)", a.name(), a.sectors() >> 11),
        })
        .collect();
    let note = format!("data partition p{n} at LBA {base}, {} MiB, areas {}", sectors >> 11, areas.join(", "));
    (Some(DataPart { index: p.index, base, sectors, layout, copy, heads: Vec::new() }), note)
}

impl Store {
    /// The store ID from the header (0 = none; docs/install.md §3.5).
    pub fn id(&self) -> u64 {
        self.layout.id()
    }

    /// The disk back (the installer writes the disk after reading its store).
    /// The store disk's health data (`disk_health::poll`).
    pub async fn health_raw(&mut self) -> Option<crate::drivers::RawHealth> {
        self.disk.health_raw().await
    }

    /// Start a background self-test on the store disk.
    pub async fn self_test(&mut self, extended: bool) -> Result<(), String> {
        self.disk.self_test(extended).await
    }

    /// The store disk before a reboot, power-off or kexec ([`Disk::shutdown`]).
    pub async fn shutdown(&mut self, power_off: bool) -> Result<&'static str, String> {
        self.disk.shutdown(power_off).await
    }

    /// The disk's DMA stopped before a kexec ([`Disk::quiesce`]).
    pub fn quiesce(&mut self) {
        self.disk.quiesce();
    }

    /// The disk takes no writes.
    pub fn readonly(&self) -> bool {
        self.disk.readonly()
    }

    pub fn into_disk(self) -> Disk {
        self.disk
    }

    fn area(&self, name: &'static str) -> Result<Area, Error> {
        self.layout.area(name).copied().ok_or(Error::NoArea(name))
    }

    fn range(&self, part: Part, lba: u64, sectors: u64) -> Result<u64, Error> {
        let (base, len) = match part {
            Part::Store => (self.base, self.sectors),
            Part::Data => self.data.as_ref().map(|d| (d.base, d.sectors)).ok_or(Error::NoData)?,
            // Never over the store, never past the disk.
            Part::At(base, len) if base >= self.base + self.sectors && base + len <= self.disk.capacity() => (base, len),
            Part::At(..) => return Err(Error::OutOfRange),
        };
        match lba.checked_add(sectors) {
            Some(end) if end <= len => Ok(base + lba),
            _ => Err(Error::OutOfRange),
        }
    }

    /// Read `sectors` sectors at partition-relative `lba` of the store.
    async fn read(&mut self, lba: u64, sectors: u64) -> Result<Vec<u8>, Error> {
        self.read_in(Part::Store, lba, sectors).await
    }

    async fn read_in(&mut self, part: Part, lba: u64, sectors: u64) -> Result<Vec<u8>, Error> {
        let at = self.range(part, lba, sectors)?;
        let mut out = Vec::with_capacity(sectors as usize * SECTOR);
        let mut done = 0;
        while done < sectors {
            let n = (sectors - done).min(MAX_REQUEST_SECTORS as u64);
            out.extend(self.disk.read(at + done, n as usize).await?);
            done += n;
        }
        Ok(out)
    }

    /// Write whole sectors at partition-relative `lba` of the store.
    async fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), Error> {
        self.write_in(Part::Store, lba, data).await
    }

    async fn write_in(&mut self, part: Part, lba: u64, data: &[u8]) -> Result<(), Error> {
        if self.disk.readonly() {
            return Err(Error::ReadOnly);
        }
        let at = self.range(part, lba, (data.len() / SECTOR) as u64)?;
        for (i, chunk) in data.chunks(MAX_REQUEST_SECTORS * SECTOR).enumerate() {
            let lba = at + (i * MAX_REQUEST_SECTORS) as u64;
            self.disk.write(lba, chunk.to_vec()).await?;
        }
        Ok(())
    }

    /// One slot from its header sector through its payload (only the
    /// header sector if it is not a valid record header).
    async fn read_slot(&mut self, area: &Area, slot: Slot) -> Result<Vec<u8>, Error> {
        self.read_slot_in(Part::Store, area, slot).await
    }

    async fn read_slot_in(&mut self, part: Part, area: &Area, slot: Slot) -> Result<Vec<u8>, Error> {
        let lba = area.slot_lba(slot);
        let mut buf = self.read_in(part, lba, 1).await?;
        if let Ok(h) = RecordHeader::parse(area, &buf)
            && h.payload_sectors() > 0
        {
            buf.extend(self.read_in(part, lba + 1, h.payload_sectors()).await?);
        }
        Ok(buf)
    }

    /// Both slots. One the disk does not read must not cost the other: it is
    /// [`SlotState::Unreadable`], and the next write goes there.
    async fn state_in(&mut self, part: Part, area: &Area) -> Result<(AreaState, [Vec<u8>; 2]), Error> {
        let mut state = AreaState { a: SlotState::Unreadable, b: SlotState::Unreadable };
        let mut slots = [Vec::new(), Vec::new()];
        for (slot, buf) in [Slot::A, Slot::B].into_iter().zip(&mut slots) {
            *buf = match self.read_slot_in(part, area, slot).await {
                Ok(b) => b,
                Err(Error::Disk(e)) => {
                    println!("  store           : {} slot {} does not read: {e}", area.name(), slot_name(slot));
                    continue;
                }
                Err(e) => return Err(e),
            };
            // A kernel slot's CRC takes milliseconds: other work in between.
            let s = config_store::check_slot(area, buf);
            *(if slot == Slot::A { &mut state.a } else { &mut state.b }) = s;
            crate::executor::yield_now().await;
        }
        Ok((state, slots))
    }

    /// `sectors` sectors, those of a request that fails as zeros. An error
    /// once `bad`, counted on, says the disk rather than a spot is bad.
    async fn read_lossy(&mut self, part: Part, lba: u64, sectors: u64, bad: &mut u32) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(sectors as usize * SECTOR);
        for at in (0..sectors).step_by(MAX_REQUEST_SECTORS) {
            let n = (sectors - at).min(MAX_REQUEST_SECTORS as u64);
            match self.read_in(part, lba + at, n).await {
                Ok(b) => out.extend(b),
                Err(Error::Disk(_)) if *bad < MAX_BAD => {
                    *bad += 1;
                    out.resize(out.len() + n as usize * SECTOR, 0);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    /// The current record of `name` (newest valid one with a schema version
    /// up to `max_version`), and both slots' states for the log.
    pub async fn read_current(
        &mut self,
        name: &'static str,
        max_version: u32,
    ) -> Result<(Option<Record>, AreaState), Error> {
        let area = self.area(name)?;
        self.read_current_in(Part::Store, &area, max_version).await
    }

    async fn read_current_in(
        &mut self,
        part: Part,
        area: &Area,
        max_version: u32,
    ) -> Result<(Option<Record>, AreaState), Error> {
        let (state, mut slots) = self.state_in(part, area).await?;
        let rec = state.current(max_version).map(|(slot, header)| {
            let mut buf = core::mem::take(&mut slots[slot_index(slot)]);
            buf.drain(..SECTOR);
            buf.truncate(header.len as usize);
            Record {
                slot,
                header,
                payload: buf,
            }
        });
        Ok((rec, state))
    }

    /// The newest record of `name` that is no trial, for when a trial cannot
    /// be reverted on the disk.
    pub async fn read_confirmed(&mut self, name: &'static str, max_version: u32) -> Result<Option<Record>, Error> {
        let area = self.area(name)?;
        let (mut state, mut slots) = self.state_in(Part::Store, &area).await?;
        for s in [&mut state.a, &mut state.b] {
            if s.valid().is_some_and(|h| h.is_trial()) {
                *s = SlotState::Corrupt;
            }
        }
        Ok(state.current(max_version).map(|(slot, header)| {
            let mut payload = core::mem::take(&mut slots[slot_index(slot)]);
            payload.drain(..SECTOR);
            payload.truncate(header.len as usize);
            Record { slot, header, payload }
        }))
    }

    pub fn has_area(&self, name: &str) -> bool {
        self.layout.area(name).is_some()
    }

    /// Add area `name` in the store's free room, if it is not there
    /// (`Layout::with_area`): its slots' first sectors zeroed, then the
    /// store header rewritten, one sector, and read back.
    pub async fn add_area(&mut self, name: &'static str, slot_sectors: u32) -> Result<(), Error> {
        if self.has_area(name) {
            return Ok(());
        }
        let new = self.layout.with_area(name, slot_sectors).map_err(Error::Plan)?;
        let area = new.area(name).copied().ok_or(Error::NoArea(name))?;
        for slot in [Slot::A, Slot::B] {
            self.write(area.slot_lba(slot), &[0; SECTOR]).await?;
        }
        self.disk.flush().await?;
        self.write(0, &new.encode()).await?;
        self.disk.flush().await?;
        let back = self.read(0, 1).await?;
        if Layout::parse(&back, self.sectors).as_ref() != Ok(&new) {
            return Err(Error::Verify);
        }
        self.layout = new;
        Ok(())
    }

    /// The record header in `slot` of `name`, read alone (one sector; the
    /// payload's CRC is not checked): `None` if it is not a valid header.
    pub async fn header(
        &mut self,
        name: &'static str,
        slot: Slot,
    ) -> Result<Option<RecordHeader>, Error> {
        let area = self.area(name)?;
        let sector = self.read(area.slot_lba(slot), 1).await?;
        Ok(RecordHeader::parse(&area, &sector).ok())
    }

    /// Write a new record into the slot that is not current
    /// (docs/config-and-storage.md §4): payload, flush, header, flush, then
    /// read the slot back and check it. The slots are re-read first, so the
    /// plan never rests on stale state.
    pub async fn write_record(
        &mut self,
        name: &'static str,
        version: u32,
        max_version: u32,
        payload: &[u8],
        flags: u32,
    ) -> Result<(Slot, RecordHeader), Error> {
        let area = self.area(name)?;
        self.write_record_in(Part::Store, &area, version, max_version, payload, flags).await
    }

    async fn write_record_in(
        &mut self,
        part: Part,
        area: &Area,
        version: u32,
        max_version: u32,
        payload: &[u8],
        flags: u32,
    ) -> Result<(Slot, RecordHeader), Error> {
        let (state, _) = self.state_in(part, area).await?;
        let current = state.current(max_version).map(|(s, _)| s);
        let plan = state
            .plan_write(area, current, version, payload)
            .map_err(Error::Plan)?
            .with_flags(area, flags);
        if !plan.payload.is_empty() {
            self.write_in(part, plan.payload_lba, &plan.payload).await?;
            self.disk.flush().await?;
        }
        let r: Result<(), Error> = async {
            self.write_in(part, plan.header_lba, &plan.header_sector).await?;
            self.disk.flush().await?;
            let back = self.read_slot_in(part, area, plan.slot).await?;
            match config_store::check_slot(area, &back) {
                SlotState::Valid(h) if h == plan.header => Ok(()),
                _ => Err(Error::Verify),
            }
        }
        .await;
        let Err(e) = r else { return Ok((plan.slot, plan.header)) };
        // The caller is told that nothing was saved, so the next boot must
        // not find it: the header may be on the disk, and the newest.
        let gone = match self.write_in(part, plan.header_lba, &[0; SECTOR]).await {
            Ok(()) => self.disk.flush().await.is_ok(),
            Err(_) => false,
        };
        Err(if gone { e } else { Error::MaybeStored(Box::new(e)) })
    }

    // ------------------------------------------------ the data partition

    /// The data partition in use, if any.
    pub fn data(&self) -> Option<&DataPart> {
        self.data.as_ref()
    }

    /// What the probe found about the data partition (why not, if unused).
    pub fn data_note(&self) -> &str {
        &self.data_note
    }

    fn data_area(&self, name: &'static str) -> Result<config_store::data::DataArea, Error> {
        let d = self.data.as_ref().ok_or(Error::NoData)?;
        d.layout.area(name).copied().ok_or(Error::NoArea(name))
    }

    fn blob(&self, name: &'static str) -> Result<Area, Error> {
        self.data_area(name)?.as_blob().copied().ok_or(Error::NoArea(name))
    }

    fn ring(&self, name: &'static str) -> Result<Ring, Error> {
        self.data.as_ref().ok_or(Error::NoData)?.layout.ring(name).ok_or(Error::NoArea(name))
    }

    /// The current record of blob area `name` of the data partition.
    pub async fn data_read_current(
        &mut self,
        name: &'static str,
        max_version: u32,
    ) -> Result<(Option<Record>, AreaState), Error> {
        let area = self.blob(name)?;
        self.read_current_in(Part::Data, &area, max_version).await
    }

    /// Write a record into blob area `name` of the data partition, as
    /// [`Store::write_record`] does for the store. `version` is also the
    /// newest its reader takes: with a newer kernel's record in the other
    /// slot, the one this kernel reads is not the one replaced.
    pub async fn data_write_record(
        &mut self,
        name: &'static str,
        version: u32,
        payload: &[u8],
    ) -> Result<(Slot, RecordHeader), Error> {
        let area = self.blob(name)?;
        self.write_record_in(Part::Data, &area, version, version, payload, 0).await
    }

    /// Blob area `name` is there, or there is room to add it.
    pub fn data_has_or_fits(&self, name: &str, slot_sectors: u32) -> bool {
        self.data.as_ref().is_some_and(|d| d.layout.area(name).is_some() || d.layout.with_blob(name, slot_sectors).is_ok())
    }

    /// Add blob area `name` to the data partition in use, in its free room
    /// (docs/data-partition.md §3.4): the slots' header sectors zeroed, then
    /// the header copy not in use written. Nothing else is touched; torn,
    /// the other copy still says what was there before.
    pub async fn data_add_blob(&mut self, name: &'static str, slot_sectors: u32) -> Result<(), Error> {
        let d = self.data.as_ref().ok_or(Error::NoData)?;
        let new = d.layout.with_blob(name, slot_sectors).map_err(Error::Plan)?;
        let (lba, header) = new.rewrite(d.copy);
        let sectors = d.sectors;
        let area = new.area(name).and_then(|a| a.as_blob().copied()).ok_or(Error::NoArea(name))?;
        for slot in [Slot::A, Slot::B] {
            self.write_in(Part::Data, area.slot_lba(slot), &[0; SECTOR]).await?;
        }
        self.disk.flush().await?;
        self.write_in(Part::Data, lba, &header).await?;
        self.disk.flush().await?;
        let back = self.read_in(Part::Data, 0, 2).await?;
        match DataLayout::parse(&back[..SECTOR], &back[SECTOR..], sectors) {
            Ok((l, copy)) if copy == lba && l.areas() == new.areas() => {
                if let Some(d) = self.data.as_mut() {
                    (d.layout, d.copy) = (l, copy);
                }
                Ok(())
            }
            _ => Err(Error::Verify),
        }
    }

    /// Overwrite blob area `name` of the data partition with zeros, both
    /// slots, headers first: what it held is gone from the disk's sectors.
    pub async fn data_wipe(&mut self, name: &'static str) -> Result<(), Error> {
        let area = self.blob(name)?;
        for slot in [Slot::A, Slot::B] {
            self.write_in(Part::Data, area.slot_lba(slot), &[0; SECTOR]).await?;
        }
        self.disk.flush().await?;
        const CHUNK: u32 = 128;
        let zeros = alloc::vec![0; CHUNK as usize * SECTOR];
        for slot in [Slot::A, Slot::B] {
            for at in (0..area.slot_sectors).step_by(CHUNK as usize) {
                let n = CHUNK.min(area.slot_sectors - at);
                self.write_in(Part::Data, area.slot_lba(slot) + u64::from(at), &zeros[..n as usize * SECTOR]).await?;
            }
        }
        Ok(self.disk.flush().await?)
    }

    /// Scan ring `name`: each block's first sector, then the newest block
    /// (docs/data-partition.md §3.3). Remembers the head for appends. A block
    /// that does not read counts as empty: appends come to it and write it.
    pub async fn ring_open(&mut self, name: &'static str) -> Result<RingInfo, Error> {
        let ring = self.ring(name)?;
        let mut scan = RingScan::new(&ring);
        let mut bad = 0;
        for b in 0..ring.blocks {
            let s = self.read_lossy(Part::Data, ring.block_lba(b), 1, &mut bad).await?;
            scan.block(&ring, b, &s);
        }
        let walk = match scan.newest() {
            Some(b) => walk_block(&ring, &self.read_lossy(Part::Data, ring.block_lba(b), BLOCK_SECTORS as u64, &mut bad).await?),
            None => Vec::new(),
        };
        let head = RingHead::find(&scan, &walk);
        let info = RingInfo { blocks: ring.blocks, in_use: scan.read_order().len() as u32, head };
        let d = self.data.as_mut().ok_or(Error::NoData)?;
        d.heads.retain(|(n, ..)| *n != name);
        d.heads.push((name, info, scan));
        Ok(info)
    }

    /// Ring `name` as the last scan and the appends since left it, if it
    /// was opened.
    pub fn ring_info(&self, name: &str) -> Option<RingInfo> {
        self.data.as_ref()?.heads.iter().find(|(n, ..)| *n == name).map(|(_, i, _)| *i)
    }

    /// The headers of blob area `name`'s slots (one sector each; the
    /// payload's CRC is not checked): for the status.
    pub async fn data_blob_headers(&mut self, name: &'static str) -> Result<[Option<RecordHeader>; 2], Error> {
        let area = self.blob(name)?;
        let mut out = [None, None];
        for (i, slot) in [Slot::A, Slot::B].into_iter().enumerate() {
            let s = self.read_in(Part::Data, area.slot_lba(slot), 1).await?;
            out[i] = RecordHeader::parse(&area, &s).ok();
        }
        Ok(out)
    }

    /// Append one batch to ring `name` (opened first if it was not):
    /// payload, flush, header, flush, then the batch read back and checked.
    /// After a failure the ring is scanned again before the next append.
    pub async fn ring_append(&mut self, name: &'static str, payload: &[u8]) -> Result<BatchHeader, Error> {
        let ring = self.ring(name)?;
        let head = match self.ring_info(name) {
            Some(i) => i.head,
            None => self.ring_open(name).await?.head,
        };
        let plan = head.plan_append(&ring, payload).map_err(Error::Plan)?;
        let forget = |s: &mut Self| {
            if let Some(d) = s.data.as_mut() {
                d.heads.retain(|(n, ..)| *n != name);
            }
        };
        let r: Result<(), Error> = async {
            if !plan.payload.is_empty() {
                self.write_in(Part::Data, plan.payload_lba, &plan.payload).await?;
                self.disk.flush().await?;
            }
            self.write_in(Part::Data, plan.header_lba, &plan.header_sector).await?;
            self.disk.flush().await?;
            let back = self.read_in(Part::Data, plan.header_lba, plan.header.sectors() as u64).await?;
            match config_store::data::check_batch(&ring, &back) {
                Some(h) if h == plan.header => Ok(()),
                _ => Err(Error::Verify),
            }
        }
        .await;
        match r {
            Ok(()) => {
                if let Some(d) = self.data.as_mut()
                    && let Some((_, i, scan)) = d.heads.iter_mut().find(|(n, ..)| *n == name)
                {
                    // A batch at a block's start is what a scan would see.
                    if plan.offset == 0 {
                        scan.block(&ring, plan.block, &plan.header_sector);
                    }
                    i.in_use = scan.read_order().len() as u32;
                    i.head = plan.next;
                }
                Ok(plan.header)
            }
            Err(e) => {
                forget(self);
                Err(e)
            }
        }
    }

    /// Sector 0 of the store's disk.
    async fn read_mbr(&mut self) -> Result<Vec<u8>, Error> {
        Ok(self.disk.read(0, 1).await?)
    }

    /// Look for the data partition again (after creating or formatting it).
    async fn reprobe_data(&mut self) -> Result<(), Error> {
        let mbr = self.read_mbr().await?;
        let id = self.id();
        (self.data, self.data_note) = probe_data(&mut self.disk, &mbr, id).await;
        Ok(())
    }

    /// The store disk's partitions (sector 0's entries), for the status.
    pub async fn partitions(&mut self) -> Result<Vec<mbr::Partition>, Error> {
        let m = self.read_mbr().await?;
        Ok(mbr::partitions(&m).map(|p| p.into_iter().flatten().collect()).unwrap_or_default())
    }

    /// Each store area: (name, slot size in bytes, size of its newest
    /// valid record or 0). Header sectors only: a kernel image is not read.
    pub async fn usage(&mut self) -> Result<Vec<(String, u64, u64)>, Error> {
        let mut out = Vec::new();
        for a in self.layout.areas().to_vec() {
            let mut newest: Option<RecordHeader> = None;
            for slot in [Slot::A, Slot::B] {
                let s = self.read(a.slot_lba(slot), 1).await?;
                if let Ok(h) = RecordHeader::parse(&a, &s)
                    && newest.is_none_or(|n| h.seq > n.seq)
                {
                    newest = Some(h);
                }
            }
            out.push((String::from(a.name()), (a.slot_sectors as u64 - 1) * SECTOR as u64, newest.map_or(0, |h| h.len as u64)));
        }
        Ok(out)
    }

    /// The store disk's size in MiB.
    pub fn disk_mib(&self) -> u64 {
        self.disk.capacity() >> 11
    }

    /// What `storage data create` would write (docs/data-partition.md §5.2).
    pub async fn data_plan_create(&mut self) -> Result<Result<CreatePlan, CreateRefusal>, Error> {
        let mbr = self.read_mbr().await?;
        Ok(plan_create(&mbr, self.disk.capacity(), self.id()))
    }

    /// Create the data partition as `plan` (shown to the user) says, if
    /// planning again gives the same: its format first, then the MBR
    /// sector; both read back, then the partition probed as at boot.
    pub async fn data_create(&mut self, plan: &CreatePlan) -> Result<(), Error> {
        match self.data_plan_create().await? {
            Ok(p) if p == *plan => {}
            _ => return Err(Error::Changed),
        }
        let part = Part::At(plan.first_lba as u64, plan.sectors as u64);
        self.format_at(part, &plan.layout).await?;
        self.disk.write(0, plan.mbr.to_vec()).await?;
        self.disk.flush().await?;
        if self.read_mbr().await?[..] != plan.mbr[..] {
            return Err(Error::Verify);
        }
        self.reprobe_data().await?;
        if self.data.is_none() {
            return Err(Error::Verify);
        }
        Ok(())
    }

    /// Making the data partition failed (the installer): the first sector is
    /// `new` or `old`, else `old` is written again; an error if it does not
    /// read back.
    pub async fn keep_mbr(&mut self, new: &[u8], old: &[u8]) -> Result<(), Error> {
        if self.read_mbr().await.is_ok_and(|m| m[..] == *new || m[..] == *old) {
            return Ok(());
        }
        self.disk.write(0, old.to_vec()).await?;
        self.disk.flush().await?;
        if self.read_mbr().await?[..] != *old {
            return Err(Error::Verify);
        }
        Ok(())
    }

    /// What `storage data format` would write: the data partition in the
    /// MBR (even one not used: a header that is not valid, or another
    /// store's), with the standard areas for this store.
    pub async fn data_plan_format(&mut self) -> Result<Result<FormatPlan, String>, Error> {
        let mbr = self.read_mbr().await?;
        let Some(p) = mbr::find_data(&mbr) else {
            return Ok(Err(String::from("no data partition in the MBR (storage data create makes one)")));
        };
        let (first_lba, sectors) = (p.first_lba as u64, p.sectors as u64);
        if first_lba + sectors > self.disk.capacity() {
            return Ok(Err(format!("p{} extends past the disk", p.index + 1)));
        }
        // One that does not read is what formatting repairs.
        let copies = data_header(&mut self.disk, first_lba).await.unwrap_or_else(|_| alloc::vec![0; 2 * SECTOR]);
        let old = DataLayout::parse(&copies[..SECTOR], &copies[SECTOR..], sectors).ok().map(|(l, _)| l);
        let layout = match reformat_layout(sectors, self.id(), old.as_ref()) {
            Ok(l) => l,
            Err(e) => return Ok(Err(format!("p{}: {e:?}", p.index + 1))),
        };
        Ok(Ok(FormatPlan { index: p.index, first_lba, sectors, old, layout }))
    }

    /// Format the data partition as `plan` says, if planning again gives
    /// the same; then probe it as at boot.
    pub async fn data_format(&mut self, plan: &FormatPlan) -> Result<(), Error> {
        match self.data_plan_format().await? {
            Ok(p) if p == *plan => {}
            _ => return Err(Error::Changed),
        }
        self.data = None; // its rings' heads are stale from here on
        let r = self.format_at(Part::At(plan.first_lba, plan.sectors), &plan.layout).await;
        // Also when that failed: what is there now goes on being used.
        self.reprobe_data().await?;
        r?;
        if self.data.is_none() {
            return Err(Error::Verify);
        }
        Ok(())
    }

    /// Sectors the records of `area` take, headers with them; 0: none.
    async fn used(&mut self, part: Part, area: &Area) -> Result<enlarge::Used, Error> {
        let mut out = [0; 2];
        for (n, slot) in out.iter_mut().zip([Slot::A, Slot::B]) {
            let s = self.read_in(part, area.slot_lba(slot), 1).await?;
            *n = RecordHeader::parse(area, &s).map_or(0, |h| 1 + h.payload_sectors());
        }
        Ok(out)
    }

    /// What `storage enlarge` would do (docs/upgrades.md §8).
    pub async fn enlarge_plan(&mut self) -> Result<Result<enlarge::Plan, String>, Error> {
        let images = self.area("images")?;
        for slot in [Slot::A, Slot::B] {
            if self.header("images", slot).await?.is_some_and(|h| h.is_trial()) {
                return Ok(Err(String::from("a kernel upgrade waits to be confirmed")));
            }
        }
        let images = self.used(Part::Store, &images).await?;
        let blobs: Vec<Area> = self.data.iter().flat_map(|d| d.layout.areas()).filter_map(|a| a.as_blob().copied()).collect();
        let mut used = Vec::new();
        for a in blobs {
            used.push((a, self.used(Part::Data, &a).await?));
        }
        let records = |n: &str| used.iter().find(|(a, _)| a.name() == n).map_or([0; 2], |(_, u)| *u);
        let mbr = self.read_mbr().await?;
        let data = self.data.as_ref().map(|d| (&d.layout, &records as _));
        Ok(enlarge::plan(&mbr, self.disk.capacity(), &self.layout, images, data).map_err(|e| format!("{e}")))
    }

    /// Make the store bigger as `plan` (shown to the user) says, if planning
    /// again gives the same: each step flushed and read back before the next.
    /// The router goes on with the disk as it is then. Only the caller uses
    /// the store meanwhile (`&mut self`).
    pub async fn enlarge(&mut self, plan: &enlarge::Plan) -> Result<(), Error> {
        match self.enlarge_plan().await? {
            Ok(p) if p == *plan => {}
            _ => return Err(Error::Changed),
        }
        let r = self.enlarge_steps(plan).await;
        // Whatever was reached: what the disk says now.
        let mbr = self.read_mbr().await?;
        if let Some(p) = mbr::find_store(&mbr) {
            self.sectors = p.sectors.into();
            if let Ok(l) = Layout::parse(&self.read(0, 1).await?, self.sectors) {
                self.layout = l;
            }
        }
        self.reprobe_data().await?;
        r?;
        let data = self.data.as_ref().map(|d| (d.base, d.layout.clone()));
        if self.layout != plan.store || plan.data.is_some() && data != plan.data {
            return Err(Error::Verify);
        }
        Ok(())
    }

    async fn enlarge_steps(&mut self, plan: &enlarge::Plan) -> Result<(), Error> {
        const CHUNK: u64 = MAX_REQUEST_SECTORS as u64;
        for (i, phase) in plan.phases.iter().enumerate() {
            let mut copied = Vec::new();
            for op in &phase.ops {
                match op {
                    Op::Write { lba, sector } => self.disk.write(*lba, sector.to_vec()).await?,
                    Op::Copy { from, to, sectors } => {
                        for at in (0..*sectors).step_by(MAX_REQUEST_SECTORS) {
                            let b = self.disk.read(from + at, (sectors - at).min(CHUNK) as usize).await?;
                            copied.push((to + at, crc(&b), b.len() / SECTOR));
                            self.disk.write(to + at, b).await?;
                        }
                    }
                }
            }
            self.disk.flush().await?;
            for op in &phase.ops {
                if let Op::Write { lba, sector } = op
                    && self.disk.read(*lba, 1).await?[..] != sector[..]
                {
                    return Err(Error::Verify);
                }
            }
            for (lba, sum, n) in copied {
                if crc(&self.disk.read(lba, n).await?) != sum {
                    return Err(Error::Verify);
                }
            }
            println!("  store           : enlarge: step {} of {}: {}", i + 1, plan.phases.len(), phase.what);
            if crate::config::enlarge_stop() == Some(i + 1) {
                return Err(Error::Stopped(i + 1));
            }
        }
        Ok(())
    }

    /// Write `layout` into a data partition: the areas' first sectors
    /// zeroed, flush, then both header copies (each flushed), read back.
    /// The format ID comes in here, not with the plan, which is made twice
    /// and compared.
    async fn format_at(&mut self, part: Part, layout: &DataLayout) -> Result<(), Error> {
        let layout = &layout.clone().with_format_id(crate::entropy::u64());
        for lba in format_zero_lbas(layout) {
            self.write_in(part, lba, &[0; SECTOR]).await?;
        }
        self.disk.flush().await?;
        let h = layout.encode();
        for copy in 0..2 {
            self.write_in(part, copy, &h).await?;
            self.disk.flush().await?;
        }
        let back = self.read_in(part, 0, 2).await?;
        let n = match part {
            Part::At(_, n) => n,
            _ => return Err(Error::OutOfRange),
        };
        match DataLayout::parse(&back[..SECTOR], &back[SECTOR..], n) {
            Ok((l, _)) if l == *layout => Ok(()),
            _ => Err(Error::Verify),
        }
    }

    /// The newest batches of ring `name`, newest first, at most
    /// `max_blocks` blocks read: (seq, payload).
    /// Read ring `name` back, newest first: the batches older than
    /// `before` (all if `None`) until `max_bytes` of payload are read (at
    /// least one batch). Blocks holding only newer batches are not read;
    /// the rest are read whole (1 MiB), yielding while the disk works.
    /// Returns the batches and whether older ones are left.
    pub async fn ring_read(
        &mut self,
        name: &'static str,
        before: Option<u64>,
        max_bytes: usize,
    ) -> Result<(Vec<(u64, Vec<u8>)>, bool), Error> {
        let ring = self.ring(name)?;
        if self.ring_info(name).is_none() {
            self.ring_open(name).await?;
        }
        let scan = self
            .data
            .as_ref()
            .and_then(|d| d.heads.iter().find(|(n, ..)| *n == name))
            .map(|(_, _, s)| s.clone())
            .ok_or(Error::NoData)?;
        let before = before.unwrap_or(u64::MAX);
        let mut rd = RingRead::new(&scan);
        let mut out = Vec::new();
        let mut bytes = 0;
        let mut bad = 0;
        while let Some(b) = rd.next_block() {
            if scan.head_seq(b).is_some_and(|s| s >= before) {
                rd.skip(&scan);
                continue;
            }
            let blk = self.read_lossy(Part::Data, ring.block_lba(b), BLOCK_SECTORS as u64, &mut bad).await?;
            let Some(walk) = rd.take(&scan, walk_block(&ring, &blk)) else { break };
            for (off, h) in walk.into_iter().rev() {
                if h.seq >= before {
                    continue;
                }
                if bytes >= max_bytes && !out.is_empty() {
                    return Ok((out, true));
                }
                let at = (off as usize + 1) * SECTOR;
                out.push((h.seq, blk[at..at + h.len as usize].to_vec()));
                bytes += h.len as usize;
            }
        }
        Ok((out, false))
    }

    /// Replace the header of the valid record in `slot` with `header` (the
    /// same record, other flags: mark or confirm a trial). One sector:
    /// torn, it fails its CRC and the reader falls back to the other slot.
    pub async fn rewrite_header(
        &mut self,
        name: &'static str,
        slot: Slot,
        header: RecordHeader,
    ) -> Result<(), Error> {
        let area = self.area(name)?;
        let cur = self.read_slot(&area, slot).await?;
        match config_store::check_slot(&area, &cur) {
            SlotState::Valid(h) if h.with_flags(header.flags) == header => {}
            _ => return Err(Error::Verify), // not the record the caller means
        }
        self.write(area.slot_lba(slot), &header.encode(&area))
            .await?;
        self.disk.flush().await?;
        let back = self.read_slot(&area, slot).await?;
        match config_store::check_slot(&area, &back) {
            SlotState::Valid(h) if h == header => Ok(()),
            _ => Err(Error::Verify),
        }
    }

    /// Erase the record in `slot` (zero its header sector): revert a trial.
    pub async fn erase(&mut self, name: &'static str, slot: Slot) -> Result<(), Error> {
        let area = self.area(name)?;
        self.write(area.slot_lba(slot), &[0; SECTOR]).await?;
        self.disk.flush().await?;
        match config_store::check_slot(&area, &self.read(area.slot_lba(slot), 1).await?) {
            SlotState::Empty => Ok(()),
            _ => Err(Error::Verify),
        }
    }
}

fn slot_index(s: Slot) -> usize {
    match s {
        Slot::A => 0,
        Slot::B => 1,
    }
}

/// "A" / "B" for logs.
pub fn slot_name(s: Slot) -> &'static str {
    match s {
        Slot::A => "A",
        Slot::B => "B",
    }
}

/// A slot's state for logs.
pub fn describe(s: &SlotState) -> String {
    match s {
        SlotState::Empty => String::from("empty"),
        SlotState::Corrupt => String::from("corrupt"),
        SlotState::Unreadable => String::from("unreadable"),
        SlotState::Valid(h) => format!("seq {} v{} {} bytes", h.seq, h.version, h.len),
    }
}
