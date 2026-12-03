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

use crate::drivers::{DISK_MAX_SECTORS as MAX_REQUEST_SECTORS, Disk, DiskError};
use crate::executor::block_on;
use crate::pci::Pci;
use crate::println;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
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
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Disk(e) => write!(f, "disk error ({e})"),
            Error::NoArea(a) => write!(f, "store has no area '{a}'"),
            Error::Plan(e) => write!(f, "{e:?}"),
            Error::OutOfRange => f.write_str("access outside the store partition"),
            Error::Verify => f.write_str("read-back after the write does not match"),
        }
    }
}

impl From<DiskError> for Error {
    fn from(e: DiskError) -> Self {
        Error::Disk(e)
    }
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
}

/// What [`open`] found on each block device (for `/api/status`).
static PROBES: spin::Mutex<Vec<String>> = spin::Mutex::new(Vec::new());

/// One line per block device: model, size, partitions, and whether it
/// holds the store (or why not).
pub fn probes() -> Vec<String> {
    PROBES.lock().clone()
}

/// Find the store: a block device (virtio-blk, SD card, SATA disk) with
/// a store partition and a valid store header. With `store_id=` (the boot
/// partition passes it, docs/install.md §3.5) only the store with that ID,
/// none if no disk has it; without, the first found, with a warning when
/// there are several. Logs what it finds on every block device.
pub fn open(pci: &mut Pci) -> Option<Store> {
    let devs: Vec<_> = pci.devices.clone();
    let mut found: Vec<(String, Store)> = Vec::new();
    for dev in devs {
        // Not a block device: no disks. AHCI: one per port with a device.
        for (name, disk) in block_on(Disk::open(pci, &dev)) {
            let line = match disk {
                Err(e) => format!("{name}: {e}"),
                Ok(mut disk) => {
                    crate::disk_health::read_at_boot(&name, &mut disk);
                    let what = disk.describe();
                    match probe(disk) {
                        Ok((s, parts)) => {
                            let names: Vec<_> = s.layout.areas().iter().map(|a| a.name()).collect();
                            let l = format!(
                                "{name} {what}, {parts}: store at LBA {}, {} MiB, areas {}, id {}",
                                s.base,
                                s.sectors >> 11,
                                names.join(", "),
                                id_text(s.id())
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

/// The store on `disk`, with its partitions for the log; else why not,
/// and the disk back (the installer probes a disk it then writes).
pub fn probe(mut disk: Disk) -> Result<(Store, String), (String, Disk)> {
    let mbr = match block_on(disk.read(0, 1)) {
        Ok(m) => m,
        Err(e) => return Err((format!("reading the MBR: {e}"), disk)),
    };
    let parts = partitions(&mbr);
    let Some(part) = mbr::find_store(&mbr) else {
        let why = format!(
            "{parts}; no store partition (type {:#04x})",
            mbr::STORE_PARTITION_TYPE
        );
        return Err((why, disk));
    };
    if disk.readonly() {
        return Err((format!("{parts}; read-only"), disk));
    }
    let (base, sectors) = (part.first_lba as u64, part.sectors as u64);
    if base + sectors > disk.capacity() {
        return Err((format!("{parts}; store partition extends past the disk"), disk));
    }
    let hdr = match block_on(disk.read(base, 1)) {
        Ok(h) => h,
        Err(e) => return Err((format!("reading the store header: {e}"), disk)),
    };
    let layout = match Layout::parse(&hdr, sectors) {
        Ok(l) => l,
        Err(e) => return Err((format!("{parts}; store header invalid ({e:?}): not formatted"), disk)),
    };
    Ok((
        Store {
            disk,
            base,
            sectors,
            layout,
        },
        parts,
    ))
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

    pub fn into_disk(self) -> Disk {
        self.disk
    }

    fn area(&self, name: &'static str) -> Result<Area, Error> {
        self.layout.area(name).copied().ok_or(Error::NoArea(name))
    }

    fn range(&self, lba: u64, sectors: u64) -> Result<u64, Error> {
        match lba.checked_add(sectors) {
            Some(end) if end <= self.sectors => Ok(self.base + lba),
            _ => Err(Error::OutOfRange),
        }
    }

    /// Read `sectors` sectors at partition-relative `lba`.
    async fn read(&mut self, lba: u64, sectors: u64) -> Result<Vec<u8>, Error> {
        let at = self.range(lba, sectors)?;
        let mut out = Vec::with_capacity(sectors as usize * SECTOR);
        let mut done = 0;
        while done < sectors {
            let n = (sectors - done).min(MAX_REQUEST_SECTORS as u64);
            out.extend(self.disk.read(at + done, n as usize).await?);
            done += n;
        }
        Ok(out)
    }

    /// Write whole sectors at partition-relative `lba`.
    async fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), Error> {
        let at = self.range(lba, (data.len() / SECTOR) as u64)?;
        for (i, chunk) in data.chunks(MAX_REQUEST_SECTORS * SECTOR).enumerate() {
            let lba = at + (i * MAX_REQUEST_SECTORS) as u64;
            self.disk.write(lba, chunk.to_vec()).await?;
        }
        Ok(())
    }

    /// One slot from its header sector through its payload (only the
    /// header sector if it is not a valid record header).
    async fn read_slot(&mut self, area: &Area, slot: Slot) -> Result<Vec<u8>, Error> {
        let lba = area.slot_lba(slot);
        let mut buf = self.read(lba, 1).await?;
        if let Ok(h) = RecordHeader::parse(area, &buf)
            && h.payload_sectors() > 0
        {
            buf.extend(self.read(lba + 1, h.payload_sectors()).await?);
        }
        Ok(buf)
    }

    async fn state(&mut self, area: &Area) -> Result<(AreaState, [Vec<u8>; 2]), Error> {
        let a = self.read_slot(area, Slot::A).await?;
        let b = self.read_slot(area, Slot::B).await?;
        Ok((AreaState::from_slots(area, &a, &b), [a, b]))
    }

    /// The current record of `name` (newest valid one with a schema version
    /// up to `max_version`), and both slots' states for the log.
    pub async fn read_current(
        &mut self,
        name: &'static str,
        max_version: u32,
    ) -> Result<(Option<Record>, AreaState), Error> {
        let area = self.area(name)?;
        let (state, mut slots) = self.state(&area).await?;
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
        let (state, _) = self.state(&area).await?;
        let current = state.current(max_version).map(|(s, _)| s);
        let plan = state
            .plan_write(&area, current, version, payload)
            .map_err(Error::Plan)?
            .with_flags(&area, flags);
        if !plan.payload.is_empty() {
            self.write(plan.payload_lba, &plan.payload).await?;
            self.disk.flush().await?;
        }
        self.write(plan.header_lba, &plan.header_sector).await?;
        self.disk.flush().await?;
        let back = self.read_slot(&area, plan.slot).await?;
        match config_store::check_slot(&area, &back) {
            SlotState::Valid(h) if h == plan.header => Ok((plan.slot, plan.header)),
            _ => Err(Error::Verify),
        }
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
        SlotState::Valid(h) => format!("seq {} v{} {} bytes", h.seq, h.version, h.len),
    }
}
