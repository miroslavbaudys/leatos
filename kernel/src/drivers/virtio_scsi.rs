//! virtio-scsi (PCI 1af4:1004 / 1048): Proxmox's default disk bus for new
//! VMs from its web interface (`scsihw: virtio-scsi-single`, `scsi0`;
//! docs/proxmox.md step 9). `virtio-drivers` 0.13 has no SCSI device, so
//! this driver puts SCSI commands on the request queue itself (virtio 1.x
//! §5.6): READ CAPACITY(16), READ(16), WRITE(16), SYNCHRONIZE CACHE(10),
//! plus REPORT LUNS, INQUIRY, TEST UNIT READY and MODE SENSE(6) at open.
//!
//! **Disks are LUNs.** qemu-server puts every disk at `scsi-id=0` and
//! numbers them by LUN: `scsiN` is `lun=N`, on one controller
//! (`virtio-scsi-pci`) or each on its own (`virtio-scsi-single`; `scsi1`
//! is then LUN 1 on the second controller). So [`open`] asks each target
//! up to [`MAX_TARGET`] for its LUNs (REPORT LUNS; QEMU answers it for a
//! target even without a LUN 0) and keeps every direct-access device with
//! 512-byte blocks. One controller serves all its disks: they share it
//! behind a lock, one request in flight.
//!
//! **One request in flight, owned by the driver** (as `virtio_blk`): its
//! header, response and data buffers are heap allocations moved into the
//! controller's `inflight` when submitted and moved out only when the
//! device returned the token. The `unsafe` here is exactly that add/pop
//! pair. Polled, yielding between polls (the store runs in `svc`); INTx
//! off. Dropping the last disk of a controller resets the device before
//! the buffers are freed. A host that does not answer: as `virtio_blk`.
//!
//! A command answered CHECK CONDITION with UNIT ATTENTION (QEMU reports a
//! power-on reset on a disk's first command) is retried.

use crate::mm::dma::DmaHal;
use crate::pci::{Pci, PciDevice};
use crate::timer::Instant;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use virtio_drivers::device::common::Feature;
use virtio_drivers::queue::VirtQueue;
use virtio_drivers::transport::Transport;
use virtio_drivers::transport::pci::PciTransport;

/// Largest single request, in sectors (64 KiB). Callers split larger I/O.
pub const MAX_REQUEST_SECTORS: usize = 128;
const SECTOR: usize = 512;
/// Targets asked for LUNs: 0 (qemu-server's `scsi-id=0`) and a few more.
const MAX_TARGET: u16 = 7;
/// LUNs kept per target.
const MAX_LUNS: usize = 32;
/// The first request queue (0 = control, 1 = event).
const REQUEST_QUEUE: u16 = 2;
const QUEUE_SIZE: usize = 8;
/// CDB and sense sizes this driver writes into the config (the defaults).
const CDB_SIZE: usize = 32;
const SENSE_SIZE: usize = 96;
/// `virtio_scsi_req_cmd` up to the CDB: lun[8], id, task_attr, prio, crn.
const REQ_LEN: usize = 19 + CDB_SIZE;
/// `virtio_scsi_resp_cmd`: sense_len, resid, status_qualifier, status,
/// response, sense.
const RESP_LEN: usize = 12 + SENSE_SIZE;
/// Tries per command when the device reports UNIT ATTENTION.
const TRIES: usize = 3;

// Config space (virtio 1.x §5.6.4).
const CFG_SENSE_SIZE: usize = 20;
const CFG_CDB_SIZE: usize = 24;
const CFG_MAX_TARGET: usize = 30;

// virtio-scsi response codes; SCSI status.
const S_OK: u8 = 0;
const S_BAD_TARGET: u8 = 3;
const STATUS_GOOD: u8 = 0;
const STATUS_CHECK_CONDITION: u8 = 2;
const SENSE_UNIT_ATTENTION: u8 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A previous request has not completed yet (the caller waits).
    Busy,
    /// The device refused the descriptors.
    Queue,
    /// Request outside the disk, empty, too large or not whole sectors.
    BadRequest,
    ReadOnly,
    /// The transport reported this virtio-scsi response code (3 = bad
    /// target, ...).
    Response(u8),
    /// SCSI status other than GOOD, with the sense key, ASC and ASCQ.
    Status(u8, u8, u8, u8),
    /// A logical block size other than 512 bytes (not supported).
    BlockSize(u32),
    /// READ CAPACITY answered too short.
    Capacity,
    /// The command ended well, but for this many bytes less than asked.
    Short(usize),
    /// The host has not answered this command in time, or still not an
    /// earlier one.
    NoAnswer,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::Status(st, key, asc, ascq) => {
                write!(f, "SCSI status {st:#04x}, sense {key:#x}/{asc:#04x}/{ascq:#04x}")
            }
            Self::Response(r) => write!(f, "virtio-scsi response {r}"),
            Self::BlockSize(b) => write!(f, "{b}-byte blocks (only 512 supported)"),
            Self::Short(n) => write!(f, "{n} bytes short"),
            e => write!(f, "{e:?}"),
        }
    }
}

/// Where data goes.
enum Data {
    None,
    /// Read: the device fills this many bytes.
    In(usize),
    /// Write: the device reads these.
    Out(Vec<u8>),
}

struct Inflight {
    token: u16,
    req: Box<[u8; REQ_LEN]>,
    resp: Box<[u8; RESP_LEN]>,
    data: Vec<u8>,
    data_in: bool,
    /// Its caller stopped waiting ([`Error::NoAnswer`]).
    given_up: bool,
}

struct Hba {
    // Declared first: dropped first. PciTransport's drop resets the
    // device, so it stops using `inflight`'s buffers before they are freed.
    transport: PciTransport,
    queue: VirtQueue<DmaHal, QUEUE_SIZE>,
    inflight: Option<Inflight>,
    next_id: u64,
    /// `disk_fault=` still to come (`config::disk_fault`).
    fault: Option<&'static str>,
}

/// SAM-5 single-level LUN for `target`/`lun` as virtio-scsi addresses it:
/// byte 0 = 1, byte 1 = target, bytes 2–3 = flat LUN (0x4000 | lun).
fn lun_addr(target: u16, lun: u16) -> [u8; 8] {
    let flat = 0x4000 | (lun & 0x3fff);
    [1, target as u8, (flat >> 8) as u8, flat as u8, 0, 0, 0, 0]
}

impl Hba {
    fn submit(&mut self, target: u16, lun: u16, cdb: &[u8], data: Data) -> Result<(), Error> {
        match self.inflight.as_ref().map(|f| f.given_up) {
            Some(false) => return Err(Error::Busy),
            Some(true) if self.poll().is_none() => return Err(Error::NoAnswer),
            _ => {}
        }
        let mut req = Box::new([0u8; REQ_LEN]);
        req[..8].copy_from_slice(&lun_addr(target, lun));
        self.next_id = self.next_id.wrapping_add(1);
        req[8..16].copy_from_slice(&self.next_id.to_le_bytes());
        // task_attr 0 = SIMPLE, prio 0, crn 0.
        req[19..19 + cdb.len()].copy_from_slice(cdb);
        let resp = Box::new([0u8; RESP_LEN]);
        let (data, data_in) = match data {
            Data::None => (Vec::new(), false),
            Data::In(n) => (vec![0; n], true),
            Data::Out(v) => (v, false),
        };
        let mut f = Inflight { token: 0, req, resp, data, data_in, given_up: false };
        let token = {
            let req: &[u8] = &f.req[..];
            let resp: &mut [u8] = &mut f.resp[..];
            let data: &mut [u8] = &mut f.data[..];
            let empty = data.is_empty();
            match (empty, f.data_in) {
                // SAFETY: `req`, `resp` and `data` are heap allocations moved
                // into `self.inflight` right below; nothing touches them until
                // `poll` sees this token in the used ring and pops it with the
                // same buffers in the same order.
                (true, _) => unsafe { self.queue.add(&[req], &mut [resp]) },
                // SAFETY: as above; the device fills `data`.
                (false, true) => unsafe { self.queue.add(&[req], &mut [resp, data]) },
                // SAFETY: as above; the device reads `data`.
                (false, false) => unsafe { self.queue.add(&[req, &*data], &mut [resp]) },
            }
        }
        .map_err(|_| Error::Queue)?;
        f.token = token;
        self.inflight = Some(f);
        super::virtio_kick(&self.queue, &mut self.transport, REQUEST_QUEUE);
        Ok(())
    }

    /// The submitted command's result once the device finished it: the
    /// data read (or the written buffer, handed back).
    fn poll(&mut self) -> Option<Result<Vec<u8>, Error>> {
        let token = self.inflight.as_ref()?.token;
        if self.queue.peek_used() != Some(token) {
            return None;
        }
        let mut f = self.inflight.take()?;
        let n = {
            let req: &[u8] = &f.req[..];
            let resp: &mut [u8] = &mut f.resp[..];
            let data: &mut [u8] = &mut f.data[..];
            match (data.is_empty(), f.data_in) {
                // SAFETY: the same buffers `submit` added for this token, in
                // the same order; the device has returned the token.
                (true, _) => unsafe { self.queue.pop_used(token, &[req], &mut [resp]) },
                // SAFETY: as above.
                (false, true) => unsafe { self.queue.pop_used(token, &[req], &mut [resp, data]) },
                // SAFETY: as above.
                (false, false) => unsafe { self.queue.pop_used(token, &[req, &*data], &mut [resp]) },
            }
        };
        if n.is_err() {
            return Some(Err(Error::Queue));
        }
        let r = &f.resp;
        let response = r[11];
        if response != S_OK {
            return Some(Err(Error::Response(response)));
        }
        let status = r[10];
        if status != STATUS_GOOD {
            let sense_len = u32::from_le_bytes([r[0], r[1], r[2], r[3]]) as usize;
            let sense = &r[12..12 + sense_len.min(SENSE_SIZE)];
            // Fixed format (0x70/0x71): key in byte 2, ASC/ASCQ in 12/13;
            // descriptor format (0x72/0x73): bytes 1, 2, 3.
            let (key, asc, ascq) = match sense.first().map(|b| b & 0x7f) {
                Some(0x70 | 0x71) if sense.len() >= 14 => (sense[2] & 0xf, sense[12], sense[13]),
                Some(0x72 | 0x73) if sense.len() >= 4 => (sense[1] & 0xf, sense[2], sense[3]),
                _ => (0, 0, 0),
            };
            return Some(Err(Error::Status(status, key, asc, ascq)));
        }
        let mut resid = u32::from_le_bytes([r[4], r[5], r[6], r[7]]) as usize;
        if let Some(what) = self.fault.filter(|w| f.req[19] == if *w == "short_read" { 0x88 } else { 0x8a }) {
            crate::println!("  virtio-scsi     : disk_fault={what}");
            self.fault = None;
            resid = f.data.len() / 2;
        }
        if f.data_in {
            // Up to the caller: INQUIRY and the like may be short.
            let got = f.data.len().saturating_sub(resid);
            f.data.truncate(got);
        } else if resid != 0 {
            return Some(Err(Error::Short(resid)));
        }
        Some(Ok(f.data))
    }
}

/// One controller, shared by its disks.
type Shared = Arc<spin::Mutex<Hba>>;

/// Run one command to completion, yielding while the device works (and
/// while another disk of the controller has a command in flight).
async fn command(hba: &Shared, target: u16, lun: u16, cdb: &[u8], data: impl Fn() -> Data) -> Result<Vec<u8>, Error> {
    let mut last = Error::Busy;
    for _ in 0..TRIES {
        let mut since = Instant::now();
        loop {
            match hba.lock().submit(target, lun, cdb, data()) {
                Err(Error::Busy) if since.elapsed() >= 2 * super::VIRTIO_ANSWER => return Err(Error::NoAnswer),
                Err(Error::Busy) => crate::executor::yield_now().await,
                Err(e) => return Err(e),
                Ok(()) => break,
            }
        }
        since = Instant::now();
        let r = loop {
            {
                let mut hba = hba.lock();
                if let Some(r) = hba.poll() {
                    break r;
                }
                if since.elapsed() >= super::VIRTIO_ANSWER {
                    if let Some(f) = hba.inflight.as_mut() {
                        f.given_up = true;
                    }
                    return Err(Error::NoAnswer);
                }
            }
            crate::executor::yield_now().await;
        };
        match r {
            Err(e @ Error::Status(STATUS_CHECK_CONDITION, SENSE_UNIT_ATTENTION, _, _)) => last = e,
            r => return r,
        }
    }
    Err(last)
}

/// One disk: a LUN on a controller.
pub struct VirtioScsi {
    hba: Shared,
    target: u16,
    lun: u16,
    sectors: u64,
    readonly: bool,
    pub desc: String,
}

/// The controller's disks, each named `<PCI address>/<lun>` (target 0) or
/// `<PCI address>/<target>:<lun>`, or why the controller or a LUN failed.
pub async fn open(pci: &mut Pci, dev: &PciDevice) -> Vec<(String, Result<VirtioScsi, String>)> {
    let df = format!("{}", dev.df);
    let hba = match init(pci, dev) {
        Ok(h) => h,
        Err(e) => return vec![(df, Err(format!("virtio-scsi init failed: {e}")))],
    };
    let max_target = hba.1.min(MAX_TARGET);
    let hba: Shared = Arc::new(spin::Mutex::new(hba.0));
    let mut out = Vec::new();
    for target in 0..=max_target {
        let luns = match report_luns(&hba, target).await {
            Ok(l) => l,
            Err(Error::Response(S_BAD_TARGET)) => continue,
            Err(e) => {
                out.push((format!("{df}/{target}:"), Err(format!("virtio-scsi REPORT LUNS: {e}"))));
                continue;
            }
        };
        for lun in luns {
            let name = if target == 0 { format!("{df}/{lun}") } else { format!("{df}/{target}:{lun}") };
            match open_lun(&hba, target, lun).await {
                Ok(Some(d)) => out.push((name, Ok(d))),
                Ok(None) => {} // not a disk (a CD drive): not listed
                Err(e) => out.push((name, Err(format!("virtio-scsi: {e}")))),
            }
        }
    }
    if out.is_empty() {
        out.push((df, Err("virtio-scsi: no disk".into())));
    }
    out
}

/// The device with its request queue, and its highest target.
fn init(pci: &mut Pci, dev: &PciDevice) -> Result<(Hba, u16), String> {
    let mut t = PciTransport::new::<DmaHal, _>(&mut pci.root, dev.df).map_err(|e| format!("transport: {e:?}"))?;
    t.begin_init(Feature::VERSION_1);
    t.write_config_space(CFG_CDB_SIZE, CDB_SIZE as u32).map_err(|e| format!("config: {e:?}"))?;
    t.write_config_space(CFG_SENSE_SIZE, SENSE_SIZE as u32).map_err(|e| format!("config: {e:?}"))?;
    let cdb: u32 = t.read_config_space(CFG_CDB_SIZE).map_err(|e| format!("config: {e:?}"))?;
    let sense: u32 = t.read_config_space(CFG_SENSE_SIZE).map_err(|e| format!("config: {e:?}"))?;
    if cdb as usize != CDB_SIZE || sense as usize != SENSE_SIZE {
        return Err(format!("CDB size {cdb}, sense size {sense}: not the {CDB_SIZE}/{SENSE_SIZE} written"));
    }
    let max_target: u16 = t.read_config_space(CFG_MAX_TARGET).map_err(|e| format!("config: {e:?}"))?;
    let queue = VirtQueue::new(&mut t, REQUEST_QUEUE, false, false).map_err(|e| format!("queue: {e:?}"))?;
    t.finish_init();
    let mut hba = Hba { transport: t, queue, inflight: None, next_id: 0, fault: None };
    hba.fault = ["short_read", "short_write"].into_iter().find(|f| crate::config::disk_fault(f));
    hba.queue.set_dev_notify(false); // polled
    Ok((hba, max_target))
}

async fn report_luns(hba: &Shared, target: u16) -> Result<Vec<u16>, Error> {
    const LEN: usize = 8 + 8 * MAX_LUNS;
    let mut cdb = [0u8; 12];
    cdb[0] = 0xa0; // REPORT LUNS
    cdb[6..10].copy_from_slice(&(LEN as u32).to_be_bytes());
    let r = command(hba, target, 0, &cdb, || Data::In(LEN)).await?;
    let list_len = r.get(..4).map_or(0, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize);
    let entries = r.get(8..).unwrap_or(&[]);
    let mut luns: Vec<u16> = entries
        .as_chunks::<8>()
        .0
        .iter()
        .take(list_len / 8)
        .filter_map(|e| match e[0] >> 6 {
            0 => Some(u16::from(e[1])),                           // peripheral addressing
            1 => Some(u16::from_be_bytes([e[0] & 0x3f, e[1]])), // flat addressing
            _ => None,
        })
        .collect();
    luns.sort_unstable();
    luns.dedup();
    Ok(luns)
}

/// A direct-access LUN as a disk; `None` for other device types.
async fn open_lun(hba: &Shared, target: u16, lun: u16) -> Result<Option<VirtioScsi>, Error> {
    let inq = command(hba, target, lun, &[0x12, 0, 0, 0, 96, 0], || Data::In(96)).await?;
    // Peripheral qualifier 0 (connected) and device type 0 (direct access).
    if inq.first() != Some(&0) {
        return Ok(None);
    }
    let text = |a: usize, b: usize| String::from_utf8_lossy(inq.get(a..b).unwrap_or(&[])).trim().replace('\0', "");
    let (vendor, product) = (text(8, 16), text(16, 32));
    command(hba, target, lun, &[0; 6], || Data::None).await?; // TEST UNIT READY
    let mut cdb = [0u8; 16];
    cdb[0] = 0x9e; // SERVICE ACTION IN(16)
    cdb[1] = 0x10; // READ CAPACITY(16)
    cdb[13] = 32;
    let cap = command(hba, target, lun, &cdb, || Data::In(32)).await?;
    if cap.len() < 12 {
        return Err(Error::Capacity);
    }
    let last = u64::from_be_bytes(cap[..8].try_into().unwrap_or([0; 8]));
    let block = u32::from_be_bytes(cap[8..12].try_into().unwrap_or([0; 4]));
    if block as usize != SECTOR {
        return Err(Error::BlockSize(block));
    }
    // MODE SENSE(6), header only: byte 2 bit 7 = write protected.
    let readonly = command(hba, target, lun, &[0x1a, 0, 0x3f, 0, 4, 0], || Data::In(4))
        .await
        .is_ok_and(|m| m.get(2).is_some_and(|b| b & 0x80 != 0));
    let sectors = last.saturating_add(1);
    Ok(Some(VirtioScsi {
        hba: hba.clone(),
        target,
        lun,
        sectors,
        readonly,
        desc: format!("virtio-scsi {vendor} {product} {} MiB", sectors >> 11),
    }))
}

impl VirtioScsi {
    /// Disk size in 512-byte sectors.
    pub fn capacity(&self) -> u64 {
        self.sectors
    }

    pub fn readonly(&self) -> bool {
        self.readonly
    }

    fn check(&self, lba: u64, sectors: usize) -> Result<(), Error> {
        let ok = sectors > 0
            && sectors <= MAX_REQUEST_SECTORS
            && lba.checked_add(sectors as u64).is_some_and(|end| end <= self.sectors);
        if ok { Ok(()) } else { Err(Error::BadRequest) }
    }

    fn rw16(op: u8, lba: u64, sectors: usize) -> [u8; 16] {
        let mut cdb = [0u8; 16];
        cdb[0] = op;
        cdb[2..10].copy_from_slice(&lba.to_be_bytes());
        cdb[10..14].copy_from_slice(&(sectors as u32).to_be_bytes());
        cdb
    }

    pub async fn read(&mut self, lba: u64, sectors: usize) -> Result<Vec<u8>, Error> {
        self.check(lba, sectors)?;
        let cdb = Self::rw16(0x88, lba, sectors); // READ(16)
        let v = command(&self.hba, self.target, self.lun, &cdb, || Data::In(sectors * SECTOR)).await?;
        if v.len() < sectors * SECTOR {
            return Err(Error::Short(sectors * SECTOR - v.len()));
        }
        Ok(v)
    }

    pub async fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), Error> {
        if self.readonly {
            return Err(Error::ReadOnly);
        }
        if data.is_empty() || !data.len().is_multiple_of(SECTOR) {
            return Err(Error::BadRequest);
        }
        let sectors = data.len() / SECTOR;
        self.check(lba, sectors)?;
        let cdb = Self::rw16(0x8a, lba, sectors); // WRITE(16)
        command(&self.hba, self.target, self.lun, &cdb, || Data::Out(data.to_vec())).await.map(drop)
    }

    /// SYNCHRONIZE CACHE(10) over the whole disk.
    pub async fn flush(&mut self) -> Result<(), Error> {
        let cdb = [0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        command(&self.hba, self.target, self.lun, &cdb, || Data::None).await.map(drop)
    }
}
