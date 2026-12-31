//! NVMe SSDs (PCI class 01:08:02): QEMU's `-device nvme` now, the next
//! box's M.2 disk later (docs/disk-health.md §3, M20). NVM Express Base
//! 1.4 / 2.0; the commands, rings, PRPs and page parsers are the sans-IO
//! `crates/nvme`.
//!
//! - **Polled, one command in flight**: no interrupts (INTx off at the
//!   PCI function, INTMS masks the rest, the completion queues are created
//!   without IEN); every wait polls the completion queue and yields to the
//!   executor in between, so a store write never blocks the datapath; at
//!   boot the same code runs under `executor::block_on`.
//! - **Queues**: the admin queue and one I/O queue pair, 32 entries each.
//! - **No new unsafe:** queues, a 64 KiB data buffer and a PRP list page
//!   are `mm::dma::DmaRegion`s the driver owns for good (the controller
//!   may access them at any time, so they are never freed); data is copied
//!   in and out of the buffer. The only `unsafe` is the register window's
//!   constructor (`mmio::Region::new`).
//! - **Cancellation and timeouts:** a caller dropped mid-command, or a
//!   command that timed out, leaves the controller owning the buffer; the
//!   next operation resets the controller first (CC.EN = 0 aborts every
//!   command, §3.5.2) and sets the queues up again, so no late completion
//!   or DMA lands in a new request.
//! - One namespace: the first active one. 512-byte LBAs without metadata
//!   only (the store's sector math; a 4 KiB format is refused, §6).
//!   Requests are split at the controller's MDTS.
//! - [`Nvme::shutdown`]: the normal shutdown notification (CC.SHN) before
//!   a power-off, so the cut is no unsafe shutdown for the disk.
//! - Health, read only ([`Nvme::health_raw`], docs/disk-health.md §1.2):
//!   Identify Controller, the SMART / Health log (02h, for all
//!   namespaces), the self-test log (06h) if the controller has
//!   self-tests; [`Nvme::self_test`] starts a short or extended one in the
//!   background (Device Self-test, 14h).

use crate::mm::dma::DmaRegion;
use crate::mmio::Region;
use crate::pci::{Pci, PciDevice};
use crate::timer::Instant;
use ::nvme::command::{self, Command};
use ::nvme::identify::{self, Controller, IDENTIFY_LEN, Namespace};
use ::nvme::regs::{self, Cap, Csts, Shutdown};
use ::nvme::{CqRing, Prp, Prp2, SqRing, Status};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};
use core::time::Duration;

/// Largest single request, in sectors (64 KiB), as for every `Disk`.
pub const MAX_REQUEST_SECTORS: usize = 128;
const SECTOR: usize = 512;
const BUF: usize = MAX_REQUEST_SECTORS * SECTOR;
/// The memory page size leatos runs the controller with (CC.MPS = 0).
const PAGE: usize = 4096;
const ENTRIES: u16 = 32;
const SQE: usize = 64;
const CQE: usize = 16;
const IO_QID: u16 = 1;

const ADMIN_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const FLUSH_TIMEOUT: Duration = Duration::from_secs(30);
/// CAP.TO is the ready timeout; some controllers state 0.
const MIN_READY_TIMEOUT: Duration = Duration::from_millis(500);
/// How long [`Nvme::quiesce`] holds its core at most: well below
/// `watchdog::STALL` (CAP.TO may say two minutes).
const QUIESCE_TIMEOUT: Duration = Duration::from_secs(2);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// No usable memory BAR0.
    NoRegisters,
    /// The registers read all ones: no controller answers.
    Absent,
    Unsupported(&'static str),
    Timeout(&'static str),
    /// CSTS.CFS: the controller reports a fatal error.
    Fatal(&'static str),
    /// The command completed with an error status.
    Command(&'static str, Status),
    /// No active namespace.
    NoNamespace,
    BadRequest,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Error::NoRegisters => f.write_str("no BAR0"),
            Error::Absent => f.write_str("registers read all ones"),
            Error::Unsupported(w) => write!(f, "unsupported: {w}"),
            Error::Timeout(w) => write!(f, "timeout ({w})"),
            Error::Fatal(w) => write!(f, "controller fatal status ({w})"),
            Error::Command(w, s) => write!(f, "{w}: {s}"),
            Error::NoNamespace => f.write_str("no active namespace"),
            Error::BadRequest => f.write_str("bad request"),
        }
    }
}

/// Is this PCI function an NVMe controller?
pub fn supports(dev: &PciDevice) -> bool {
    (dev.info.class, dev.info.subclass, dev.info.prog_if) == (0x01, 0x08, 0x02)
}

/// One submission / completion queue pair.
struct Queue {
    qid: u16,
    sq: DmaRegion,
    cq: DmaRegion,
    sq_ring: SqRing,
    cq_ring: CqRing,
    next_cid: u16,
}

impl Queue {
    fn new(qid: u16) -> Self {
        Queue {
            qid,
            sq: DmaRegion::new(usize::from(ENTRIES) * SQE, PAGE),
            cq: DmaRegion::new(usize::from(ENTRIES) * CQE, PAGE),
            sq_ring: SqRing::new(ENTRIES),
            cq_ring: CqRing::new(ENTRIES),
            next_cid: 0,
        }
    }

    /// Empty again, as the controller sees it after a reset: the
    /// completion queue zeroed (phase 0 everywhere), head and tail 0.
    fn clear(&mut self) {
        for off in (0..self.cq.len()).step_by(8) {
            self.cq.write64(off, 0);
        }
        self.sq_ring = SqRing::new(ENTRIES);
        self.cq_ring = CqRing::new(ENTRIES);
    }
}

/// [`Nvme::health_raw`]'s result: the pages as the controller sent them.
pub struct HealthRaw {
    pub identify: Result<Vec<u8>, Error>,
    /// `None`: not asked (an earlier part ended the read).
    pub smart: Option<Result<Vec<u8>, Error>>,
    /// `None`: not asked (no self-tests, or the read ended before).
    pub self_test: Option<Result<Vec<u8>, Error>>,
}

pub struct Nvme {
    regs: Region,
    cap: Cap,
    admin: Queue,
    io: Queue,
    buf: DmaRegion,
    prp_list: DmaRegion,
    /// A command was submitted and not seen complete (its caller was
    /// dropped, or it timed out): reset before the next one.
    dirty: bool,
    /// Shut down for a power-off ([`Nvme::shutdown`]), not enabled since.
    down: bool,
    /// The I/O queues exist (after a reset: set up again).
    io_ready: bool,
    nsid: u32,
    sectors: u64,
    /// Largest transfer, bytes (MDTS, at most the buffer).
    max_bytes: usize,
    /// OACS bit 4: Device Self-test and its log.
    has_self_test: bool,
    /// For the log: model, serial, firmware, namespace, size, version.
    pub desc: String,
}

/// Set up the controller of `dev`: its first active namespace as a disk.
pub async fn open(pci: &mut Pci, dev: &PciDevice) -> Result<Nvme, Error> {
    let bar = dev.bars[0].filter(|b| b.size as usize >= regs::DOORBELLS).ok_or(Error::NoRegisters)?;
    let cap_raw = {
        // SAFETY: the controller registers at the start of BAR0 of an NVMe
        // controller (inside the BAR: checked above), mapped as device
        // memory by pci::init; this window ends with the block, before the
        // one below is made. One controller is opened once (store probe or
        // installer, at boot).
        let mut probe = unsafe { Region::new(bar.addr as usize, regs::DOORBELLS) };
        probe.read64(regs::CAP)
    };
    if cap_raw == u64::MAX {
        return Err(Error::Absent);
    }
    let cap = Cap::parse(cap_raw);
    let len = cap.cq_doorbell(IO_QID) + 4;
    if (bar.size as usize) < len {
        return Err(Error::Unsupported("BAR0 too small for the I/O queue's doorbells"));
    }
    // SAFETY: as above, now with the doorbells of queues 0 and 1, which
    // lie inside BAR0 (checked); the probe window is gone.
    let regs = unsafe { Region::new(bar.addr as usize, len) };
    let mut d = Nvme {
        regs,
        cap,
        admin: Queue::new(0),
        io: Queue::new(IO_QID),
        buf: DmaRegion::new(BUF, PAGE),
        prp_list: DmaRegion::new(PAGE, PAGE),
        dirty: false,
        down: false,
        io_ready: false,
        nsid: 0,
        sectors: 0,
        max_bytes: BUF,
        has_self_test: false,
        desc: String::from("NVMe"),
    };
    // Still enabled from before (firmware, or a kernel that did not quiesce
    // it before a kexec: docs/upgrades.md §6): logged, the lab checks there
    // is none after a kexec. `init` resets it.
    let cc = d.regs.read32(regs::CC);
    if !Csts::absent(cc) && cc & 1 != 0 {
        crate::println!("  nvme            : {}: running at entry (CC {cc:#x})", dev.df);
    }
    d.disable().await?;
    pci.enable_bus_master(dev);
    d.init().await?;
    Ok(d)
}

impl Nvme {
    pub fn capacity(&self) -> u64 {
        self.sectors
    }

    pub fn readonly(&self) -> bool {
        false
    }

    fn csts(&mut self) -> Csts {
        Csts::parse(self.regs.read32(regs::CSTS))
    }

    fn ready_timeout(&self) -> Duration {
        if crate::config::disk_fault("slow") {
            return Duration::from_secs(30);
        }
        Duration::from_millis(u64::from(self.cap.timeout_ms)).max(MIN_READY_TIMEOUT)
    }

    /// Wait for CSTS.RDY to equal `want` (a fatal status ends it early
    /// when enabling).
    async fn wait_ready(&mut self, want: bool, what: &'static str) -> Result<(), Error> {
        let t = self.ready_timeout();
        let t0 = Instant::now();
        loop {
            let raw = self.regs.read32(regs::CSTS);
            if Csts::absent(raw) {
                return Err(Error::Absent);
            }
            let s = Csts::parse(raw);
            if s.ready == want {
                return Ok(());
            }
            if want && s.fatal {
                return Err(Error::Fatal(what));
            }
            if t0.elapsed() > t {
                return Err(Error::Timeout(what));
            }
            crate::executor::yield_now().await;
        }
    }

    /// Disable (reset) the controller: every command aborted, the I/O
    /// queues deleted, no more DMA (§3.5.2).
    async fn disable(&mut self) -> Result<(), Error> {
        let cc = self.regs.read32(regs::CC);
        if cc & 1 != 0 {
            self.regs.write32(regs::CC, cc & !1);
        }
        self.wait_ready(false, "controller disable").await?;
        self.admin.clear();
        self.io.clear();
        self.down = false;
        self.io_ready = false;
        self.dirty = false;
        Ok(())
    }

    /// [`Self::disable`] without yielding, for paths that cannot await:
    /// before a kexec and in `Drop`. The queues and buffers are leaked
    /// [`DmaRegion`]s that the next kernel may reuse; an enabled controller
    /// still owns them. Waits for `RDY` = 0 up to `CAP.TO`, at most
    /// [`QUIESCE_TIMEOUT`] (a controller not there by then: bus mastering is
    /// cleared before a kexec as well, `pci::Pci::stop_bus_masters`, and the
    /// next kernel waits for it). One that was shut down is left alone: it
    /// has nothing in flight, and the reset would start it again just
    /// before the power goes.
    pub fn quiesce(&mut self) {
        if self.down {
            return;
        }
        let cc = self.regs.read32(regs::CC);
        if Csts::absent(cc) {
            return;
        }
        if cc & 1 != 0 {
            self.regs.write32(regs::CC, cc & !1);
        }
        let (t, t0) = (self.ready_timeout().min(QUIESCE_TIMEOUT), Instant::now());
        loop {
            let raw = self.regs.read32(regs::CSTS);
            let ready = Csts::parse(raw).ready || crate::config::disk_fault("slow");
            if Csts::absent(raw) || !ready || t0.elapsed() > t {
                break;
            }
            core::hint::spin_loop();
        }
        self.admin.clear();
        self.io.clear();
        self.io_ready = false;
        self.dirty = false;
    }

    /// Reset, then enable with the admin queue (§3.5.1).
    async fn enable(&mut self) -> Result<(), Error> {
        if !self.cap.nvm_command_set {
            return Err(Error::Unsupported("no NVM command set"));
        }
        if !(self.cap.page_min..=self.cap.page_max).contains(&PAGE) {
            return Err(Error::Unsupported("4 KiB memory pages"));
        }
        if self.cap.max_queue_entries < u32::from(ENTRIES) {
            return Err(Error::Unsupported("queues of 32 entries"));
        }
        self.disable().await?;
        let aqa = regs::aqa(ENTRIES, ENTRIES).ok_or(Error::BadRequest)?;
        let cc = regs::cc_enable(PAGE).ok_or(Error::BadRequest)?;
        self.regs.write32(regs::AQA, aqa);
        // 64-bit registers as two 32-bit writes, low first (§3.1.4): every
        // controller takes those.
        for (reg, addr) in [(regs::ASQ, self.admin.sq.bus_addr()), (regs::ACQ, self.admin.cq.bus_addr())] {
            self.regs.write32(reg, addr as u32);
            self.regs.write32(reg + 4, (addr >> 32) as u32);
        }
        // Pin-based interrupts masked: leatos polls.
        self.regs.write32(regs::INTMS, u32::MAX);
        fence(Ordering::SeqCst);
        self.regs.write32(regs::CC, cc);
        self.wait_ready(true, "controller enable").await
    }

    /// Submit `cmd` on `admin` or the I/O queue and wait for its
    /// completion: the completion's DW0. No recovery here: on a timeout
    /// the controller stays `dirty`.
    async fn exec(&mut self, admin: bool, cmd: Command, timeout: Duration, what: &'static str) -> Result<u32, Error> {
        let q = if admin { &mut self.admin } else { &mut self.io };
        let cid = q.next_cid;
        q.next_cid = q.next_cid.wrapping_add(1);
        let (slot, tail) = q.sq_ring.push();
        q.sq.copy_in(usize::from(slot) * SQE, &cmd.with_cid(cid).bytes());
        let (qid, head_db) = (q.qid, self.cap.cq_doorbell(q.qid));
        // The entry is written before the controller reads it.
        fence(Ordering::SeqCst);
        self.dirty = true;
        self.regs.write32(self.cap.sq_doorbell(qid), u32::from(tail));
        let t0 = Instant::now();
        loop {
            let q = if admin { &mut self.admin } else { &mut self.io };
            let mut e = [0u8; CQE];
            q.cq.copy_out(usize::from(q.cq_ring.head) * CQE, &mut e);
            if let Some(c) = q.cq_ring.take(&e) {
                let head = q.cq_ring.head;
                fence(Ordering::SeqCst);
                self.regs.write32(head_db, u32::from(head));
                if c.cid != cid {
                    continue; // not ours (cannot happen with one in flight)
                }
                self.dirty = false;
                return if c.status.ok() { Ok(c.dw0) } else { Err(Error::Command(what, c.status)) };
            }
            if self.csts().fatal {
                return Err(Error::Fatal(what));
            }
            if t0.elapsed() > timeout {
                return Err(Error::Timeout(what));
            }
            crate::executor::yield_now().await;
        }
    }

    /// PRP1 / PRP2 for `bytes` of the data buffer from `offset` (a list
    /// goes into the PRP list page).
    fn prps(&mut self, offset: usize, bytes: usize) -> Result<(u64, u64), Error> {
        let addr = self.buf.bus_addr() + offset as u64;
        let p = Prp::for_buffer(addr, bytes, PAGE).map_err(|_| Error::BadRequest)?;
        let prp2 = match p.prp2 {
            Prp2::None => 0,
            Prp2::Page(a) => a,
            Prp2::List(l) => {
                for (i, a) in l.iter().enumerate() {
                    self.prp_list.write64(i * 8, *a);
                }
                self.prp_list.bus_addr()
            }
        };
        Ok((p.prp1, prp2))
    }

    /// A data-in admin command into the buffer: its first `bytes`.
    async fn admin_in(&mut self, cmd: Command, bytes: usize, what: &'static str) -> Result<Vec<u8>, Error> {
        let mut cmd = cmd;
        (cmd.prp1, cmd.prp2) = self.prps(0, bytes)?;
        self.exec(true, cmd, ADMIN_TIMEOUT, what).await?;
        let mut out = vec![0u8; bytes.next_multiple_of(8)];
        self.buf.copy_out(0, &mut out);
        out.truncate(bytes);
        Ok(out)
    }

    /// Enable, identify, create the I/O queues, pick the namespace.
    async fn init(&mut self) -> Result<(), Error> {
        self.enable().await?;
        let id = self.admin_in(Command::identify(command::CNS_CONTROLLER, 0, 0), IDENTIFY_LEN, "identify controller").await?;
        let c = Controller::parse(&id).ok_or(Error::Unsupported("identify controller"))?;
        self.max_bytes = c.max_transfer(PAGE).map_or(BUF, |m| m.min(BUF));
        if self.max_bytes < PAGE {
            return Err(Error::Unsupported("MDTS below 4 KiB"));
        }
        self.create_io_queues().await?;
        // The active namespace list (NVMe 1.1+); an older controller that
        // refuses it: namespace 1.
        let list = self
            .admin_in(Command::identify(command::CNS_ACTIVE_NAMESPACES, 0, 0), IDENTIFY_LEN, "namespace list")
            .await;
        let nsid = match list {
            Ok(l) => *identify::active_namespaces(&l).first().ok_or(Error::NoNamespace)?,
            Err(Error::Command(..)) => 1,
            Err(e) => return Err(e),
        };
        let ns = self.admin_in(Command::identify(command::CNS_NAMESPACE, nsid, 0), IDENTIFY_LEN, "identify namespace").await?;
        let ns = Namespace::parse(&ns).ok_or(Error::NoNamespace)?;
        if !ns.plain_512() {
            return Err(Error::Unsupported("LBA format other than 512 bytes without metadata"));
        }
        self.has_self_test = c.self_test();
        self.nsid = nsid;
        self.sectors = ns.size;
        let (maj, min, _) = regs::version(c.version);
        self.desc = format!(
            "NVMe {} (serial {}, firmware {}), namespace {nsid}, {} MiB, NVMe {maj}.{min}",
            c.model,
            c.serial,
            c.firmware,
            self.sectors >> 11
        );
        Ok(())
    }

    async fn create_io_queues(&mut self) -> Result<(), Error> {
        // Ask for one queue pair (the controller may grant more: unused).
        self.exec(true, Command::set_num_queues(1, 1), ADMIN_TIMEOUT, "set number of queues").await?;
        let cmd = Command::create_cq(IO_QID, ENTRIES, self.io.cq.bus_addr());
        self.exec(true, cmd, ADMIN_TIMEOUT, "create I/O completion queue").await?;
        let cmd = Command::create_sq(IO_QID, ENTRIES, IO_QID, self.io.sq.bus_addr());
        self.exec(true, cmd, ADMIN_TIMEOUT, "create I/O submission queue").await?;
        self.io_ready = true;
        Ok(())
    }

    /// Before a command: a controller left `dirty` (abandoned or timed-out
    /// command) is reset and its queues set up again.
    async fn settle(&mut self) -> Result<(), Error> {
        if self.dirty || !self.io_ready {
            self.enable().await?;
            self.create_io_queues().await?;
        }
        Ok(())
    }

    fn check(&self, lba: u64, sectors: usize) -> Result<(), Error> {
        let end = lba.checked_add(sectors as u64).ok_or(Error::BadRequest)?;
        if sectors == 0 || sectors > MAX_REQUEST_SECTORS || end > self.sectors {
            return Err(Error::BadRequest);
        }
        Ok(())
    }

    /// Read or write `bytes` of the buffer at `lba`, split at MDTS.
    async fn rw(&mut self, write: bool, lba: u64, bytes: usize) -> Result<(), Error> {
        let what = if write { "write" } else { "read" };
        let mut done = 0;
        while done < bytes {
            let n = (bytes - done).min(self.max_bytes);
            let (prp1, prp2) = self.prps(done, n)?;
            let first = lba + (done / SECTOR) as u64;
            let cmd = Command::rw(write, self.nsid, first, (n / SECTOR) as u32, prp1, prp2);
            self.exec(false, cmd, IO_TIMEOUT, what).await?;
            done += n;
        }
        Ok(())
    }

    pub async fn read(&mut self, lba: u64, sectors: usize) -> Result<Vec<u8>, Error> {
        self.check(lba, sectors)?;
        self.settle().await?;
        let bytes = sectors * SECTOR;
        self.rw(false, lba, bytes).await?;
        // The controller wrote the buffer before it posted the completion.
        fence(Ordering::SeqCst);
        let mut out = vec![0u8; bytes];
        self.buf.copy_out(0, &mut out);
        Ok(out)
    }

    pub async fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), Error> {
        if !data.len().is_multiple_of(SECTOR) {
            return Err(Error::BadRequest);
        }
        self.check(lba, data.len() / SECTOR)?;
        // Settled first: no earlier command may still own the buffer.
        self.settle().await?;
        self.buf.copy_in(0, data);
        self.rw(true, lba, data.len()).await
    }

    /// Make completed writes durable: FLUSH (a controller without a
    /// volatile write cache completes it at once).
    pub async fn flush(&mut self) -> Result<(), Error> {
        self.settle().await?;
        self.exec(false, Command::flush(self.nsid), FLUSH_TIMEOUT, "flush").await.map(|_| ())
    }

    /// What the controller reports about its health, raw: each part read
    /// on its own, one it refuses kept as its error. A timeout or a fatal
    /// status ends it (the rest would fail the same way).
    pub async fn health_raw(&mut self) -> HealthRaw {
        let mut h = HealthRaw { identify: Err(Error::BadRequest), smart: None, self_test: None };
        if let Err(e) = self.settle().await {
            h.identify = Err(e);
            return h;
        }
        let fatal = |r: &Result<Vec<u8>, Error>| {
            matches!(r, Err(Error::Timeout(_) | Error::Fatal(_) | Error::Absent))
        };
        let cmd = Command::identify(command::CNS_CONTROLLER, 0, 0);
        h.identify = self.admin_in(cmd, IDENTIFY_LEN, "identify controller").await;
        if fatal(&h.identify) {
            return h;
        }
        let len = ::nvme::log::SMART_LEN;
        let cmd = Command::get_log_page(command::LOG_SMART, command::NSID_ALL, len as u32, 0, 0);
        let smart = self.admin_in(cmd, len, "SMART / health log").await;
        let stop = fatal(&smart);
        h.smart = Some(smart);
        if stop || !self.has_self_test {
            return h;
        }
        let len = ::nvme::log::SELF_TEST_LEN;
        let cmd = Command::get_log_page(command::LOG_SELF_TEST, command::NSID_ALL, len as u32, 0, 0);
        h.self_test = Some(self.admin_in(cmd, len, "self-test log").await);
        h
    }

    /// Start a short or extended self-test in the background (for every
    /// namespace); its progress and result show in the self-test log.
    pub async fn self_test(&mut self, extended: bool) -> Result<(), Error> {
        if !self.has_self_test {
            return Err(Error::Unsupported("no device self-test (OACS)"));
        }
        self.settle().await?;
        let code = if extended { 2 } else { 1 };
        self.exec(true, Command::self_test(code), ADMIN_TIMEOUT, "device self-test").await.map(|_| ())
    }

    /// The normal shutdown notification (CC.SHN = 01b, §3.6.1): the
    /// controller writes what it caches and its own state, so losing
    /// power next is a safe shutdown for it. Only before a power-off:
    /// afterwards the controller takes no commands until it is reset.
    pub async fn shutdown(&mut self) -> Result<(), Error> {
        self.settle().await?;
        let cc = self.regs.read32(regs::CC);
        self.regs.write32(regs::CC, cc | regs::CC_SHN_NORMAL);
        let t0 = Instant::now();
        while self.csts().shutdown != Shutdown::Complete {
            if t0.elapsed() > SHUTDOWN_TIMEOUT {
                return Err(Error::Timeout("shutdown notification"));
            }
            crate::executor::yield_now().await;
        }
        // Commands need a reset now: the next `settle` does it.
        self.down = true;
        self.io_ready = false;
        Ok(())
    }
}

impl Drop for Nvme {
    /// The queues and buffers are leaked, not freed, but an enabled
    /// controller would still own them after the memory went to the next
    /// kernel: disable it (a disk the store probe passed over, a kexec).
    fn drop(&mut self) {
        self.quiesce();
    }
}
