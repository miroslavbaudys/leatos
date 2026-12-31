//! SATA disks behind an AHCI controller (PCI class 01:06:01): the apu4's
//! mSATA and SATA ports (AMD FCH), Proxmox `sata0`–`sata5`, QEMU q35's
//! built-in ICH9 controller (00:1f.2) and `-device ahci` on aarch64
//! (docs/install.md §3.1). Serial ATA AHCI 1.3.1 and ATA8-ACS.
//!
//! - **One [`Ahci`] per port with an ATA disk:** [`open_ports`] enables
//!   AHCI mode once per controller (BIOS hand-off if the controller has
//!   it), then sets up every implemented port that has a device. ATAPI
//!   devices (CD/DVD, how Proxmox attaches an ISO) are reported, not used.
//! - **Polled, one command in flight** (slot 0): interrupts stay disabled;
//!   every wait polls a register and yields to the executor in between,
//!   so a store write never blocks the datapath; at boot the same code
//!   runs under `executor::block_on`.
//! - **No new unsafe:** the command list, FIS area, command table and a
//!   64 KiB data buffer are `mm::dma::DmaRegion`s the driver owns for good
//!   (the device may access them at any time, so they are never freed);
//!   data is copied in and out of the buffer. The only `unsafe` is the
//!   register window's constructor (`mmio::Region::new`), once for the
//!   controller and once per port, on disjoint ranges of BAR5.
//! - **Cancellation:** a caller dropped mid-command leaves it in flight;
//!   the next operation sees `in_progress` and stops and restarts the port
//!   first (AHCI 6.2.2), so a late completion never lands in a new request.
//! - Commands: IDENTIFY DEVICE, READ / WRITE DMA EXT (LBA48; READ / WRITE
//!   DMA for LBA28-only disks), FLUSH CACHE (EXT). 512-byte logical
//!   sectors only.
//! - Health, read only ([`Ahci::health_raw`], docs/disk-health.md §1.1):
//!   CHECK POWER MODE, SMART RETURN STATUS / READ DATA / READ THRESHOLDS /
//!   READ LOG, READ LOG EXT (log directory, Device Statistics, Phy Event
//!   Counters). Nothing that changes the disk's state (no SMART ENABLE);
//!   [`Ahci::self_test`] starts a short or extended self-test in the
//!   background (never captive: it would block the store's writes).

use crate::mm::dma::DmaRegion;
use crate::mmio::Region;
use crate::pci::{Pci, PciDevice};
use crate::timer::Instant;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};
use core::time::Duration;

/// Largest single request, in sectors (64 KiB), as for virtio-blk and SD.
pub const MAX_REQUEST_SECTORS: usize = 128;
const SECTOR: usize = 512;
const BUF: usize = MAX_REQUEST_SECTORS * SECTOR;

// Controller registers (AHCI 1.3.1 §3.1).
const CAP: usize = 0x00;
const GHC: usize = 0x04;
const PI: usize = 0x0c;
const VS: usize = 0x10;
const CAP2: usize = 0x24;
const BOHC: usize = 0x28;
const CAP_S64A: u32 = 1 << 31;
const GHC_AE: u32 = 1 << 31;
const GHC_IE: u32 = 1 << 1;
const GHC_HR: u32 = 1 << 0;
const CAP2_BOH: u32 = 1 << 0;
const BOHC_BOS: u32 = 1 << 0;
const BOHC_OOS: u32 = 1 << 1;
const BOHC_BB: u32 = 1 << 4;
const PORTS: usize = 0x100;
const PORT_LEN: usize = 0x80;

// Port registers (§3.3).
const P_CLB: usize = 0x00;
const P_FB: usize = 0x08;
const P_IS: usize = 0x10;
const P_IE: usize = 0x14;
const P_CMD: usize = 0x18;
const P_TFD: usize = 0x20;
const P_SIG: usize = 0x24;
const P_SSTS: usize = 0x28;
const P_SCTL: usize = 0x2c;
const P_SERR: usize = 0x30;
const P_CI: usize = 0x38;
const CMD_ST: u32 = 1 << 0;
const CMD_SUD: u32 = 1 << 1;
const CMD_POD: u32 = 1 << 2;
const CMD_FRE: u32 = 1 << 4;
/// Interface communication control = active (Linux's `ahci_power_up`).
const CMD_ICC_ACTIVE: u32 = 1 << 28;
const CMD_FR: u32 = 1 << 14;
const CMD_CR: u32 = 1 << 15;
/// Task file error, host bus fatal / data error, interface fatal error.
const IS_ERRORS: u32 = 1 << 30 | 1 << 29 | 1 << 28 | 1 << 27;
const TFD_BSY: u32 = 0x80;
const TFD_DRQ: u32 = 0x08;
const TFD_ERR: u32 = 0x01;
/// Device fault: the command failed too, with ERR clear on some disks; the
/// HBA reports only ERR in PxIS.
const TFD_DF: u32 = 0x20;
/// SStatus.DET: device present and communication established.
const DET_PRESENT: u32 = 3;
const SIG_ATA: u32 = 0x0000_0101;
const SIG_ATAPI: u32 = 0xeb14_0101;

// ATA commands (ATA8-ACS).
const ATA_IDENTIFY: u8 = 0xec;
const ATA_READ_DMA_EXT: u8 = 0x25;
const ATA_WRITE_DMA_EXT: u8 = 0x35;
const ATA_READ_DMA: u8 = 0xc8;
const ATA_WRITE_DMA: u8 = 0xca;
const ATA_FLUSH_EXT: u8 = 0xea;
const ATA_FLUSH: u8 = 0xe7;
const ATA_STANDBY_IMMEDIATE: u8 = 0xe0;
const ATA_SMART: u8 = 0xb0;
const ATA_READ_LOG_EXT: u8 = 0x2f;
const ATA_CHECK_POWER: u8 = 0xe5;
// SMART subcommands (features register); every SMART command carries
// LBA mid/high = 4Fh/C2h, here with the log address in LBA low.
const SMART_READ_DATA: u8 = 0xd0;
const SMART_READ_THRESHOLDS: u8 = 0xd1;
const SMART_READ_LOG: u8 = 0xd5;
const SMART_RETURN_STATUS: u8 = 0xda;
const SMART_EXECUTE_OFFLINE: u8 = 0xd4;
const SMART_LBA: u64 = 0xc2_4f00;

/// LBA mid / high of every SMART command: 4Fh / C2h. `smart_sig=0` (the
/// lab's negative control, docs/lab-tests.md) leaves them out, so the
/// disk aborts every SMART command.
fn smart_lba() -> u64 {
    if crate::config::arg_of("smart_sig") == Some("0") { 0 } else { SMART_LBA }
}
/// FIS type of a D2H register FIS (SATA 10.5.6).
const FIS_D2H: u8 = 0x34;
const FIS_H2D: u32 = 0x27;
const FIS_C: u32 = 0x80; // the FIS carries a command
const DEV_LBA: u32 = 0x40;

const STOP_TIMEOUT: Duration = Duration::from_millis(500);
/// How long an empty-looking port is watched for a device after spin-up.
const DETECT_TIME: Duration = Duration::from_millis(50);
const LINK_TIMEOUT: Duration = Duration::from_secs(1);
/// A spinning disk may take seconds to spin up after power-on.
const READY_TIMEOUT: Duration = Duration::from_secs(10);
/// A disk already linked shows ready at once if PxTFD is current; else
/// PxTFD still holds a stale value (see `init`) and a COMRESET follows.
const READY_STALE: Duration = Duration::from_millis(500);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const FLUSH_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// No usable memory BAR5 (ABAR).
    NoRegisters,
    /// A device that is not an ATA disk (its signature): ATAPI = CD/DVD.
    NotAta(u32),
    Unsupported(&'static str),
    Timeout(&'static str),
    /// The command failed: port interrupt status, task file data.
    Device { is: u32, tfd: u32 },
    /// The device never showed ready, even after a COMRESET: PxTFD,
    /// PxSSTS, PxSIG, PxCMD, PxIS, PxSERR as last read, and the status
    /// byte of the D2H register FIS in the received-FIS area (0x40 + 2).
    NotReady { tfd: u32, ssts: u32, sig: u32, cmd: u32, is: u32, serr: u32, d2h: u8 },
    BadRequest,
    /// A non-data command completed without a D2H register FIS to read
    /// its result from.
    NoResult,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Error::NoRegisters => f.write_str("no ABAR"),
            Error::NotAta(SIG_ATAPI) => f.write_str("ATAPI (CD/DVD): not used"),
            Error::NotAta(s) => write!(f, "not an ATA disk (signature {s:#010x}): not used"),
            Error::Unsupported(w) => write!(f, "unsupported: {w}"),
            Error::Timeout(w) => write!(f, "timeout ({w})"),
            Error::Device { is, tfd } => write!(f, "command failed (IS {is:#010x}, TFD {tfd:#06x})"),
            Error::NotReady { tfd, ssts, sig, cmd, is, serr, d2h } => write!(
                f,
                "device not ready after COMRESET (TFD {tfd:#06x}, SSTS {ssts:#05x}, SIG {sig:#010x}, \
                 CMD {cmd:#010x}, IS {is:#010x}, SERR {serr:#010x}, D2H status {d2h:#04x})"
            ),
            Error::BadRequest => f.write_str("bad request"),
            Error::NoResult => f.write_str("no D2H register FIS with the result"),
        }
    }
}

/// Is this PCI function an AHCI controller?
pub fn supports(dev: &PciDevice) -> bool {
    (dev.info.class, dev.info.subclass, dev.info.prog_if) == (0x01, 0x06, 0x01)
}

/// Take the controller from the firmware, switch it to AHCI mode, and set
/// up every implemented port that has a device: (port, its disk or why
/// not). Ports with nothing attached are left out.
pub async fn open_ports(pci: &mut Pci, dev: &PciDevice) -> Result<Vec<(u32, Result<Ahci, Error>)>, Error> {
    let bar = dev.bars[5]
        .filter(|b| b.size as usize >= PORTS)
        .ok_or(Error::NoRegisters)?;
    let abar = bar.addr as usize;
    // SAFETY: the generic host control registers at the start of BAR5 of
    // an AHCI controller, mapped as device memory by pci::init; the port
    // windows below are disjoint from it, and one controller is opened
    // once (store probe or installer, at boot).
    let mut hba = unsafe { Region::new(abar, PORTS) };
    // BIOS/OS hand-off (§10.6): ask for ownership, wait for the BIOS to
    // let go (25 ms, then up to 2 s while it reports busy).
    if hba.read32(CAP2) & CAP2_BOH != 0 && hba.read32(BOHC) & BOHC_BOS != 0 {
        hba.modify32(BOHC, |v| v | BOHC_OOS);
        let t0 = Instant::now();
        while hba.read32(BOHC) & BOHC_BOS != 0 {
            let busy = hba.read32(BOHC) & BOHC_BB != 0;
            let limit = if busy { Duration::from_secs(2) } else { Duration::from_millis(25) };
            if t0.elapsed() > limit {
                break; // take it anyway, as Linux does
            }
            crate::executor::yield_now().await;
        }
    }
    hba.modify32(GHC, |v| (v | GHC_AE) & !GHC_IE);
    let cap = hba.read32(CAP);
    let s64 = cap & CAP_S64A != 0;
    let vs = hba.read32(VS);
    let implemented = hba.read32(PI);
    let ports = ((bar.size as usize - PORTS) / PORT_LEN).min(32);
    let mut out: Vec<(u32, Result<Ahci, Error>)> = Vec::new();
    // Every port stopped, whoever started it, before the controller may do
    // DMA (again): the firmware, or a kernel before a kexec.
    let stopped = (0..ports).filter(|p| implemented & (1 << p) != 0).fold(true, |all, p| {
        // SAFETY: port `p`'s register window inside BAR5, as below; dropped
        // here, before the port's own driver is made.
        let regs = unsafe { Region::new(abar + PORTS + p * PORT_LEN, PORT_LEN) };
        let mut regs = PortRegs(regs);
        // Logged: the lab checks there is none after a kexec
        // (docs/upgrades.md §6).
        let cmd = regs.read32(P_CMD);
        if cmd & (CMD_ST | CMD_CR | CMD_FRE | CMD_FR) != 0 {
            crate::println!("  ahci            : port {p}: running at entry (PxCMD {cmd:#x})");
        }
        regs.quiesce() && all
    });
    if !stopped {
        crate::println!("  ahci            : a port does not stop: HBA reset");
        reset_hba(&mut hba, cap, implemented).await?;
    }
    pci.enable_bus_master(dev);
    // Memory of ports without a disk, for the next ones: a card may report
    // 32 ports, and a `DmaRegion` is never freed (on the CM4 they come from
    // a pool of 1 MiB).
    let mut spare: Vec<PortMem> = Vec::new();
    for attempt in 0..2 {
        for p in 0..ports as u32 {
            if implemented & (1 << p) == 0 {
                continue;
            }
            let base = abar + PORTS + p as usize * PORT_LEN;
            // SAFETY: port `p`'s register window inside BAR5 (bounded by
            // the BAR's size above), disjoint from the controller's and the
            // other ports' windows; this Ahci is its only user (a second
            // attempt drops the first one's before making its own).
            let regs = unsafe { Region::new(base, PORT_LEN) };
            let mem = spare.pop().unwrap_or_else(PortMem::new);
            let mut port = Ahci::new(regs, mem, p, s64, vs);
            match port.init().await {
                Ok(true) => {
                    out.push((p, Ok(port)));
                    continue;
                }
                Ok(false) => {} // nothing attached
                Err(e) => out.push((p, Err(e))),
            }
            spare.extend(port.into_mem());
        }
        let busy = out.iter().any(|(_, r)| matches!(r, Err(Error::NotReady { .. })));
        if attempt > 0 || !busy {
            break;
        }
        // A port stays busy: reset the whole HBA and set every port up
        // again.
        crate::println!(
            "  ahci: a port stays busy: HBA reset (CAP {cap:#010x} GHC {:#010x} PI {implemented:#x} VS {vs:#x})",
            hba.read32(GHC)
        );
        spare.extend(out.drain(..).filter_map(|(_, r)| r.ok()?.into_mem()));
        // One that does not finish shows as errors of the ports.
        let _ = reset_hba(&mut hba, cap, implemented).await;
    }
    Ok(out)
}

/// Reset the whole HBA (GHC.HR, §10.4.3), as Linux does at probe, keeping the
/// firmware's CAP and PI (as Linux's ahci_restore_initial_config).
async fn reset_hba(hba: &mut Region, cap: u32, implemented: u32) -> Result<(), Error> {
    hba.modify32(GHC, |v| v | GHC_HR);
    let t0 = Instant::now();
    while hba.read32(GHC) & GHC_HR != 0 && t0.elapsed() < Duration::from_secs(1) {
        crate::executor::yield_now().await;
    }
    let done = hba.read32(GHC) & GHC_HR == 0;
    hba.modify32(GHC, |v| (v | GHC_AE) & !GHC_IE);
    hba.write32(CAP, cap);
    hba.write32(PI, implemented);
    if done { Ok(()) } else { Err(Error::Timeout("HBA reset")) }
}

/// What `disk_fault=` makes the disk do (`config::disk_fault`): at most one
/// is set, by the first write or flush.
#[derive(Default)]
struct Fault {
    /// It was set before: once is enough.
    done: bool,
    /// Busy until the next COMRESET.
    busy: bool,
    /// The next command is never carried out, the disk busy from then on.
    hang: bool,
    /// The read given up before writes the buffer when the port is stopped.
    late: bool,
    /// The next command ends with a device fault.
    device: bool,
}

/// A port's registers. Dropping them stops the port: its memory is leaked
/// or handed on, never freed, but a running port would still write into it
/// after it went to the next kernel (a disk the store probe passed over, a
/// kexec) or the next port.
struct PortRegs(Region);

impl core::ops::Deref for PortRegs {
    type Target = Region;
    fn deref(&self) -> &Region {
        &self.0
    }
}

impl core::ops::DerefMut for PortRegs {
    fn deref_mut(&mut self) -> &mut Region {
        &mut self.0
    }
}

impl PortRegs {
    /// Both engines off, without yielding ([`Ahci::quiesce`]): whether they
    /// stopped.
    fn quiesce(&mut self) -> bool {
        for (bit, running) in [(CMD_ST, CMD_CR), (CMD_FRE, CMD_FR)] {
            self.modify32(P_CMD, |v| v & !bit);
            let t0 = Instant::now();
            while self.read32(P_CMD) & running != 0 && t0.elapsed() < STOP_TIMEOUT {
                core::hint::spin_loop();
            }
        }
        self.read32(P_CMD) & (CMD_CR | CMD_FR) == 0
    }
}

impl Drop for PortRegs {
    fn drop(&mut self) {
        self.quiesce();
    }
}

/// What a port and the CPU share: command list, received-FIS area, command
/// table, data buffer.
struct PortMem {
    clb: DmaRegion,
    fis: DmaRegion,
    table: DmaRegion,
    buf: DmaRegion,
}

impl PortMem {
    fn new() -> Self {
        PortMem {
            clb: DmaRegion::new(1024, 1024),
            fis: DmaRegion::new(256, 256),
            table: DmaRegion::new(256, 128),
            buf: DmaRegion::new(BUF, 4096),
        }
    }
}

pub struct Ahci {
    regs: PortRegs,
    port: u32,
    s64: bool,
    mem: PortMem,
    sectors: u64,
    lba48: bool,
    /// A command was issued and its caller dropped before it completed.
    in_progress: bool,
    fault: Fault,
    /// For the log: port, model, serial, size, AHCI version.
    pub desc: String,
}

impl Ahci {
    fn new(regs: Region, mem: PortMem, port: u32, s64: bool, vs: u32) -> Self {
        Ahci {
            regs: PortRegs(regs),
            port,
            s64,
            mem,
            sectors: 0,
            lba48: false,
            in_progress: false,
            fault: Fault::default(),
            desc: format!("AHCI {}.{} port {port}", vs >> 16, (vs >> 8) & 0xff),
        }
    }

    /// The port is given up: its memory for another one, unless the port
    /// does not stop and may still write there.
    fn into_mem(mut self) -> Option<PortMem> {
        self.regs.quiesce().then_some(self.mem)
    }

    pub fn capacity(&self) -> u64 {
        self.sectors
    }

    pub fn readonly(&self) -> bool {
        false
    }

    /// PxTFD.
    fn tfd(&mut self) -> u32 {
        self.regs.read32(P_TFD) | if self.fault.busy { TFD_BSY } else { 0 }
    }

    /// `disk_fault=name` comes true now, for the first time.
    fn fault_now(&mut self, name: &str) -> bool {
        let now = !self.fault.done && crate::config::disk_fault(name);
        if now {
            crate::println!("  ahci            : port {}: disk_fault={name}", self.port);
            self.fault.done = true;
        }
        now
    }

    async fn wait(&mut self, reg: usize, mask: u32, want: u32, t: Duration, what: &'static str) -> Result<(), Error> {
        let t0 = Instant::now();
        while self.regs.read32(reg) & mask != want {
            if t0.elapsed() > t {
                return Err(Error::Timeout(what));
            }
            crate::executor::yield_now().await;
        }
        Ok(())
    }

    /// Until PxTFD shows neither BSY nor DRQ.
    async fn wait_ready(&mut self, t: Duration) -> Result<(), Error> {
        let t0 = Instant::now();
        while self.tfd() & (TFD_BSY | TFD_DRQ) != 0 {
            if t0.elapsed() > t {
                return Err(Error::Timeout("device ready"));
            }
            crate::executor::yield_now().await;
        }
        Ok(())
    }

    /// PxTFD shows neither BSY nor DRQ within `t`.
    async fn ready(&mut self, t: Duration) -> bool {
        self.wait_ready(t).await.is_ok()
    }

    /// The received D2H register FIS (offset 0x40 of the FIS area).
    fn d2h(&self) -> [u8; 8] {
        let mut b = [0u8; 8];
        self.mem.fis.copy_out(0x40, &mut b);
        b
    }

    /// Mark the D2H area busy before a COMRESET (as Linux does), so what
    /// arrives after it shows.
    fn preset_d2h_busy(&mut self) {
        let mut b = self.d2h();
        b[2] = TFD_BSY as u8;
        self.mem.fis.copy_in(0x40, &b);
    }

    /// One line with the port's state, for a device that stays busy.
    fn log_state(&mut self, what: &str) {
        let [tfd, ssts, sctl, serr, is, cmd, sig] =
            [P_TFD, P_SSTS, P_SCTL, P_SERR, P_IS, P_CMD, P_SIG].map(|r| self.regs.read32(r));
        crate::println!(
            "  ahci port {} {what}: TFD {tfd:#06x} SSTS {ssts:#05x} SCTL {sctl:#05x} SERR {serr:#010x} \
             IS {is:#010x} CMD {cmd:#010x} SIG {sig:#010x} D2H {:02x?}",
            self.port,
            self.d2h()
        );
    }

    fn not_ready(&mut self) -> Error {
        Error::NotReady {
            tfd: self.regs.read32(P_TFD),
            ssts: self.regs.read32(P_SSTS),
            sig: self.regs.read32(P_SIG),
            cmd: self.regs.read32(P_CMD),
            is: self.regs.read32(P_IS),
            serr: self.regs.read32(P_SERR),
            d2h: self.d2h()[2],
        }
    }

    /// Stop command processing and FIS reception (§10.1.2).
    async fn stop(&mut self) -> Result<(), Error> {
        if core::mem::take(&mut self.fault.late) {
            self.mem.buf.copy_in(0, &[0xee; SECTOR]);
        }
        self.regs.modify32(P_CMD, |v| v & !CMD_ST);
        self.wait(P_CMD, CMD_CR, 0, STOP_TIMEOUT, "port stop").await?;
        self.regs.modify32(P_CMD, |v| v & !CMD_FRE);
        self.wait(P_CMD, CMD_FR, 0, STOP_TIMEOUT, "FIS receive stop").await
    }

    /// [`Self::stop`] without yielding, for paths that cannot await: before
    /// a kexec and in `Drop`. The port's command list, received-FIS area
    /// and buffers are leaked [`DmaRegion`]s that the next kernel (or the
    /// heap) may reuse, and with `FRE` set the HBA writes a FIS there on
    /// its own (a link event, a device reset), so both engines must be off.
    /// Gives up after [`STOP_TIMEOUT`] each (a hung port: PCI bus mastering
    /// is cleared before a kexec as well, `pci::Pci::stop_bus_masters`).
    pub fn quiesce(&mut self) {
        self.regs.quiesce();
        self.in_progress = false;
    }

    /// COMRESET (§10.4.2): DET = 1 for at least 1 ms, then wait for the
    /// link to come back. As Linux's `sata_link_hardreset`: IPM = 3
    /// (no partial / slumber) with the speed limit kept, and PxSERR
    /// cleared once the link is back: the COMINIT sets DIAG.X there, and
    /// some controllers hold the device's first D2H register FIS (its
    /// signature, PxTFD) until it is cleared.
    async fn comreset(&mut self) -> Result<(), Error> {
        self.comreset_at(0).await
    }

    /// [`Self::comreset`] with the link speed limited (SCTL.SPD: 1 =
    /// 1.5, 2 = 3 Gb/s); 0 keeps the current limit.
    async fn comreset_at(&mut self, spd: u32) -> Result<(), Error> {
        let limit = |v: u32| if spd == 0 { v & 0x0f0 } else { spd << 4 };
        self.regs.modify32(P_SCTL, |v| limit(v) | 0x301);
        crate::timer::sleep(Duration::from_millis(2)).await;
        self.regs.modify32(P_SCTL, |v| limit(v) | 0x300);
        self.wait(P_SSTS, 0xf, DET_PRESENT, LINK_TIMEOUT, "link after COMRESET").await?;
        self.fault.busy = false;
        self.regs.write32(P_SERR, 0xffff_ffff);
        self.regs.write32(P_IS, 0xffff_ffff);
        Ok(())
    }

    /// Set the port up: `Ok(false)` if nothing is attached.
    async fn init(&mut self) -> Result<bool, Error> {
        if !self.s64 {
            let top = [&self.mem.clb, &self.mem.fis, &self.mem.table, &self.mem.buf]
                .iter()
                .map(|r| r.bus_addr() + r.len() as u64)
                .max()
                .unwrap_or(0);
            if top > 1 << 32 {
                return Err(Error::Unsupported("32-bit controller, buffers above 4 GiB"));
            }
        }
        self.stop().await?;
        let (clb, fis) = (self.mem.clb.bus_addr(), self.mem.fis.bus_addr());
        // 32-bit registers: base, then upper base (zero without S64A).
        self.regs.write32(P_CLB, clb as u32);
        self.regs.write32(P_CLB + 4, (clb >> 32) as u32);
        self.regs.write32(P_FB, fis as u32);
        self.regs.write32(P_FB + 4, (fis >> 32) as u32);
        self.regs.write32(P_IE, 0);
        self.regs.write32(P_SERR, 0xffff_ffff);
        self.regs.write32(P_IS, 0xffff_ffff);
        self.regs.modify32(P_CMD, |v| v | CMD_FRE | CMD_SUD | CMD_POD | CMD_ICC_ACTIVE);
        // SStatus.DET: 0 = no device, 1 = device but no link, 3 = ready.
        // A device's presence shows within milliseconds of spin-up; an
        // empty port stays 0 and is left at once (no COMRESET: a
        // controller with six empty ports must not cost seconds of boot).
        let t0 = Instant::now();
        while self.regs.read32(P_SSTS) & 0xf == 0 && t0.elapsed() < DETECT_TIME {
            crate::executor::yield_now().await;
        }
        let det = self.regs.read32(P_SSTS) & 0xf;
        if det == 0 {
            self.regs.modify32(P_CMD, |v| v & !CMD_FRE);
            return Ok(false);
        }
        if det != DET_PRESENT {
            // A device without a link (left asleep, or a cold link): one
            // COMRESET; still no link = treated as empty.
            if self.comreset().await.is_err() {
                self.regs.modify32(P_CMD, |v| v & !CMD_FRE);
                return Ok(false);
            }
        }
        // PxTFD and PxSIG hold what the device's last register FIS said.
        // A link the firmware brought up (DET = 3 already) may have sent
        // its signature FIS before FIS reception ran into our buffers: on
        // real controllers (the apu4's FCH) PxTFD then stays at its reset
        // value 0x7f (DRQ set) and never shows ready. A COMRESET makes the
        // device send a fresh one (as Linux resets every port at probe).
        // QEMU's disks are ready at once: no reset, no delay there.
        //
        // Still busy: the steps Linux takes, each logged with the port's
        // state (the apu4's FCH with a Transcend MSA370 stayed at TFD 0x80
        // and no signature after a plain COMRESET): a COMRESET with the
        // D2H area preset to busy, then one at 3 Gb/s (Linux's slow-down),
        // then the command engine on. `open_ports` resets the whole HBA
        // if a port still stays busy.
        if !self.ready(READY_STALE).await {
            self.log_state("busy with the firmware's link");
            let mut ready = false;
            for (what, spd) in [("after COMRESET", 0), ("after COMRESET at 3 Gb/s", 2)] {
                self.preset_d2h_busy();
                if self.comreset_at(spd).await.is_ok() && self.ready(READY_TIMEOUT).await {
                    ready = true;
                    break;
                }
                self.log_state(what);
            }
            if !ready {
                self.regs.modify32(P_CMD, |v| v | CMD_ST);
                ready = self.ready(Duration::from_secs(2)).await;
                if !ready {
                    self.log_state("with the command engine on");
                    return Err(self.not_ready());
                }
            }
        }
        self.regs.write32(P_SERR, 0xffff_ffff);
        let sig = self.regs.read32(P_SIG);
        if sig != SIG_ATA {
            return Err(Error::NotAta(sig));
        }
        self.regs.modify32(P_CMD, |v| v | CMD_ST);
        self.identify().await?;
        Ok(true)
    }

    async fn identify(&mut self) -> Result<(), Error> {
        self.run(ATA_IDENTIFY, 0, 0, 0, false, SECTOR, IO_TIMEOUT, "IDENTIFY").await?;
        let mut id = vec![0u8; SECTOR];
        self.mem.buf.copy_out(0, &mut id);
        let w = |i: usize| u16::from_le_bytes([id[2 * i], id[2 * i + 1]]);
        // ATA strings: two characters per word, the first in the high byte.
        let text = |from: usize, to: usize| {
            let s: String = (from..to)
                .flat_map(|i| [(w(i) >> 8) as u8, w(i) as u8])
                .map(|b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '?' })
                .collect();
            String::from(s.trim())
        };
        let logical = w(106);
        if logical & 0xc000 == 0x4000 && logical & (1 << 12) != 0 {
            let words = w(117) as u32 | (w(118) as u32) << 16;
            if words != 256 {
                return Err(Error::Unsupported("logical sectors other than 512 bytes"));
            }
        }
        self.lba48 = w(83) & (1 << 10) != 0;
        self.sectors = if self.lba48 {
            (0..4).fold(0u64, |acc, i| acc | (w(100 + i) as u64) << (16 * i))
        } else {
            w(60) as u64 | (w(61) as u64) << 16
        };
        if self.sectors == 0 {
            return Err(Error::Unsupported("no LBA capacity"));
        }
        self.desc = format!(
            "SATA port {}: {} (serial {}), {} MiB{}",
            self.port,
            text(27, 47),
            text(10, 20),
            self.sectors >> 11,
            if self.lba48 { "" } else { ", LBA28" }
        );
        Ok(())
    }

    /// After an error, a timeout or an abandoned command: stop the port,
    /// clear its errors, reset the link if the device stays busy, start
    /// again (§6.2.2).
    async fn recover(&mut self) -> Result<(), Error> {
        let stopped = self.stop().await;
        self.regs.write32(P_SERR, 0xffff_ffff);
        self.regs.write32(P_IS, 0xffff_ffff);
        if stopped.is_err() || self.tfd() & (TFD_BSY | TFD_DRQ) != 0 {
            // FIS reception on first, as in `init`: without it the disk's
            // first FIS after the reset is lost, and PxTFD stays busy.
            self.regs.modify32(P_CMD, |v| v | CMD_FRE);
            self.wait(P_CMD, CMD_FR, CMD_FR, STOP_TIMEOUT, "FIS receive start").await?;
            self.comreset().await?;
            self.wait_ready(READY_TIMEOUT).await?;
            self.regs.write32(P_SERR, 0xffff_ffff);
        }
        self.regs.modify32(P_CMD, |v| v | CMD_FRE);
        self.wait(P_CMD, CMD_FR, CMD_FR, STOP_TIMEOUT, "FIS receive start").await?;
        self.regs.modify32(P_CMD, |v| v | CMD_ST);
        self.in_progress = false;
        Ok(())
    }

    /// Issue one command in slot 0 and wait for it: `bytes` (≤ 64 KiB)
    /// move between the device and the data buffer.
    #[allow(clippy::too_many_arguments)]
    async fn run(
        &mut self,
        cmd: u8,
        features: u8,
        lba: u64,
        count: u16,
        write: bool,
        bytes: usize,
        timeout: Duration,
        what: &'static str,
    ) -> Result<(), Error> {
        if self.in_progress {
            self.recover().await?;
        }
        // Command header 0 (§4.2.2): FIS length 5 dwords, direction, one
        // PRD if there is data, the command table's address.
        let prdtl = u32::from(bytes > 0);
        self.mem.clb.write32(0, 5 | u32::from(write) << 6 | prdtl << 16);
        self.mem.clb.write32(4, 0); // bytes transferred, set by the HBA
        self.mem.clb.write64(8, self.mem.table.bus_addr());
        for off in (16..32).step_by(8) {
            self.mem.clb.write64(off, 0);
        }
        // Register H2D FIS (§4.2.3, SATA 10.5.5).
        let lba28 =
            !matches!(cmd, ATA_READ_DMA_EXT | ATA_WRITE_DMA_EXT | ATA_FLUSH_EXT | ATA_READ_LOG_EXT);
        let device = match cmd {
            ATA_IDENTIFY | ATA_FLUSH | ATA_FLUSH_EXT | ATA_SMART | ATA_CHECK_POWER
            | ATA_STANDBY_IMMEDIATE => 0,
            _ if lba28 => DEV_LBA | ((lba >> 24) as u32 & 0xf),
            _ => DEV_LBA,
        };
        for off in (0..0x80).step_by(8) {
            self.mem.table.write64(off, 0);
        }
        self.mem.table.write32(0, FIS_H2D | FIS_C << 8 | (cmd as u32) << 16 | (features as u32) << 24);
        self.mem.table.write32(4, (lba as u32 & 0xff_ffff) | device << 24);
        self.mem.table.write32(8, (lba >> 24) as u32 & 0xff_ffff);
        self.mem.table.write32(12, count as u32);
        if bytes > 0 {
            // PRD 0 (§4.2.3.3): data base address, byte count - 1, no
            // interrupt on completion.
            self.mem.table.write64(0x80, self.mem.buf.bus_addr());
            self.mem.table.write32(0x88, 0);
            self.mem.table.write32(0x8c, (bytes - 1) as u32);
        }
        self.regs.write32(P_IS, 0xffff_ffff);
        if !self.ready(IO_TIMEOUT).await {
            // Busy with nothing asked of it (its firmware restarted, the
            // link came back): reset, now or before the next command.
            self.in_progress = true;
            self.recover().await?;
        }
        // The command list and table are written before the HBA reads them.
        fence(Ordering::SeqCst);
        self.in_progress = true;
        let hang = core::mem::take(&mut self.fault.hang);
        let timeout = if hang { Duration::from_secs(1) } else { timeout };
        if hang {
            self.fault.busy = true;
        } else {
            self.regs.write32(P_CI, 1);
        }
        let t0 = Instant::now();
        loop {
            let is = self.regs.read32(P_IS);
            if is & IS_ERRORS != 0 {
                let tfd = self.regs.read32(P_TFD);
                self.recover().await?;
                return Err(Error::Device { is, tfd });
            }
            if !hang && self.regs.read32(P_CI) & 1 == 0 {
                break;
            }
            if t0.elapsed() > timeout {
                self.recover().await?;
                return Err(Error::Timeout(what));
            }
            crate::executor::yield_now().await;
        }
        fence(Ordering::SeqCst);
        self.in_progress = false;
        let mut tfd = self.tfd();
        if core::mem::take(&mut self.fault.device) {
            tfd |= TFD_DF;
        }
        if tfd & (TFD_ERR | TFD_DF) != 0 {
            let is = self.regs.read32(P_IS);
            self.recover().await?;
            return Err(Error::Device { is, tfd });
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

    pub async fn read(&mut self, lba: u64, sectors: usize) -> Result<Vec<u8>, Error> {
        self.check(lba, sectors)?;
        let cmd = if self.lba48 { ATA_READ_DMA_EXT } else { ATA_READ_DMA };
        let bytes = sectors * SECTOR;
        self.run(cmd, 0, lba, sectors as u16, false, bytes, IO_TIMEOUT, "read").await?;
        let mut out = vec![0u8; bytes];
        self.mem.buf.copy_out(0, &mut out);
        Ok(out)
    }

    pub async fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), Error> {
        if !data.len().is_multiple_of(SECTOR) {
            return Err(Error::BadRequest);
        }
        let sectors = data.len() / SECTOR;
        self.check(lba, sectors)?;
        self.fault.busy |= self.fault_now("busy");
        self.fault.hang |= self.fault_now("hang");
        if self.fault_now("late") {
            (self.fault.late, self.in_progress) = (true, true);
        }
        // First: a command given up before may still own the buffer.
        if self.in_progress {
            self.recover().await?;
        }
        self.mem.buf.copy_in(0, data);
        let cmd = if self.lba48 { ATA_WRITE_DMA_EXT } else { ATA_WRITE_DMA };
        self.run(cmd, 0, lba, sectors as u16, true, data.len(), IO_TIMEOUT, "write").await
    }

    /// Make completed writes durable: the disk's write cache to the medium.
    pub async fn flush(&mut self) -> Result<(), Error> {
        let cmd = if self.lba48 { ATA_FLUSH_EXT } else { ATA_FLUSH };
        self.fault.device |= self.fault_now("flush");
        self.run(cmd, 0, 0, 0, false, 0, FLUSH_TIMEOUT, "flush").await
    }

    /// STANDBY IMMEDIATE (E0h): the disk writes its cache and its own state
    /// and parks (a spinning disk spins down), so losing power next is a
    /// safe shutdown for it. Only before a power-off (docs/disk-health.md
    /// §6): a reboot keeps the power on, and the disk would only spin up again.
    pub async fn standby(&mut self) -> Result<(), Error> {
        self.run(ATA_STANDBY_IMMEDIATE, 0, 0, 0, false, 0, FLUSH_TIMEOUT, "standby").await
    }

    /// A non-data command whose result is in the registers: the D2H
    /// register FIS it ends with (cleared first, so a stale one never
    /// passes for it). 24 bytes: the 20-byte FIS and its reserved tail
    /// (0x40–0x57), as `DmaRegion` copies whole 8-byte words.
    async fn run_regs(&mut self, cmd: u8, features: u8, lba: u64, what: &'static str) -> Result<[u8; 24], Error> {
        self.mem.fis.copy_in(0x40, &[0u8; 24]);
        self.run(cmd, features, lba, 0, false, 0, IO_TIMEOUT, what).await?;
        let mut d2h = [0u8; 24];
        self.mem.fis.copy_out(0x40, &mut d2h);
        if d2h[0] != FIS_D2H {
            return Err(Error::NoResult);
        }
        Ok(d2h)
    }

    /// One sector of data-in (PIO; the HBA moves it like DMA).
    async fn read_sector(&mut self, cmd: u8, features: u8, lba: u64, what: &'static str) -> Result<Vec<u8>, Error> {
        self.run(cmd, features, lba, 1, false, SECTOR, IO_TIMEOUT, what).await?;
        let mut out = vec![0u8; SECTOR];
        self.mem.buf.copy_out(0, &mut out);
        Ok(out)
    }

    /// What the disk reports about its health, raw (docs/disk-health.md
    /// §1.1): each part read on its own, one the disk refuses kept as its
    /// error. Only reads: SMART is not enabled if it is off, and a disk in
    /// standby is not woken (nothing after CHECK POWER MODE is read). A
    /// timeout ends it (a disk that hangs costs one timeout, not one per
    /// part).
    pub async fn health_raw(&mut self) -> HealthRaw {
        let mut h = HealthRaw { identify: None, power_mode: None, status: None, parts: Vec::new() };
        let id = match self.read_sector(ATA_IDENTIFY, 0, 0, "IDENTIFY").await {
            Ok(id) => id,
            Err(e) => {
                h.identify = Some(Err(e));
                return h;
            }
        };
        let w = |i: usize| u16::from_le_bytes([id[2 * i], id[2 * i + 1]]);
        // Words 82–87: valid when not 0 / ffff (82, 85) or bits 15:14 = 01
        // (83, 84, 86, 87).
        let valid = |x: u16| x != 0 && x != 0xffff;
        let smart_on = valid(w(82)) && w(82) & 1 != 0 && valid(w(85)) && w(85) & 1 != 0;
        let w84 = if w(84) & 0xc000 == 0x4000 { w(84) } else { 0 };
        let gpl = w84 & (1 << 5) != 0;
        h.identify = Some(Ok(id));
        match self.run_regs(ATA_CHECK_POWER, 0, 0, "CHECK POWER MODE").await {
            Ok(r) => {
                h.power_mode = Some(Ok(r[12]));
                if r[12] == 0 {
                    return h; // standby: reading SMART would spin it up
                }
            }
            Err(e) => h.power_mode = Some(Err(e)),
        }
        let fatal = |e: &Error| matches!(e, Error::Timeout(_) | Error::NotReady { .. });
        if smart_on {
            let r = self.run_regs(ATA_SMART, SMART_RETURN_STATUS, smart_lba(), "SMART RETURN STATUS").await;
            let stop = r.as_ref().is_err_and(fatal);
            h.status = Some(r.map(|r| SmartStatus::from_regs(r[5], r[6])));
            if stop {
                return h;
            }
            let mut wanted = vec![
                (Part::SmartData, SMART_READ_DATA, 0u8),
                (Part::Thresholds, SMART_READ_THRESHOLDS, 0),
            ];
            let mut i = 0;
            while i < wanted.len() {
                let (part, feature, log) = wanted[i];
                let what = match part {
                    Part::SmartData => "SMART READ DATA",
                    Part::Thresholds => "SMART READ THRESHOLDS",
                    _ => "SMART READ LOG",
                };
                let r = self.read_sector(ATA_SMART, feature, smart_lba() | log as u64, what).await;
                if r.as_ref().is_err_and(fatal) {
                    h.parts.push((part, r));
                    return h;
                }
                if let (Part::SmartData, Ok(d)) = (part, &r) {
                    // Byte 370 bit 0: error logging; 367 bit 4 or IDENTIFY
                    // word 84 bit 1: self-tests (and their log).
                    if d[370] & 1 != 0 {
                        wanted.push((Part::ErrorLog, SMART_READ_LOG, 0x01));
                    }
                    if d[367] & (1 << 4) != 0 || w84 & 2 != 0 {
                        wanted.push((Part::SelfTestLog, SMART_READ_LOG, 0x06));
                    }
                }
                h.parts.push((part, r));
                i += 1;
            }
        }
        if !gpl {
            return h;
        }
        // General Purpose Logging: the log directory says which logs exist
        // (pages per log address, a word each).
        let lex = |log: u8, page: u8| log as u64 | (page as u64) << 8;
        let dir = self.read_sector(ATA_READ_LOG_EXT, 0, lex(0, 0), "READ LOG EXT directory").await;
        let pages = |d: &[u8], log: usize| u16::from_le_bytes([d[2 * log], d[2 * log + 1]]);
        let (stats, phy) = match &dir {
            Ok(d) => (pages(d, 0x04) > 0, pages(d, 0x11) > 0),
            Err(_) => (false, false),
        };
        let stop = dir.as_ref().is_err_and(fatal);
        h.parts.push((Part::GpDirectory, dir));
        if stop {
            return h;
        }
        if stats {
            // Page 0 lists the supported pages: count at byte 8, then one
            // page number per byte. Wanted: 1 general, 5 temperature, 7 SSD.
            let list = self.read_sector(ATA_READ_LOG_EXT, 0, lex(0x04, 0), "Device Statistics").await;
            let supported: Vec<u8> = match &list {
                Ok(d) => d[9..9 + (d[8] as usize).min(SECTOR - 9)].to_vec(),
                Err(_) => Vec::new(),
            };
            let stop = list.as_ref().is_err_and(fatal);
            h.parts.push((Part::DevStats(0), list));
            if stop {
                return h;
            }
            for page in [1u8, 5, 7] {
                if !supported.contains(&page) {
                    continue;
                }
                let r = self.read_sector(ATA_READ_LOG_EXT, 0, lex(0x04, page), "Device Statistics").await;
                let stop = r.as_ref().is_err_and(fatal);
                h.parts.push((Part::DevStats(page), r));
                if stop {
                    return h;
                }
            }
        }
        if phy {
            let r = self.read_sector(ATA_READ_LOG_EXT, 0, lex(0x11, 0), "Phy Event Counters").await;
            h.parts.push((Part::PhyEvents, r));
        }
        h
    }
}

impl Ahci {
    /// Start a self-test in the background (SMART EXECUTE OFF-LINE
    /// IMMEDIATE, 01h short / 02h extended): the disk keeps serving
    /// commands; the result lands in the self-test log.
    pub async fn self_test(&mut self, extended: bool) -> Result<(), Error> {
        let kind = if extended { 2 } else { 1 };
        self.run_regs(ATA_SMART, SMART_EXECUTE_OFFLINE, smart_lba() | kind, "SMART self-test").await.map(|_| ())
    }
}

/// The disk's own verdict, from RETURN STATUS's LBA mid / high.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmartStatus {
    /// 4Fh / C2h.
    Passed,
    /// F4h / 2Ch: a threshold is exceeded.
    Failed,
    /// Anything else (LBA mid, LBA high).
    Unknown(u8, u8),
}

impl SmartStatus {
    fn from_regs(mid: u8, high: u8) -> Self {
        match (mid, high) {
            (0x4f, 0xc2) => Self::Passed,
            (0xf4, 0x2c) => Self::Failed,
            (m, h) => Self::Unknown(m, h),
        }
    }
}

/// A sector [`Ahci::health_raw`] read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    SmartData,
    Thresholds,
    /// SMART log 01h, the summary error log.
    ErrorLog,
    /// SMART log 06h.
    SelfTestLog,
    /// GP log 00h.
    GpDirectory,
    /// GP log 04h, this page (0 = the list of pages).
    DevStats(u8),
    /// GP log 11h, page 0.
    PhyEvents,
}

impl core::fmt::Display for Part {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Part::SmartData => f.write_str("smart_data"),
            Part::Thresholds => f.write_str("smart_thresholds"),
            Part::ErrorLog => f.write_str("smart_error_log"),
            Part::SelfTestLog => f.write_str("smart_self_test_log"),
            Part::GpDirectory => f.write_str("gp_log_directory"),
            Part::DevStats(p) => write!(f, "device_statistics_{p}"),
            Part::PhyEvents => f.write_str("phy_event_counters"),
        }
    }
}

/// [`Ahci::health_raw`]'s result: `None` = not asked (not supported, or
/// an earlier step ended the read).
pub struct HealthRaw {
    pub identify: Option<Result<Vec<u8>, Error>>,
    /// CHECK POWER MODE's count: 00h standby, 80h idle, FFh active or idle.
    pub power_mode: Option<Result<u8, Error>>,
    pub status: Option<Result<SmartStatus, Error>>,
    pub parts: Vec<(Part, Result<Vec<u8>, Error>)>,
}
