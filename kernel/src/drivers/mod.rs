//! Device drivers (arch-neutral): [`Nic`], the one interface the network
//! stack uses for every NIC model, and [`Disk`], the one the store uses
//! for every block device.

#[allow(unsafe_code)] // the register windows' constructor (DMA through driver-owned DmaRegions)
pub mod ahci;
#[allow(unsafe_code)] // the AVS monitor's register window (the Pi's CPU temperature)
pub mod cputemp;
#[allow(unsafe_code)] // the register window's constructor (the Pi's PCIe host controller)
pub mod bcm2711_pcie;
#[allow(unsafe_code)] // the register windows' constructor (I2C controller, GPIO function select)
pub mod bcm2835_i2c;
#[allow(unsafe_code)] // the register window's constructor (read-only TRNG registers)
pub mod ccp;
#[allow(unsafe_code)] // the register window's constructor
pub mod i6300esb;
#[allow(unsafe_code)] // the register window's constructor (the Pi's RNG)
pub mod rng200;
#[allow(unsafe_code)] // the mailbox's register window (the Raspberry Pi firmware)
pub mod rpi_firmware;
#[allow(unsafe_code)] // the register window's constructor (DMA through driver-owned DmaRegions)
pub mod nvme;
#[allow(unsafe_code)] // register window + DMA buffer hand-off (slot ownership)
pub mod genet;
#[allow(unsafe_code)] // register window + DMA buffer hand-off (slot ownership)
pub mod igb;
#[allow(unsafe_code)] // register window + DMA buffer hand-off (slot ownership)
pub mod rtl8168;
#[allow(unsafe_code)] // the register window's constructor (PIO, no DMA)
pub mod sdhci;
#[allow(unsafe_code)] // DMA buffer hand-off (submit/complete pairs, driver-owned buffers)
pub mod virtio_blk;
#[allow(unsafe_code)] // DMA buffer hand-off (begin/complete pairs)
pub mod virtio_net;
#[allow(unsafe_code)] // DMA buffer hand-off (submit/complete pairs, driver-owned buffer)
pub mod virtio_rng;
#[allow(unsafe_code)] // DMA buffer hand-off (add/pop pairs, driver-owned buffers)
pub mod virtio_scsi;
#[allow(unsafe_code)] // DMA buffer hand-off (add/pop pairs, driver-owned buffers)
pub mod virtio_serial;
#[allow(unsafe_code)] // the video memory windows' constructor (no DMA)
pub mod screen;
pub mod watchdog;

use crate::net::packet::PacketBuf;
use crate::pci::{Pci, PciDevice};
use alloc::boxed::Box;
pub use nic_common::Received;
use alloc::string::String;
use alloc::vec::Vec;
use alloc::{format, vec};
use crate::println;
use crate::timer::Instant;
use core::time::Duration;

#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub rx_dropped_no_buf: u64,
    /// Frames the NIC itself dropped: its receive FIFO or RX ring was full
    /// (igb `MPC` + `RQDPC`; updated by `Nic::update_stats`).
    pub rx_missed: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    /// Restarts after the transmitter stopped (`nic_common::TxWatch`).
    pub tx_restarts: u64,
}

/// A supported NIC. Same contract for every model: pull-based TX
/// (`can_transmit` before `transmit`), RX refills itself from the packet
/// pool, NAPI-style interrupts (`ack_interrupt`, then poll until empty).
#[allow(clippy::large_enum_variant)] // one per port, built once at boot and kept in place
pub enum Nic {
    // Boxed: virtio-drivers' queue state is large (~2.4 KiB).
    Virtio(alloc::boxed::Box<virtio_net::VirtioNet>),
    Igb(igb::Igb),
    /// Realtek RTL8111H (docs/realtek-nic.md).
    Rtl8168(alloc::boxed::Box<rtl8168::Rtl8168>),
    /// The Pi 4 / CM4's own port (from the DTB, not PCI).
    Genet(alloc::boxed::Box<genet::Genet>),
}

/// Does a driver exist for this PCI function?
pub fn is_nic(dev: &PciDevice) -> bool {
    dev.is_virtio_net() || igb::supports(dev) || rtl8168::supports(dev)
}

impl Nic {
    pub fn new(pci: &mut Pci, dev: &PciDevice) -> Result<Self, alloc::string::String> {
        if dev.is_virtio_net() {
            virtio_net::VirtioNet::new(pci, dev)
                .map(|n| Self::Virtio(alloc::boxed::Box::new(n)))
                .map_err(|e| alloc::format!("virtio-net: {e:?}"))
        } else if rtl8168::supports(dev) {
            let n = rtl8168::Rtl8168::new(pci, dev).map_err(|e| alloc::format!("rtl8168: {e:x?}"))?;
            crate::println!("  rtl8168         : {}, PHY id {:#010x}", n.model, n.phy_id);
            Ok(Self::Rtl8168(alloc::boxed::Box::new(n)))
        } else {
            igb::Igb::new(pci, dev)
                .map(Self::Igb)
                .map_err(|e| alloc::format!("igb: {e:?}"))
        }
    }

    /// The Pi's GENET from the DTB (`BootInfo::genet`).
    pub fn genet(info: &crate::platform::GenetInfo) -> Result<Self, alloc::string::String> {
        let g = genet::Genet::new(info).map_err(|e| alloc::format!("{e}"))?;
        crate::println!("  genet           : GENET v5, PHY id {:#010x}", g.phy_id);
        Ok(Self::Genet(alloc::boxed::Box::new(g)))
    }

    /// Model name for the boot log.
    pub fn model(&self) -> &'static str {
        match self {
            Self::Virtio(_) => "virtio-net",
            Self::Igb(n) => n.model,
            Self::Rtl8168(n) => n.model,
            Self::Genet(_) => "genet",
        }
    }

    /// Device-side MSI-X setup, before `Pci::enable_msix` routes entry 0.
    pub fn prepare_msix(&mut self, pci: &Pci, dev: &PciDevice) -> Result<(), ()> {
        match self {
            Self::Virtio(n) => n.route_msix(pci, dev, 0).map_err(|_| ()),
            Self::Igb(_) | Self::Rtl8168(_) | Self::Genet(_) => Ok(()),
        }
    }

    /// Can TX completions get their own MSI-X vector (table entry 1, armed
    /// on demand: [`Self::arm_tx_irq`])?
    pub fn has_tx_vector(&self) -> bool {
        matches!(self, Self::Igb(_))
    }

    /// Unmask the device's interrupts once the line or vector is set up;
    /// `tx_vector`: MSI-X table entry 1 is routed too ([`Self::has_tx_vector`]).
    /// igb: RX / TX-completion interrupt moderation `itr_us` / `tx_itr_us`
    /// (`config::rx_moderation_us` / `tx_moderation_us`).
    pub fn enable_irq(&mut self, tx_vector: bool, itr_us: u32, tx_itr_us: u32) {
        match self {
            Self::Virtio(_) => {} // virtio-drivers enables queue interrupts at init
            Self::Igb(n) => n.enable_irq(tx_vector, itr_us, tx_itr_us),
            Self::Rtl8168(n) => n.enable_irq(),
            Self::Genet(n) => n.enable_irq(),
        }
    }

    /// RX interrupt moderation in µs, if the NIC has it (igb; 0 = none).
    pub fn rx_moderation_us(&self) -> Option<u32> {
        match self {
            Self::Virtio(_) | Self::Rtl8168(_) | Self::Genet(_) => None,
            Self::Igb(n) => Some(n.itr_us()),
        }
    }

    /// Change the RX interrupt moderation (igb; others ignore it).
    pub fn set_rx_moderation_us(&mut self, us: u32) {
        if let Self::Igb(n) = self {
            n.set_itr_us(us);
        }
    }

    /// TX-completion interrupt moderation in µs, if TX completions have
    /// their own vector (igb with MSI-X; 0 = none).
    pub fn tx_moderation_us(&self) -> Option<u32> {
        match self {
            Self::Igb(n) if n.uses_tx_vector() => Some(n.tx_itr_us()),
            _ => None,
        }
    }

    /// Change the TX-completion interrupt moderation (igb; others ignore it).
    pub fn set_tx_moderation_us(&mut self, us: u32) {
        if let Self::Igb(n) = self {
            n.set_tx_itr_us(us);
        }
    }

    /// Read the device's own counters into [`Self::stats`] (rarely: they
    /// cost register reads).
    pub fn update_stats(&mut self) {
        match self {
            Self::Virtio(_) => {}
            Self::Igb(n) => n.update_stats(),
            Self::Rtl8168(n) => n.update_stats(),
            Self::Genet(n) => n.update_stats(),
        }
    }

    /// TX blocked with packets waiting: arm the TX completion interrupt.
    /// `false` = not armed (no TX vector, or room again: transmit).
    pub fn arm_tx_irq(&mut self) -> bool {
        match self {
            Self::Virtio(_) | Self::Rtl8168(_) | Self::Genet(_) => false,
            Self::Igb(n) => n.arm_tx_irq(),
        }
    }

    pub fn mac(&self) -> [u8; 6] {
        match self {
            Self::Virtio(n) => n.mac(),
            Self::Igb(n) => n.mac(),
            Self::Rtl8168(n) => n.mac(),
            Self::Genet(n) => n.mac(),
        }
    }

    /// Link state if it changed since the last call (polled, ~1/s). The
    /// physical NICs also check here that frames go out, and restart if not
    /// ([`Stats::tx_restarts`]).
    pub fn link_changed(&mut self) -> Option<(bool, u32, bool)> {
        match self {
            Self::Virtio(_) => None,
            Self::Igb(n) => n.link_changed(),
            Self::Rtl8168(n) => n.link_changed(),
            Self::Genet(n) => n.link_changed(),
        }
    }

    /// The device masks its own interrupt (igb when it fires, the others on
    /// PCI at [`Self::ack_interrupt`]): the IRQ action then only signals,
    /// and the poll re-arms it with [`Self::unmask_irq`] instead of at the
    /// interrupt controller. Only the Pi's GENET does not (a level-triggered
    /// line).
    pub fn self_masking(&self) -> bool {
        match self {
            Self::Virtio(_) | Self::Igb(_) | Self::Rtl8168(_) => true,
            Self::Genet(_) => false,
        }
    }

    /// The receive interrupt may also mean TX completions (without a TX
    /// vector: [`Self::arm_tx_irq`]). GENET's never does.
    pub fn irq_reports_tx(&self) -> bool {
        match self {
            Self::Virtio(_) | Self::Igb(_) | Self::Rtl8168(_) => true,
            Self::Genet(_) => false,
        }
    }

    /// Re-arm a [`Self::self_masking`] device's interrupt. Returns whether
    /// received packets / TX completions are already waiting that raised no
    /// interrupt (virtio; igb's masked causes fire on the unmask itself).
    pub fn unmask_irq(&mut self) -> (bool, bool) {
        match self {
            Self::Virtio(n) => n.unmask_irq(),
            Self::Rtl8168(n) => n.unmask_irq(),
            Self::Igb(n) => {
                n.unmask_irq();
                (false, false)
            }
            Self::Genet(_) => (false, false),
        }
    }

    pub fn ack_interrupt(&mut self) {
        match self {
            Self::Virtio(n) => n.ack_interrupt(),
            Self::Igb(_) => {} // `EIAC`
            Self::Rtl8168(n) => n.ack_interrupt(),
            Self::Genet(n) => n.ack_interrupt(),
        }
    }

    /// Take one descriptor off the receive ring (`nic_common::poll` in a
    /// loop, which also bounds the drops).
    pub fn receive(&mut self) -> Received<PacketBuf> {
        match self {
            Self::Virtio(n) => n.receive(),
            Self::Igb(n) => n.receive(),
            Self::Rtl8168(n) => n.receive(),
            Self::Genet(n) => n.receive(),
        }
    }

    pub fn reap_tx(&mut self) {
        match self {
            Self::Virtio(n) => n.reap_tx(),
            Self::Igb(n) => n.reap_tx(),
            Self::Rtl8168(n) => n.reap_tx(),
            Self::Genet(n) => n.reap_tx(),
        }
    }

    pub fn can_transmit(&self) -> bool {
        match self {
            Self::Virtio(n) => n.can_transmit(),
            Self::Igb(n) => n.can_transmit(),
            Self::Rtl8168(n) => n.can_transmit(),
            Self::Genet(n) => n.can_transmit(),
        }
    }

    /// Queue a frame; it may wait in the ring until [`Self::kick_tx`].
    pub fn transmit(&mut self, pkt: PacketBuf) -> Result<(), PacketBuf> {
        match self {
            Self::Virtio(n) => n.transmit(pkt),
            Self::Igb(n) => n.transmit(pkt),
            Self::Rtl8168(n) => n.transmit(pkt),
            Self::Genet(n) => n.transmit(pkt),
        }
    }

    /// Send what [`Self::transmit`] queued (one doorbell per batch: igb's
    /// `TDT` write, virtio's queue notification).
    /// Every batch of transmits ends with it.
    pub fn kick_tx(&mut self) {
        match self {
            Self::Virtio(n) => n.kick_tx(),
            Self::Igb(n) => n.kick_tx(),
            Self::Rtl8168(n) => n.kick_tx(),
            Self::Genet(n) => n.kick_tx(),
        }
    }

    /// Call [`Self::reap_tx`] again by then, whatever interrupts: only the
    /// Realtek chip, which can miss [`Self::kick_tx`].
    pub fn tx_look_in(&self) -> Option<core::time::Duration> {
        match self {
            Self::Rtl8168(n) => n.tx_look_in(),
            Self::Virtio(_) | Self::Igb(_) | Self::Genet(_) => None,
        }
    }

    #[allow(dead_code)] // for stats output
    pub fn stats(&self) -> Stats {
        match self {
            Self::Virtio(n) => n.stats,
            Self::Igb(n) => n.stats,
            Self::Rtl8168(n) => n.stats,
            Self::Genet(n) => n.stats,
        }
    }
}

/// A block device the store can live on: QEMU's virtio-blk, an SD card
/// behind an SD host controller (the apu4's slot), a SATA disk on an
/// AHCI port (the apu4's mSATA, Proxmox `sata0`), or a LUN behind
/// virtio-scsi (Proxmox `scsi0`). All are polled and yield while the
/// device works; requests are at most 64 KiB.
pub enum Disk {
    Virtio(alloc::boxed::Box<virtio_blk::VirtioBlk>),
    Scsi(alloc::boxed::Box<virtio_scsi::VirtioScsi>),
    Sd(alloc::boxed::Box<sdhci::Sdhci>),
    Ahci(alloc::boxed::Box<ahci::Ahci>),
    Nvme(alloc::boxed::Box<nvme::Nvme>),
}

#[derive(Clone, Copy, Debug)]
pub enum DiskError {
    Virtio(virtio_blk::Error),
    Scsi(virtio_scsi::Error),
    Sd(sdhci::Error),
    Ahci(ahci::Error),
    Nvme(nvme::Error),
}

impl core::fmt::Display for DiskError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Virtio(e) => write!(f, "virtio-blk: {e:?}"),
            Self::Scsi(e) => write!(f, "virtio-scsi: {e}"),
            Self::Sd(e) => write!(f, "sd: {e:x?}"),
            Self::Ahci(e) => write!(f, "ahci: {e}"),
            Self::Nvme(e) => write!(f, "nvme: {e}"),
        }
    }
}

/// How long a virtio disk's request may take: the host's own disk may spin
/// up, or be busy with a backup.
const VIRTIO_ANSWER: Duration = Duration::from_secs(30);

/// Ring `queue`'s doorbell if the device wants to hear about what was just
/// added. The fence: without it x86 may read the device's flag before it
/// shows the device the new entry, and a device going to sleep at that
/// moment misses it for good (virtio 1.x §2.7.13.4.1).
fn virtio_kick<const N: usize>(
    queue: &virtio_drivers::queue::VirtQueue<crate::mm::dma::DmaHal, N>,
    transport: &mut virtio_drivers::transport::pci::PciTransport,
    index: u16,
) {
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    if queue.should_notify() {
        virtio_drivers::transport::Transport::notify(transport, index);
    }
}

impl DiskError {
    /// Whether the same request may succeed when it is sent again.
    fn may_pass(&self) -> bool {
        !matches!(
            self,
            Self::Virtio(virtio_blk::Error::BadRequest | virtio_blk::Error::ReadOnly | virtio_blk::Error::NoAnswer)
                | Self::Scsi(virtio_scsi::Error::BadRequest | virtio_scsi::Error::ReadOnly | virtio_scsi::Error::NoAnswer)
                | Self::Sd(sdhci::Error::BadRequest | sdhci::Error::ReadOnly)
                | Self::Ahci(ahci::Error::BadRequest)
                | Self::Nvme(nvme::Error::BadRequest)
        )
    }
}

/// How often a request that failed is sent, and until when after the first
/// (a disk that no longer answers takes seconds each time).
const DISK_TRIES: u32 = 3;
const DISK_RETRY_FOR: Duration = Duration::from_secs(2);

/// The tries of one disk request.
struct Tries {
    n: u32,
    since: Instant,
}

impl Tries {
    fn new() -> Self {
        Tries { n: 1, since: Instant::now() }
    }

    /// The request failed: whether to send it once more. Reading and
    /// writing the same sectors again is safe.
    fn again(&mut self, what: &str, lba: u64, e: &DiskError) -> bool {
        let again = self.n < DISK_TRIES && e.may_pass() && self.since.elapsed() < DISK_RETRY_FOR;
        if again {
            println!("  disk            : {what} at LBA {lba} failed ({e}): trying again");
            self.n += 1;
        }
        again
    }
}

/// Largest request [`Disk::read`] / [`Disk::write`] take, in sectors.
pub const DISK_MAX_SECTORS: usize = 128;
const _: () = assert!(
    virtio_blk::MAX_REQUEST_SECTORS == DISK_MAX_SECTORS
        && sdhci::MAX_REQUEST_SECTORS == DISK_MAX_SECTORS
        && ahci::MAX_REQUEST_SECTORS == DISK_MAX_SECTORS
        && virtio_scsi::MAX_REQUEST_SECTORS == DISK_MAX_SECTORS
        && nvme::MAX_REQUEST_SECTORS == DISK_MAX_SECTORS
);

impl Disk {
    /// The disk on a controller the device tree names (the CM4's eMMC on
    /// the BCM2711's `emmc2`): its name and the initialised disk or why
    /// it failed.
    pub async fn open_platform(emmc: crate::platform::EmmcInfo) -> (String, Result<Self, String>) {
        let d = sdhci::Sdhci::new_platform(emmc.regs.0, emmc.regs.1, emmc.base_hz)
            .await
            .map(|d| Self::Sd(Box::new(d)))
            .map_err(|e| format!("emmc2 init failed: {e:?}"));
        (String::from("emmc2"), d)
    }

    /// The disks on `dev`, if it is a block device we drive (empty when
    /// not): each with its name (the PCI address; `<address>/<port>` on an
    /// AHCI controller, one per port with a device; `<address>/<lun>` on
    /// virtio-scsi, one per disk LUN; NVMe: its first active namespace)
    /// and the initialised
    /// disk or why it failed. SD cards and AHCI ports are initialised here
    /// (yielding; at boot under `block_on`).
    pub async fn open(pci: &mut Pci, dev: &PciDevice) -> Vec<(String, Result<Self, String>)> {
        let df = format!("{}", dev.df);
        if dev.is_virtio_blk() {
            let d = virtio_blk::VirtioBlk::new(pci, dev)
                .map(|d| Self::Virtio(Box::new(d)))
                .map_err(|e| format!("virtio-blk init failed: {e:?}"));
            vec![(df, d)]
        } else if dev.is_virtio_scsi() {
            virtio_scsi::open(pci, dev)
                .await
                .into_iter()
                .map(|(name, d)| (name, d.map(|d| Self::Scsi(Box::new(d)))))
                .collect()
        } else if sdhci::supports(dev) {
            let d = sdhci::Sdhci::new(dev)
                .await
                .map(|d| Self::Sd(Box::new(d)))
                .map_err(|e| format!("sd init failed: {e:?}"));
            vec![(df, d)]
        } else if ahci::supports(dev) {
            match ahci::open_ports(pci, dev).await {
                Err(e) => vec![(df, Err(format!("ahci init failed: {e}")))],
                Ok(ports) => ports
                    .into_iter()
                    .map(|(p, d)| {
                        let d = d.map(|d| Self::Ahci(Box::new(d))).map_err(|e| match e {
                            ahci::Error::NotAta(_) => format!("ahci port {p}: {e}"),
                            _ => format!("ahci port {p} init failed: {e}"),
                        });
                        (format!("{df}/{p}"), d)
                    })
                    .collect(),
            }
        } else if nvme::supports(dev) {
            let d = nvme::open(pci, dev)
                .await
                .map(|d| Self::Nvme(Box::new(d)))
                .map_err(|e| format!("nvme init failed: {e}"));
            vec![(df, d)]
        } else {
            Vec::new()
        }
    }

    /// Model and size for the log.
    pub fn describe(&self) -> alloc::string::String {
        match self {
            Self::Virtio(d) => alloc::format!("virtio-blk {} MiB", d.capacity() >> 11),
            Self::Scsi(d) => d.desc.clone(),
            Self::Sd(d) => d.desc.clone(),
            Self::Ahci(d) => d.desc.clone(),
            Self::Nvme(d) => d.desc.clone(),
        }
    }

    /// Size in 512-byte sectors.
    pub fn capacity(&self) -> u64 {
        match self {
            Self::Virtio(d) => d.capacity(),
            Self::Scsi(d) => d.capacity(),
            Self::Sd(d) => d.capacity(),
            Self::Ahci(d) => d.capacity(),
            Self::Nvme(d) => d.capacity(),
        }
    }

    pub fn readonly(&self) -> bool {
        match self {
            Self::Virtio(d) => d.readonly(),
            Self::Scsi(d) => d.readonly(),
            Self::Sd(d) => d.readonly(),
            Self::Ahci(d) => d.readonly(),
            Self::Nvme(d) => d.readonly(),
        }
    }

    /// Read sectors; one that fails is tried again ([`DISK_TRIES`]).
    pub async fn read(&mut self, lba: u64, sectors: usize) -> Result<alloc::vec::Vec<u8>, DiskError> {
        let mut tries = Tries::new();
        loop {
            match self.read_once(lba, sectors).await {
                Err(e) if tries.again("read", lba, &e) => {}
                r => return r,
            }
        }
    }

    async fn read_once(&mut self, lba: u64, sectors: usize) -> Result<alloc::vec::Vec<u8>, DiskError> {
        match self {
            Self::Virtio(d) => d.read(lba, sectors).await.map_err(DiskError::Virtio),
            Self::Scsi(d) => d.read(lba, sectors).await.map_err(DiskError::Scsi),
            Self::Sd(d) => d.read(lba, sectors).await.map_err(DiskError::Sd),
            Self::Ahci(d) => d.read(lba, sectors).await.map_err(DiskError::Ahci),
            Self::Nvme(d) => d.read(lba, sectors).await.map_err(DiskError::Nvme),
        }
    }

    /// Write whole sectors; tried again as [`Self::read`].
    pub async fn write(&mut self, lba: u64, data: alloc::vec::Vec<u8>) -> Result<(), DiskError> {
        let mut tries = Tries::new();
        loop {
            match self.write_once(lba, &data).await {
                Err(e) if tries.again("write", lba, &e) => {}
                r => return r,
            }
        }
    }

    async fn write_once(&mut self, lba: u64, data: &[u8]) -> Result<(), DiskError> {
        match self {
            Self::Virtio(d) => d.write(lba, data.to_vec()).await.map_err(DiskError::Virtio),
            Self::Scsi(d) => d.write(lba, data).await.map_err(DiskError::Scsi),
            Self::Sd(d) => d.write(lba, data).await.map_err(DiskError::Sd),
            Self::Ahci(d) => d.write(lba, data).await.map_err(DiskError::Ahci),
            Self::Nvme(d) => d.write(lba, data).await.map_err(DiskError::Nvme),
        }
    }

    /// Make completed writes durable. SD: a write completes only once the
    /// card has programmed it, so there is nothing to flush. virtio-blk:
    /// a flush request. AHCI: FLUSH CACHE.
    /// virtio-scsi: SYNCHRONIZE CACHE. NVMe: FLUSH.
    pub async fn flush(&mut self) -> Result<(), DiskError> {
        match self {
            Self::Virtio(d) => d.flush().await.map_err(DiskError::Virtio),
            Self::Scsi(d) => d.flush().await.map_err(DiskError::Scsi),
            Self::Sd(_) => Ok(()),
            Self::Ahci(d) => d.flush().await.map_err(DiskError::Ahci),
            Self::Nvme(d) => d.flush().await.map_err(DiskError::Nvme),
        }
    }

    /// What the disk reports about its health, raw (docs/disk-health.md):
    /// ATA and NVMe disks; virtio-blk, virtio-scsi and SD cards have no
    /// standard health data (`None`); NVMe: its health log.
    pub async fn health_raw(&mut self) -> Option<RawHealth> {
        match self {
            Self::Ahci(d) => Some(RawHealth::Ata(Box::new(d.health_raw().await))),
            Self::Nvme(d) => Some(RawHealth::Nvme(Box::new(d.health_raw().await))),
            Self::Virtio(_) | Self::Scsi(_) | Self::Sd(_) => None,
        }
    }
}

impl Disk {
    /// Start a background self-test (ATA, and NVMe controllers that have
    /// them; docs/disk-health.md §2.4).
    pub async fn self_test(&mut self, extended: bool) -> Result<(), String> {
        match self {
            Self::Ahci(d) => d.self_test(extended).await.map_err(|e| format!("{e}")),
            Self::Nvme(d) => d.self_test(extended).await.map_err(|e| format!("{e}")),
            Self::Virtio(_) | Self::Scsi(_) | Self::Sd(_) => Err(String::from("this disk has no self-test")),
        }
    }

    /// Before the machine stops or enters the next kernel
    /// (docs/disk-health.md §6): the cache flushed, and before a power-off
    /// an ATA disk also put in standby and an NVMe controller sent its
    /// shutdown notification, so the power cut is no unsafe shutdown for
    /// it. Says what it did.
    pub async fn shutdown(&mut self, power_off: bool) -> Result<&'static str, String> {
        self.flush().await.map_err(|e| format!("{e}"))?;
        match self {
            Self::Ahci(d) if power_off => {
                d.standby().await.map_err(|e| format!("{e}"))?;
                Ok("cache flushed, standby")
            }
            Self::Nvme(d) if power_off => {
                d.shutdown().await.map_err(|e| format!("{e}"))?;
                Ok("cache flushed, shutdown notification")
            }
            _ => Ok("cache flushed"),
        }
    }

    /// Stop the disk's DMA before the next kernel takes the memory (kexec),
    /// without yielding: an AHCI port's engines off, an NVMe controller
    /// disabled. virtio-blk / virtio-scsi have nothing in flight between
    /// requests and use their rings only when notified (dropping them resets
    /// the device); SD cards use PIO.
    pub fn quiesce(&mut self) {
        match self {
            Self::Ahci(d) => d.quiesce(),
            Self::Nvme(d) => d.quiesce(),
            Self::Virtio(_) | Self::Scsi(_) | Self::Sd(_) => {}
        }
    }
}

/// [`Disk::health_raw`]'s result, per format.
pub enum RawHealth {
    Ata(alloc::boxed::Box<ahci::HealthRaw>),
    Nvme(alloc::boxed::Box<nvme::HealthRaw>),
}
