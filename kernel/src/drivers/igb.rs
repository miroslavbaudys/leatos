//! Intel `igb` family driver: i210 / i211 (apu4, M10) and the 82576 that
//! QEMU emulates (`-device igb`), written from the datasheets.
//!
//! Only what the three share is used, one RX and one TX queue (queue 0):
//! the queue registers, advanced descriptors, `SRRCTL`, `IVAR0` for queue 0
//! and `GPIE` are at the same offsets with the same layout on all of them.
//! No NVM access: the MAC address is read from `RAL0`/`RAH0`, which the
//! hardware loads from NVM / iNVM (i211) at reset.
//!
//! **DMA ownership** follows the virtio driver: a [`PacketBuf`] lent to the
//! device is moved into the slot of its descriptor and only moved out after
//! the device wrote the descriptor back (`DD`). The `unsafe` in this file is
//! the register window ([`Region::new`]) and exactly the two hand-offs that
//! put a buffer address into a ring ([`Igb::give_rx`], [`Igb::transmit`]).
//! Descriptor rings themselves are [`DmaRegion`]s (safe volatile access).
//!
//! CAKE requirements (docs/bufferbloat-cake.md §3.1): pull-based TX
//! ([`Igb::can_transmit`] first), a BQL-style in-flight byte limit, no
//! queue inside the driver, and NAPI-style interrupts (masked while
//! `net::stack` polls, unmasked once drained). RX interrupt moderation:
//! `EITR0` = `config::igb_itr_us` (an interrupt at once after a quiet
//! interval, at most one per interval under load); TX (`EITR1`) at its
//! 1 µs minimum, since it is armed only when blocked.
//!
//! Interrupts: MSI-X vector 0 (`GPIE.MSIX_MODE`, `EIMS`). RX queue 0 and TX
//! queue 0 both map to it through `IVAR0`. The device masks itself: `EIAM` clears the
//! vector's `EIMS` bit when the message goes out and `EIAC` clears its
//! `EICR` bit, so the IRQ action only signals, no `ICR` read is needed (a
//! non-posted PCIe read), and [`Igb::unmask_irq`] re-arms it with one
//! posted `EIMS` write; a cause that came in meanwhile fires at once.
//!
//! With a TX vector ([`Igb::enable_irq`] `tx_vector`): TX queue 0
//! maps to vector 1 instead, delivered to the core that transmits on the
//! port (the other datapath direction), and it is armed only while that
//! side waits for room ([`Igb::arm_tx_irq`]: qdisc backlog, ring or byte
//! limit full). Otherwise completions are reaped on the next flush, and
//! no transmitted packet raises an interrupt.

use crate::drivers::{Received, Stats};
use crate::mm::dma::{self, DmaRegion};
use crate::mmio::Region;
use crate::net::packet::{PacketBuf, RX_AREA};
use crate::pci::{Pci, PciDevice};
use crate::{arch, println, timer};
use alloc::boxed::Box;
use core::time::Duration;
use nic_common::{DropCounter, Retry, TxWatch};

/// RX descriptors. One is always held back (`RDT` never reaches `RDH`), so
/// the device owns at most `RX_RING - 1` buffers. Sized for RX moderation:
/// 50 µs of 64 B frames at 1 Gbit/s is ~74 frames, and with
/// `SRRCTL_DROP_EN` a full ring drops (`rx_missed`).
const RX_RING: usize = 256;
/// TX descriptors. In practice the byte limit binds first.
const TX_RING: usize = 64;
const DESC: usize = 16;
/// Write the RX tail register every this many refills, not when the ring is
/// drained: packets mostly come one per interrupt, and a write takes 427 ns
/// on the CM4 (a VM exit under QEMU). Up to 15 of the ring's descriptors
/// wait for it.
const RX_TAIL_BATCH: usize = 16;
/// Likewise for the TX tail: [`Igb::transmit`] writes `TDT` every this many
/// frames, [`Igb::kick_tx`] the rest at the end of a flush. Fewer MMIO writes
/// while the port's NIC lock is held (docs/smp.md).
const TX_TAIL_BATCH: usize = 16;
pub const DEFAULT_TX_BYTE_LIMIT: usize = 8 * 1514;

// Registers (byte offsets in BAR0).
const CTRL: usize = 0x0000;
const STATUS: usize = 0x0008;
const CTRL_EXT: usize = 0x0018;
const MDIC: usize = 0x0020;
const ICR: usize = 0x00c0;
/// Missed packets (receive FIFO full), read-to-clear.
const MPC: usize = 0x4010;
const IMC: usize = 0x00d8;
const RCTL: usize = 0x0100;
const TCTL: usize = 0x0400;
const GPIE: usize = 0x1514;
const EIMS: usize = 0x1524;
const EIMC: usize = 0x1528;
const EIAC: usize = 0x152c;
const EIAM: usize = 0x1530;
const EICR: usize = 0x1580;
const EITR0: usize = 0x1680;
const EITR1: usize = 0x1684;
const IVAR0: usize = 0x1700;
const RLPML: usize = 0x5004;
const RAL0: usize = 0x5400;
const RAH0: usize = 0x5404;
const RDBAL0: usize = 0xc000;
const RDBAH0: usize = 0xc004;
const RDLEN0: usize = 0xc008;
const SRRCTL0: usize = 0xc00c;
const RDH0: usize = 0xc010;
const RDT0: usize = 0xc018;
const RXDCTL0: usize = 0xc028;
/// Queue 0's drops for lack of descriptors (`SRRCTL_DROP_EN`): wraps on the
/// i210 / i211, cleared by reading on the 82576.
const RQDPC0: usize = 0xc030;
const TDBAL0: usize = 0xe000;
const TDBAH0: usize = 0xe004;
const TDLEN0: usize = 0xe008;
const TDH0: usize = 0xe010;
const TDT0: usize = 0xe018;
const TXDCTL0: usize = 0xe028;
/// All of the above lie below this offset.
const REGS_LEN: usize = 0x10000;

const CTRL_SLU: u32 = 1 << 6;
const CTRL_RST: u32 = 1 << 26;
const CTRL_PHY_RST: u32 = 1 << 31;
const CTRL_RFCE: u32 = 1 << 27;
const CTRL_TFCE: u32 = 1 << 28;
const CTRL_EXT_DRV_LOAD: u32 = 1 << 28;
const STATUS_FD: u32 = 1 << 0;
const STATUS_LU: u32 = 1 << 1;
const RCTL_EN: u32 = 1 << 1;
const RCTL_MPE: u32 = 1 << 4;
/// Long packets: frames above 1522 B, up to `RLPML` (PPPoE with RFC 4638
/// on a VLAN: 1526 B).
const RCTL_LPE: u32 = 1 << 5;
const RCTL_BAM: u32 = 1 << 15;
const RCTL_SECRC: u32 = 1 << 26;
const TCTL_EN: u32 = 1 << 1;
const TCTL_PSP: u32 = 1 << 3;
const TCTL_CT: u32 = 0x0f << 4;
const TCTL_COLD: u32 = 0x3f << 12;
const TCTL_RTLC: u32 = 1 << 24;
const SRRCTL_DESCTYPE_ADV_ONEBUF: u32 = 1 << 25;
const SRRCTL_DROP_EN: u32 = 1 << 31;
const QUEUE_ENABLE: u32 = 1 << 25;
/// TXDCTL.WTHRESH = 1: write back each descriptor as soon as it is done
/// (no batching of completions, which would hide in-flight bytes).
const TXDCTL_WTHRESH_1: u32 = 1 << 16;
const GPIE_NSICR: u32 = 1 << 0;
const GPIE_MSIX_MODE: u32 = 1 << 4;
const GPIE_EIAME: u32 = 1 << 30;
const GPIE_PBA: u32 = 1 << 31;
const IVAR_VALID: u32 = 0x80;
/// `EITR` interval of 1 µs (the field is bits 14:2, in µs).
const EITR_MIN: u32 = 1 << 2;

/// The `EITR` value for an interval of `us` µs (0 = none, written as the
/// 1 µs minimum: 0 "is not a valid setting", datasheet §8.8.14); the write
/// leaves the running counter alone.
fn eitr(us: u32) -> u32 {
    (if us == 0 { EITR_MIN } else { us << 2 }) | EITR_CNT_INGR
}
/// `EITR` write leaves the counters alone (82576 and newer).
const EITR_CNT_INGR: u32 = 1 << 31;
/// Extended interrupt bits: vector 0 = RX (and TX without a TX vector), 1 = TX.
const EI_RX: u32 = 1 << 0;
const EI_TX: u32 = 1 << 1;
const MDIC_READ: u32 = 2 << 26;
const MDIC_WRITE: u32 = 1 << 26;
const MDIC_READY: u32 = 1 << 28;
const MDIC_ERROR: u32 = 1 << 30;
/// Internal PHY address (i210/i211 and 82576 copper).
const PHY_ADDR: u32 = 1;
const PHY_CONTROL: u32 = 0;
const PHY_PAGE: u32 = 22;
/// The i210's / i211's internal PHY: its clock (PLL) state, page and
/// register; the low byte all ones = not set up (Linux's
/// `igb_pll_workaround_i210`).
const PHY_PLL_PAGE: u16 = 0xfc;
const PHY_PLL: u32 = 14;
const PHY_PLL_UNSET: u16 = 0xff;
const PHY_POWER_DOWN: u16 = 1 << 11;
const PHY_AUTONEG_ENABLE: u16 = 1 << 12;
const PHY_RESTART_AUTONEG: u16 = 1 << 9;

// Advanced descriptors.
const RXD_STAT_DD: u32 = 1 << 0;
const RXD_STAT_EOP: u32 = 1 << 1;
/// CE | SE | SEQ | CXE | RXE in the extended status/error word.
const RXD_ERR_FRAME: u32 = 0x9700_0000;
const TXD_DTYP_DATA: u32 = 0x3 << 20;
const TXD_CMD_EOP: u32 = 1 << 24;
const TXD_CMD_IFCS: u32 = 1 << 25;
const TXD_CMD_RS: u32 = 1 << 27;
const TXD_CMD_DEXT: u32 = 1 << 29;
const TXD_PAYLEN_SHIFT: u32 = 14;
const TXD_STAT_DD: u32 = 1 << 0;

#[derive(Debug)]
pub enum Error {
    NoBar,
    ResetTimeout,
    QueueEnable,
    BadMac,
    NoBuffers,
}

pub fn supports(dev: &PciDevice) -> bool {
    model(dev).is_some()
}

fn model(dev: &PciDevice) -> Option<&'static str> {
    if dev.info.vendor_id != 0x8086 {
        return None;
    }
    Some(match dev.info.device_id {
        0x10c9 => "82576",
        0x1533 | 0x1536 | 0x1537 | 0x1538 | 0x157b => "i210",
        0x1539 => "i211",
        _ => return None,
    })
}

pub struct Igb {
    regs: Region,
    rx_ring: DmaRegion,
    tx_ring: DmaRegion,
    rx_slots: Box<[Option<PacketBuf>; RX_RING]>,
    tx_slots: Box<[Option<PacketBuf>; TX_RING]>,
    /// Next RX descriptor to look at.
    rx_next: usize,
    /// RX descriptors refilled but not yet handed over through `RDT`.
    rx_unflushed: usize,
    /// Inside a frame that spans descriptors (one without EOP was seen):
    /// every descriptor up to and including its EOP is dropped, so the
    /// frame's tail is never taken for a frame of its own (Linux e1000's
    /// CVE-2009-4536). `RLPML` = the buffer size keeps such frames out
    /// already; this does not rely on it.
    rx_discard: bool,
    /// Next free TX descriptor (= the `TDT` value).
    tx_next: usize,
    /// Oldest in-flight TX descriptor.
    tx_clean: usize,
    tx_inflight_bytes: usize,
    tx_byte_limit: usize,
    /// Frames put into the ring since the last `TDT` write.
    tx_unkicked: usize,
    mac: [u8; 6],
    /// Last reported link state (for [`Self::link_changed`]).
    link_reported: Option<(bool, u32, bool)>,
    /// TX completions on their own MSI-X vector (1), armed on demand.
    tx_vector: bool,
    /// RX interrupt moderation in µs (`EITR0`), 0 = none.
    itr_us: u32,
    /// TX-completion interrupt moderation in µs (`EITR1`), 0 = none.
    tx_itr_us: u32,
    /// `RQDPC0`'s readings.
    ring_drops: DropCounter,
    tx_watch: TxWatch,
    /// [`Self::restart`] did not finish: again later.
    retry: Retry,
    /// [`Self::enable_irq`] ran: a restart sets the interrupts up again.
    irq_on: bool,
    /// Test: after this many frames `TDT` is no longer written, until a
    /// restart (`igb_tx_stall=`).
    stall_after: Option<u64>,
    /// Test: so many restarts to come fail (`igb_reset_fails=`).
    reset_fails: u32,
    pub model: &'static str,
    pub stats: Stats,
}

fn busy_wait(d: Duration) {
    let end = timer::uptime() + d;
    while timer::uptime() < end {
        core::hint::spin_loop();
    }
}

impl Igb {
    /// Reset the controller, set up one RX and one TX queue, fill the RX
    /// ring and enable the receiver and transmitter. Interrupts stay
    /// disabled until [`Self::enable_irq`].
    pub fn new(pci: &mut Pci, dev: &PciDevice) -> Result<Self, Error> {
        let model = model(dev).ok_or(Error::NoBar)?;
        let bar = dev.bars[0].ok_or(Error::NoBar)?;
        if bar.size < REGS_LEN as u64 {
            return Err(Error::NoBar);
        }
        // SAFETY: BAR0 of this function, mapped as device memory by
        // pci::init; only this driver accesses it (MSI-X lives in BAR3).
        let regs = unsafe { Region::new(bar.addr as usize, REGS_LEN) };
        let mut nic = Self {
            regs,
            rx_ring: DmaRegion::new(RX_RING * DESC, 128),
            tx_ring: DmaRegion::new(TX_RING * DESC, 128),
            rx_slots: Box::new([const { None }; RX_RING]),
            tx_slots: Box::new([const { None }; TX_RING]),
            rx_next: 0,
            rx_unflushed: 0,
            rx_discard: false,
            tx_next: 0,
            tx_clean: 0,
            tx_inflight_bytes: 0,
            tx_byte_limit: DEFAULT_TX_BYTE_LIMIT,
            tx_unkicked: 0,
            mac: [0; 6],
            link_reported: None,
            tx_vector: false,
            itr_us: 0,
            tx_itr_us: 0,
            ring_drops: DropCounter::new(false, 0),
            tx_watch: TxWatch::default(),
            retry: Retry::default(),
            irq_on: false,
            stall_after: crate::config::igb_tx_stall(),
            reset_fails: crate::config::igb_reset_fails(),
            model,
            stats: Stats::default(),
        };
        nic.reset()?;
        pci.enable_bus_master(dev);
        nic.start_counters();
        nic.mac = nic.read_mac().ok_or(Error::BadMac)?;
        nic.log_phy_clock();
        nic.power_up_phy();
        nic.setup_rx()?;
        nic.setup_tx()?;
        Ok(nic)
    }

    /// Count drops from now on, not those left by an earlier kernel (a
    /// kexec), firmware or before a restart.
    fn start_counters(&mut self) {
        let _ = self.regs.read32(MPC);
        self.ring_drops = DropCounter::new(self.model == "82576", self.regs.read32(RQDPC0));
    }

    /// Start the controller again after its transmitter stopped, with the
    /// same buffers. Frames in flight, sent or received, are lost. Blocks
    /// for some 20 ms (the reset); the link then takes its few seconds to
    /// come back, as after a boot.
    /// `false`: it did not work ([`Self::retry`]).
    fn restart(&mut self) -> bool {
        self.update_stats();
        let fails = self.reset_fails > 0;
        self.reset_fails = self.reset_fails.saturating_sub(1);
        if fails || self.reset().is_err() {
            // It may still use the buffers: leave them to it.
            if let Some(n) = self.retry.failed() {
                println!("  igb             : reset did not finish, trying again later ({n})");
            }
            return false;
        }
        for slot in self.tx_slots.iter_mut() {
            *slot = None;
        }
        (self.tx_next, self.tx_clean, self.tx_inflight_bytes, self.tx_unkicked) = (0, 0, 0, 0);
        (self.rx_next, self.rx_unflushed, self.rx_discard) = (0, 0, false);
        self.tx_watch.restarted();
        self.start_counters();
        let _ = self.read_mac(); // accept its address again
        self.power_up_phy(); // the reset took the link down
        if let Err(e) = self.setup_rx().and_then(|()| self.setup_tx()) {
            if let Some(n) = self.retry.failed() {
                println!("  igb             : restart failed: {e:?}, trying again later ({n})");
            }
            return false;
        }
        if self.irq_on {
            self.enable_irq(self.tx_vector, self.itr_us, self.tx_itr_us);
        }
        self.stall_after = None;
        let failed = self.retry.done();
        if failed > 0 {
            println!("  igb             : restarted after {failed} failed tries");
        }
        self.stats.tx_restarts += 1;
        true
    }

    /// Frames in flight that made no progress since the last call, with
    /// the link up: say so and restart the controller.
    fn check_tx(&mut self, link_up: bool) {
        self.reap_tx();
        if self.retry.pending() {
            if self.retry.due() {
                self.restart();
            }
            return;
        }
        let frames = self.tx_inflight();
        if self.tx_watch.stuck(link_up && frames > 0) && crate::config::igb_tx_watch() {
            let what = if self.restart() { "restarted" } else { "not restarted" };
            if let Some(n) = self.tx_watch.report() {
                println!("  igb             : TX made no progress for a second, {frames} frames lost: {what} ({n})");
            }
        }
    }

    /// Mask everything and undo the MSI-X setup. `EIMS`, `EIAC` and `EIAM`
    /// survive even `CTRL.DEV_RST` (datasheet §8.8.5–8.8.8), and a kexec'd
    /// kernel inherits them: one that never writes `EIAM` (before
    /// self-masking) would see its RX vector mask itself on the first
    /// interrupt and never be re-armed.
    fn disable_irqs(&mut self) {
        self.regs.write32(IMC, u32::MAX);
        self.regs.write32(EIMC, u32::MAX);
        self.regs.write32(EIAM, 0);
        self.regs.write32(EIAC, 0);
        self.regs.write32(GPIE, 0);
        self.regs.write32(EICR, u32::MAX); // write-1-to-clear
        let _ = self.regs.read32(ICR);
    }

    fn reset(&mut self) -> Result<(), Error> {
        self.disable_irqs();
        self.regs.write32(RCTL, 0);
        self.regs.write32(TCTL, TCTL_PSP);
        busy_wait(Duration::from_millis(10)); // let pending DMA finish
        self.regs.modify32(CTRL, |c| c | CTRL_RST);
        busy_wait(Duration::from_millis(1));
        let deadline = timer::uptime() + Duration::from_millis(100);
        while self.regs.read32(CTRL) & CTRL_RST != 0 {
            if timer::uptime() > deadline {
                return Err(Error::ResetTimeout);
            }
        }
        busy_wait(Duration::from_millis(10)); // NVM / iNVM auto-load
        self.disable_irqs();
        // Copper link: set link up, autonegotiation (the PHY default).
        // No flow control: pause frames would stall the queue CAKE manages.
        self.regs.modify32(CTRL, |c| {
            (c | CTRL_SLU) & !(CTRL_PHY_RST | CTRL_RFCE | CTRL_TFCE)
        });
        self.regs.modify32(CTRL_EXT, |c| c | CTRL_EXT_DRV_LOAD);
        Ok(())
    }

    fn read_mac(&mut self) -> Option<[u8; 6]> {
        let lo = self.regs.read32(RAL0).to_le_bytes();
        let hi = self.regs.read32(RAH0);
        let mac = [lo[0], lo[1], lo[2], lo[3], hi as u8, (hi >> 8) as u8];
        let valid = mac != [0; 6] && mac != [0xff; 6] && mac[0] & 1 == 0;
        // Address valid (AV): accept unicast frames to it.
        self.regs.write32(RAH0, hi & 0xffff | 1 << 31);
        valid.then_some(mac)
    }

    fn mdic(&mut self, cmd: u32) -> Option<u16> {
        self.regs.write32(MDIC, cmd);
        let deadline = timer::uptime() + Duration::from_millis(10);
        loop {
            let v = self.regs.read32(MDIC);
            if v & MDIC_READY != 0 {
                return (v & MDIC_ERROR == 0).then_some(v as u16);
            }
            if timer::uptime() > deadline {
                return None;
            }
        }
    }

    /// Say whether the PHY's clock is set up. An i211, or an i210 without
    /// flash, sometimes powers up without (an erratum): its link then
    /// fails. Linux has a repair; here it is only reported.
    fn log_phy_clock(&mut self) {
        if !matches!(self.model, "i210" | "i211") {
            return;
        }
        let page = |n: u16| MDIC_WRITE | PHY_ADDR << 21 | PHY_PAGE << 16 | u32::from(n);
        let pll = self
            .mdic(page(PHY_PLL_PAGE))
            .and_then(|_| self.mdic(MDIC_READ | PHY_ADDR << 21 | PHY_PLL << 16));
        // Back to the standard registers, whatever happened.
        if self.mdic(page(0)).or_else(|| self.mdic(page(0))).is_none() {
            println!("  igb             : PHY page not restored");
        }
        match pll {
            Some(v) if v & PHY_PLL_UNSET == PHY_PLL_UNSET => println!(
                "  igb             : PHY clock NOT set up ({v:#06x}): the link may fail until a power cycle"
            ),
            Some(v) => println!("  igb             : PHY clock set up ({v:#06x})"),
            None => println!("  igb             : PHY clock state not readable"),
        }
    }

    /// Power up the PHY (firmware may have left it powered down) and
    /// restart autonegotiation; the link comes up asynchronously
    /// ([`Self::link_changed`]).
    fn power_up_phy(&mut self) {
        let addr = PHY_ADDR << 21 | PHY_CONTROL << 16;
        let Some(ctl) = self.mdic(MDIC_READ | addr) else {
            println!("  igb: PHY not reachable over MDIO");
            return;
        };
        let ctl = (ctl & !PHY_POWER_DOWN) | PHY_AUTONEG_ENABLE | PHY_RESTART_AUTONEG;
        if self.mdic(MDIC_WRITE | addr | ctl as u32).is_none() {
            println!("  igb: PHY control write failed");
        }
    }

    fn enable_queue(&mut self, reg: usize, extra: u32) -> Result<(), Error> {
        self.regs.write32(reg, extra | QUEUE_ENABLE);
        let deadline = timer::uptime() + Duration::from_millis(10);
        while self.regs.read32(reg) & QUEUE_ENABLE == 0 {
            if timer::uptime() > deadline {
                return Err(Error::QueueEnable);
            }
        }
        Ok(())
    }

    fn setup_rx(&mut self) -> Result<(), Error> {
        let base = self.rx_ring.bus_addr();
        self.regs.write32(RXDCTL0, 0);
        self.regs.write32(RDBAL0, base as u32);
        self.regs.write32(RDBAH0, (base >> 32) as u32);
        self.regs.write32(RDLEN0, self.rx_ring.len() as u32);
        self.regs.write32(RDH0, 0);
        self.regs.write32(RDT0, 0);
        // Advanced one-buffer descriptors, 2 KiB buffers (BSIZEPACKET is in
        // KiB), and drop when out of descriptors instead of stalling.
        self.regs.write32(
            SRRCTL0,
            (RX_AREA / 1024) as u32 | SRRCTL_DESCTYPE_ADV_ONEBUF | SRRCTL_DROP_EN,
        );
        self.enable_queue(RXDCTL0, 0)?;
        for i in 0..RX_RING {
            // After a restart: the buffer that was there.
            let buf = self.rx_slots[i].take().or_else(PacketBuf::alloc).ok_or(Error::NoBuffers)?;
            self.give_rx(i, buf);
        }
        arch::cpu::dma_barrier();
        self.regs.write32(RDT0, (RX_RING - 1) as u32);
        // Accept broadcast and all multicast (IPv6 ND), strip the CRC.
        // Frames up to one buffer: larger ones are dropped by the NIC, so a
        // frame never spans descriptors.
        self.regs.write32(RLPML, RX_AREA as u32);
        self.regs
            .write32(RCTL, RCTL_EN | RCTL_BAM | RCTL_MPE | RCTL_SECRC | RCTL_LPE);
        Ok(())
    }

    fn setup_tx(&mut self) -> Result<(), Error> {
        let base = self.tx_ring.bus_addr();
        self.regs.write32(TXDCTL0, 0);
        self.regs.write32(TDBAL0, base as u32);
        self.regs.write32(TDBAH0, (base >> 32) as u32);
        self.regs.write32(TDLEN0, self.tx_ring.len() as u32);
        self.regs.write32(TDH0, 0);
        self.regs.write32(TDT0, 0);
        self.enable_queue(TXDCTL0, TXDCTL_WTHRESH_1)?;
        self.regs
            .write32(TCTL, TCTL_EN | TCTL_PSP | TCTL_CT | TCTL_COLD | TCTL_RTLC);
        Ok(())
    }

    /// Route queue 0 to interrupt vector 0 and unmask it (the PCI MSI-X
    /// capability is already enabled). `tx_vector` (table entry 1 routed): TX queue 0 on vector
    /// 1, left masked until [`Self::arm_tx_irq`]. `itr_us` / `tx_itr_us`:
    /// RX / TX-completion interrupt moderation (`EITR0` / `EITR1`), 0 = none.
    pub fn enable_irq(&mut self, tx_vector: bool, itr_us: u32, tx_itr_us: u32) {
        // Interval = bits 14:2 in µs; 0 "is not a valid setting" (datasheet
        // §8.8.14), so "none" is the 1 µs minimum.
        self.set_itr_us(itr_us);
        self.set_tx_itr_us(tx_itr_us);
        // IVAR0: byte 0 = RX queue 0 → vector 0, byte 1 = TX queue 0 →
        // vector 0, or 1 with a TX vector.
        self.regs
            .write32(IVAR0, IVAR_VALID | (IVAR_VALID | tx_vector as u32) << 8);
        self.tx_vector = tx_vector;
        self.irq_on = true;
        let vectors = if tx_vector { EI_RX | EI_TX } else { EI_RX };
        self.regs
            .write32(GPIE, GPIE_NSICR | GPIE_MSIX_MODE | GPIE_EIAME | GPIE_PBA);
        self.regs.write32(EIAC, vectors); // auto-clear the EICR bit on the message
        self.regs.write32(EIAM, vectors); // and auto-mask it (EIMS)
        self.regs.write32(EIMS, EI_RX);
    }

    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// RX interrupt moderation in µs (0 = none).
    pub fn itr_us(&self) -> u32 {
        self.itr_us
    }

    /// Set the RX interrupt moderation (`EITR0`, µs, at most 8191; 0 =
    /// none, written as the 1 µs minimum). Safe while running: a write
    /// with `CNT_INGR` leaves the running counter alone, so the new
    /// interval takes over from the next interrupt.
    pub fn set_itr_us(&mut self, us: u32) {
        self.itr_us = us.min(0x1fff);
        self.regs.write32(EITR0, eitr(self.itr_us));
    }

    /// TX-completion interrupt moderation in µs (0 = none); in effect only
    /// with a TX vector ([`Self::uses_tx_vector`]).
    pub fn tx_itr_us(&self) -> u32 {
        self.tx_itr_us
    }

    /// Set the TX-completion interrupt moderation (`EITR1`, µs, at most
    /// 8191; 0 = none), like [`Self::set_itr_us`].
    pub fn set_tx_itr_us(&mut self, us: u32) {
        self.tx_itr_us = us.min(0x1fff);
        self.regs.write32(EITR1, eitr(self.tx_itr_us));
    }

    /// TX completions interrupt on their own vector (MSI-X, after
    /// [`Self::enable_irq`]).
    pub fn uses_tx_vector(&self) -> bool {
        self.tx_vector
    }

    /// Fold the NIC's RX drop counters into [`Stats::rx_missed`]: `MPC`
    /// (receive FIFO full) and `RQDPC0` (ring full). Two non-posted reads:
    /// call it rarely (the link poll, once a second).
    pub fn update_stats(&mut self) {
        let mpc = self.regs.read32(MPC);
        let dropped = self.ring_drops.since(self.regs.read32(RQDPC0));
        self.stats.rx_missed += mpc as u64 + dropped as u64;
    }

    /// Link state: (up, speed in Mbit/s, full duplex).
    pub fn link(&mut self) -> (bool, u32, bool) {
        let s = self.regs.read32(STATUS);
        let speed = match (s >> 6) & 3 {
            0 => 10,
            1 => 100,
            _ => 1000,
        };
        (s & STATUS_LU != 0, speed, s & STATUS_FD != 0)
    }

    /// The link state, if it changed since the last call (once a second);
    /// also restarts a stuck transmitter.
    pub fn link_changed(&mut self) -> Option<(bool, u32, bool)> {
        let l = self.link();
        self.check_tx(l.0);
        (self.link_reported != Some(l)).then(|| {
            self.link_reported = Some(l);
            l
        })
    }

    /// The device masked vector 0 when it fired (`EIAM`); re-arm it.
    pub fn unmask_irq(&mut self) {
        self.regs.write32(EIMS, EI_RX);
    }

    /// The TX side is blocked (ring or byte limit full, packets waiting):
    /// arm the TX vector so the next completion wakes it. `false` = not
    /// armed: no TX vector, or reaping freed room (transmit again).
    ///
    /// A completion while the vector was masked left its `EICR` bit set and
    /// would fire at once on arming, so clear it first and flush that
    /// (posted) write with a read, then reap: a completion after the reap
    /// sets the bit again and fires when `EIMS` is written.
    pub fn arm_tx_irq(&mut self) -> bool {
        if !self.tx_vector {
            return false;
        }
        // Frames not handed over would never complete (no interrupt).
        self.kick_tx();
        self.regs.write32(EICR, EI_TX);
        let _ = self.regs.read32(STATUS);
        self.reap_tx();
        if self.can_transmit() {
            return false;
        }
        self.regs.write32(EIMS, EI_TX);
        true
    }

    /// Put `buf` into RX descriptor `i`. The device owns it once `RDT`
    /// moves past `i`.
    fn give_rx(&mut self, i: usize, mut buf: PacketBuf) {
        let area = buf.rx_area_mut();
        assert!(area.len() >= RX_AREA);
        let addr = dma::bus_addr(area.as_mut_ptr());
        dma::from_device(area.as_ptr(), RX_AREA);
        assert!(self.rx_slots[i].is_none(), "igb: rx slot {i} in use");
        self.rx_slots[i] = Some(buf);
        // SAFETY: the buffer (RX_AREA bytes = SRRCTL.BSIZEPACKET) now lives
        // in `rx_slots[i]` and is only taken out after the device set DD
        // on descriptor `i` (`receive`), or after `Drop` stopped the device.
        unsafe { self.rx_ring.write_buffer_addr(i * DESC, addr) };
        self.rx_ring.write64(i * DESC + 8, 0); // header buffer unused; clears DD
    }

    fn flush_rx_tail(&mut self) {
        if self.rx_unflushed > 0 {
            arch::cpu::dma_barrier(); // descriptors before the doorbell
            // Hand over everything before `rx_next - 1`; that one stays held back.
            let tail = (self.rx_next + RX_RING - 1) % RX_RING;
            self.regs.write32(RDT0, tail as u32);
            self.rx_unflushed = 0;
        }
    }

    /// Take the next received frame, if any, and refill its descriptor.
    pub fn receive(&mut self) -> Received<PacketBuf> {
        let i = self.rx_next;
        let status = self.rx_ring.read32(i * DESC + 8);
        if status & RXD_STAT_DD == 0 {
            return Received::Empty;
        }
        arch::cpu::dma_barrier(); // DD before the rest of the write-back
        let len = (self.rx_ring.read32(i * DESC + 12) & 0xffff) as usize;
        let mut buf = self.rx_slots[i].take().expect("igb: empty rx slot");
        self.rx_next = (i + 1) % RX_RING;
        self.rx_unflushed += 1;
        let eop = status & RXD_STAT_EOP != 0;
        let tail = self.rx_discard;
        self.rx_discard = !eop;
        let good = eop && !tail && status & RXD_ERR_FRAME == 0 && len > 0;
        let fresh = if good { PacketBuf::alloc() } else { None };
        let Some(fresh) = fresh else {
            // Bad frame, or the pool is empty: drop it and reuse the
            // buffer. The ring must never run dry.
            if good {
                self.stats.rx_dropped_no_buf += 1;
            }
            self.give_rx(i, buf);
            if self.rx_unflushed >= RX_TAIL_BATCH {
                self.flush_rx_tail();
            }
            return Received::Dropped;
        };
        self.give_rx(i, fresh);
        if self.rx_unflushed >= RX_TAIL_BATCH {
            self.flush_rx_tail();
        }
        let len = len.min(RX_AREA);
        dma::from_device(buf.rx_area_mut().as_ptr(), len);
        buf.set_rx_range(0, len);
        self.stats.rx_packets += 1;
        self.stats.rx_bytes += len as u64;
        Received::Frame(buf)
    }

    /// Free buffers of completed transmissions.
    pub fn reap_tx(&mut self) {
        while self.tx_clean != self.tx_next {
            let i = self.tx_clean;
            if self.tx_ring.read32(i * DESC + 12) & TXD_STAT_DD == 0 {
                break;
            }
            arch::cpu::dma_barrier();
            let buf = self.tx_slots[i].take().expect("igb: empty tx slot");
            self.tx_inflight_bytes -= buf.len();
            self.tx_clean = (i + 1) % TX_RING;
            self.tx_watch.complete();
            // `buf` drops here and returns to the pool.
        }
    }

    fn tx_inflight(&self) -> usize {
        (self.tx_next + TX_RING - self.tx_clean) % TX_RING
    }

    /// Room for one more frame? (descriptors *and* the in-flight byte limit)
    pub fn can_transmit(&self) -> bool {
        self.tx_inflight() < TX_RING - 1 && self.tx_inflight_bytes < self.tx_byte_limit
    }

    /// Queue an Ethernet frame (without FCS; the NIC appends it and pads
    /// short frames) for transmission; [`Self::kick_tx`] sends it. Check
    /// [`Self::can_transmit`] first.
    pub fn transmit(&mut self, pkt: PacketBuf) -> Result<(), PacketBuf> {
        let len = pkt.len();
        if !self.can_transmit() || len == 0 || len > 0xffff {
            return Err(pkt);
        }
        let i = self.tx_next;
        let addr = dma::bus_addr(pkt.data().as_ptr());
        dma::to_device(pkt.data().as_ptr(), len);
        self.tx_slots[i] = Some(pkt);
        // SAFETY: the packet (`len` bytes at `addr`) now lives in
        // `tx_slots[i]` and is only taken out after the device set DD on
        // descriptor `i` (`reap_tx`).
        unsafe { self.tx_ring.write_buffer_addr(i * DESC, addr) };
        self.tx_ring.write32(
            i * DESC + 8,
            len as u32 | TXD_DTYP_DATA | TXD_CMD_EOP | TXD_CMD_IFCS | TXD_CMD_RS | TXD_CMD_DEXT,
        );
        self.tx_ring
            .write32(i * DESC + 12, (len as u32) << TXD_PAYLEN_SHIFT);
        self.tx_next = (i + 1) % TX_RING;
        self.tx_inflight_bytes += len;
        self.tx_unkicked += 1;
        if self.tx_unkicked >= TX_TAIL_BATCH {
            self.kick_tx();
        }
        self.stats.tx_packets += 1;
        self.stats.tx_bytes += len as u64;
        Ok(())
    }

    /// Hand the frames queued by [`Self::transmit`] to the device (`TDT`).
    /// Callers end every batch with it; until then the frames wait in the ring.
    pub fn kick_tx(&mut self) {
        if self.tx_unkicked > 0 {
            self.tx_unkicked = 0;
            if self.stall_after.is_some_and(|n| self.stats.tx_packets > n) {
                return;
            }
            arch::cpu::dma_barrier(); // descriptors before the doorbell
            self.regs.write32(TDT0, self.tx_next as u32);
        }
    }
}

impl Drop for Igb {
    /// Stop DMA before the fields drop (slot buffers return to the pool).
    fn drop(&mut self) {
        self.disable_irqs();
        self.regs.write32(RCTL, 0);
        self.regs.write32(TCTL, TCTL_PSP);
        busy_wait(Duration::from_millis(10));
        self.regs.modify32(CTRL, |c| c | CTRL_RST);
        busy_wait(Duration::from_millis(1));
    }
}
