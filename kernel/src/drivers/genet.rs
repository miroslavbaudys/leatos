//! Broadcom GENET v5: the BCM2711's Ethernet MAC, the Raspberry Pi 4 /
//! CM4's own port (docs/raspberry-pi.md), with an external RGMII PHY on its
//! MDIO bus (the CM4's BCM54210PE). Found in the DTB
//! (`platform::GenetInfo`), not on PCI.
//!
//! Broadcom publishes no datasheet; the register layout follows the open
//! drivers (U-Boot's `bcmgenet.c`, Linux's `bcmgenet`), written anew here.
//! One RX and one TX ring: the default ring (16), which owns all 256
//! descriptors of each direction. GENET keeps its descriptors in its own
//! register space (3 words: length / status, address low, high), so only
//! the packet buffers are shared memory, and the BCM2711 does not snoop
//! the CPU caches for them: every buffer goes through
//! `arch::cpu::dma_from_device` / `dma_to_device` (docs/raspberry-pi.md
//! step 4). The hardware counts produced / consumed frames in 16-bit
//! indices; the descriptor is the index's low 8 bits.
//!
//! **DMA ownership** as in igb: a [`PacketBuf`] lent to the device lives in
//! the slot of its descriptor until the device's index says it is done.
//! The `unsafe` here is the register window and the two hand-offs.
//!
//! CAKE (docs/bufferbloat-cake.md §3.1): pull-based TX with an in-flight
//! frame and byte limit, no queue in the driver, NAPI-style interrupts: the
//! first interrupt line (`INTRL2_0`, level) for received frames (`MBDONE`
//! after each), masked at the GIC while the datapath polls. TX completions
//! raise no interrupt; they are reaped on the next flush.
//!
//! Receive filter: promiscuous (multicast for IPv6 neighbor discovery and
//! mDNS needs it: GENET's filter holds 17 exact addresses, no hash), as
//! igb's multicast-promiscuous; the forwarder drops frames for other MACs.

use crate::drivers::{Received, Stats};
use crate::mmio::Region;
use crate::net::packet::{self, PacketBuf, RX_AREA};
use crate::platform::{GenetInfo, PhyMode};
use crate::{arch, println, timer};
use alloc::boxed::Box;
use core::time::Duration;
use nic_common::{BMSR, BMSR_LINK, TxWatch};

const REGS_LEN: usize = 0x1_0000;

const SYS_REV_CTRL: usize = 0x0000;
const SYS_PORT_CTRL: usize = 0x0004;
const PORT_MODE_EXT_GPHY: u32 = 3;
const SYS_RBUF_FLUSH_CTRL: usize = 0x0008;
const EXT_RGMII_OOB_CTRL: usize = 0x008c;
const RGMII_LINK: u32 = 1 << 4;
const OOB_DISABLE: u32 = 1 << 5;
const RGMII_MODE_EN: u32 = 1 << 6;
/// The MAC's own TX clock delay off (`phy-mode = "rgmii"` only).
const ID_MODE_DIS: u32 = 1 << 16;

const INTRL2_0: usize = 0x0200;
const INTRL2_1: usize = 0x0240;
const INTRL2_CLEAR: usize = 0x08;
const INTRL2_MASK_SET: usize = 0x10;
const INTRL2_MASK_CLEAR: usize = 0x14;
/// The default RX ring finished `DMA_MBUF_DONE_THRESH` (1) frames.
const IRQ_RXDMA_MBDONE: u32 = 1 << 13;

const RBUF_CTRL: usize = 0x0300;
/// Frames start 2 bytes into the buffer (IP header 4-byte aligned).
const RBUF_ALIGN_2B: u32 = 1 << 1;
const RBUF_TBUF_SIZE_CTRL: usize = 0x03b4;
const TBUF_CTRL: usize = 0x0600;
/// A 64-byte status block in front of every frame (Linux's checksum offload).
const BUF_64B_EN: u32 = 1 << 0;

const UMAC_CMD: usize = 0x0808;
const UMAC_MAC0: usize = 0x080c;
const UMAC_MAC1: usize = 0x0810;
const UMAC_MAX_FRAME_LEN: usize = 0x0814;
const UMAC_TX_FLUSH: usize = 0x0b34;
const UMAC_MIB_CTRL: usize = 0x0d80;
const MDIO_CMD: usize = 0x0e14;

const CMD_TX_EN: u32 = 1 << 0;
const CMD_RX_EN: u32 = 1 << 1;
const CMD_SPEED_SHIFT: u32 = 2;
const CMD_SPEED_MASK: u32 = 3 << CMD_SPEED_SHIFT;
const CMD_PROMISC: u32 = 1 << 4;
const CMD_RX_PAUSE_IGNORE: u32 = 1 << 8;
const CMD_HD_EN: u32 = 1 << 10;
const CMD_SW_RESET: u32 = 1 << 13;
const CMD_LCL_LOOP_EN: u32 = 1 << 15;
const CMD_TX_PAUSE_IGNORE: u32 = 1 << 28;

const MDIO_START_BUSY: u32 = 1 << 29;
const MDIO_READ_FAIL: u32 = 1 << 28;
const MDIO_RD: u32 = 2 << 26;
const MDIO_WR: u32 = 1 << 26;

/// Descriptors: RX at 0x2000, TX at 0x4000, 256 each, 12 bytes.
const RX_DESC: usize = 0x2000;
const TX_DESC: usize = 0x4000;
const DESC: usize = 12;
const RING: usize = 256;
/// The default ring's registers (ring 16) and the DMA engine's.
const RDMA_RING: usize = 0x3000;
const RDMA_REGS: usize = 0x3040;
const TDMA_RING: usize = 0x5000;
const TDMA_REGS: usize = 0x5040;
// In a ring's registers:
const RDMA_WRITE_PTR: usize = 0x00;
const TDMA_READ_PTR: usize = 0x00;
const RDMA_PROD_INDEX: usize = 0x08;
const TDMA_CONS_INDEX: usize = 0x08;
const RDMA_CONS_INDEX: usize = 0x0c;
const TDMA_PROD_INDEX: usize = 0x0c;
const DMA_RING_BUF_SIZE: usize = 0x10;
const DMA_START_ADDR: usize = 0x14;
const DMA_END_ADDR: usize = 0x1c;
const DMA_MBUF_DONE_THRESH: usize = 0x24;
const RDMA_XON_XOFF_THRESH: usize = 0x28;
const TDMA_FLOW_PERIOD: usize = 0x28;
const RDMA_READ_PTR: usize = 0x2c;
const TDMA_WRITE_PTR: usize = 0x2c;
// In the DMA engine's registers:
const DMA_RING_CFG: usize = 0x00;
const DMA_CTRL: usize = 0x04;
const DMA_STATUS: usize = 0x08;
const DMA_DISABLED: u32 = 1 << 0;
const DMA_SCB_BURST_SIZE: usize = 0x0c;
const DMA_EN: u32 = 1 << 0;
const DEFAULT_RING: u32 = 16;
/// `DMA_CTRL`: the default ring and the engine on.
const RING_EN: u32 = (1 << (DEFAULT_RING + 1)) | DMA_EN;

// Descriptor length / status word.
const DESC_LEN_SHIFT: u32 = 16;
const DESC_LEN_MASK: u32 = 0x0fff;
const DESC_EOP: u32 = 0x4000;
const DESC_SOP: u32 = 0x2000;
/// RX: overrun, CRC error, receive error, no buffer (non-octet), too long.
const DESC_RX_ERRORS: u32 = 0x001f;
const DESC_TX_APPEND_CRC: u32 = 0x0040;
const DESC_TX_QTAG: u32 = 0x3f << 7;

/// The frame starts this far into an RX buffer (`RBUF_ALIGN_2B`); the
/// descriptor's length counts these bytes.
const RX_PAD: usize = 2;
/// What GENET may write of a packet buffer: its whole receive area. The
/// area starts and ends on a cache line (`net::packet::BUF_ALIGN`, checked
/// against the CPU's line in `new`), so cleaning and invalidating it
/// around the device's write touches no other buffer's line.
const RX_BUF: usize = RX_AREA;
const _: () = assert!(RX_BUF >= MAX_FRAME as usize + RX_PAD);
/// Largest frame: 1500 + Ethernet header + VLAN tag + FCS, in 256s.
const MAX_FRAME: u32 = 1536;
/// Frames in flight on TX (of the 256 descriptors), as igb's ring.
const TX_LIMIT: u16 = 64;
const TX_BYTE_LIMIT: usize = 8 * 1514;
/// Consumed RX descriptors handed back per `RDMA_CONS_INDEX` write; up to 15
/// wait for it, also when the ring is drained (a write takes 120 ns, and
/// packets mostly come one per interrupt).
const RX_BATCH: usize = 16;
/// TX frames queued per `TDMA_PROD_INDEX` write.
const TX_BATCH: usize = 16;
/// Ethernet's shortest frame without FCS: GENET does not pad.
const MIN_FRAME: usize = 60;

// Standard PHY registers (IEEE 802.3 clause 22) and Broadcom's.
const BMCR: u8 = 0;
const PHY_ID1: u8 = 2;
const PHY_ID2: u8 = 3;
const ANAR: u8 = 4;
const CTRL1000: u8 = 9;
const BMCR_RESET: u16 = 1 << 15;
const BMCR_AN_ENABLE: u16 = 1 << 12;
const BMCR_AN_RESTART: u16 = 1 << 9;
/// 10/100 half and full, selector 802.3; no pause (no flow control).
const ANAR_ALL: u16 = 0x01e1;
const CTRL1000_ALL: u16 = 0x0300;
/// Auxiliary control, its "misc" shadow (7): RXC skew (the RX delay).
const BCM_AUXCTL: u8 = 0x18;
const AUXCTL_MISC: u16 = 7;
const AUXCTL_READ_SHIFT: u16 = 12;
const AUXCTL_MISC_WREN: u16 = 1 << 15;
const AUXCTL_MISC_RGMII_SKEW: u16 = 1 << 8;
/// Shadow register 0x1c, its clock control (3): GTXCLK delay (the TX delay).
const BCM_SHADOW: u8 = 0x1c;
const SHADOW_CLK_CTL: u16 = 3;
const SHADOW_WRITE: u16 = 1 << 15;
const CLK_CTL_GTXCLK_DELAY: u16 = 1 << 9;

#[derive(Debug)]
pub enum Error {
    /// `SYS_REV_CTRL`'s major version is not 6 (= GENET v5).
    Version(u32),
    NoMac,
    /// No PHY answers at the DTB's address.
    NoPhy(u8),
    Mdio,
    PhyReset,
    NoBuffers,
    /// The CPU's cache line is longer than the packet buffers' alignment:
    /// cache maintenance on one buffer would reach its neighbour.
    CacheLine(usize),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Version(r) => write!(f, "not GENET v5 (SYS_REV_CTRL {r:#010x})"),
            Self::NoMac => write!(f, "no MAC address (DTB or registers)"),
            Self::NoPhy(a) => write!(f, "no PHY at MDIO address {a}"),
            Self::Mdio => write!(f, "MDIO timed out"),
            Self::PhyReset => write!(f, "PHY reset timed out"),
            Self::NoBuffers => write!(f, "packet pool empty"),
            Self::CacheLine(l) => {
                write!(f, "{l}-byte cache lines, packet buffers aligned to {}", packet::BUF_ALIGN)
            }
        }
    }
}

fn busy_wait(d: Duration) {
    let end = timer::uptime() + d;
    while timer::uptime() < end {
        core::hint::spin_loop();
    }
}

/// Write a buffer's address into the descriptor at `desc`; `hi` = the upper
/// word that descriptor holds.
///
/// # Safety
/// As `DmaRegion::write_buffer_addr`: the device may use the buffer at
/// `addr` from now until it reports the descriptor done.
unsafe fn set_desc_addr(regs: &mut Region, desc: usize, addr: u64, hi: &mut Option<u32>) {
    regs.write32(desc + 4, addr as u32);
    let new = (addr >> 32) as u32;
    if hi.replace(new) != Some(new) {
        regs.write32(desc + 8, new);
    }
}

pub struct Genet {
    regs: Region,
    phy: u8,
    rx_slots: Box<[Option<PacketBuf>; RING]>,
    tx_slots: Box<[Option<PacketBuf>; RING]>,
    /// The upper address word each descriptor holds (`None`: not written
    /// yet): written only when it changes, a register write takes 120 ns.
    rx_hi: [Option<u32>; RING],
    tx_hi: [Option<u32>; RING],
    /// Next RX frame (the hardware's 16-bit counter).
    rx_cons: u16,
    /// The hardware's RX producer index, last read.
    rx_prod: u16,
    /// RX descriptors refilled but not yet handed back (`RDMA_CONS_INDEX`).
    rx_unflushed: usize,
    /// Next TX descriptor (= the `TDMA_PROD_INDEX` value).
    tx_prod: u16,
    /// Oldest TX frame in flight.
    tx_clean: u16,
    tx_inflight_bytes: usize,
    /// Frames queued since the last `TDMA_PROD_INDEX` write.
    tx_unkicked: usize,
    tx_watch: TxWatch,
    mac: [u8; 6],
    /// Last reported link state (for [`Self::link_changed`]).
    link_reported: Option<(bool, u32, bool)>,
    /// A `BMSR` read was started for the next [`Self::link_changed`].
    link_read: bool,
    /// The last reading of the link failed (logged once).
    link_unknown: bool,
    /// RX frames the hardware dropped (no descriptor), last reading.
    discards_last: u16,
    pub phy_id: u32,
    pub stats: Stats,
}

impl Genet {
    /// Reset the MAC, set up the default RX and TX rings, fill RX, start
    /// the PHY's auto-negotiation and enable the receiver and transmitter.
    /// Interrupts stay masked until [`Self::enable_irq`].
    pub fn new(info: &GenetInfo) -> Result<Self, Error> {
        let line = arch::cpu::dcache_line();
        if line > packet::BUF_ALIGN {
            return Err(Error::CacheLine(line));
        }
        // SAFETY: the GENET's register block from the DTB, mapped as device
        // memory by `mm::mmu::init` (`BootInfo::mmio`), used only here.
        let regs = unsafe { Region::new(info.regs.0, info.regs.1.min(REGS_LEN)) };
        let mut g = Genet {
            regs,
            phy: info.phy_addr,
            rx_slots: Box::new(core::array::from_fn(|_| None)),
            tx_slots: Box::new(core::array::from_fn(|_| None)),
            rx_hi: [None; RING],
            tx_hi: [None; RING],
            rx_cons: 0,
            rx_prod: 0,
            rx_unflushed: 0,
            tx_prod: 0,
            tx_clean: 0,
            tx_inflight_bytes: 0,
            tx_unkicked: 0,
            tx_watch: TxWatch::default(),
            mac: [0; 6],
            link_reported: None,
            link_read: false,
            link_unknown: false,
            discards_last: 0,
            phy_id: 0,
            stats: Stats::default(),
        };
        let rev = g.regs.read32(SYS_REV_CTRL);
        if (rev >> 24) & 0xf != 6 {
            return Err(Error::Version(rev));
        }
        g.mask_irqs();
        g.reset_umac();
        g.regs.write32(SYS_PORT_CTRL, PORT_MODE_EXT_GPHY);
        g.regs.modify32(EXT_RGMII_OOB_CTRL, |r| {
            let r = r | RGMII_MODE_EN;
            if info.phy_mode == PhyMode::Rgmii { r | ID_MODE_DIS } else { r & !ID_MODE_DIS }
        });
        // The firmware's address (`local-mac-address`), else what the MAC
        // holds (the firmware or a previous kernel set it).
        g.mac = match info.mac {
            Some(m) => m,
            None => {
                let (hi, lo) = (g.regs.read32(UMAC_MAC0), g.regs.read32(UMAC_MAC1));
                let b = hi.to_be_bytes();
                [b[0], b[1], b[2], b[3], (lo >> 8) as u8, lo as u8]
            }
        };
        if g.mac == [0; 6] || g.mac[0] & 1 != 0 {
            return Err(Error::NoMac);
        }
        let m = g.mac;
        g.regs.write32(UMAC_MAC0, u32::from_be_bytes([m[0], m[1], m[2], m[3]]));
        g.regs.write32(UMAC_MAC1, u32::from(m[4]) << 8 | u32::from(m[5]));

        g.stop_dma();
        g.init_rx()?;
        g.init_tx();
        g.regs.write32(TDMA_REGS + DMA_CTRL, RING_EN);
        g.regs.modify32(RDMA_REGS + DMA_CTRL, |c| c | RING_EN);

        g.phy_init(info.phy_mode)?;
        // Receiver and transmitter on at 1 Gbit/s full duplex; the speed
        // follows the PHY once it has a link (`link_changed`).
        g.regs.write32(
            UMAC_CMD,
            CMD_TX_EN | CMD_RX_EN | CMD_PROMISC | CMD_RX_PAUSE_IGNORE | CMD_TX_PAUSE_IGNORE | (2 << CMD_SPEED_SHIFT),
        );
        Ok(g)
    }

    fn mask_irqs(&mut self) {
        for base in [INTRL2_0, INTRL2_1] {
            self.regs.write32(base + INTRL2_MASK_SET, u32::MAX);
            self.regs.write32(base + INTRL2_CLEAR, u32::MAX);
        }
    }

    /// Linux's `bcmgenet_umac_reset` + `reset_umac`: the RX buffer and the
    /// UniMAC reset, counters cleared, no status blocks, 2-byte alignment.
    fn reset_umac(&mut self) {
        self.regs.modify32(SYS_RBUF_FLUSH_CTRL, |r| r | 2);
        busy_wait(Duration::from_micros(10));
        self.regs.modify32(SYS_RBUF_FLUSH_CTRL, |r| r & !2);
        busy_wait(Duration::from_micros(10));
        self.regs.write32(RBUF_CTRL, 0);
        busy_wait(Duration::from_micros(10));
        self.regs.write32(UMAC_CMD, 0);
        self.regs.write32(UMAC_CMD, CMD_SW_RESET | CMD_LCL_LOOP_EN);
        busy_wait(Duration::from_micros(2));
        self.regs.write32(UMAC_CMD, 0);
        self.regs.write32(UMAC_MIB_CTRL, 7); // reset RX, runt and TX counters
        self.regs.write32(UMAC_MIB_CTRL, 0);
        self.regs.write32(UMAC_MAX_FRAME_LEN, MAX_FRAME);
        self.regs.write32(RBUF_CTRL, RBUF_ALIGN_2B);
        self.regs.write32(RBUF_TBUF_SIZE_CTRL, 1);
        self.regs.modify32(TBUF_CTRL, |t| t & !BUF_64B_EN);
    }

    fn stop_dma(&mut self) {
        self.regs.modify32(TDMA_REGS + DMA_CTRL, |c| c & !DMA_EN);
        self.regs.modify32(RDMA_REGS + DMA_CTRL, |c| c & !DMA_EN);
        self.regs.write32(UMAC_TX_FLUSH, 1);
        busy_wait(Duration::from_micros(10));
        self.regs.write32(UMAC_TX_FLUSH, 0);
    }

    fn init_rx(&mut self) -> Result<(), Error> {
        let r = RDMA_RING;
        self.regs.write32(RDMA_REGS + DMA_SCB_BURST_SIZE, 8);
        self.regs.write32(r + DMA_START_ADDR, 0);
        self.regs.write32(r + RDMA_READ_PTR, 0);
        self.regs.write32(r + RDMA_WRITE_PTR, 0);
        self.regs.write32(r + DMA_END_ADDR, (RING * DESC / 4 - 1) as u32);
        // The producer index cannot be reset: start consuming where it is.
        self.rx_prod = self.regs.read32(r + RDMA_PROD_INDEX) as u16;
        self.rx_cons = self.rx_prod;
        self.discards_last = (self.regs.read32(r + RDMA_PROD_INDEX) >> 16) as u16;
        self.regs.write32(r + RDMA_CONS_INDEX, u32::from(self.rx_cons));
        self.regs.write32(r + DMA_RING_BUF_SIZE, (RING as u32) << 16 | RX_BUF as u32);
        // Pause thresholds (unused: no flow control) as Linux sets them.
        self.regs.write32(r + RDMA_XON_XOFF_THRESH, 5 << 16 | (RING as u32 >> 4));
        self.regs.write32(r + DMA_MBUF_DONE_THRESH, 1);
        self.regs.write32(RDMA_REGS + DMA_RING_CFG, 1 << DEFAULT_RING);
        for i in 0..RING {
            let buf = PacketBuf::alloc().ok_or(Error::NoBuffers)?;
            self.give_rx(i, buf);
        }
        Ok(())
    }

    fn init_tx(&mut self) {
        let t = TDMA_RING;
        self.regs.write32(TDMA_REGS + DMA_SCB_BURST_SIZE, 8);
        self.regs.write32(t + DMA_START_ADDR, 0);
        self.regs.write32(t + TDMA_READ_PTR, 0);
        self.regs.write32(t + TDMA_WRITE_PTR, 0);
        self.regs.write32(t + DMA_END_ADDR, (RING * DESC / 4 - 1) as u32);
        // The consumer index cannot be reset: produce from where it is.
        self.tx_clean = self.regs.read32(t + TDMA_CONS_INDEX) as u16;
        self.tx_prod = self.tx_clean;
        self.regs.write32(t + TDMA_PROD_INDEX, u32::from(self.tx_prod));
        self.regs.write32(t + DMA_MBUF_DONE_THRESH, 1);
        self.regs.write32(t + TDMA_FLOW_PERIOD, 0);
        self.regs.write32(t + DMA_RING_BUF_SIZE, (RING as u32) << 16 | RX_BUF as u32);
        self.regs.write32(TDMA_REGS + DMA_RING_CFG, 1 << DEFAULT_RING);
    }

    /// Start the transmitter again after it stopped; the receiver runs on.
    /// Frames in flight are lost. `false`: its DMA did not stop, so it may
    /// still read the buffers; they stay lent to it, and with frames in
    /// flight a later check tries again.
    fn restart_tx(&mut self) -> bool {
        self.regs.modify32(UMAC_CMD, |c| c & !CMD_TX_EN);
        busy_wait(Duration::from_millis(2)); // it stops after a whole frame
        self.regs.modify32(TDMA_REGS + DMA_CTRL, |c| c & !DMA_EN);
        let end = timer::uptime() + Duration::from_millis(5);
        while self.regs.read32(TDMA_REGS + DMA_STATUS) & DMA_DISABLED == 0 {
            if timer::uptime() > end {
                return false;
            }
            core::hint::spin_loop();
        }
        self.regs.write32(UMAC_TX_FLUSH, 1);
        busy_wait(Duration::from_micros(10));
        self.regs.write32(UMAC_TX_FLUSH, 0);
        for slot in self.tx_slots.iter_mut() {
            *slot = None;
        }
        (self.tx_inflight_bytes, self.tx_unkicked) = (0, 0);
        self.init_tx();
        self.regs.write32(TDMA_REGS + DMA_CTRL, RING_EN);
        self.regs.modify32(UMAC_CMD, |c| c | CMD_TX_EN);
        self.tx_watch.restarted();
        self.stats.tx_restarts += 1;
        true
    }

    /// Frames in flight that made no progress since the last call, with
    /// the link up: say so and restart the transmitter.
    fn check_tx(&mut self, link_up: bool) {
        self.reap_tx();
        let inflight = self.tx_prod.wrapping_sub(self.tx_clean);
        if self.tx_watch.stuck(link_up && inflight > 0) {
            let restarted = self.restart_tx();
            if let Some(n) = self.tx_watch.report() {
                let what = if restarted { "restarted" } else { "its DMA does not stop, trying again" };
                println!("  genet           : TX made no progress for a second, {inflight} frames waiting: {what} ({n})");
            }
        }
    }

    fn mdio_start(&mut self, cmd: u32) {
        self.regs.write32(MDIO_CMD, cmd);
        self.regs.write32(MDIO_CMD, cmd | MDIO_START_BUSY);
    }

    fn mdio(&mut self, cmd: u32) -> Option<u32> {
        self.mdio_start(cmd);
        let end = timer::uptime() + Duration::from_millis(20);
        loop {
            let c = self.regs.read32(MDIO_CMD);
            if c & MDIO_START_BUSY == 0 {
                return Some(c);
            }
            if timer::uptime() > end {
                return None;
            }
            core::hint::spin_loop();
        }
    }

    fn read_cmd(&self, reg: u8) -> u32 {
        MDIO_RD | u32::from(self.phy) << 21 | u32::from(reg) << 16
    }

    fn phy_read(&mut self, reg: u8) -> Option<u16> {
        let c = self.mdio(self.read_cmd(reg))?;
        (c & MDIO_READ_FAIL == 0).then_some(c as u16)
    }

    fn phy_write(&mut self, reg: u8, val: u16) -> Option<()> {
        self.mdio(MDIO_WR | u32::from(self.phy) << 21 | u32::from(reg) << 16 | u32::from(val))
            .map(|_| ())
    }

    /// Reset the PHY, set the RGMII clock delays the DTB asks of it (as
    /// Linux's `bcm54xx_config_clock_delay`), advertise everything but pause
    /// and start auto-negotiation.
    fn phy_init(&mut self, mode: PhyMode) -> Result<(), Error> {
        let id1 = self.phy_read(PHY_ID1).ok_or(Error::Mdio)?;
        let id2 = self.phy_read(PHY_ID2).ok_or(Error::Mdio)?;
        self.phy_id = u32::from(id1) << 16 | u32::from(id2);
        if self.phy_id == 0 || self.phy_id == u32::MAX {
            return Err(Error::NoPhy(self.phy));
        }
        self.phy_write(BMCR, BMCR_RESET).ok_or(Error::Mdio)?;
        let end = timer::uptime() + Duration::from_millis(500);
        while self.phy_read(BMCR).ok_or(Error::Mdio)? & BMCR_RESET != 0 {
            if timer::uptime() > end {
                return Err(Error::PhyReset);
            }
            busy_wait(Duration::from_millis(1));
        }
        let rx_delay = matches!(mode, PhyMode::RgmiiId | PhyMode::RgmiiRxid);
        let tx_delay = matches!(mode, PhyMode::RgmiiId | PhyMode::RgmiiTxid);
        self.phy_write(BCM_AUXCTL, AUXCTL_MISC | AUXCTL_MISC << AUXCTL_READ_SHIFT).ok_or(Error::Mdio)?;
        let misc = self.phy_read(BCM_AUXCTL).ok_or(Error::Mdio)?;
        let misc = if rx_delay { misc | AUXCTL_MISC_RGMII_SKEW } else { misc & !AUXCTL_MISC_RGMII_SKEW };
        self.phy_write(BCM_AUXCTL, misc | AUXCTL_MISC_WREN | AUXCTL_MISC).ok_or(Error::Mdio)?;
        self.phy_write(BCM_SHADOW, SHADOW_CLK_CTL << 10).ok_or(Error::Mdio)?;
        let clk = self.phy_read(BCM_SHADOW).ok_or(Error::Mdio)? & 0x3ff;
        let clk = if tx_delay { clk | CLK_CTL_GTXCLK_DELAY } else { clk & !CLK_CTL_GTXCLK_DELAY };
        self.phy_write(BCM_SHADOW, SHADOW_WRITE | SHADOW_CLK_CTL << 10 | clk).ok_or(Error::Mdio)?;
        self.phy_write(ANAR, ANAR_ALL).ok_or(Error::Mdio)?;
        self.phy_write(CTRL1000, CTRL1000_ALL).ok_or(Error::Mdio)?;
        self.phy_write(BMCR, BMCR_AN_ENABLE | BMCR_AN_RESTART).ok_or(Error::Mdio)?;
        Ok(())
    }

    /// The link state, if it changed since the last call; a new link also
    /// sets the MAC's speed and duplex and tells the RGMII block.
    ///
    /// While the link is up this never waits for the MDIO bus (the caller
    /// holds the port's lock): each call starts a `BMSR` read and the next
    /// one, a second later, collects it. The link bit latches low, so one
    /// read shows any drop since the last, however short; only then, or
    /// with the link down, is the PHY read here and waited for. A failed
    /// read changes nothing: the next call asks again.
    ///
    /// Also restarts a stuck transmitter.
    pub fn link_changed(&mut self) -> Option<(bool, u32, bool)> {
        let still_up = core::mem::take(&mut self.link_read) && {
            let c = self.regs.read32(MDIO_CMD);
            c & (MDIO_START_BUSY | MDIO_READ_FAIL) == 0 && c as u16 & BMSR_LINK != 0
        };
        let l = match self.link_reported {
            Some(l) if still_up => l,
            _ => match nic_common::bcm_link(|r| self.phy_read(r)) {
                Some(l) => {
                    self.link_unknown = false;
                    l
                }
                None => {
                    if !core::mem::replace(&mut self.link_unknown, true) {
                        println!("  genet           : link state not readable from the PHY, asking again");
                    }
                    return None;
                }
            },
        };
        self.check_tx(l.0);
        if l.0 {
            self.mdio_start(self.read_cmd(BMSR));
            self.link_read = true;
        }
        if self.link_reported == Some(l) {
            return None;
        }
        self.link_reported = Some(l);
        if let (true, mbps, full) = l {
            let speed = match mbps {
                1000 => 2,
                100 => 1,
                _ => 0,
            };
            self.regs.modify32(UMAC_CMD, |c| {
                let c = (c & !(CMD_SPEED_MASK | CMD_HD_EN)) | speed << CMD_SPEED_SHIFT;
                if full { c } else { c | CMD_HD_EN }
            });
            self.regs.modify32(EXT_RGMII_OOB_CTRL, |r| (r & !OOB_DISABLE) | RGMII_LINK);
        }
        Some(l)
    }

    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Received frames raise the first interrupt line.
    pub fn enable_irq(&mut self) {
        self.regs.write32(INTRL2_0 + INTRL2_CLEAR, IRQ_RXDMA_MBDONE);
        self.regs.write32(INTRL2_0 + INTRL2_MASK_CLEAR, IRQ_RXDMA_MBDONE);
    }

    /// Clear the cause before polling; the level line drops with it.
    pub fn ack_interrupt(&mut self) {
        self.regs.write32(INTRL2_0 + INTRL2_CLEAR, IRQ_RXDMA_MBDONE);
    }

    /// Frames the hardware dropped for want of a free descriptor (the
    /// producer index's upper half counts them, wrapping).
    pub fn update_stats(&mut self) {
        let d = (self.regs.read32(RDMA_RING + RDMA_PROD_INDEX) >> 16) as u16;
        self.stats.rx_missed += u64::from(d.wrapping_sub(self.discards_last));
        self.discards_last = d;
    }

    /// Put `buf` into RX descriptor `i`; the device may fill it once
    /// `RDMA_CONS_INDEX` moves past `i`.
    fn give_rx(&mut self, i: usize, mut buf: PacketBuf) {
        let area = buf.rx_area_mut();
        assert!(area.len() >= RX_AREA);
        let addr = area.as_mut_ptr() as u64;
        // No dirty line of the buffer may be written back over the frame.
        arch::cpu::dma_from_device(area.as_ptr(), RX_BUF);
        assert!(self.rx_slots[i].is_none(), "genet: rx slot {i} in use");
        self.rx_slots[i] = Some(buf);
        // SAFETY: the buffer (RX_BUF bytes = `DMA_RING_BUF_SIZE`) now lives
        // in `rx_slots[i]` and is only taken out after the producer index
        // passed descriptor `i` (`receive`), or after `Drop` stopped DMA.
        unsafe { set_desc_addr(&mut self.regs, RX_DESC + i * DESC, addr, &mut self.rx_hi[i]) };
    }

    fn flush_rx(&mut self) {
        if self.rx_unflushed > 0 {
            self.regs.write32(RDMA_RING + RDMA_CONS_INDEX, u32::from(self.rx_cons));
            self.rx_unflushed = 0;
        }
    }

    /// Take the next received frame, if any, and refill its descriptor.
    pub fn receive(&mut self) -> Received<PacketBuf> {
        if self.rx_cons == self.rx_prod {
            self.rx_prod = self.regs.read32(RDMA_RING + RDMA_PROD_INDEX) as u16;
            if self.rx_cons == self.rx_prod {
                return Received::Empty;
            }
        }
        arch::cpu::dma_barrier(); // the index before the frame it counts
        let i = usize::from(self.rx_cons) % RING;
        let status = self.regs.read32(RX_DESC + i * DESC);
        let len = ((status >> DESC_LEN_SHIFT) & DESC_LEN_MASK) as usize;
        let mut buf = self.rx_slots[i].take().expect("genet: empty rx slot");
        self.rx_cons = self.rx_cons.wrapping_add(1);
        self.rx_unflushed += 1;
        let whole = status & (DESC_SOP | DESC_EOP) == DESC_SOP | DESC_EOP;
        let good = whole && status & DESC_RX_ERRORS == 0 && len > RX_PAD && len <= RX_BUF;
        let fresh = if good { PacketBuf::alloc() } else { None };
        let Some(fresh) = fresh else {
            // Bad frame, or the pool is empty: drop it, reuse the buffer.
            if good {
                self.stats.rx_dropped_no_buf += 1;
            }
            self.give_rx(i, buf);
            if self.rx_unflushed >= RX_BATCH {
                self.flush_rx();
            }
            return Received::Dropped;
        };
        // Lines fetched while the device wrote hold stale bytes. The
        // barrier is `give_rx`'s, for both buffers.
        let area = buf.rx_area_mut();
        arch::cpu::dma_from_device_start(area.as_ptr(), len);
        self.give_rx(i, fresh);
        if self.rx_unflushed >= RX_BATCH {
            self.flush_rx();
        }
        buf.set_rx_range(RX_PAD, len - RX_PAD);
        self.stats.rx_packets += 1;
        self.stats.rx_bytes += (len - RX_PAD) as u64;
        Received::Frame(buf)
    }

    /// Free the buffers of frames the device has sent.
    pub fn reap_tx(&mut self) {
        let done = self.regs.read32(TDMA_RING + TDMA_CONS_INDEX) as u16;
        while self.tx_clean != done && self.tx_clean != self.tx_prod {
            let i = usize::from(self.tx_clean) % RING;
            let buf = self.tx_slots[i].take().expect("genet: empty tx slot");
            self.tx_inflight_bytes -= buf.len();
            self.tx_clean = self.tx_clean.wrapping_add(1);
            self.tx_watch.complete();
        }
    }

    /// Room for one more frame? (frames and bytes in flight)
    pub fn can_transmit(&self) -> bool {
        self.tx_prod.wrapping_sub(self.tx_clean) < TX_LIMIT && self.tx_inflight_bytes < TX_BYTE_LIMIT
    }

    /// Queue an Ethernet frame (without FCS: the MAC appends it); short
    /// frames are padded here. [`Self::kick_tx`] sends it.
    pub fn transmit(&mut self, mut pkt: PacketBuf) -> Result<(), PacketBuf> {
        let len = pkt.len();
        if !self.can_transmit() || len == 0 || len > MAX_FRAME as usize {
            return Err(pkt);
        }
        if len < MIN_FRAME {
            pkt.data_with_tailroom_mut()[len..MIN_FRAME].fill(0);
            pkt.set_len(MIN_FRAME);
        }
        let len = pkt.len();
        let i = usize::from(self.tx_prod) % RING;
        arch::cpu::dma_to_device(pkt.data().as_ptr(), len);
        let addr = pkt.data().as_ptr() as u64;
        self.tx_slots[i] = Some(pkt);
        let d = TX_DESC + i * DESC;
        // SAFETY: the frame (`len` bytes at `addr`) now lives in
        // `tx_slots[i]` and is only taken out after the consumer index
        // passed descriptor `i` (`reap_tx`).
        unsafe { set_desc_addr(&mut self.regs, d, addr, &mut self.tx_hi[i]) };
        self.regs.write32(
            d,
            (len as u32) << DESC_LEN_SHIFT | DESC_SOP | DESC_EOP | DESC_TX_APPEND_CRC | DESC_TX_QTAG,
        );
        self.tx_prod = self.tx_prod.wrapping_add(1);
        self.tx_inflight_bytes += len;
        self.tx_unkicked += 1;
        if self.tx_unkicked >= TX_BATCH {
            self.kick_tx();
        }
        self.stats.tx_packets += 1;
        self.stats.tx_bytes += len as u64;
        Ok(())
    }

    /// Hand the queued frames to the device (`TDMA_PROD_INDEX`).
    pub fn kick_tx(&mut self) {
        if self.tx_unkicked > 0 {
            self.regs.write32(TDMA_RING + TDMA_PROD_INDEX, u32::from(self.tx_prod));
            self.tx_unkicked = 0;
        }
    }
}

impl Drop for Genet {
    /// Stop DMA before the slots drop (their buffers return to the pool).
    fn drop(&mut self) {
        self.mask_irqs();
        self.regs.modify32(UMAC_CMD, |c| c & !CMD_RX_EN);
        busy_wait(Duration::from_millis(2));
        self.stop_dma();
        busy_wait(Duration::from_millis(10));
        self.regs.write32(UMAC_CMD, 0);
    }
}
