//! Realtek RTL8111H / RTL8168H (docs/realtek-nic.md), a PCIe gigabit NIC.
//! Registers and descriptor words are in `crates/rtl8168`, with where the
//! facts come from; this file does the accesses. One RX and one TX ring.
//!
//! **DMA ownership** as in igb: a [`PacketBuf`] lent to the chip lives in
//! the slot of its descriptor until the chip clears `OWN`. The `unsafe`
//! here is the register window and the two hand-offs of a buffer address.
//! Unlike igb there is no tail register: the chip may use a descriptor as
//! soon as `OWN` is set, so that word is written last.
//!
//! **The doorbell can be lost** when it is rung while the chip finishes
//! the frames before: the new ones then wait with nothing in progress.
//! [`Rtl8168::reap_tx`] rings again for frames left behind a completed
//! one, or after [`REKICK`]; TX completions interrupt and the sender comes
//! back by then ([`Rtl8168::tx_look_in`]), so that it runs.
//! A ring that still makes no progress for a second is reported, and the
//! chip restarted ([`Rtl8168::link_changed`]).
//!
//! **The chip switches itself off** (`COMMAND`'s enable bits) after some
//! PHY mode changes. With frames in flight setting them again is not
//! enough (they stay stuck), so [`Rtl8168::keep_enabled`] resets the chip
//! and starts with fresh rings: checked at every link change interrupt and
//! once a second. The frames in flight are lost, as the link was down.
//!
//! **Register reads are slow:** about 6 µs each on the chip (measured,
//! docs/realtek-nic.md §10), and a read waits for the writes before it,
//! 6 µs each too; a write alone costs the CPU nothing. Hence one read per
//! interrupt and none per packet.
//!
//! CAKE (docs/bufferbloat-cake.md §3.1): pull-based TX with an in-flight
//! byte limit, no queue in the driver, interrupt moderation off, no flow
//! control.
//!
//! Interrupts: MSI-X entry 0. The chip does not mask itself when a
//! message goes out: [`Rtl8168::ack_interrupt`] masks it and
//! clears the causes in one write, before the rings are drained;
//! [`Rtl8168::unmask_irq`] lifts the mask once they are empty. A cause that
//! came in between stays latched and raises a message at that moment
//! (tested on the chip), so no event is lost; its one read makes sure the
//! clearing has reached the chip before the last look at the rings.

use crate::drivers::{Received, Stats};
use crate::mm::dma::{self, DmaRegion};
use crate::mmio::Region;
use crate::net::packet::{PacketBuf, RX_AREA};
use crate::pci::{Pci, PciDevice};
use crate::{arch, println, timer};
use ::rtl8168::{self as chip, DESC_LEN, DESC_OWN, Doorbell, Rx, reg};
use alloc::boxed::Box;
use core::time::Duration;
use nic_common::{Retry, TxWatch};

const RX_RING: usize = 256;
/// In practice the byte limit binds first.
const TX_RING: usize = 64;
const TX_BYTE_LIMIT: usize = super::igb::DEFAULT_TX_BYTE_LIMIT;

/// Frames still in flight this long after the last doorbell: ring again.
const REKICK: Duration = Duration::from_micros(100);

const CAP_PCIE: u8 = 0x10;
/// Link Control in the PCI Express capability: ASPM (bits 1:0), CLKREQ
/// (bit 8).
const PCIE_LINK_CONTROL: u8 = 0x10;
/// Device Control in the PCI Express capability. Its upper byte holds
/// Max_Read_Request_Size (bits 14:12); 5 = 4096 bytes.
const PCIE_DEVICE_CONTROL: u8 = 0x08;
const MAX_READ_REQUEST_4096: u8 = 5 << 4;

// PHY registers (IEEE 802.3 clause 22, and Realtek's page select).
const PHY_CONTROL: u8 = 0;
const PHY_ID1: u8 = 2;
const PHY_ID2: u8 = 3;
const PHY_ADVERTISE: u8 = 4;
const PHY_ADVERTISE_1000: u8 = 9;
const PHY_POWER_SAVE: u8 = 0x0e;
const PHY_PAGE: u8 = 0x1f;
/// Autonegotiation on and restarted; power-down and isolate clear.
const PHY_CONTROL_RESTART: u16 = 1 << 12 | 1 << 9;
/// 10 and 100 Mbit/s, both duplexes, no pause frames (they would stall
/// the queue CAKE manages).
const ADVERTISE_10_100: u16 = 0x01e1;
/// 1000 Mbit/s full duplex.
const ADVERTISE_1000_FULL: u16 = 1 << 9;

#[derive(Debug)]
#[allow(dead_code)] // the fields are for the boot log (`Debug`)
pub enum Error {
    NoBar,
    /// A chip of the same PCI ID that this driver does not know.
    UnknownVersion(u32),
    ResetTimeout,
    BadMac,
    NoBuffers,
}

/// By PCI ID; [`Rtl8168::new`] then refuses other chips that share it.
pub fn supports(dev: &PciDevice) -> bool {
    dev.info.vendor_id == 0x10ec && dev.info.device_id == 0x8168
}

pub struct Rtl8168 {
    regs: Region,
    rx_ring: DmaRegion,
    tx_ring: DmaRegion,
    counters: DmaRegion,
    rx_slots: Box<[Option<PacketBuf>; RX_RING]>,
    tx_slots: Box<[Option<PacketBuf>; TX_RING]>,
    /// Next RX descriptor to look at.
    rx_next: usize,
    /// Next free TX descriptor.
    tx_next: usize,
    /// Oldest in-flight TX descriptor.
    tx_clean: usize,
    tx_inflight_bytes: usize,
    /// Frames given to the chip since the last doorbell.
    tx_unkicked: bool,
    /// In `timer::ticks`.
    doorbell: Doorbell,
    /// For [`Self::check_tx`].
    tx_watch: TxWatch,
    /// [`Self::restart`] did not finish: again later.
    retry: Retry,
    mac: [u8; 6],
    link_reported: Option<(bool, u32, bool)>,
    /// With MSI-X: masked since the last interrupt ([`Self::unmask_irq`]),
    /// and whether the causes were cleared since the rings were last drained.
    masked: bool,
    causes_cleared: bool,
    /// The last missed-packet count, once one was read.
    missed_last: Option<u16>,
    counters_started: bool,
    /// Times the chip had switched itself off ([`Self::keep_enabled`]),
    /// and how many of them the log has.
    switched_off: u32,
    switched_off_logged: u32,
    pub model: &'static str,
    pub phy_id: u32,
    pub stats: Stats,
}

fn busy_wait(d: Duration) {
    let end = timer::uptime() + d;
    while timer::uptime() < end {
        core::hint::spin_loop();
    }
}

/// Wait until `done`, at most `limit`; `false` = it did not happen.
fn wait_for(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
    let end = timer::uptime() + limit;
    while !done() {
        if timer::uptime() > end {
            return false;
        }
        busy_wait(Duration::from_micros(10));
    }
    true
}

/// Link power saving off (L0s, L1, CLKREQ): known for lost packets and TX
/// stalls with this chip on some boards.
fn disable_aspm(pci: &mut Pci, dev: &PciDevice) {
    let Some(cap) = pci.capability(dev.df, CAP_PCIE) else { return };
    let mut reg = pci.config_dword(dev.df, cap + PCIE_LINK_CONTROL);
    let [lo, hi, ..] = reg.read32(0).to_le_bytes();
    if lo & 0b11 != 0 || hi & 1 != 0 {
        // Bytes: the dword's upper half is Link Status (write 1 to clear).
        reg.write8(0, lo & !0b11);
        reg.write8(1, hi & !1);
        println!("  rtl8168         : PCIe link power saving turned off");
    }
}

/// Let the chip read a whole frame from memory in one request. After a
/// reset it asks for 512 bytes at a time, which held sending to 882 Mbit/s
/// (940 from 1024 bytes up; docs/realtek-nic.md §10).
fn set_max_read_request(pci: &mut Pci, dev: &PciDevice) {
    let Some(cap) = pci.capability(dev.df, CAP_PCIE) else { return };
    let mut reg = pci.config_dword(dev.df, cap + PCIE_DEVICE_CONTROL);
    let [_, hi, ..] = reg.read32(0).to_le_bytes();
    // A byte: the dword's upper half is Device Status (write 1 to clear).
    reg.write8(1, hi & 0x8f | MAX_READ_REQUEST_4096);
}

impl Rtl8168 {
    /// Stop and reset the chip, set up its rings and start it. Interrupts
    /// stay masked until [`Self::enable_irq`].
    pub fn new(pci: &mut Pci, dev: &PciDevice) -> Result<Self, Error> {
        let bar = dev.bars[reg::BAR].ok_or(Error::NoBar)?;
        if bar.size < reg::LEN as u64 {
            return Err(Error::NoBar);
        }
        // SAFETY: the register BAR of this function, mapped as device
        // memory by pci::init; only this driver accesses it (MSI-X lives
        // in BAR4).
        let mut regs = unsafe { Region::new(bar.addr as usize, reg::LEN) };
        // Before anything is written to a chip that may be another one.
        let model = chip::model(regs.read32(reg::TX_CONFIG)).map_err(Error::UnknownVersion)?;
        disable_aspm(pci, dev);
        set_max_read_request(pci, dev);
        let mut nic = Self {
            regs,
            rx_ring: DmaRegion::new(RX_RING * DESC_LEN, chip::RING_ALIGN),
            tx_ring: DmaRegion::new(TX_RING * DESC_LEN, chip::RING_ALIGN),
            counters: DmaRegion::new(chip::COUNTERS_LEN, chip::COUNTERS_LEN),
            rx_slots: Box::new([const { None }; RX_RING]),
            tx_slots: Box::new([const { None }; TX_RING]),
            rx_next: 0,
            tx_next: 0,
            tx_clean: 0,
            tx_inflight_bytes: 0,
            tx_unkicked: false,
            doorbell: Doorbell::default(),
            tx_watch: TxWatch::default(),
            retry: Retry::default(),
            mac: [0; 6],
            link_reported: None,
            masked: false,
            causes_cleared: false,
            missed_last: None,
            counters_started: false,
            switched_off: 0,
            switched_off_logged: 0,
            model,
            phy_id: 0,
            stats: Stats::default(),
        };
        // It may be running: an earlier kernel (kexec), or a VM restarted
        // without a reset of the function (the chip has none).
        if nic.regs.read8(reg::COMMAND) & chip::CMD_ENABLE != 0 {
            println!("  rtl8168         : still running at entry");
        }
        if !nic.stop() {
            return Err(Error::ResetTimeout);
        }
        pci.enable_bus_master(dev);
        nic.mac = chip::mac(nic.regs.read32(reg::IDR0), nic.regs.read32(reg::IDR4))
            .ok_or(Error::BadMac)?;
        nic.start_phy();
        for i in 0..RX_RING {
            let buf = PacketBuf::alloc().ok_or(Error::NoBuffers)?;
            nic.give_rx(i, buf);
        }
        nic.start();
        Ok(nic)
    }

    /// Stop receiving and sending, let the FIFOs drain, reset. `false` =
    /// the reset did not finish.
    fn stop(&mut self) -> bool {
        let r = &mut self.regs;
        r.write16(reg::INT_MASK, 0);
        r.modify32(reg::RX_CONFIG, |v| v & !chip::RX_ACCEPT_MASK);
        r.modify32(reg::MISC, |v| v | chip::MISC_RXDV_GATED);
        busy_wait(Duration::from_millis(2));
        // Bounded: without a link, queued frames never leave.
        wait_for(Duration::from_millis(20), || {
            r.read32(reg::TX_CONFIG) & chip::TX_CONFIG_QUEUE_EMPTY != 0
        });
        let cmd = r.read8(reg::COMMAND);
        r.write8(reg::COMMAND, cmd & !chip::CMD_ENABLE);
        wait_for(Duration::from_millis(20), || {
            r.read8(reg::FIFO_STATUS) & chip::FIFOS_EMPTY == chip::FIFOS_EMPTY
        });
        busy_wait(Duration::from_millis(1));
        r.write16(reg::INT_STATUS, u16::MAX);
        self.reset()
    }

    /// Reset the chip (not the PHY): it forgets its rings. `false` = not
    /// done in time.
    fn reset(&mut self) -> bool {
        let r = &mut self.regs;
        r.write8(reg::COMMAND, chip::CMD_RESET);
        // Usually done at the first look.
        wait_for(Duration::from_millis(100), || r.read8(reg::COMMAND) & chip::CMD_RESET == 0)
    }

    /// Reset a chip that switched itself off or got stuck, and start over
    /// with the same RX buffers. Frames in flight, sent or received, are
    /// lost. Runs in the datapath, so it does only what is needed: a reset
    /// clears the enable bits and the chip's place in the rings, every
    /// other register keeps its value. `false`: it did not work
    /// ([`Self::retry`]).
    fn restart(&mut self) -> bool {
        if !self.reset() {
            // It may still use the buffers: leave them to it.
            if let Some(n) = self.retry.failed() {
                println!("  rtl8168         : reset did not finish, trying again later ({n})");
            }
            return false;
        }
        for i in 0..TX_RING {
            self.tx_ring.write32(i * DESC_LEN, 0);
            self.tx_slots[i] = None;
        }
        (self.tx_next, self.tx_clean, self.tx_inflight_bytes) = (0, 0, 0);
        self.tx_unkicked = false;
        self.tx_watch.restarted();
        self.doorbell.progress();
        for i in 0..RX_RING {
            if let Some(buf) = self.rx_slots[i].take() {
                self.give_rx(i, buf);
            }
        }
        self.rx_next = 0;
        arch::cpu::dma_barrier(); // the rings before the chip runs
        self.regs.write8(reg::COMMAND, chip::CMD_ENABLE);
        let failed = self.retry.done();
        if failed > 0 {
            println!("  rtl8168         : restarted after {failed} failed tries");
        }
        true
    }

    fn phy_read(&mut self, phy_reg: u8) -> Option<u16> {
        self.regs.write32(reg::PHY_ACCESS, chip::phy_read(phy_reg));
        let mut v = 0;
        let ok = wait_for(Duration::from_millis(20), || {
            v = self.regs.read32(reg::PHY_ACCESS);
            v & chip::PHY_FLAG != 0
        });
        busy_wait(Duration::from_micros(20)); // before the next access
        ok.then_some(v as u16)
    }

    fn phy_write(&mut self, phy_reg: u8, value: u16) -> bool {
        self.regs.write32(reg::PHY_ACCESS, chip::phy_write(phy_reg, value));
        let ok = wait_for(Duration::from_millis(20), || {
            self.regs.read32(reg::PHY_ACCESS) & chip::PHY_FLAG == 0
        });
        busy_wait(Duration::from_micros(20));
        ok
    }

    /// Wake the PHY (firmware or Wake-on-LAN may have left it powered down
    /// or slow) and restart autonegotiation; the link comes up later
    /// ([`Self::link_changed`]).
    fn start_phy(&mut self) {
        let woken = self.phy_write(PHY_PAGE, 0) && self.phy_write(PHY_POWER_SAVE, 0);
        if let (Some(a), Some(b)) = (self.phy_read(PHY_ID1), self.phy_read(PHY_ID2)) {
            self.phy_id = u32::from(a) << 16 | u32::from(b);
        }
        let set = woken
            && self.phy_write(PHY_ADVERTISE, ADVERTISE_10_100)
            && self.phy_write(PHY_ADVERTISE_1000, ADVERTISE_1000_FULL)
            && self.phy_write(PHY_CONTROL, PHY_CONTROL_RESTART);
        if !set {
            println!("  rtl8168         : PHY does not answer");
        }
    }

    /// Configure and enable a chip fresh from a reset, its RX ring filled.
    fn start(&mut self) {
        arch::cpu::dma_barrier(); // the rings before the chip runs
        let (rx, tx) = (self.rx_ring.bus_addr(), self.tx_ring.bus_addr());
        let r = &mut self.regs;
        r.write16(reg::CPLUS_COMMAND, chip::CPLUS_COMMAND);
        // The high half first.
        r.write32(reg::RX_RING_HI, (rx >> 32) as u32);
        r.write32(reg::RX_RING_LO, rx as u32);
        r.write32(reg::TX_RING_HI, (tx >> 32) as u32);
        r.write32(reg::TX_RING_LO, tx as u32);
        r.modify32(reg::MISC, |v| v & !chip::MISC_RXDV_GATED);
        r.write32(reg::TX_CONFIG, chip::TX_CONFIG);
        r.write8(reg::TX_EARLY_THRESHOLD, chip::TX_EARLY_THRESHOLD);
        // Longer frames would span descriptors; `receive` drops those too.
        r.write16(reg::RX_MAX_LEN, RX_AREA as u16);
        // All multicast (IPv6 neighbor discovery, mDNS).
        r.write32(reg::MAR0, u32::MAX);
        r.write32(reg::MAR4, u32::MAX);
        r.write32(
            reg::RX_CONFIG,
            chip::RX_CONFIG
                | chip::RX_ACCEPT_OWN
                | chip::RX_ACCEPT_MULTICAST
                | chip::RX_ACCEPT_BROADCAST,
        );
        r.write16(reg::INT_MODERATION, 0);
        // On this chip only after the configuration.
        r.write8(reg::COMMAND, chip::CMD_ENABLE);
    }

    pub fn enable_irq(&mut self) {
        self.regs.write16(reg::INT_STATUS, u16::MAX);
        self.regs.write16(reg::INT_MASK, chip::INTERRUPTS);
    }

    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Restart the chip if it switched itself off (module docs).
    fn keep_enabled(&mut self) {
        if self.retry.pending() {
            return; // `link_changed` tries again
        }
        if self.regs.read8(reg::COMMAND) & chip::CMD_ENABLE != chip::CMD_ENABLE && self.restart() {
            self.switched_off += 1;
        }
    }

    /// The link state, if it changed since the last call (once a second).
    pub fn link_changed(&mut self) -> Option<(bool, u32, bool)> {
        if self.retry.due() && self.restart() {
            self.stats.tx_restarts += 1;
        }
        self.keep_enabled();
        if self.switched_off != self.switched_off_logged {
            println!("  rtl8168         : restarted after a PHY change ({})", self.switched_off);
            self.switched_off_logged = self.switched_off;
        }
        let l = chip::link(self.regs.read8(reg::PHY_STATUS));
        self.check_tx(l.0);
        (self.link_reported != Some(l)).then(|| {
            self.link_reported = Some(l);
            l
        })
    }

    /// Frames in flight that made no progress since the last call, with
    /// the link up: say so (it should never happen) and restart the chip.
    fn check_tx(&mut self, link_up: bool) {
        self.reap_tx();
        let frames = self.tx_inflight();
        if !self.retry.pending() && self.tx_watch.stuck(link_up && frames > 0) {
            let ok = self.restart();
            self.stats.tx_restarts += u64::from(ok);
            let what = if ok { "restarted" } else { "not restarted" };
            if let Some(n) = self.tx_watch.report() {
                println!("  rtl8168         : TX made no progress for a second, {frames} frames lost: {what} ({n})");
            }
        }
    }

    /// Collect the counter block asked for by the last call, if the chip
    /// has written it, and ask for the next: never waits.
    pub fn update_stats(&mut self) {
        if self.counters_started {
            if self.regs.read32(reg::COUNTERS_LO) & chip::COUNTERS_START != 0 {
                return;
            }
            arch::cpu::dma_barrier();
            let dword = self.counters.read32(chip::COUNTERS_MISSED);
            // The first reading only sets the start: the chip counts on
            // across a reset.
            let (missed, last) = chip::missed_since(dword, self.missed_last.unwrap_or(dword as u16));
            self.stats.rx_missed += u64::from(missed);
            self.missed_last = Some(last);
        }
        let addr = self.counters.bus_addr();
        self.regs.write32(reg::COUNTERS_HI, (addr >> 32) as u32);
        self.regs.write32(reg::COUNTERS_LO, addr as u32);
        self.regs.write32(reg::COUNTERS_LO, addr as u32 | chip::COUNTERS_START);
        self.counters_started = true;
    }

    /// Mask and clear the causes, but for a link change
    /// ([`Self::unmask_irq`] looks for that), in one write and no read.
    /// Nothing to do while polling goes on ([`Self::unmask_irq`]).
    pub fn ack_interrupt(&mut self) {
        self.causes_cleared = !self.masked;
        if !self.masked {
            // `INT_MASK` is the low half of this dword, `INT_STATUS` the high.
            self.regs.write32(reg::INT_MASK, u32::from(!chip::INT_LINK_CHANGE) << 16);
            self.masked = true;
        }
    }

    /// Interrupts on again, after RX was drained. Returns whether
    /// received frames / TX completions are already waiting. With received
    /// frames it leaves the interrupt masked and the chip alone: the caller
    /// polls again ([`Self::ack_interrupt`], `receive`) and comes back, so
    /// under load there is no register access at all.
    pub fn unmask_irq(&mut self) -> (bool, bool) {
        if self.rx_waiting() {
            return (true, self.tx_done());
        }
        if !self.causes_cleared {
            self.regs.write16(reg::INT_STATUS, !chip::INT_LINK_CHANGE);
        }
        // The one read: the clearing (here or in `ack_interrupt`) has then
        // reached the chip, so a cause it took away belongs to a frame the rings
        // show below; later ones stay latched. It also tells of a link change.
        if self.regs.read16(reg::INT_STATUS) & chip::INT_LINK_CHANGE != 0 {
            self.regs.write16(reg::INT_STATUS, chip::INT_LINK_CHANGE);
            self.keep_enabled();
        }
        let (rx, tx) = (self.rx_waiting(), self.tx_done());
        if !rx {
            self.regs.write16(reg::INT_MASK, chip::INTERRUPTS);
            self.masked = false;
        }
        (rx, tx)
    }

    /// A received frame is in the ring.
    fn rx_waiting(&self) -> bool {
        arch::cpu::dma_barrier();
        self.rx_ring.read32(self.rx_next * DESC_LEN) & DESC_OWN == 0
    }

    /// A transmission completed and is not reaped yet.
    fn tx_done(&self) -> bool {
        self.tx_inflight() > 0 && self.tx_ring.read32(self.tx_clean * DESC_LEN) & DESC_OWN == 0
    }

    /// Lend `buf` to the chip in RX descriptor `i`.
    fn give_rx(&mut self, i: usize, mut buf: PacketBuf) {
        let area = buf.rx_area_mut();
        assert!(area.len() >= RX_AREA);
        let addr = dma::bus_addr(area.as_mut_ptr());
        dma::from_device(area.as_ptr(), RX_AREA);
        assert!(self.rx_slots[i].is_none(), "rtl8168: rx slot {i} in use");
        self.rx_slots[i] = Some(buf);
        // SAFETY: the buffer (RX_AREA bytes, as the status word says) now
        // lives in `rx_slots[i]` and is only taken out after the chip
        // cleared OWN on descriptor `i` (`receive`), or after `Drop`
        // stopped the chip.
        unsafe { self.rx_ring.write_buffer_addr(i * DESC_LEN + 8, addr) };
        self.rx_ring.write32(i * DESC_LEN + 4, 0);
        arch::cpu::dma_barrier(); // the rest of the descriptor before OWN
        self.rx_ring
            .write32(i * DESC_LEN, chip::rx_give(RX_AREA, i == RX_RING - 1));
    }

    /// Take the next received frame, if any, and refill its descriptor.
    pub fn receive(&mut self) -> Received<PacketBuf> {
        let i = self.rx_next;
        let Some(done) = chip::rx_frame(self.rx_ring.read32(i * DESC_LEN), RX_AREA) else {
            return Received::Empty;
        };
        arch::cpu::dma_barrier(); // OWN before the frame
        let mut buf = self.rx_slots[i].take().expect("rtl8168: empty rx slot");
        self.rx_next = (i + 1) % RX_RING;
        let Rx::Frame(len) = done else {
            self.give_rx(i, buf);
            return Received::Dropped;
        };
        let Some(fresh) = PacketBuf::alloc() else {
            // The pool is empty: drop the frame, keep the ring full.
            self.stats.rx_dropped_no_buf += 1;
            self.give_rx(i, buf);
            return Received::Dropped;
        };
        self.give_rx(i, fresh);
        dma::from_device(buf.rx_area_mut().as_ptr(), len);
        buf.set_rx_range(0, len);
        self.stats.rx_packets += 1;
        self.stats.rx_bytes += len as u64;
        Received::Frame(buf)
    }

    /// Free buffers of completed transmissions; ring again if frames are
    /// left (module docs).
    pub fn reap_tx(&mut self) {
        let before = self.tx_watch.completed();
        while self.tx_clean != self.tx_next {
            let i = self.tx_clean;
            if self.tx_ring.read32(i * DESC_LEN) & DESC_OWN != 0 {
                let progress = self.tx_watch.completed() != before;
                if self.doorbell.ring_again(timer::ticks(), timer::duration_to_ticks(REKICK), progress) {
                    self.tx_unkicked = true;
                    self.kick_tx();
                }
                break;
            }
            arch::cpu::dma_barrier();
            let buf = self.tx_slots[i].take().expect("rtl8168: empty tx slot");
            self.tx_inflight_bytes -= buf.len();
            self.tx_clean = (i + 1) % TX_RING;
            self.tx_watch.complete();
            self.doorbell.progress();
            // `buf` drops here and returns to the pool.
        }
    }

    /// When to call [`Self::reap_tx`] at the latest, although nothing may
    /// interrupt: the doorbell for the frames in flight can have been lost.
    pub fn tx_look_in(&self) -> Option<Duration> {
        if self.tx_inflight() == 0 {
            return None;
        }
        self.doorbell.look_in(timer::ticks(), timer::duration_to_ticks(REKICK)).map(timer::ticks_to_duration)
    }

    fn tx_inflight(&self) -> usize {
        (self.tx_next + TX_RING - self.tx_clean) % TX_RING
    }

    /// Room for one more frame? (descriptors *and* the in-flight byte limit)
    pub fn can_transmit(&self) -> bool {
        self.tx_inflight() < TX_RING - 1 && self.tx_inflight_bytes < TX_BYTE_LIMIT
    }

    /// Queue an Ethernet frame (without FCS; the chip appends it and pads
    /// short frames); [`Self::kick_tx`] sends it. Check
    /// [`Self::can_transmit`] first.
    pub fn transmit(&mut self, pkt: PacketBuf) -> Result<(), PacketBuf> {
        let len = pkt.len();
        if !self.can_transmit() || len == 0 || len > RX_AREA {
            return Err(pkt);
        }
        let i = self.tx_next;
        let addr = dma::bus_addr(pkt.data().as_ptr());
        dma::to_device(pkt.data().as_ptr(), len);
        self.tx_slots[i] = Some(pkt);
        // SAFETY: the packet (`len` bytes at `addr`) now lives in
        // `tx_slots[i]` and is only taken out after the chip cleared OWN
        // on descriptor `i` (`reap_tx`), or after `Drop` stopped the chip.
        unsafe { self.tx_ring.write_buffer_addr(i * DESC_LEN + 8, addr) };
        self.tx_ring.write32(i * DESC_LEN + 4, 0); // no VLAN tag, no offload
        arch::cpu::dma_barrier(); // the rest of the descriptor before OWN
        self.tx_ring
            .write32(i * DESC_LEN, chip::tx_give(len as u16, i == TX_RING - 1));
        self.tx_next = (i + 1) % TX_RING;
        self.tx_inflight_bytes += len;
        self.tx_unkicked = true;
        self.stats.tx_packets += 1;
        self.stats.tx_bytes += len as u64;
        Ok(())
    }

    /// Ring the doorbell for the frames queued by [`Self::transmit`].
    pub fn kick_tx(&mut self) {
        if self.tx_unkicked {
            arch::cpu::dma_barrier(); // descriptors before the doorbell
            self.regs.write8(reg::TX_POLL, chip::TX_POLL_NORMAL);
            self.tx_unkicked = false;
            self.doorbell.rang(timer::ticks());
        }
    }
}

impl Drop for Rtl8168 {
    /// Stop DMA before the fields drop (slot buffers return to the pool).
    fn drop(&mut self) {
        if !self.stop() {
            println!("  rtl8168         : did not stop in time: its buffers are not used again");
            for slot in self.rx_slots.iter_mut().chain(self.tx_slots.iter_mut()) {
                core::mem::forget(slot.take());
            }
        }
    }
}
