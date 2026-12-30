//! virtio-net (PCI) driver on top of `virtio_drivers::VirtIONetRaw`.
//!
//! Ownership makes the DMA hand-off safe: a [`PacketBuf`] lent to the device
//! is **moved into a slot** indexed by its descriptor token and only moved
//! out again after the device returns it. While the device owns a buffer,
//! no Rust reference to it exists. The `unsafe` in this file is exactly the
//! begin/complete pairs of that protocol.
//!
//! CAKE requirements (docs/bufferbloat-cake.md §3.1):
//! - **Pull-based TX:** callers check [`VirtioNet::can_transmit`] and only
//!   then hand over a packet; nothing queues inside the driver.
//! - **Byte-limited TX ring (BQL-style):** at most `tx_byte_limit` bytes
//!   are in flight, regardless of free descriptors. A fixed limit, not
//!   adaptive like Linux's BQL.
//! - Interrupts work NAPI-style: IRQ → line masked → task polls RX/TX until
//!   empty → line unmasked (see `net::stack`).
//!
//! **Doorbells per batch:** `virtio-drivers` notifies the device once per
//! buffer it adds, and its PCI transport then writes `queue_select` and
//! reads `queue_notify_off` before the doorbell write. Under KVM both are
//! exits to QEMU's userspace (7–10 µs each), which capped forwarding at
//! ~20k packets/s (2026-12-03, docs/proxmox.md §1.2). [`Transport`] wraps
//! the PCI transport so that `notify` does nothing; the driver
//! rings the doorbell itself, at an address looked up once
//! ([`Doorbells`]), once per batch like igb's tail writes: TX in
//! [`VirtioNet::kick_tx`] (callers end every batch with it), RX refills
//! when [`VirtioNet::receive`] finds the ring empty and every
//! [`RX_KICK_BATCH`] buffers. The doorbell is a plain write that KVM hands
//! to vhost in the kernel (`ioeventfd`).
//!
//! **Interrupts off in the ring, not at MSI-X:** masking the MSI-X vector
//! around every poll is two writes to the MSI-X table, which QEMU emulates
//! in userspace (~20 µs each under KVM). With MSI-X the driver is
//! self-masking instead (`Nic::self_masking`): `ack_interrupt` sets the
//! rings' no-interrupt flag and `unmask_irq` clears it, both plain memory
//! writes that vhost honours, as Linux's virtio-net NAPI does. Completions
//! that arrive while the flag is set raise no interrupt, so `unmask_irq`
//! looks for them after clearing it and the caller polls again.
//! `VIRTIO_F_RING_EVENT_IDX` is hidden from negotiation for this:
//! `virtio-drivers` 0.13 can switch a ring's interrupts off only without
//! it (with it, `set_dev_notify` does nothing and every pop re-arms).
//!
//! **MSI-X**: `virtio-drivers` 0.13 doesn't assign MSI-X vectors
//! to the queues, and a device with MSI-X enabled but no vector raises no
//! interrupts at all. [`VirtioNet::route_msix`] therefore writes the two
//! vector registers of the virtio common configuration itself, once, after
//! `VirtIONetRaw::new` finished. That is the one place where leatos
//! touches registers that `virtio-drivers` also maps: its transport uses
//! the common configuration only during init (and when queues are set up),
//! never afterwards, so the accesses never interleave. Remove this when
//! `virtio-drivers` supports MSI-X.

use crate::arch;
use crate::drivers::{Received, Stats};
use crate::mm::dma::DmaHal;
use crate::mmio::Region16;
use crate::net::packet::PacketBuf;
use crate::pci::{Pci, PciDevice};
use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU16, AtomicUsize, Ordering, fence};
use virtio_drivers::device::net::VirtIONetRaw;
use virtio_drivers::transport::pci::PciTransport;
use virtio_drivers::transport::{DeviceStatus, DeviceType, InterruptStatus};
use virtio_drivers::{PhysAddr, Result as VirtioResult};

/// Descriptors per queue (RX and TX).
pub const QUEUE_SIZE: usize = 64;
/// Default TX in-flight byte limit. Larger than igb's 8 frames: the ring
/// empties into the host's memory at vhost speed, so these bytes are
/// microseconds there, not a queue on a wire (the real queue is further
/// out, in the host's tap, bridge and NIC, which shaping keeps empty). With
/// 8 frames, KVM's completion latency capped forwarding at ~1.1 Gbit/s; 32
/// reached ~2.3 Gbit/s TCP (2026-12-03, docs/proxmox.md §1.2).
pub const DEFAULT_TX_BYTE_LIMIT: usize = 32 * 1514;
/// Room for the virtio-net header (10 or 12 bytes).
const MAX_HDR: usize = 16;
/// RX buffers refilled before the doorbell is rung even though the batch
/// goes on (as igb's `RX_TAIL_BATCH`).
const RX_KICK_BATCH: usize = 16;

/// virtio-net's queue indices.
const QUEUE_RX: u16 = 0;
const QUEUE_TX: u16 = 1;

/// `VIRTIO_F_RING_EVENT_IDX`, hidden from negotiation (module docs).
const F_RING_EVENT_IDX: u64 = 1 << 29;

/// virtio PCI capability types (`cfg_type`, virtio 1.x §4.1.4).
const CAP_COMMON_CFG: u8 = 1;
const CAP_NOTIFY_CFG: u8 = 2;
/// Common configuration fields used here.
const QUEUE_SELECT: usize = 0x16;
const QUEUE_NOTIFY_OFF: usize = 0x1e;

type Raw = VirtIONetRaw<DmaHal, Transport, QUEUE_SIZE>;

/// [`PciTransport`] whose `notify` does nothing: [`Doorbells`] rings
/// (module docs). It notes where the queues' used rings are; everything
/// else goes to the PCI transport, which therefore never touches its
/// notification region after init.
struct Transport {
    inner: PciTransport,
    used: Arc<[AtomicUsize; 2]>,
}

impl virtio_drivers::transport::Transport for Transport {
    fn device_type(&self) -> DeviceType {
        self.inner.device_type()
    }
    fn read_device_features(&mut self) -> u64 {
        self.inner.read_device_features() & !F_RING_EVENT_IDX
    }
    fn write_driver_features(&mut self, driver_features: u64) {
        self.inner.write_driver_features(driver_features)
    }
    fn max_queue_size(&mut self, queue: u16) -> u32 {
        self.inner.max_queue_size(queue)
    }
    fn notify(&mut self, _queue: u16) {}
    fn get_status(&self) -> DeviceStatus {
        self.inner.get_status()
    }
    fn set_status(&mut self, status: DeviceStatus) {
        self.inner.set_status(status)
    }
    fn set_guest_page_size(&mut self, guest_page_size: u32) {
        self.inner.set_guest_page_size(guest_page_size)
    }
    fn requires_legacy_layout(&self) -> bool {
        self.inner.requires_legacy_layout()
    }
    fn queue_set(
        &mut self,
        queue: u16,
        size: u32,
        descriptors: PhysAddr,
        driver_area: PhysAddr,
        device_area: PhysAddr,
    ) {
        if let Some(used) = self.used.get(usize::from(queue)) {
            used.store(device_area as usize, Ordering::Relaxed);
        }
        self.inner.queue_set(queue, size, descriptors, driver_area, device_area)
    }
    fn queue_unset(&mut self, queue: u16) {
        self.inner.queue_unset(queue)
    }
    fn queue_used(&mut self, queue: u16) -> bool {
        self.inner.queue_used(queue)
    }
    fn ack_interrupt(&mut self) -> InterruptStatus {
        self.inner.ack_interrupt()
    }
    fn read_config_generation(&self) -> u32 {
        self.inner.read_config_generation()
    }
    fn read_config_space<T: zerocopy::FromBytes + zerocopy::IntoBytes>(
        &self,
        offset: usize,
    ) -> VirtioResult<T> {
        self.inner.read_config_space(offset)
    }
    fn write_config_space<T: zerocopy::IntoBytes + zerocopy::Immutable>(
        &mut self,
        offset: usize,
        value: T,
    ) -> VirtioResult<()> {
        self.inner.write_config_space(offset, value)
    }
}

/// The queues' doorbells: the notification region and each queue's offset
/// in it (`queue_notify_off` × `notify_off_multiplier`), read once.
struct Doorbells {
    region: Region16,
    offset: [usize; 2],
    /// Each queue's used ring, whose first field is the device's flags.
    used: [usize; 2],
    /// Buffers were added since the last ring.
    added: [bool; 2],
}

impl Doorbells {
    fn new(pci: &Pci, dev: &PciDevice, used: &[AtomicUsize; 2]) -> Result<Self, Error> {
        let (cap, notify_addr, notify_len) = virtio_cap(pci, dev, CAP_NOTIFY_CFG)?;
        let multiplier = pci.config_read(dev.df, cap + 16) as usize;
        let (_, common_addr, common_len) = virtio_cap(pci, dev, CAP_COMMON_CFG)?;
        if common_len < QUEUE_NOTIFY_OFF + 2 || !multiplier.is_multiple_of(2) {
            return Err(Error::Transport);
        }
        // SAFETY: the virtio common configuration inside a memory BAR that
        // pci::init mapped as device memory. `virtio-drivers` is done with
        // it (`Raw::new` returned) and the driver is single-threaded: no
        // interleaving accesses (as in `route_msix`).
        let mut common = unsafe { Region16::new(common_addr, QUEUE_NOTIFY_OFF + 2) };
        let mut offset = [0; 2];
        for queue in [QUEUE_RX, QUEUE_TX] {
            common.write16(QUEUE_SELECT, queue);
            let off = usize::from(common.read16(QUEUE_NOTIFY_OFF)) * multiplier;
            if off + 2 > notify_len {
                return Err(Error::Transport);
            }
            offset[queue as usize] = off;
        }
        // SAFETY: the notification region inside a memory BAR that pci::init
        // mapped as device memory. The PCI transport holds a pointer to it
        // too but never uses it: its only user is `notify`, which
        // [`Transport`] does not forward.
        let region = unsafe { Region16::new(notify_addr, notify_len) };
        Ok(Self {
            region,
            offset,
            used: [used[0].load(Ordering::Relaxed), used[1].load(Ordering::Relaxed)],
            added: [false; 2],
        })
    }

    /// Ring `queue`'s doorbell if buffers were added since the last ring
    /// and the device wants to hear of them. Asked here, after a fence, and
    /// not by `virtio-drivers` at each buffer: x86 may read the flag before
    /// the device sees the buffer, and a device going to sleep at that
    /// moment misses it for good (virtio 1.x §2.7.13.4.1).
    fn ring(&mut self, queue: u16) {
        const NO_NOTIFY: u16 = 1;
        let q = usize::from(queue);
        if !core::mem::take(&mut self.added[q]) {
            return;
        }
        fence(Ordering::SeqCst);
        // SAFETY: the queue's used ring, which `virtio-drivers` allocated
        // (`Transport::queue_set`; physical = virtual address) and frees with
        // `VirtioNet::raw`, whose drop is the last use of both; aligned, and
        // the flags are only read here, atomically, as `virtio-drivers` does.
        let flags = unsafe { AtomicU16::from_ptr(self.used[q] as *mut u16) }.load(Ordering::Acquire);
        if flags & NO_NOTIFY == 0 {
            arch::cpu::dma_barrier(); // the available ring before the doorbell
            self.region.write16(self.offset[q], queue);
        }
    }
}

/// A virtio PCI capability of type `cfg_type`: its config-space offset and
/// its window (address, length), checked to lie inside its BAR.
fn virtio_cap(pci: &Pci, dev: &PciDevice, cfg_type: u8) -> Result<(u8, usize, usize), Error> {
    const CAP_VENDOR: u8 = 0x09;
    let cap = pci
        .root
        .capabilities(dev.df)
        .find(|c| c.id == CAP_VENDOR && c.private_header >> 8 == u16::from(cfg_type))
        .ok_or(Error::Transport)?;
    let bar_index = (pci.config_read(dev.df, cap.offset + 4) & 0xff) as usize;
    let offset = u64::from(pci.config_read(dev.df, cap.offset + 8));
    let len = u64::from(pci.config_read(dev.df, cap.offset + 12));
    let bar = dev
        .bars
        .get(bar_index)
        .copied()
        .flatten()
        .ok_or(Error::Transport)?;
    if len == 0 || offset + len > bar.size {
        return Err(Error::Transport);
    }
    Ok((cap.offset, (bar.addr + offset) as usize, len as usize))
}

/// Point `queues` at MSI-X table entry `entry` and switch configuration
/// change interrupts off, through the virtio common configuration (module
/// docs: `virtio-drivers` 0.13 assigns no vectors). Only after the driver's
/// init has finished, from the device's single owner. Also used by
/// `virtio_serial`.
pub(crate) fn route_queues_msix(pci: &Pci, dev: &PciDevice, queues: &[u16], entry: u16) -> Result<(), Error> {
    const MSIX_CONFIG: usize = 0x10;
    const QUEUE_MSIX_VECTOR: usize = 0x1a;
    const NO_VECTOR: u16 = 0xffff;
    let (_, addr, len) = virtio_cap(pci, dev, CAP_COMMON_CFG)?;
    if len < 0x38 {
        return Err(Error::Transport);
    }
    // SAFETY: the virtio common configuration inside a memory BAR that
    // pci::init mapped as device memory. `virtio-drivers` accesses it only
    // during init and queue set-up, which have finished, and the caller
    // owns the device alone: no interleaving accesses (module docs).
    let mut common = unsafe { Region16::new(addr, 0x38) };
    common.write16(MSIX_CONFIG, NO_VECTOR);
    for &queue in queues {
        common.write16(QUEUE_SELECT, queue);
        common.write16(QUEUE_MSIX_VECTOR, entry);
        if common.read16(QUEUE_MSIX_VECTOR) != entry {
            return Err(Error::Device); // the device couldn't allocate the vector
        }
    }
    Ok(())
}

pub struct VirtioNet {
    // Declared first: dropped first, which resets the device before the
    // buffers it may still reference are freed.
    raw: Raw,
    doorbells: Doorbells,
    /// RX buffers posted since the last RX doorbell.
    rx_unkicked: usize,
    // Boxed: keeps the driver struct small (it is moved around at init).
    rx_slots: Box<[Option<PacketBuf>; QUEUE_SIZE]>,
    tx_slots: Box<[Option<PacketBuf>; QUEUE_SIZE]>,
    tx_inflight_bytes: usize,
    tx_byte_limit: usize,
    pub stats: Stats,
}

#[derive(Debug)]
pub enum Error {
    Transport,
    Device,
    NoBuffers,
}

impl VirtioNet {
    /// Initialise the device behind `dev` and fill the RX ring.
    pub fn new(pci: &mut Pci, dev: &PciDevice) -> Result<Self, Error> {
        let inner =
            PciTransport::new::<DmaHal, _>(&mut pci.root, dev.df).map_err(|_| Error::Transport)?;
        let used = Arc::new([const { AtomicUsize::new(0) }; 2]);
        let transport = Transport {
            inner,
            used: used.clone(),
        };
        let raw = Raw::new(transport).map_err(|_| Error::Device)?;
        let doorbells = Doorbells::new(pci, dev, &used)?;
        let mut nic = Self {
            raw,
            doorbells,
            rx_unkicked: 0,
            rx_slots: Box::new([const { None }; QUEUE_SIZE]),
            tx_slots: Box::new([const { None }; QUEUE_SIZE]),
            tx_inflight_bytes: 0,
            tx_byte_limit: DEFAULT_TX_BYTE_LIMIT,
            stats: Stats::default(),
        };
        for _ in 0..QUEUE_SIZE {
            let buf = PacketBuf::alloc().ok_or(Error::NoBuffers)?;
            nic.post_rx(buf)?;
        }
        nic.kick_rx();
        Ok(nic)
    }

    /// Point the RX and TX queues at MSI-X table entry `entry` and disable
    /// configuration-change interrupts (see the module docs).
    pub fn route_msix(&mut self, pci: &Pci, dev: &PciDevice, entry: u16) -> Result<(), Error> {
        route_queues_msix(pci, dev, &[QUEUE_RX, QUEUE_TX], entry)
    }

    pub fn mac(&self) -> [u8; 6] {
        self.raw.mac_address()
    }

    /// An interrupt was taken: switch the rings' interrupts off until
    /// [`Self::unmask_irq`] (module docs); the ISR register is not used for
    /// queue interrupts then (virtio 1.x §4.1.4.5), and reading it is an
    /// exit to QEMU's userspace under KVM.
    pub fn ack_interrupt(&mut self) {
        self.raw.disable_interrupts();
    }

    /// Switch the rings' interrupts back on (after RX was drained). Returns
    /// whether received packets / TX completions are already waiting: they
    /// may have arrived while interrupts were off and raise none.
    pub fn unmask_irq(&mut self) -> (bool, bool) {
        self.raw.enable_interrupts();
        // The flag store before the used-ring reads (store → load).
        fence(Ordering::SeqCst);
        (
            self.raw.poll_receive().is_some(),
            self.raw.poll_transmit().is_some(),
        )
    }

    fn post_rx(&mut self, mut buf: PacketBuf) -> Result<(), Error> {
        // SAFETY: `buf` is moved into `rx_slots[token]` right below and stays
        // there, untouched, until `poll_receive` reports this token done.
        let token =
            unsafe { self.raw.receive_begin(buf.rx_area_mut()) }.map_err(|_| Error::Device)?;
        let slot = &mut self.rx_slots[token as usize];
        assert!(slot.is_none(), "virtio-net: rx token {token} reused");
        *slot = Some(buf);
        self.doorbells.added[usize::from(QUEUE_RX)] = true;
        self.rx_unkicked += 1;
        if self.rx_unkicked >= RX_KICK_BATCH {
            self.kick_rx();
        }
        Ok(())
    }

    /// Hand the refilled RX buffers to the device.
    fn kick_rx(&mut self) {
        self.rx_unkicked = 0;
        self.doorbells.ring(QUEUE_RX);
    }

    /// Take one received packet, if any, and refill the ring. Rings the RX
    /// doorbell when the ring is empty (the end of a batch).
    pub fn receive(&mut self) -> Received<PacketBuf> {
        let Some(token) = self.raw.poll_receive() else {
            if self.rx_unkicked > 0 {
                self.kick_rx();
            }
            return Received::Empty;
        };
        let mut buf = self.rx_slots[token as usize]
            .take()
            .expect("virtio-net: unknown rx token");
        // SAFETY: same buffer (same storage, same `rx_area_mut` slice) as
        // passed to `receive_begin` for this token.
        let done = unsafe { self.raw.receive_complete(token, buf.rx_area_mut()) };
        let Ok((hdr_len, pkt_len)) = done else {
            let _ = self.post_rx(buf); // recycle on error
            return Received::Dropped;
        };
        buf.set_rx_range(hdr_len, pkt_len);
        // Keep the ring full. If the pool is empty, drop this packet and
        // reuse its buffer: the RX ring must never run dry.
        match PacketBuf::alloc() {
            Some(fresh) => {
                let _ = self.post_rx(fresh);
            }
            None => {
                self.stats.rx_dropped_no_buf += 1;
                let _ = self.post_rx(buf);
                return Received::Dropped;
            }
        }
        self.stats.rx_packets += 1;
        self.stats.rx_bytes += pkt_len as u64;
        Received::Frame(buf)
    }

    /// Free buffers of completed transmissions.
    pub fn reap_tx(&mut self) {
        while let Some(token) = self.raw.poll_transmit() {
            let buf = self.tx_slots[token as usize]
                .take()
                .expect("virtio-net: unknown tx token");
            // SAFETY: same buffer (same `data()` slice) as passed to `transmit_begin`.
            let _ = unsafe { self.raw.transmit_complete(token, buf.data()) };
            self.tx_inflight_bytes -= buf.len();
            // `buf` drops here and returns to the pool.
        }
    }

    /// Room for one more frame? (descriptors *and* the in-flight byte limit)
    pub fn can_transmit(&self) -> bool {
        self.raw.can_send() && self.tx_inflight_bytes < self.tx_byte_limit
    }

    /// Queue an Ethernet frame; [`Self::kick_tx`] sends it. Check
    /// [`Self::can_transmit`] first; on a full ring the packet is handed back.
    pub fn transmit(&mut self, mut pkt: PacketBuf) -> Result<(), PacketBuf> {
        if !self.can_transmit() {
            return Err(pkt);
        }
        let frame_len = pkt.len();
        let mut hdr = [0u8; MAX_HDR];
        let Ok(hdr_len) = self.raw.fill_buffer_header(&mut hdr) else {
            return Err(pkt);
        };
        pkt.push_front(hdr_len).copy_from_slice(&hdr[..hdr_len]);
        // SAFETY: `pkt` is moved into `tx_slots[token]` right below and stays
        // there, untouched, until `poll_transmit` reports this token done.
        let token = match unsafe { self.raw.transmit_begin(pkt.data()) } {
            Ok(t) => t,
            Err(_) => {
                pkt.pull_front(hdr_len);
                return Err(pkt);
            }
        };
        self.tx_inflight_bytes += pkt.len();
        let slot = &mut self.tx_slots[token as usize];
        assert!(slot.is_none(), "virtio-net: tx token {token} reused");
        *slot = Some(pkt);
        self.doorbells.added[usize::from(QUEUE_TX)] = true;
        self.stats.tx_packets += 1;
        self.stats.tx_bytes += frame_len as u64;
        Ok(())
    }

    /// Hand the frames queued by [`Self::transmit`] to the device. Callers
    /// end every batch with it; until then the frames wait in the ring.
    pub fn kick_tx(&mut self) {
        self.doorbells.ring(QUEUE_TX);
    }
}
