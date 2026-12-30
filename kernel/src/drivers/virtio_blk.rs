//! virtio-blk (PCI): the store disk in QEMU and on Proxmox's `virtio0`
//! (docs/config-and-storage.md §7), requests on a queue of its own (virtio
//! 1.x §5.2): `virtio-drivers`' `VirtIOBlk` offers flush only as a call that
//! spins until the host is done, and its fsync may take many seconds.
//!
//! **One request in flight, owned by the driver.** A request's buffers
//! (header, data, status byte) are heap allocations moved into
//! [`VirtioBlk::inflight`] when the request is submitted and moved out only
//! when the device reports it done. Moving the driver, dropping an async
//! caller or giving a request up therefore never frees or moves memory the
//! device may still access. The `unsafe` in this file is exactly the
//! submit/complete pairs of that protocol.
//!
//! **Never blocks a core:** every request, a flush too, yields to the
//! executor between polls (the store runs in the services task,
//! `Priority::Service`).
//!
//! **A host whose storage hangs** answers late or never: after
//! [`super::VIRTIO_ANSWER`] the request fails ([`Error::NoAnswer`]), and so
//! does every later one at once until the device has returned it. No reset:
//! QEMU waits in it for the request, with the whole machine.
//!
//! No interrupts: completions are polled.

use crate::mm::dma::DmaHal;
use crate::pci::{Pci, PciDevice};
use crate::timer::Instant;
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use virtio_drivers::queue::VirtQueue;
use virtio_drivers::transport::Transport;
use virtio_drivers::transport::pci::PciTransport;

/// Largest single request, in sectors (64 KiB). Callers split larger I/O.
pub const MAX_REQUEST_SECTORS: usize = 128;
const SECTOR_SIZE: usize = 512;
const QUEUE: u16 = 0;
const QUEUE_SIZE: usize = 16;
/// `virtio_blk_req` before the data: type, reserved, sector.
const REQ_LEN: usize = 16;

const T_IN: u32 = 0;
const T_OUT: u32 = 1;
const T_FLUSH: u32 = 4;
const S_OK: u8 = 0;

bitflags::bitflags! {
    #[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
    struct Features: u64 {
        const RO = 1 << 5;
        const FLUSH = 1 << 9;
        const VERSION_1 = 1 << 32;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Transport,
    Device,
    /// Request outside the disk, empty, larger than
    /// [`MAX_REQUEST_SECTORS`], or not whole sectors.
    BadRequest,
    ReadOnly,
    /// The device reported an error status.
    Io,
    /// The host has not answered this request in time, or still not an
    /// earlier one.
    NoAnswer,
}

struct Inflight {
    token: u16,
    kind: u32,
    req: Box<[u8; REQ_LEN]>,
    status: Box<[u8; 1]>,
    data: Vec<u8>,
}

pub struct VirtioBlk {
    // Declared first: dropped first. PciTransport's drop resets the
    // device, so it stops using `inflight`'s buffers before they are freed.
    transport: PciTransport,
    queue: VirtQueue<DmaHal, QUEUE_SIZE>,
    inflight: Option<Inflight>,
    sectors: u64,
    features: Features,
}

impl VirtioBlk {
    pub fn new(pci: &mut Pci, dev: &PciDevice) -> Result<Self, Error> {
        let mut t = PciTransport::new::<DmaHal, _>(&mut pci.root, dev.df).map_err(|_| Error::Transport)?;
        let features = t.begin_init(Features::all());
        // The capacity, in two halves (virtio 1.x §4.1.3.1).
        let half = |at| t.read_config_space::<u32>(at).map(u64::from).map_err(|_| Error::Device);
        let sectors = half(0)? | half(4)? << 32;
        let mut queue = VirtQueue::new(&mut t, QUEUE, false, false).map_err(|_| Error::Device)?;
        t.finish_init();
        queue.set_dev_notify(false); // polled
        Ok(Self { transport: t, queue, inflight: None, sectors, features })
    }

    /// Disk size in 512-byte sectors.
    pub fn capacity(&self) -> u64 {
        self.sectors
    }

    pub fn readonly(&self) -> bool {
        self.features.contains(Features::RO)
    }

    fn check(&self, lba: u64, len: usize) -> Result<(), Error> {
        let sectors = len / SECTOR_SIZE;
        let ok = len > 0
            && len.is_multiple_of(SECTOR_SIZE)
            && sectors <= MAX_REQUEST_SECTORS
            && lba.checked_add(sectors as u64).is_some_and(|end| end <= self.sectors);
        if ok { Ok(()) } else { Err(Error::BadRequest) }
    }

    /// `data`: what to write, room for what is read, or empty.
    fn submit(&mut self, kind: u32, lba: u64, data: Vec<u8>) -> Result<(), Error> {
        if self.inflight.is_some() && self.poll().is_none() {
            return Err(Error::NoAnswer);
        }
        let mut req = Box::new([0u8; REQ_LEN]);
        req[..4].copy_from_slice(&kind.to_le_bytes());
        req[8..].copy_from_slice(&lba.to_le_bytes());
        let mut f = Inflight { token: 0, kind, req, status: Box::new([0xff]), data };
        f.token = {
            let (req, status, data): (&[u8], &mut [u8], &mut [u8]) = (&f.req[..], &mut f.status[..], &mut f.data[..]);
            match kind {
                // SAFETY: `req`, `data` and `status` are heap allocations moved
                // into `self.inflight` right below; nothing touches them until
                // `poll` sees this token in the used ring and pops it with the
                // same buffers in the same order.
                T_IN => unsafe { self.queue.add(&[req], &mut [data, status]) },
                // SAFETY: as above; the device reads `data`.
                T_OUT => unsafe { self.queue.add(&[req, &*data], &mut [status]) },
                // SAFETY: as above, without data.
                _ => unsafe { self.queue.add(&[req], &mut [status]) },
            }
        }
        .map_err(|_| Error::Device)?;
        self.inflight = Some(f);
        super::virtio_kick(&self.queue, &mut self.transport, QUEUE);
        Ok(())
    }

    /// The submitted request's result once the device finished it: the
    /// data read (or the written buffer, handed back).
    fn poll(&mut self) -> Option<Result<Vec<u8>, Error>> {
        let token = self.inflight.as_ref()?.token;
        if self.queue.peek_used() != Some(token) {
            return None;
        }
        let mut f = self.inflight.take()?;
        let done = {
            let (req, status, data): (&[u8], &mut [u8], &mut [u8]) = (&f.req[..], &mut f.status[..], &mut f.data[..]);
            match f.kind {
                // SAFETY: the same buffers `submit` added for this token, in
                // the same order; the device has returned the token.
                T_IN => unsafe { self.queue.pop_used(token, &[req], &mut [data, status]) },
                // SAFETY: as above.
                T_OUT => unsafe { self.queue.pop_used(token, &[req, &*data], &mut [status]) },
                // SAFETY: as above.
                _ => unsafe { self.queue.pop_used(token, &[req], &mut [status]) },
            }
        };
        Some(if done.is_ok() && f.status[0] == S_OK { Ok(f.data) } else { Err(Error::Io) })
    }

    async fn request(&mut self, kind: u32, lba: u64, data: Vec<u8>) -> Result<Vec<u8>, Error> {
        self.submit(kind, lba, data)?;
        let since = Instant::now();
        loop {
            if let Some(r) = self.poll() {
                return r;
            }
            if since.elapsed() >= super::VIRTIO_ANSWER {
                return Err(Error::NoAnswer);
            }
            crate::executor::yield_now().await;
        }
    }

    pub async fn read(&mut self, lba: u64, sectors: usize) -> Result<Vec<u8>, Error> {
        self.check(lba, sectors.saturating_mul(SECTOR_SIZE))?;
        self.request(T_IN, lba, vec![0; sectors * SECTOR_SIZE]).await
    }

    pub async fn write(&mut self, lba: u64, data: Vec<u8>) -> Result<(), Error> {
        if self.readonly() {
            return Err(Error::ReadOnly);
        }
        self.check(lba, data.len())?;
        self.request(T_OUT, lba, data).await.map(drop)
    }

    /// Make completed writes durable (nothing to do on a disk without a
    /// cache of its own to flush).
    pub async fn flush(&mut self) -> Result<(), Error> {
        if !self.features.contains(Features::FLUSH) {
            return Ok(());
        }
        self.request(T_FLUSH, 0, Vec::new()).await.map(drop)
    }
}
