//! virtio entropy source (PCI 1af4:1005 / 1044): QEMU `-device
//! virtio-rng-pci`, Proxmox `rng0` (docs/proxmox.md step 1). One input to
//! `crate::entropy`, never the only one.
//!
//! **Never waits at use.** Proxmox limits `rng0` to 1 KiB/s by default
//! (`max-bytes=1024,period=1000`), and virtio-drivers' `VirtIORng` only
//! offers a call that spins until the host answers. So this driver keeps
//! one request in flight in a buffer it owns (as `virtio_blk` does): the
//! host fills it whenever it likes, [`VirtioRng::take`] collects a filled
//! buffer and resubmits, and returns nothing while the host is still
//! busy. Only [`probe`] waits, a bounded time at boot, for the first fill.
//! The `unsafe` in this file is exactly the submit/complete pair.
//!
//! A rate-limited host may fill only part of a buffer: those bytes count.
//! Health check on every fill of 8 bytes or more: the bytes must not be all
//! equal, nor repeat the previous fill's start; a failing source is
//! switched off for the boot.
//! No interrupts: completions are polled.

use crate::mm::dma::DmaHal;
use crate::pci::{Pci, PciDevice};
use alloc::boxed::Box;
use alloc::string::String;
use virtio_drivers::device::common::Feature;
use virtio_drivers::queue::VirtQueue;
use virtio_drivers::transport::Transport;
use virtio_drivers::transport::pci::PciTransport;

const QUEUE: u16 = 0;
const QUEUE_SIZE: usize = 2;
/// Bytes per request.
pub const CHUNK: usize = 32;
/// How long [`probe`] waits for the first fill.
const FIRST_FILL_MS: u128 = 200;

type Buf = Box<[u8; CHUNK]>;

/// Bytes from one request: `.0[..len]`.
pub struct Fill(pub [u8; CHUNK], pub usize);

impl Fill {
    pub fn bytes(&self) -> &[u8] {
        &self.0[..self.1]
    }
}

/// Fills shorter than this skip the health check (too few bytes to judge).
const CHECK_MIN: usize = 8;

pub struct VirtioRng {
    transport: PciTransport,
    queue: VirtQueue<DmaHal, QUEUE_SIZE>,
    /// The request the device owns: its token and buffer. Moved out only
    /// when the device returned it ([`Self::take`]).
    inflight: Option<(u16, Buf)>,
    last: [u8; CHUNK],
    bytes: u64,
    failed: Option<String>,
}

/// The device, if present, with its first fill checked (a failed one is
/// returned too, so its state can be reported).
pub fn probe(pci: &mut Pci) -> Option<(VirtioRng, Option<Fill>)> {
    let dev: PciDevice = pci.devices.iter().find(|d| d.is_virtio_rng())?.clone();
    pci.disable_intx(&dev);
    let mut transport = match PciTransport::new::<DmaHal, _>(&mut pci.root, dev.df) {
        Ok(t) => t,
        Err(e) => {
            crate::println!("  virtio-rng      : {} transport failed: {e:?}", dev.df);
            return None;
        }
    };
    transport.begin_init(Feature::VERSION_1);
    let queue = match VirtQueue::new(&mut transport, QUEUE, false, false) {
        Ok(q) => q,
        Err(e) => {
            crate::println!("  virtio-rng      : {} queue failed: {e:?}", dev.df);
            return None;
        }
    };
    transport.finish_init();
    let mut r = VirtioRng {
        transport,
        queue,
        inflight: None,
        last: [0; CHUNK],
        bytes: 0,
        failed: None,
    };
    r.queue.set_dev_notify(false);
    r.submit();
    // The first fill (busy: early boot, no tasks yet).
    let start = crate::timer::uptime();
    let mut first = None;
    while first.is_none() && r.failed.is_none() && r.inflight.is_some() {
        first = r.take();
        if (crate::timer::uptime() - start).as_millis() >= FIRST_FILL_MS {
            break;
        }
    }
    if first.is_none() && r.failed.is_none() {
        r.failed = Some(alloc::format!("no bytes within {FIRST_FILL_MS} ms"));
    }
    crate::println!("  virtio-rng      : {}", dev.df);
    Some((r, first))
}

impl VirtioRng {
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    pub fn failure(&self) -> Option<&str> {
        self.failed.as_deref()
    }

    /// Hand a fresh buffer to the device (if none is in flight).
    fn submit(&mut self) {
        if self.inflight.is_some() || self.failed.is_some() {
            return;
        }
        let mut buf: Buf = Box::new([0; CHUNK]);
        // SAFETY: `buf` is a heap allocation moved into `self.inflight`
        // right below; nothing touches it until `take` sees this token in
        // the used ring and pops it with the same buffer.
        let token = unsafe { self.queue.add(&[], &mut [&mut buf[..]]) };
        match token {
            Ok(t) => {
                self.inflight = Some((t, buf));
                if self.queue.should_notify() {
                    self.transport.notify(QUEUE);
                }
            }
            Err(e) => self.failed = Some(alloc::format!("submit: {e:?}")),
        }
    }

    /// A filled, checked buffer if the device has returned one (then the
    /// next request goes out); `None` while it is busy, or once the source
    /// failed (and from then on).
    pub fn take(&mut self) -> Option<Fill> {
        if self.failed.is_some() || !self.queue.can_pop() {
            return None;
        }
        let (token, mut buf) = self.inflight.take()?;
        // SAFETY: the token and buffer `submit` added; the device has put
        // the token in the used ring (`can_pop`), so it is done with `buf`.
        let n = unsafe { self.queue.pop_used(token, &[], &mut [&mut buf[..]]) };
        let len = match n {
            Ok(n) => (n as usize).min(CHUNK),
            Err(e) => {
                self.failed = Some(alloc::format!("pop: {e:?}"));
                return None;
            }
        };
        let got = &buf[..len];
        if len >= CHECK_MIN {
            if got.iter().all(|&b| b == got[0]) {
                self.failed = Some(alloc::format!("{len} equal bytes ({:#04x})", got[0]));
                return None;
            }
            if self.bytes > 0 && got[..CHECK_MIN] == self.last[..CHECK_MIN] {
                self.failed = Some("a fill repeated the previous one".into());
                return None;
            }
            self.last = *buf;
        }
        self.bytes += len as u64;
        let out = Fill(*buf, len);
        self.submit();
        (len > 0).then_some(out)
    }
}

impl Drop for VirtioRng {
    fn drop(&mut self) {
        // Before `inflight`'s buffer is freed: the device stops using it.
        self.transport.queue_unset(QUEUE);
    }
}
