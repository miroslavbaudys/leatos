//! virtio-serial (virtio console with `VIRTIO_CONSOLE_F_MULTIPORT`, PCI
//! 1af4:1003 / 1043), only as the QEMU guest agent's channel: Proxmox's
//! default `agent: 1` (`type=virtio`) adds `-device virtio-serial` and a
//! `virtserialport` named `org.qemu.guest_agent.0` (docs/proxmox.md step
//! 4). `virtio-drivers` 0.13's console offers port 0 only, so this driver
//! speaks the multiport control protocol itself (virtio 1.x §5.3.6):
//!
//! - queues: port 0's receive/transmit 0/1, control receive/transmit 2/3,
//!   port n ≥ 1 at 2(n+1) and 2(n+1)+1. Queues are set up for ports
//!   1..=[`PORTS`] (QEMU gives a `virtserialport` the lowest free id ≥ 1:
//!   the agent is port 1 on Proxmox); port 0 (a `virtconsole`) is unused;
//! - the driver sends `DEVICE_READY`; QEMU announces each port
//!   (`PORT_ADD`), the driver answers `PORT_READY`, QEMU names it
//!   (`PORT_NAME`), and for the agent's port the driver sends `PORT_OPEN`
//!   (QEMU passes the host's bytes on only to a port the guest opened).
//!   QEMU's own `PORT_OPEN` says whether the host side (Proxmox's socket)
//!   is connected.
//!
//! Buffers are driver-owned and moved into a slot per descriptor token
//! while the device owns them (as in `virtio_rng`); the `unsafe` here is
//! exactly those add/pop pairs. Doorbells go through the PCI transport (two
//! exits under KVM per kick: fine for the agent's few messages).
//!
//! Interrupts: MSI-X entry 0 for every queue (x86_64), signalling an event
//! `net::qga` waits on; elsewhere polled. The
//! device is reset when [`VirtioSerial`] is dropped, which `net::stack`
//! does through [`crate::net::qga::stop`] before a kexec, a reboot or
//! power-off: buffers the host still owns must not belong to the next
//! kernel.

use crate::mm::dma::DmaHal;
use crate::pci::{Pci, PciDevice};
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use virtio_drivers::queue::VirtQueue;
use virtio_drivers::transport::Transport;
use virtio_drivers::transport::pci::PciTransport;

/// Ports with queues: ids 1..=PORTS.
const PORTS: u32 = 3;
/// Descriptors per queue (each buffer is one descriptor, so tokens are
/// 0..SIZE and index the slots).
const SIZE: usize = 8;
/// Control message buffer: header + a port name.
const CTRL_BUF: usize = 128;
/// Receive buffer per data descriptor.
const RX_BUF: usize = 512;
/// Largest transmit buffer; longer output goes out in pieces.
const TX_CHUNK: usize = 2048;
/// Output not yet handed to the device, at most (a host that stopped
/// reading loses the rest: answers are retried by the host anyway).
const OUT_MAX: usize = 64 * 1024;
/// The guest agent's port name (qemu-server, QEMU's qemu-ga default).
pub const AGENT_PORT: &str = "org.qemu.guest_agent.0";

const CONTROL_RX: u16 = 2;
const CONTROL_TX: u16 = 3;
fn rx_queue(port: u32) -> u16 {
    (2 * (port + 1)) as u16
}

// Control events (virtio 1.x §5.3.6.2).
const DEVICE_READY: u16 = 0;
const DEVICE_ADD: u16 = 1;
const DEVICE_REMOVE: u16 = 2;
const PORT_READY: u16 = 3;
const PORT_OPEN: u16 = 6;
const PORT_NAME: u16 = 7;

bitflags::bitflags! {
    #[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
    struct Features: u64 {
        const MULTIPORT = 1 << 1;
        const VERSION_1 = 1 << 32;
    }
}

/// One virtqueue and the buffers the device owns, by token. `inbound`:
/// the device writes them (receive queues), else it reads them.
struct Ring {
    index: u16,
    queue: VirtQueue<DmaHal, SIZE>,
    slots: [Option<Box<[u8]>>; SIZE],
    inbound: bool,
}

impl Ring {
    fn new(t: &mut PciTransport, index: u16, inbound: bool) -> Result<Self, String> {
        let queue = VirtQueue::new(t, index, false, false).map_err(|e| alloc::format!("queue {index}: {e:?}"))?;
        Ok(Self { index, queue, slots: [const { None }; SIZE], inbound })
    }

    /// Hand `buf` to the device; given back if the ring is full.
    fn post(&mut self, mut buf: Box<[u8]>) -> Result<(), Box<[u8]>> {
        if self.queue.available_desc() == 0 {
            return Err(buf);
        }
        // SAFETY (both arms): `buf` is a heap allocation moved into
        // `self.slots` right below; nothing touches it until `pop` sees this
        // token in the used ring and pops it with the same buffer.
        let token = if self.inbound {
            // SAFETY: as above; the device writes `buf`.
            unsafe { self.queue.add(&[], &mut [&mut buf[..]]) }
        } else {
            // SAFETY: as above; the device reads `buf`.
            unsafe { self.queue.add(&[&buf[..]], &mut []) }
        };
        match token {
            Ok(t) if (t as usize) < SIZE && self.slots[t as usize].is_none() => {
                self.slots[t as usize] = Some(buf);
                Ok(())
            }
            // A token outside the slots cannot happen with one descriptor
            // per buffer; were it to, leak the buffer rather than free memory
            // the device may write.
            Ok(_) => {
                let _ = Box::leak(buf);
                Ok(())
            }
            Err(_) => Err(buf),
        }
    }

    /// A buffer the device has finished with, and the length it wrote.
    fn pop(&mut self) -> Option<(Box<[u8]>, usize)> {
        let token = self.queue.peek_used()?;
        let mut buf = self.slots.get_mut(token as usize)?.take()?;
        // The token and buffer `post` added; the device has put the token in
        // the used ring (`peek_used`), so it is done with `buf`.
        let n = if self.inbound {
            // SAFETY: as above, the same buffer in the same direction.
            unsafe { self.queue.pop_used(token, &[], &mut [&mut buf[..]]) }
        } else {
            // SAFETY: as above, the same buffer in the same direction.
            unsafe { self.queue.pop_used(token, &[&buf[..]], &mut []) }
        };
        let n = n.ok()? as usize;
        let n = n.min(buf.len());
        Some((buf, n))
    }

    fn kick(&self, t: &mut PciTransport) {
        if self.queue.should_notify() {
            t.notify(self.index);
        }
    }
}

struct Port {
    rx: Ring,
    tx: Ring,
}

pub struct VirtioSerial {
    // Declared first: dropped first, which resets the device (PciTransport's
    // Drop) before the buffers it may still reference are freed.
    transport: PciTransport,
    ctrl_rx: Ring,
    ctrl_tx: Ring,
    ports: Vec<Port>,
    /// The agent's port id, once QEMU named it.
    agent: Option<u32>,
    /// The host side of the agent's port is connected.
    host_open: bool,
    /// Control messages waiting for room in the control queue.
    ctrl_out: VecDeque<[u8; 8]>,
    out: VecDeque<u8>,
}

fn ctrl_msg(id: u32, event: u16, value: u16) -> [u8; 8] {
    let mut m = [0; 8];
    m[..4].copy_from_slice(&id.to_le_bytes());
    m[4..6].copy_from_slice(&event.to_le_bytes());
    m[6..].copy_from_slice(&value.to_le_bytes());
    m
}

/// Every virtio console function (multiport or not: [`open`] checks).
pub fn find(pci: &Pci) -> Vec<PciDevice> {
    pci.devices.iter().filter(|d| d.is_virtio_console()).cloned().collect()
}

/// Set the device up: queues, buffers, `DEVICE_READY`. QEMU's port
/// announcements arrive afterwards ([`VirtioSerial::poll`]).
pub fn open(pci: &mut Pci, dev: &PciDevice) -> Result<VirtioSerial, String> {
    pci.disable_intx(dev);
    let mut t = PciTransport::new::<DmaHal, _>(&mut pci.root, dev.df).map_err(|e| alloc::format!("transport: {e:?}"))?;
    let got = t.begin_init(Features::MULTIPORT | Features::VERSION_1);
    if !got.contains(Features::MULTIPORT) {
        return Err("no multiport feature (a plain virtio console)".into());
    }
    // struct virtio_console_config { u16 cols; u16 rows; u32 max_nr_ports; ... }
    let max: u32 = t.read_config_space(4).map_err(|e| alloc::format!("config: {e:?}"))?;
    let ports_n = PORTS.min(max.saturating_sub(1));
    let ctrl_rx = Ring::new(&mut t, CONTROL_RX, true)?;
    let ctrl_tx = Ring::new(&mut t, CONTROL_TX, false)?;
    let mut ports = Vec::new();
    for p in 1..=ports_n {
        let rx = Ring::new(&mut t, rx_queue(p), true)?;
        let tx = Ring::new(&mut t, rx_queue(p) + 1, false)?;
        ports.push(Port { rx, tx });
    }
    t.finish_init();
    let mut s = VirtioSerial {
        transport: t,
        ctrl_rx,
        ctrl_tx,
        ports,
        agent: None,
        host_open: false,
        ctrl_out: VecDeque::new(),
        out: VecDeque::new(),
    };
    for _ in 0..SIZE {
        let _ = s.ctrl_rx.post(vec![0; CTRL_BUF].into_boxed_slice());
    }
    for p in &mut s.ports {
        for _ in 0..SIZE {
            let _ = p.rx.post(vec![0; RX_BUF].into_boxed_slice());
        }
    }
    s.ctrl_rx.kick(&mut s.transport);
    for p in &s.ports {
        p.rx.kick(&mut s.transport);
    }
    s.control(0, DEVICE_READY, 1);
    s.flush_control();
    Ok(s)
}

impl VirtioSerial {
    /// The queues that raise interrupts (MSI-X entry 0): all of them, so
    /// that transmit completions make room for waiting output too.
    pub fn irq_queues(&self) -> Vec<u16> {
        let mut q = vec![CONTROL_RX, CONTROL_TX];
        q.extend((1..=self.ports.len() as u32).flat_map(|p| [rx_queue(p), rx_queue(p) + 1]));
        q
    }

    /// The agent's port id, once QEMU named it (the driver then opened it).
    pub fn agent(&self) -> Option<u32> {
        self.agent
    }

    fn control(&mut self, id: u32, event: u16, value: u16) {
        self.ctrl_out.push_back(ctrl_msg(id, event, value));
    }

    fn flush_control(&mut self) {
        while let Some((_, _)) = self.ctrl_tx.pop() {}
        let mut sent = false;
        while let Some(m) = self.ctrl_out.pop_front() {
            if let Err(_b) = self.ctrl_tx.post(Box::new(m)) {
                self.ctrl_out.push_front(m);
                break;
            }
            sent = true;
        }
        if sent {
            self.ctrl_tx.kick(&mut self.transport);
        }
    }

    /// Handle QEMU's control messages; returns what changed, for the log.
    fn poll_control(&mut self) -> Vec<String> {
        let mut log = Vec::new();
        let mut reposted = false;
        while let Some((buf, n)) = self.ctrl_rx.pop() {
            if n >= 8 {
                let id = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                let event = u16::from_le_bytes([buf[4], buf[5]]);
                let value = u16::from_le_bytes([buf[6], buf[7]]);
                match event {
                    DEVICE_ADD => self.control(id, PORT_READY, 1),
                    PORT_NAME => {
                        let name = &buf[8..n];
                        let name = name.split(|&b| b == 0).next().unwrap_or(&[]);
                        if name == AGENT_PORT.as_bytes() {
                            if id >= 1 && id as usize <= self.ports.len() {
                                self.agent = Some(id);
                                self.control(id, PORT_OPEN, 1);
                                log.push(alloc::format!("{AGENT_PORT} on port {id}"));
                            } else {
                                log.push(alloc::format!("{AGENT_PORT} on port {id}: beyond the {PORTS} ports served"));
                            }
                        }
                    }
                    PORT_OPEN if Some(id) == self.agent => {
                        self.host_open = value != 0;
                        log.push(alloc::format!("host {}", if self.host_open { "connected" } else { "disconnected" }));
                    }
                    DEVICE_REMOVE if Some(id) == self.agent => {
                        self.agent = None;
                        self.host_open = false;
                        log.push("agent port removed".into());
                    }
                    _ => {}
                }
            }
            let _ = self.ctrl_rx.post(buf);
            reposted = true;
        }
        if reposted {
            self.ctrl_rx.kick(&mut self.transport);
        }
        self.flush_control();
        log
    }

    /// Control messages, then the agent's received bytes (appended to
    /// `data`, at most `max`), then pending output. Returns log lines.
    pub fn poll(&mut self, data: &mut Vec<u8>, max: usize) -> Vec<String> {
        let log = self.poll_control();
        // Bytes for ports other than the agent's are dropped (none are opened).
        for (i, p) in self.ports.iter_mut().enumerate() {
            let mine = self.agent == Some(i as u32 + 1);
            let mut reposted = false;
            while data.len() < max || !mine {
                let Some((buf, n)) = p.rx.pop() else { break };
                if mine {
                    data.extend_from_slice(&buf[..n]);
                }
                let _ = p.rx.post(buf);
                reposted = true;
            }
            if reposted {
                p.rx.kick(&mut self.transport);
            }
        }
        self.flush_out();
        log
    }

    /// Queue `bytes` for the agent's port.
    pub fn write(&mut self, bytes: &[u8]) {
        if self.agent.is_none() {
            return;
        }
        let room = OUT_MAX.saturating_sub(self.out.len());
        self.out.extend(&bytes[..bytes.len().min(room)]);
        self.flush_out();
    }

    fn flush_out(&mut self) {
        let Some(id) = self.agent else {
            self.out.clear();
            return;
        };
        let Some(p) = self.ports.get_mut(id as usize - 1) else {
            return;
        };
        while p.tx.pop().is_some() {}
        let mut sent = false;
        while !self.out.is_empty() {
            let n = self.out.len().min(TX_CHUNK);
            let chunk: Box<[u8]> = self.out.iter().take(n).copied().collect();
            if p.tx.post(chunk).is_err() {
                break;
            }
            self.out.drain(..n);
            sent = true;
        }
        if sent {
            p.tx.kick(&mut self.transport);
        }
    }
}
