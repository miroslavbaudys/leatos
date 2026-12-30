//! The QEMU guest agent (docs/proxmox.md step 4) on one of two channels:
//! - Proxmox's default `agent: 1` (`type=virtio`): a virtio-serial port
//!   named `org.qemu.guest_agent.0` (`drivers::virtio_serial`, found by
//!   [`probe`] at boot; MSI-X where the platform has it, else polled);
//! - `agent: 1,type=isa`: an ISA serial port, COM2 next to `serial0`'s
//!   COM1 (`arch::serial2`), used when there is no virtio agent port.
//!
//! The protocol is `crates/proto-qga`; this is the glue in `svc`: the
//! channel's bytes in, the answers out, the router's state through
//! [`proto_qga::Guest`], and `guest-shutdown` as a `mgmt::Action` (the
//! power button's clean path).
//!
//! Only on virtual machines (hardware may have a COM2 with something else
//! on it), and not with `qga=0`. The receive interrupt wakes `svc`;
//! without one the channel is polled with `svc`'s other work.

use crate::drivers::virtio_serial::{self, VirtioSerial};
use crate::net::shared::Shared;
use crate::net::svc::HostIf;
use crate::println;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use alloc::{format, vec};
use proto_qga::{Agent, Event, Guest, Interface, IpAddr};

/// Bytes read per wake-up before `svc` moves on (it comes back at once).
const READ_MAX: usize = 1024;

/// IRQ 3 as `main` routed it (masked), for [`Qga::open`].
static IRQ: spin::Once<Option<(u32, crate::irq::Trigger)>> = spin::Once::new();

/// At boot, with the `BootInfo` (after `irqchip::init`): route COM2's
/// interrupt, masked, where the agent may run.
pub fn prepare(info: &crate::platform::BootInfo) {
    let wanted = info.virtual_machine && !crate::config::qga_off();
    IRQ.call_once(|| if wanted { crate::arch::serial2::irq_setup(info) } else { None });
}

/// The virtio agent channel, once [`probe`] found one. A static so that
/// [`stop`] can reset the device from the datapath before a kexec.
static SERIAL: spin::Mutex<Option<VirtioSerial>> = spin::Mutex::new(None);
/// Its MSI-X event, if it has one.
static SERIAL_EVENT: spin::Once<Option<&'static crate::irq::IrqEvent>> = spin::Once::new();

/// The agent's MSI-X vector: after the NICs' RX and TX vectors
/// (`net::stack::bring_up`; checked there against the vectors there are).
pub const MSI_INDEX: usize = 2 * crate::net::shared::MAX_PORTS;
/// How long [`probe`] waits for QEMU to name the ports.
const NAME_WAIT_MS: u128 = 100;

/// At boot, after the NICs (so the MSI-X vectors are known): the first
/// virtio-serial device with the agent's port, its interrupt delivered to
/// `core` (`svc`'s). Others found are reset again.
pub fn probe(pci: &mut crate::pci::Pci, core: usize) {
    if crate::config::qga_off() || !crate::config::virtual_machine() {
        return;
    }
    for dev in virtio_serial::find(pci) {
        let mut s = match virtio_serial::open(pci, &dev) {
            Ok(s) => s,
            Err(e) => {
                println!("  guest agent     : virtio-serial {}: {e}", dev.df);
                continue;
            }
        };
        // QEMU announces and names the ports in answer to the driver's
        // control messages, during the exits they cause; a bounded wait.
        let start = crate::timer::uptime();
        let mut lines = Vec::new();
        while s.agent().is_none() && (crate::timer::uptime() - start).as_millis() < NAME_WAIT_MS {
            lines.extend(s.poll(&mut Vec::new(), 0));
            core::hint::spin_loop();
        }
        if s.agent().is_none() {
            println!("  guest agent     : virtio-serial {}: no {} port", dev.df, virtio_serial::AGENT_PORT);
            continue; // dropped: reset
        }
        let event = crate::arch::irqchip::msi_vector(MSI_INDEX).and_then(|vector| {
            crate::drivers::virtio_net::route_queues_msix(pci, &dev, &s.irq_queues(), 0).ok()?;
            pci.enable_msix(&dev, 0, vector, core)?;
            let ev = crate::irq::new_event();
            crate::irq::register(vector, |_| {}, ev);
            crate::arch::irqchip::enable(vector, crate::irq::Trigger::Edge);
            Some(ev)
        });
        println!(
            "  guest agent     : virtio-serial {}, {} ({})",
            dev.df,
            lines.join(", "),
            if event.is_some() { "MSI-X" } else { "polled" }
        );
        SERIAL_EVENT.call_once(|| event);
        *SERIAL.lock() = Some(s);
        return;
    }
}

/// Reset the virtio channel (before a kexec, reboot or power-off): no
/// more DMA into this kernel's buffers. The COM2 channel needs nothing.
pub fn stop() {
    drop(SERIAL.lock().take());
}

enum Channel {
    Com2,
    Virtio,
}

pub struct Qga {
    agent: Agent,
    channel: Channel,
    event: Option<&'static crate::irq::IrqEvent>,
    /// COM2: answers the transmitter has not taken (the program on the
    /// host does not read). Nothing more is read until they are gone.
    out: VecDeque<u8>,
}

fn irq_action(_intid: u32) {
    crate::arch::serial2::mask_from_irq();
}

impl Qga {
    /// The channel, if this is a VM with a virtio agent port ([`probe`])
    /// or a UART at COM2 (logged either way).
    pub fn open() -> Option<Self> {
        let info_irq = IRQ.get().copied().flatten();
        if crate::config::qga_off() {
            println!("  guest agent     : off (qga=0)");
            return None;
        }
        if !crate::config::virtual_machine() {
            return None;
        }
        if SERIAL.lock().is_some() {
            return Some(Self {
                agent: Agent::new(),
                channel: Channel::Virtio,
                event: SERIAL_EVENT.get().copied().flatten(),
                out: VecDeque::new(),
            });
        }
        if !crate::arch::serial2::init() {
            println!("  guest agent     : none (no virtio agent port, no UART at COM2)");
            return None;
        }
        let event = info_irq.map(|(intid, trigger)| {
            let ev = crate::irq::new_event();
            crate::irq::register(intid, irq_action, ev);
            crate::arch::irqchip::enable(intid, trigger);
            ev
        });
        crate::arch::serial2::unmask();
        println!(
            "  guest agent     : COM2, {}",
            if event.is_some() { "interrupt" } else { "polled" }
        );
        Some(Self { agent: Agent::new(), channel: Channel::Com2, event, out: VecDeque::new() })
    }

    /// The event that wakes `svc` for received bytes.
    pub fn event(&self) -> Option<&'static crate::irq::IrqEvent> {
        self.event
    }

    /// An answer waits for the transmitter, which raises no interrupt:
    /// come back soon.
    pub fn waiting(&self) -> bool {
        !self.out.is_empty()
    }

    /// Read what arrived, answer it; a shutdown request as an action.
    pub fn step(&mut self, hosts: &[HostIf], sh: &Shared) -> Option<crate::net::mgmt::Action> {
        if let Some(ev) = self.event {
            ev.take();
        }
        let mut data = Vec::new();
        match self.channel {
            Channel::Com2 => {
                crate::arch::serial2::send(&mut self.out);
                if self.waiting() {
                    return None;
                }
                while data.len() < READ_MAX {
                    match crate::arch::serial2::read() {
                        Some(b) => data.push(b),
                        None => break,
                    }
                }
                // Every byte read: the next one raises the interrupt again.
                crate::arch::serial2::unmask();
            }
            Channel::Virtio => {
                let mut serial = SERIAL.lock();
                let s = serial.as_mut()?; // stopped
                for line in s.poll(&mut data, READ_MAX) {
                    println!("  guest agent     : {line}");
                }
                // More waiting than one read takes: come back at once (the
                // device raises no new interrupt for buffers already used).
                // Output without room yet goes out on the transmit
                // completion's interrupt.
                if data.len() >= READ_MAX
                    && let Some(ev) = self.event
                {
                    ev.signal();
                }
            }
        }
        if data.is_empty() {
            return None;
        }
        let mut out = Vec::new();
        let ev = self.agent.feed(&data, &State { hosts, sh }, &mut out);
        match self.channel {
            Channel::Com2 => {
                self.out.extend(&out);
                crate::arch::serial2::send(&mut self.out);
            }
            Channel::Virtio => {
                if let Some(s) = SERIAL.lock().as_mut() {
                    s.write(&out);
                }
            }
        }
        match ev? {
            Event::PowerOff => {
                println!("  guest agent     : guest-shutdown: shutting down");
                Some(crate::net::mgmt::Action::PowerOff)
            }
            Event::Reboot => {
                println!("  guest agent     : guest-shutdown reboot: rebooting");
                Some(crate::net::mgmt::Action::Reboot)
            }
        }
    }
}

struct State<'a> {
    hosts: &'a [HostIf],
    sh: &'a Shared,
}

impl Guest for State<'_> {
    fn host_name(&self) -> String {
        format!("router.{}", crate::config::get().dns.domain)
    }

    fn version(&self) -> (String, String) {
        (env!("CARGO_PKG_VERSION").into(), env!("LEATOS_BUILD").into())
    }

    fn machine(&self) -> &'static str {
        if cfg!(target_arch = "x86_64") { "x86_64" } else { "aarch64" }
    }

    fn time_ns(&self) -> Option<i64> {
        crate::wallclock::now().map(|t| t.0)
    }

    /// One per port (its name, MAC and counters) with the addresses of
    /// every link on it; the WireGuard tunnel as `wg0` while it has any.
    fn interfaces(&self) -> Vec<Interface> {
        let addrs_of = |i: usize| -> Vec<IpAddr> {
            let Some(h) = self.hosts.get(i) else {
                return vec![];
            };
            let mut v: Vec<IpAddr> = h
                .link
                .v4
                .iter()
                .map(|&(a, p)| IpAddr { v6: false, addr: format!("{a}"), prefix: p })
                .collect();
            v.extend(h.link.v6.iter().map(|&(a, p)| IpAddr { v6: true, addr: format!("{a}"), prefix: p }));
            v
        };
        let mut out: Vec<Interface> = self
            .sh
            .ports
            .iter()
            .enumerate()
            .map(|(p, port)| {
                let s = port.snap.lock().stats;
                let addrs = (0..self.sh.links.len())
                    .filter(|&i| self.sh.links[i].port() == Some(p) && self.sh.links[i].is_active())
                    .flat_map(addrs_of)
                    .collect();
                Interface {
                    name: port.name.into(),
                    mac: port.mac,
                    addrs,
                    stats: Some((s.rx_bytes, s.rx_packets, s.tx_bytes, s.tx_packets)),
                }
            })
            .collect();
        let t = self.sh.links.len() - 1; // the tunnel is the last link
        let wg = addrs_of(t);
        if self.sh.links[t].is_active() && !wg.is_empty() {
            out.push(Interface { name: "wg0".into(), mac: [0; 6], addrs: wg, stats: None });
        }
        out
    }
}
