//! The QEMU guest agent (docs/proxmox.md step 4): Proxmox `agent:
//! 1,type=isa` puts its channel on an ISA serial port, COM2 next to
//! `serial0`'s COM1 (`arch::serial2`). The protocol is `crates/proto-qga`;
//! this is the glue in `svc`: the UART's bytes in, the answers out, the
//! router's state through [`proto_qga::Guest`], and `guest-shutdown` as a
//! `mgmt::Action` (the power button's clean path).
//!
//! Only on virtual machines (hardware may have a COM2 with something else
//! on it), and not with `qga=0`. The receive interrupt (ISA IRQ 3) wakes
//! `svc`; without one the channel is polled with `svc`'s other work.

use crate::net::shared::Shared;
use crate::net::svc::HostIf;
use crate::println;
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

pub struct Qga {
    agent: Agent,
    event: Option<&'static crate::irq::IrqEvent>,
}

fn irq_action(_intid: u32) {
    crate::arch::serial2::mask_from_irq();
}

impl Qga {
    /// The channel, if this is a VM with a UART at COM2 (logged either way).
    pub fn open() -> Option<Self> {
        let info_irq = IRQ.get().copied().flatten();
        if crate::config::qga_off() {
            println!("  guest agent     : off (qga=0)");
            return None;
        }
        if !crate::config::virtual_machine() {
            return None;
        }
        if !crate::arch::serial2::init() {
            println!("  guest agent     : none (no UART at COM2: Proxmox agent: 1,type=isa)");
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
        Some(Self { agent: Agent::new(), event })
    }

    /// The event that wakes `svc` for received bytes.
    pub fn event(&self) -> Option<&'static crate::irq::IrqEvent> {
        self.event
    }

    /// Read what arrived, answer it; a shutdown request as an action.
    pub fn step(&mut self, hosts: &[HostIf], sh: &Shared) -> Option<crate::net::mgmt::Action> {
        if let Some(ev) = self.event {
            ev.take();
        }
        let mut data = Vec::new();
        while data.len() < READ_MAX {
            match crate::arch::serial2::read() {
                Some(b) => data.push(b),
                None => break,
            }
        }
        // Every byte read: the next one raises the interrupt again.
        crate::arch::serial2::unmask();
        if data.is_empty() {
            return None;
        }
        let mut out = Vec::new();
        let ev = self.agent.feed(&data, &State { hosts, sh }, &mut out);
        crate::arch::serial2::write(&out);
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
