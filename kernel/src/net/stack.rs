//! Ports and the datapath task.
//!
//! - Ports: `wan0`, then the LAN ports `lan0`.. (virtio-net or igb NICs in
//!   PCI order, or pinned by MAC; at most `shared::MAX_PORTS`).
//! - [`bring_up`] creates per port: the NIC ([`Port`], datapath-owned), the
//!   qdisc and `local_rx` queue (`net::shared::PortShared`), and the router
//!   stack's view of each link (`net::svc::HostIf`, services-owned).
//! - [`run_dir`], the datapath direction tasks (`Priority::Datapath`):
//!   `dp_down` receives on the WAN and sends on the LAN ports, `dp_up` the
//!   reverse ([`PortSet`]; on cores as [`layout`] says). NIC RX →
//!   `net::datapath` (forward / local / drop) → qdiscs → NIC TX. The
//!   router's own stack and services run in `net::svc::run`
//!   (`Priority::Service`), so they never delay forwarding by more than
//!   one of their polls.
//!
//! Interrupts work NAPI-style: an interrupt is masked (by the device itself, or
//! for GENET's line by the IRQ action); this task wakes, polls until idle,
//! and unmasks.

use crate::drivers::{self, Nic};
use crate::irq::{self, IrqEvent, Trigger};
use crate::net::datapath::{self, Datapath};
use crate::net::device::{Aqm, PortQdisc};
use crate::net::mgmt::Action;
use crate::net::shared::{self, CTRL_RX_MAX, LinkShared, PortShared, PortSnap, Shared};
use core::net::{Ipv4Addr, Ipv6Addr};
use crate::net::svc::HostIf;
use crate::config::{PORT_NAMES, schema};
use crate::pci::{Pci, PciDevice};
use crate::{arch, println, timer};
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use core::task::{Context, Poll};
use core::time::Duration;
use spin::Mutex;

/// Qdisc hard limits, per port egress and for the WAN ingress stage
/// (shared by all flows): `config::Qos::queue_pkts` packets (default
/// `config::QUEUE_PACKETS`), and at most that many full frames. The AQM
/// keeps standing queues near 5 ms; the limits only bound bursts. Full
/// queues draw on the packet pool (`net_pool_size`); when it runs dry the
/// NICs drop at RX, never grow it.
const FRAME: usize = 1514;
/// A shaped queue's byte limit follows its rate (`shaping.queue_ms`,
/// `config::Qos::queue_limit`), between this floor (bursts at very low
/// rates) and the ceiling.
const QDISC_MIN_BYTES: usize = 16 * FRAME;

/// The byte limit of a queue shaped at `rate` (unshaped: the ceiling).
fn queue_bytes(qos: &crate::config::Qos, rate: Option<qdisc::shaper::Rate>) -> usize {
    qos.queue_limit(rate, QDISC_MIN_BYTES, qos.queue_pkts * FRAME)
}

/// For the qos log lines: the limit and how long a full queue waits.
fn describe_limit(bytes: usize, rate: Option<qdisc::shaper::Rate>) -> alloc::string::String {
    match rate {
        Some(r) => alloc::format!(
            "queue {} KiB ({} ms)",
            bytes / 1024,
            (bytes as u64 * 8 * 1000) / r.bits_per_sec.max(1)
        ),
        None => alloc::format!("queue {} KiB", bytes / 1024),
    }
}

fn cidr(n: &crate::config::Lan) -> alloc::string::String {
    alloc::format!("{}/{}", n.addr, n.prefix)
}

/// Times a direction task found a port's NIC lock held by the other
/// direction (`[rx side, tx side]`), and the nanoseconds it spun for it.
pub static NIC_LOCK_WAITS: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
pub static NIC_LOCK_WAIT_NS: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

/// Lock a port's NIC, counting contention ([`NIC_LOCK_WAITS`]; `side` 0 =
/// receiving, 1 = transmitting).
fn lock_nic<T>(m: &Mutex<T>, side: usize) -> spin::MutexGuard<'_, T> {
    if let Some(g) = m.try_lock() {
        return g;
    }
    let t0 = datapath::now_ns();
    let g = m.lock();
    NIC_LOCK_WAITS[side].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    NIC_LOCK_WAIT_NS[side].fetch_add(datapath::now_ns() - t0, core::sync::atomic::Ordering::Relaxed);
    g
}

/// Per-port variation for the AQM's random seed.
fn mac_seed(mac: &[u8; 6]) -> u64 {
    mac.iter().fold(0, |a, &b| a << 8 | b as u64)
}

/// The datapath's half of a port: the NIC and its interrupt. Shared by the
/// two direction tasks (one receives on it, the other transmits), so the
/// NIC is locked; `None` once the NICs were stopped for a reboot/upgrade.
/// Lock order: NIC, then the datapath, then a qdisc (never the reverse).
pub struct Port {
    pub name: &'static str,
    pub dev: Mutex<Option<Nic>>,
    /// Last known link state (up, Mbit/s, full duplex), if the NIC reports one.
    pub link: Mutex<Option<(bool, u32, bool)>>,
    irq: Option<PortIrq>,
    /// TX completions on their own vector (igb MSI-X), delivered to the
    /// core that transmits on this port and armed only while it is blocked.
    tx_irq: Option<PortIrq>,
    /// The last flush left packets waiting for room in the NIC. Written and
    /// read with `dev` locked, so a flush that finds no room and the receive
    /// side's look at it cannot miss each other.
    tx_blocked: AtomicBool,
}

#[derive(Clone, Copy)]
struct PortIrq {
    intid: u32,
    ev: &'static IrqEvent,
    /// The device masks itself when it fires and is re-armed through the
    /// NIC (`Nic::unmask_irq`), not at the interrupt controller.
    self_mask: bool,
}

/// `vlan 848 (pcp 0)` for a port's tag.
pub fn vlan_text(tci: u16) -> alloc::string::String {
    alloc::format!("vlan {} (pcp {})", tci & 0x0fff, tci >> 13)
}

/// IRQ context: mask the device's level-triggered line (GENET) until the
/// network task has drained it.
fn mask_line(intid: u32) {
    arch::irqchip::disable(intid);
}

/// IRQ context, for a device that masked itself (`Nic::self_masking`):
/// nothing to touch, the event is signalled by `irq::dispatch`.
fn device_masked(_intid: u32) {}

/// Where the network tasks run (docs/smp.md): with two ports one datapath
/// task per direction, on their own cores when there are 3+, and the
/// services on the next core. The control task `dp_ctl` is always on core
/// 0 (its action path parks the other cores: x86_64 sends them INIT, which
/// would reset the boot core); with a core to spare (4+ with LAN ports) it
/// has core 0 to itself and the others move up one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// `dp_ctl`: control messages, housekeeping, the link poll (core 0).
    pub ctl: usize,
    /// `dp_down` (WAN RX → LAN TX), or the single task with one port.
    pub down: usize,
    /// `dp_up` (LAN RX → WAN TX).
    pub up: usize,
    pub svc: usize,
}

impl Layout {
    /// A core no network task is pinned to (the benchmarks hold theirs
    /// for their whole run), or `None` when every core has one.
    pub fn spare(&self, cores: usize) -> Option<usize> {
        (0..cores).rev().find(|&c| ![self.ctl, self.down, self.up, self.svc].contains(&c))
    }
}

pub fn layout(ports: usize, cores: usize) -> Layout {
    // The cores the datapath directions and the services want; a core
    // beyond those goes to `dp_ctl` (core 0), the rest shift up one.
    let want = if ports >= 2 { 3 } else { 2 };
    let base = match (ports >= 2, cores) {
        (_, 0 | 1) => Layout { ctl: 0, down: 0, up: 0, svc: 0 },
        (true, 2) | (false, _) => Layout { ctl: 0, down: 0, up: 0, svc: 1 },
        (true, _) => Layout { ctl: 0, down: 0, up: 1, svc: 2 },
    };
    if cores > want && crate::config::ctl_core() {
        Layout { ctl: 0, down: base.down + 1, up: base.up + 1, svc: base.svc + 1 }
    } else {
        base
    }
}

/// Bring up the supported NICs (the DTB's, then PCI order), at most
/// [`shared::MAX_PORTS`]: first = WAN (`wan0`), then the LAN ports
/// (`lan0`, `lan1`, ..: `config::PORT_NAMES`); a NIC past the cap is
/// logged, not used.
/// A NIC found at bring-up: on PCI, or from the DTB (no PCI device).
struct Found {
    /// The PCI address, or the register base.
    label: alloc::string::String,
    name: &'static str,
    /// Its level-triggered line, for a NIC that is not on PCI.
    line: Option<u32>,
    pci: Option<PciDevice>,
    nic: Option<Nic>,
}

/// WAN egress is shaped at the upload rate; the download in the WAN
/// ingress stage (`Shared::ingress`), so LAN egress is unshaped and
/// traffic between networks runs at the line rate (`shape_ingress=0`:
/// LAN egress at the download rate instead).
/// Links: the WAN on the first, one per network (`config::networks`),
/// each on its LAN port. Returns the datapath's ports, the services' router-stack
/// interfaces (one per link) and the shared state (`None` without NICs).
pub fn bring_up(
    mut pci: Option<&mut Pci>,
    genet: Option<crate::platform::GenetInfo>,
    qos: &crate::config::Qos,
) -> Option<(&'static [Port], Vec<HostIf>, &'static Shared)> {
    let devs: Vec<_> = pci
        .as_deref()
        .map(|p| p.devices.iter().filter(|d| drivers::is_nic(d)).cloned().collect())
        .unwrap_or_default();
    let mut ports = Vec::new();
    let mut shared_ports = Vec::new();
    let mut links = Vec::new();
    let mut hosts = Vec::new();
    // Every supported NIC first: its MAC decides its port (ports by MAC,
    // `[port.<name>] mac`, `schema::assign_ports`; without pins this order).
    // The DTB's NIC (the Pi's GENET), then PCI NICs in PCI order: a card put
    // into the Pi's slot does not move the WAN.
    let mut found: Vec<Found> = Vec::new();
    if let Some(g) = genet {
        match Nic::genet(&g) {
            Ok(dev) => found.push(Found {
                label: alloc::format!("{:#x}", g.regs.0),
                name: "GENET",
                line: Some(g.intid),
                pci: None,
                nic: Some(dev),
            }),
            Err(e) => println!("  net             : GENET {:#x} init failed: {e}", g.regs.0),
        }
    }
    if let Some(pci) = pci.as_deref_mut() {
        for d in &devs {
            match Nic::new(pci, d) {
                Ok(dev) => found.push(Found {
                    label: alloc::format!("{}", d.df),
                    name: d.name(),
                    line: None,
                    pci: Some(d.clone()),
                    nic: Some(dev),
                }),
                Err(e) => println!("  net             : NIC {} ({}) init failed: {e:?}", d.df, d.name()),
            }
        }
    }
    let macs: Vec<schema::Mac> =
        found.iter().map(|f| schema::Mac(f.nic.as_ref().map_or([0; 6], |n| n.mac()))).collect();
    let plan = schema::assign_ports(&macs, &crate::config::get().port_pins());
    for note in &plan.notes {
        match *note {
            schema::PinNote::Missing { port, mac } => println!(
                "  net {}       : no NIC with mac {mac} (port.{}.mac): the next NIC in PCI order",
                PORT_NAMES[port], PORT_NAMES[port]
            ),
            schema::PinNote::PastPorts { port, nic } => println!(
                "  net             : NIC {} pinned to {}, but there are only {} ports: placed in PCI order",
                found[nic].label,
                PORT_NAMES[port],
                plan.nics.len()
            ),
        }
    }
    for &k in &plan.unused {
        let f = &mut found[k];
        println!("  net             : NIC {} ({}) not used (at most {} ports)", f.label, f.name, shared::MAX_PORTS);
        // Stops its DMA (igb resets it; virtio unsets its queues).
        drop(f.nic.take());
    }
    let lay = layout(plan.nics.len(), crate::smp::online());
    for (i, &k) in plan.nics.iter().enumerate() {
        let f = &mut found[k];
        let (label, line, pdev) = (f.label.clone(), f.line, f.pci.clone());
        let Some(mut dev) = f.nic.take() else { continue };
        // Interrupts go to the core of the task that receives on this port.
        let rx_core = if i == 0 { lay.down } else { lay.up };
        let tx_core = if i == 0 { lay.up } else { lay.down };
        let name = PORT_NAMES[i];
        let mac = dev.mac();
        crate::entropy::mix(&mac);
        let rate = qos.port_rate(i == 0);
        let ecn = if i == 0 { qos.ecn_up } else { qos.ecn_down };
        let limit = queue_bytes(qos, rate);
        let mut aqm = Aqm::new(
            qos,
            ecn,
            i == 0 && qos.ack_filter,
            qos.queue_pkts,
            limit,
            timer::ticks() ^ mac_seed(&mac),
        );
        aqm.set_packet_time_ns(qos.packet_time_ns(i == 0));
        aqm.set_flow_limit(qos.limits_flows(i == 0));
        let desc = aqm.describe(ecn);
        let qdisc = PortQdisc::new(aqm, rate);
        let lim = describe_limit(limit, rate);
        match rate {
            Some(r) => println!(
                "  qos {name}       : shaped {} kbit/s ({}), overhead {} B, {lim}, {desc}",
                r.bits_per_sec / 1000,
                if i == 0 { "upload" } else { "download" },
                r.overhead,
            ),
            None => println!("  qos {name}       : unshaped, {lim}, {desc}"),
        }
        let pppoe = i == 0 && crate::config::pppoe().is_some();
        let port = PortShared {
            name,
            model: dev.model(),
            mac,
            qdisc: Mutex::new(qdisc),
            snap: Mutex::new(PortSnap::default()),
            rates: shared::RateRing::new(),
            vlan: PortShared::vlan_atomic(if i == 0 { crate::config::wan_tci() } else { None }),
            pppoe_mode: AtomicBool::new(pppoe),
            pppoe_session: AtomicU64::new(0),
            mtu: AtomicU32::new(u32::from(fwd::forwarder::DEFAULT_MTU)),
            ctrl_rx: Mutex::new(VecDeque::with_capacity(CTRL_RX_MAX)),
            rx_moderation_us: AtomicU32::new(crate::config::rx_moderation_us(name)),
            tx_moderation_us: AtomicU32::new(crate::config::tx_moderation_us(name)),
        };
        // The port's links, each with its router-stack interface.
        let port_ix = i;
        if i == 0 {
            let link = LinkShared::new(port_ix, true);
            let ip_only = crate::config::wan_ip_only(&crate::config::wan_link());
            link.set_ip_only(ip_only);
            hosts.push(HostIf::new(port.mac, ip_only, port.mtu()));
            links.push(link);
        } else if i == shared::FIRST_LAN_PORT {
            // Every network slot, with an interface without addresses (on
            // lan0 until a network places it); `set_host_addrs` gives the
            // config's networks their addresses and port MACs.
            for _ in 0..shared::MAX_NET_LINKS {
                let link = LinkShared::new(port_ix, false);
                let ip_only = true;
                link.set_ip_only(ip_only);
                links.push(link);
                hosts.push(HostIf::new(port.mac, ip_only, port.mtu()));
            }
        }
        // MSI-X, or the line of a NIC that is not on PCI.
        let msix = arch::irqchip::msi_vector(i).and_then(|vector| {
            let (pci, d) = (pci.as_deref_mut()?, pdev.as_ref()?);
            dev.prepare_msix(pci, d).ok()?;
            pci.enable_msix(d, 0, vector, rx_core)?;
            Some((vector, Trigger::Edge, " (MSI-X)"))
        });
        let line = msix.or_else(|| line.map(|intid| (intid, Trigger::Level, "")));
        // TX completions on MSI-X entry 1, to the transmitting core.
        let tx_irq = line
            .filter(|&(_, trigger, _)| trigger == Trigger::Edge && dev.has_tx_vector())
            .and_then(|_| {
                let intid = arch::irqchip::msi_vector(i + shared::MAX_PORTS)?;
                let (pci, d) = (pci.as_deref_mut()?, pdev.as_ref()?);
                pci.enable_msix(d, 1, intid, tx_core)?;
                let ev = irq::new_event();
                irq::register(intid, device_masked, ev);
                Some(PortIrq { intid, ev, self_mask: true })
            });
        let irq = line.map(|(intid, trigger, kind)| {
            let ev = irq::new_event();
            // The device first (the line / MSI-X entry is still masked), so
            // the action can depend on how it masks.
            dev.enable_irq(
                tx_irq.is_some(),
                crate::config::rx_moderation_us(name),
                crate::config::tx_moderation_us(name),
            );
            let self_mask = dev.self_masking();
            irq::register(intid, if self_mask { device_masked } else { mask_line }, ev);
            arch::irqchip::enable(intid, trigger);
            (PortIrq { intid, ev, self_mask }, kind)
        });
        if let Some(t) = tx_irq {
            arch::irqchip::enable(t.intid, Trigger::Edge); // the device keeps it masked
        }
        println!(
            "  net {name}       : {} {} mac {} {}",
            dev.model(),
            label,
            shared::mac_text(&mac),
            match irq {
                Some((irq, kind)) => {
                    let mut s = alloc::format!("intid {}{kind}", irq.intid);
                    if let Some(t) = tx_irq {
                        s += &alloc::format!(", tx intid {}", t.intid);
                    }
                    if let Some(us) = dev.rx_moderation_us() {
                        s += &alloc::format!(", rx moderation {us} us");
                    }
                    s
                }
                None => alloc::string::String::from("(no irq: polling)"),
            }
        );
        if let Some(tci) = port.vlan() {
            println!("  net {name}       : {}", vlan_text(tci));
        }
        if pppoe {
            println!("  net {name}       : PPPoE");
        }
        ports.push(Port {
            name,
            dev: Mutex::new(Some(dev)),
            irq: irq.map(|(i, _)| i),
            tx_irq,
            tx_blocked: AtomicBool::new(false),
            link: Mutex::new(None),
        });
        shared_ports.push(port);
    }
    if ports.is_empty() {
        return None;
    }
    // The tunnel's link, last (docs/wireguard.md §2): no port, no link
    // layer, inactive until WireGuard is implemented (M12 step 4).
    links.push(LinkShared::tunnel());
    hosts.push(HostIf::new([0; 6], false, proto_wg::DEFAULT_MTU));
    // Networks on ports this machine lacks are left out from here on.
    crate::config::set_ports(shared_ports.len(), shared_ports.first().map_or([0; 6], |p| p.mac));
    let nets = crate::config::networks();
    let (_, placed, _) = place_networks(&[]);
    set_host_addrs(&mut hosts, &nets, &placed, &port_macs(&shared_ports));
    log_networks(&nets);
    let ingress = ingress_qdisc(qos);
    log_ingress(qos, ingress.rate(), None);
    Some((
        alloc::boxed::Box::leak(ports.into_boxed_slice()),
        hosts,
        shared::init(shared_ports, links, ingress),
    ))
}

/// The WAN ingress stage: the download's CAKE (ECN as on the download),
/// shaped in ingress mode (drops and bypassing traffic count against the
/// rate: `qdisc::shaper`).
fn ingress_qdisc(qos: &crate::config::Qos) -> PortQdisc {
    let aqm = Aqm::new(
        qos,
        qos.ecn_down,
        false,
        qos.queue_pkts,
        queue_bytes(qos, qos.ingress_rate()),
        timer::ticks() ^ 0x1a9e_55c0_de0f_0001,
    );
    let mut q = PortQdisc::ingress(aqm, qos.ingress_rate());
    q.set_failsafe(qos.ingress_failsafe);
    q
}

/// The boot log line for the ingress stage; `what` = "queue kept" or the
/// new AQM after a live change.
fn log_ingress(qos: &crate::config::Qos, rate: Option<qdisc::shaper::Rate>, what: Option<&str>) {
    let now = if what.is_some() { "now " } else { "" };
    match rate {
        Some(r) => println!(
            "  qos ingress    : {now}shaped {} kbit/s (download), overhead {} B, {}, {}",
            r.bits_per_sec / 1000,
            r.overhead,
            describe_limit(queue_bytes(qos, rate), rate),
            what.unwrap_or("CAKE in ingress mode")
        ),
        None if !qos.ingress => println!("  qos ingress    : off (shape_ingress=0: download shaped on lan0)"),
        None => println!("  qos ingress    : {now}unshaped (no download rate)"),
    }
}

/// Wait until any of `events` fires or the sleep ends.
///
/// Always returns to the executor at least once, even when an event has
/// already fired: a task looping on events that never stop (both
/// directions under load kick each other) would otherwise never end its
/// poll, and the other tasks on its core (the `watchdog`) would starve
/// (the watchdog rebooted the router after 5 s, `LAB_BIDIR`).
pub struct WaitAny<'a> {
    events: &'a [&'static IrqEvent],
    sleep: timer::Sleep,
    yielded: bool,
}

impl<'a> WaitAny<'a> {
    pub fn new(events: &'a [&'static IrqEvent], sleep: timer::Sleep) -> Self {
        Self { events, sleep, yielded: false }
    }
}

impl Future for WaitAny<'_> {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut ready = false;
        for ev in self.events {
            // Non-consuming, and no early return: every event gets the waker,
            // and the main loop still sees (and handles) the fired flags.
            ready |= ev.poll_fired(cx).is_ready();
        }
        if !(ready || Pin::new(&mut self.sleep).poll(cx).is_ready()) {
            self.yielded = true;
            return Poll::Pending;
        }
        if !self.yielded {
            // Ready at once: let the core's other ready tasks run first.
            self.yielded = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Poll::Ready(())
    }
}

/// A set of ports (bit `i` = port `i`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortSet(pub u8);

// The limits the port cap does not size itself (docs/dynamic-ports.md
// §5): a port per bit of `PortSet`, and an RX and a TX MSI-X vector per
// port (`bring_up`: `i`, `i + MAX_PORTS`) where the platform has MSI-X.
const _: () = assert!(shared::MAX_PORTS <= u8::BITS as usize, "PortSet is a u8");
const _: () = assert!(
    msi_fits(arch::irqchip::MSI_VECTOR_COUNT, 2 * shared::MAX_PORTS + 1),
    "an RX and a TX MSI-X vector per port, and the guest agent's (`net::qga::MSI_INDEX`)"
);

/// `need` MSI-X vectors fit in `have` (0 = no MSI-X: polled, no limit here).
const fn msi_fits(have: usize, need: usize) -> bool {
    have == 0 || need <= have
}

impl PortSet {
    pub fn one(i: usize) -> Self {
        Self(1 << i)
    }

    /// Ports `from..to`.
    pub fn range(from: usize, to: usize) -> Self {
        Self((from..to).fold(0, |m, i| m | 1 << i))
    }

    pub fn has(self, i: usize) -> bool {
        i < 8 && self.0 & (1 << i) != 0
    }

    pub fn iter(self) -> impl Iterator<Item = usize> {
        (0..8).filter(move |&i| self.has(i))
    }
}

/// One direction of the datapath: receive on the ports `rx`, forward,
/// transmit the queues of the ports `tx` (download = WAN → the LAN ports,
/// upload = the LAN ports → WAN; one task for both when there is a single
/// port). Control messages, housekeeping and the link poll are
/// [`run_ctl`]'s.
#[derive(Clone, Copy)]
pub struct Dir {
    pub rx: PortSet,
    pub tx: PortSet,
}

/// The forwarding state both directions share (locked inside, per shard
/// and per port; see `net::datapath`).
pub type SharedDatapath = &'static Datapath;

/// Apply new shaping settings without a restart. Rate and overhead change
/// in place (the queue is kept); another AQM, fairness mode or ECN setting
/// rebuilds the port's qdisc (and the ingress stage's), dropping the
/// packets queued in it (a few milliseconds' worth when it is shaped).
pub fn apply_qos(sh: &Shared, old: &crate::config::Qos, new: &crate::config::Qos) {
    {
        let rebuild = old.aqm != new.aqm || old.isolation != new.isolation || old.ecn_down != new.ecn_down;
        let what = if rebuild {
            let fresh = ingress_qdisc(new);
            let desc = fresh.inner().describe(new.ecn_down);
            // The old queue and its packets drop here, under the lock.
            *sh.ingress.lock() = fresh;
            desc
        } else {
            let mut q = sh.ingress.lock();
            q.set_rate(new.ingress_rate());
            q.inner_mut().set_limit_bytes(queue_bytes(new, new.ingress_rate()));
            alloc::string::String::from("queue kept")
        };
        log_ingress(new, new.ingress_rate(), Some(&what));
    }
    for (i, port) in sh.ports.iter().enumerate() {
        let up = i == 0;
        let rate = new.port_rate(up);
        let (ecn_old, ecn_new) = if up {
            (old.ecn_up, new.ecn_up)
        } else {
            (old.ecn_down, new.ecn_down)
        };
        let rebuild = old.aqm != new.aqm || old.isolation != new.isolation || ecn_old != ecn_new;
        let limit = queue_bytes(new, rate);
        let what = if rebuild {
            let mut aqm = Aqm::new(
                new,
                ecn_new,
                up && new.ack_filter,
                new.queue_pkts,
                limit,
                timer::ticks() ^ mac_seed(&port.mac),
            );
            aqm.set_packet_time_ns(new.packet_time_ns(up));
            aqm.set_flow_limit(new.limits_flows(up));
            let desc = aqm.describe(ecn_new);
            // The old qdisc and its packets drop here, under the lock.
            *port.qdisc.lock() = PortQdisc::new(aqm, rate);
            desc
        } else {
            let mut q = port.qdisc.lock();
            q.set_rate(rate);
            q.inner_mut().set_limit_bytes(limit);
            q.inner_mut().set_ack_filter(up && new.ack_filter);
            q.inner_mut().set_packet_time_ns(new.packet_time_ns(up));
            q.inner_mut().set_flow_limit(new.limits_flows(up));
            alloc::string::String::from(if up && new.ack_filter {
                "queue kept, ACK filter on"
            } else {
                "queue kept"
            })
        };
        let lim = describe_limit(limit, rate);
        match rate {
            Some(r) => println!(
                "  qos {}       : now shaped {} kbit/s, overhead {} B, {lim}, {what}",
                port.name,
                r.bits_per_sec / 1000,
                r.overhead
            ),
            None => println!("  qos {}       : now unshaped, {lim}, {what}", port.name),
        }
        // The datapath re-reads the shaper on its next pass.
        sh.tx_kick[i].signal();
    }
}

pub fn new_datapath(sh: &'static Shared) -> SharedDatapath {
    let (_, links, initial) = place_networks(&[]);
    let dp: SharedDatapath = alloc::boxed::Box::leak(alloc::boxed::Box::new(Datapath::new(sh, initial)));
    set_local_links(dp, sh, &crate::config::networks(), &links);
    DATAPATH.call_once(|| dp);
    dp
}

static DATAPATH: spin::Once<SharedDatapath> = spin::Once::new();

/// The datapath, once [`new_datapath`] made it (the services task's
/// router-stack devices send through it: [`Datapath::send_local`]).
pub fn datapath() -> Option<SharedDatapath> {
    DATAPATH.get().copied()
}

/// Every link's addresses and routes for the router stack's own packets
/// ([`Datapath::send_local`], the ARP / ND answers): after
/// [`set_host_addrs`], from the same [`local_links`].
pub fn set_local_links(dp: SharedDatapath, sh: &Shared, nets: &[crate::config::Lan], links: &[usize]) {
    for (i, l) in local_links(nets, links, &port_macs(&sh.ports), sh.links.len()).into_iter().enumerate() {
        dp.set_local_link(i as fwd::IfIndex, l);
    }
}

/// The WAN's addresses and routes for the datapath ([`Datapath::send_local`],
/// its ARP / ND answers, `net::local::source`): the router stack's view
/// of the WAN (`HostIf::link`). After every change of the WAN's addresses
/// or routes (`svc::publish_wan`, `svc::reapply_networks`). On PPPoE too:
/// its addresses pick the router's source addresses; the datapath answers
/// no ARP there.
pub fn set_wan_local_link(dp: SharedDatapath, wan: &mut HostIf) {
    dp.set_local_link(datapath::WAN, wan.link.clone());
}

/// Per link (index = link; the WAN's left empty): the network's IPv4
/// subnet, its IPv6 addresses (link-local from its port's MAC, ULA,
/// global; each a /64), its `[[route]]`s and the IPv6 ones through a
/// router in its ULA /64. The one source for the router stack's
/// interfaces ([`set_host_addrs`]) and the datapath's view of them.
pub fn local_links(nets: &[crate::config::Lan], links: &[usize], macs: &[[u8; 6]], n: usize) -> Vec<fwd::local::LocalLink> {
    let routes6_all = crate::config::static_routes6();
    (0..n)
        .map(|i| {
            // The tunnel (last): `[wireguard]`'s addresses.
            if i + 1 == n && n > 1 {
                return tunnel_local_link();
            }
            let Some(k) = (i > 0).then(|| links.iter().position(|&l| l == i)).flatten() else {
                return fwd::local::LocalLink::default();
            };
            let net = &nets[k];
            let mut l = fwd::local::LocalLink {
                v4: Some((net.addr, net.prefix)),
                routes4: net.routes.clone(),
                ..Default::default()
            };
            if let (Some(ula), Some(&mac)) = (net.ula, macs.get(net.port)) {
                l.v6.push((fwd::wire::link_local(mac), 64));
                l.v6.push((ula, 64));
                if let Some(gua) = net.gua {
                    l.v6.push((gua, 64));
                }
                l.routes6 = routes6_all
                    .iter()
                    .copied()
                    .filter(|&(_, _, via)| u128::from(via) >> 64 == u128::from(ula) >> 64)
                    .collect();
            }
            l
        })
        .collect()
}

/// The router on the tunnel's link: `wireguard.address` (and `address6`).
fn tunnel_local_link() -> fwd::local::LocalLink {
    let Some(w) = crate::config::wireguard() else { return fwd::local::LocalLink::default() };
    fwd::local::LocalLink {
        v4: Some((w.addr, w.prefix)),
        v6: w.addr6.into_iter().collect(),
        ..Default::default()
    }
}

/// The config's networks in link slots: a network keeps its slot while
/// its name stays (`prev`: the last placement, empty at boot). Returns
/// the new placement, each network's link (in `config::networks` order)
/// and the datapath's view.
pub fn place_networks(
    prev: &[Option<alloc::string::String>],
) -> (Vec<Option<alloc::string::String>>, Vec<usize>, shared::Networks) {
    let nets = crate::config::networks();
    let names: Vec<&str> = nets.iter().map(|n| n.name.as_str()).collect();
    let (slots, links) = shared::assign_slots(prev, &names);
    let wg = crate::config::wireguard();
    let (mut peer_zones4, mut peer_zones6) = (Vec::new(), Vec::new());
    for p in wg.iter().flat_map(|w| w.peers.iter().filter(|p| p.zone != w.zone)) {
        for n in &p.allowed {
            match n {
                crate::config::schema::AnyNet::V4(n) => peer_zones4.push((n.0.addr, n.0.prefix, p.zone)),
                crate::config::schema::AnyNet::V6(n) => peer_zones6.push((n.addr, n.prefix, p.zone)),
            }
        }
    }
    // Site-to-site: the peers' prefixes outside the tunnel's own.
    let (mut tunnel_routes4, mut tunnel_routes6) = (Vec::new(), Vec::new());
    for w in wg.iter() {
        let in4 = |a: Ipv4Addr, l: u8| l >= w.prefix && crate::net::datapath::fwd_inside((w.addr, w.prefix), a);
        let in6 = |a: Ipv6Addr, l: u8| {
            w.addr6.is_some_and(|(t, tl)| {
                let m = if tl == 0 { 0 } else { u128::MAX << (128 - u32::from(tl.min(128))) };
                l >= tl && u128::from(t) & m == u128::from(a) & m
            })
        };
        for n in w.peers.iter().flat_map(|p| p.allowed.iter()) {
            match n {
                crate::config::schema::AnyNet::V4(n) if !in4(n.0.addr, n.0.prefix) => tunnel_routes4.push((n.0.addr, n.0.prefix)),
                crate::config::schema::AnyNet::V6(n) if !in6(n.addr, n.prefix) => tunnel_routes6.push((n.addr, n.prefix)),
                _ => {}
            }
        }
    }
    // VPN servers the router is a client of (docs/wireguard-client.md).
    let client_peers = wg
        .iter()
        .flat_map(|w| &w.peers)
        .filter_map(|p| {
            let nets = p.allowed.iter().filter_map(|n| match n {
                crate::config::schema::AnyNet::V4(n) => Some((n.0.addr, n.0.prefix)),
                crate::config::schema::AnyNet::V6(_) => None,
            });
            Some(fwd::forwarder::ClientPeer { addr: p.address?, nets: nets.collect() })
        })
        .collect();
    // The uplink: the links of its networks, the other peers' prefixes and its own.
    let uplink = wg.as_ref().and_then(|w| {
        let u = w.peers.iter().find(|p| p.uplink)?;
        let from = nets
            .iter()
            .zip(&links)
            .filter(|(n, _)| u.uplink_networks.is_empty() || u.uplink_networks.contains(&n.name))
            .map(|(_, &l)| l)
            .collect();
        let prefixes = |uplink: bool| {
            w.peers
                .iter()
                .filter(|p| p.uplink == uplink)
                .flat_map(|p| p.allowed.iter())
                .filter_map(|n| match n {
                    crate::config::schema::AnyNet::V4(n) => Some((n.0.addr, n.0.prefix)),
                    crate::config::schema::AnyNet::V6(_) => None,
                })
                .collect()
        };
        Some(shared::UplinkSlot { from, others: prefixes(false), own: prefixes(true) })
    });
    let msg = shared::Networks {
        nets: nets
            .iter()
            .zip(&links)
            .map(|(n, &link)| shared::NetSlot {
                link,
                port: n.port,
                vid: n.vid,
                addr: (n.addr, n.prefix),
                zone: n.zone,
                ula: n.ula,
                gua: n.gua,
            })
            .collect(),
        policy: crate::config::firewall(),
        routes: crate::config::static_routes(),
        routes6: crate::config::static_routes6(),
        tunnel: wg.map(|w| shared::TunnelSlot {
            addr: (w.addr, w.prefix),
            addr6: w.addr6,
            zone: w.zone,
            mtu: w.mtu,
        }),
        peer_zones4,
        peer_zones6,
        tunnel_routes4,
        tunnel_routes6,
        uplink,
        client_peers,
    };
    (slots, links, msg)
}

/// The ports' MACs by index (for [`set_host_addrs`]).
pub fn port_macs(ports: &[PortShared]) -> Vec<[u8; 6]> {
    ports.iter().map(|p| p.mac).collect()
}

/// The router stack's addresses: each network's on its slot's interface
/// (IPv4; with IPv6 on also the link-local address of the port's MAC and
/// the network's ULA /64), none on the others; the MAC of the network's
/// port; and its `[[route]]`s (the WAN's: those through a router on the
/// WAN's subnet), so the router answers hosts behind them.
pub fn set_host_addrs(hosts: &mut [HostIf], nets: &[crate::config::Lan], links: &[usize], macs: &[[u8; 6]]) {
    if let Some(wan) = hosts.first_mut() {
        set_host_routes(&mut wan.link, &crate::config::wan_routes());
        // The router's own IPv6 traffic out (DNS to the ISP's IPv6
        // servers): a default route while the WAN has one.
        wan.set_default6(crate::config::wan6().map(|w| w.gateway));
        // IPv6 on the WAN: its link-local address (the MAC's on Ethernet,
        // IPv6CP's on PPPoE while it is up), which the DHCPv6 client and
        // router solicitations use, and a static global one (development:
        // `wan6_ip=`); the IPv4 address stays the lease's.
        let pppoe = matches!(crate::config::wan_link(), crate::config::WanLink::Pppoe(_));
        let ll = if pppoe { crate::net::wan6::ppp_link().map(|l| l.0) } else { macs.first().map(|&m| fwd::wire::link_local(m)) };
        if !pppoe || crate::config::ipv6() {
            let mut want: Vec<(Ipv6Addr, u8)> = Vec::new();
            if crate::config::ipv6()
                && let Some(ll) = ll
            {
                want.push((ll, 64));
                if let Some(a) = crate::config::wan6().and_then(|w| w.addr) {
                    want.push(a);
                }
            }
            wan.link.v6 = want;
        }
    }
    let views = local_links(nets, links, macs, hosts.len());
    for (i, host) in hosts.iter_mut().enumerate().skip(1) {
        let k = links.iter().position(|&l| l == i);
        if let Some(&mac) = k.and_then(|k| macs.get(nets[k].port)) {
            host.mac = mac;
        }
        host.link = views[i].clone();
    }
}

/// An interface's routes: `routes`, plus the default route it has (the
/// WAN's, from the lease or PPPoE).
pub fn set_host_routes(link: &mut fwd::local::LocalLink, routes: &[(Ipv4Addr, u8, Ipv4Addr)]) {
    link.routes4.retain(|r| r.1 == 0);
    link.routes4.extend(routes.iter().copied().filter(|r| r.1 != 0));
}

/// One line per `[port.<name>]` this machine lacks (boot, and after a
/// save that changes them).
pub fn log_missing_ports() {
    for port in crate::config::missing_ports() {
        println!("  net             : [port.{port}] unused: no port {port} on this machine");
    }
}

/// One line per network (boot, and after a change).
pub fn log_networks(nets: &[crate::config::Lan]) {
    for (name, port) in crate::config::missing_networks() {
        println!("  net             : network {name} left out: no port {port} on this machine");
    }
    log_missing_ports();
    for n in nets {
        println!(
            "  net {}       : {} {} ({}, zone {})",
            crate::config::PORT_NAMES[n.port],
            n.name,
            cidr(n),
            if n.vid == 0 {
                alloc::string::String::from("untagged")
            } else {
                alloc::format!("vlan {}", n.vid)
            },
            n.zone
        );
    }
}

/// Wait forever (the NICs were stopped; `dp_ctl` is rebooting).
async fn park() -> ! {
    loop {
        timer::sleep(Duration::from_secs(3600)).await;
    }
}

/// `dp_ctl`: link state and counters of every port, once a second;
/// a port's changed `port.<name>.rx_moderation_us` goes to its NIC here.
fn poll_links(ports: &[Port], sh: &Shared) {
    for (p, (port, sp)) in ports.iter().zip(&sh.ports).enumerate() {
        let itr = sp.rx_moderation_us.load(core::sync::atomic::Ordering::Relaxed);
        let tx_itr = sp.tx_moderation_us.load(core::sync::atomic::Ordering::Relaxed);
        let mut g = port.dev.lock();
        let Some(dev) = g.as_mut() else { continue };
        let changed = dev.link_changed();
        dev.update_stats();
        let stats = dev.stats();
        let mut moderation = dev.rx_moderation_us();
        if moderation.is_some_and(|us| us != itr) {
            dev.set_rx_moderation_us(itr);
            moderation = dev.rx_moderation_us();
            println!("  net {}       : rx moderation now {} us", port.name, moderation.unwrap_or(0));
        }
        let mut tx_moderation = dev.tx_moderation_us();
        if tx_moderation.is_some_and(|us| us != tx_itr) {
            dev.set_tx_moderation_us(tx_itr);
            tx_moderation = dev.tx_moderation_us();
            println!("  net {}       : tx moderation now {} us", port.name, tx_moderation.unwrap_or(0));
        }
        drop(g);
        let mut link = port.link.lock();
        if changed.is_some() {
            *link = changed;
        }
        match changed {
            Some((true, speed, fd)) => println!(
                "  net {}       : link up, {speed} Mbit/s {} duplex",
                port.name,
                if fd { "full" } else { "half" }
            ),
            Some((false, ..)) => println!("  net {}       : link down", port.name),
            None => {}
        }
        let last = core::mem::replace(
            &mut *sp.snap.lock(),
            PortSnap {
                stats,
                link: *link,
                rx_moderation_us: moderation,
                tx_moderation_us: tx_moderation,
            },
        );
        if stats.tx_restarts != last.stats.tx_restarts {
            // The completion its sender waits for was lost with the frames.
            sh.tx_kick[p].signal();
        }
        sp.rates.record(stats.rx_bytes, stats.tx_bytes, timer::ticks());
    }
}

/// How long the last PPPoE frame waits for a place in the NIC's ring: 48 KB
/// (virtio's limit) take 40 ms at 10 Mbit/s.
const PADT_WAIT_MS: u32 = 100;

/// The datapath's control task `dp_ctl`: control messages from the
/// services (networks, WAN, reboot / power-off / new kernel), the
/// forwarder's housekeeping and the status snapshot, the link poll once a
/// second. Always on core 0 (`layout`): the action path parks the other
/// cores. Frames a pass released (`touched`) are the transmitting
/// tasks', woken by their `tx_kick`.
pub async fn run_ctl(ports: &'static [Port], sh: &'static Shared, dp: SharedDatapath) {
    let events = [sh.dp_kick];
    let mut next_links = 0u64;
    loop {
        sh.dp_kick.take();
        let mut touched: datapath::Touched = Default::default();
        let (wan, networks, action) = {
            let mut c = sh.control.lock();
            (c.wan.take(), c.networks.take(), c.action.take())
        };
        if let Some(n) = networks {
            dp.apply(n);
        }
        if let Some(action) = action {
            // End the PPPoE session first, so the ISP does not keep
            // (and bill, or refuse a new login for) a stale one.
            if let Some(pkt) = sh.ports.first().and_then(datapath::padt) {
                // The NIC to ourselves: `dp_up` would fill every place an
                // upload leaves in its ring.
                let mut dev = ports[0].dev.lock().take();
                let mut sent = false;
                if let Some(dev) = dev.as_mut() {
                    for _ in 0..PADT_WAIT_MS {
                        dev.reap_tx();
                        if dev.can_transmit() {
                            break;
                        }
                        timer::sleep(Duration::from_millis(1)).await;
                    }
                    sent = dev.can_transmit() && dev.transmit(pkt).is_ok();
                    dev.kick_tx();
                }
                timer::sleep(Duration::from_millis(20)).await;
                if sent {
                    println!("  net {}       : PPPoE session ended (PADT)", ports[0].name);
                } else {
                    println!("  net {}       : PPPoE session not ended: the NIC sends nothing", ports[0].name);
                }
            }
            // Quiesce: dropping the NICs resets them (no more DMA); the
            // other direction then parks. The other virtio devices too:
            // buffers a host still owns must not land in the next
            // kernel after a kexec.
            for port in ports {
                drop(port.dev.lock().take());
            }
            crate::net::qga::stop();
            crate::entropy::stop_virtio();
            match action {
                Action::Reboot => {
                    crate::watchdog::stop();
                    crate::drivers::rpi_firmware::before_reset();
                    crate::pstore::end(crate::pstore::End::Reboot);
                    arch::power::reset()
                }
                Action::PowerOff => {
                    crate::watchdog::stop();
                    println!("  power           : off (ACPI S5)");
                    crate::pstore::end(crate::pstore::End::PowerOff);
                    arch::power::off()
                }
                Action::Exec(staging, prepared, cmdline) => {
                    crate::pstore::end(crate::pstore::End::Upgrade);
                    // Devices stopped above (and the store disk by `svc`);
                    // this covers any that did not (docs/upgrades.md).
                    if crate::upgrade::quiesce_on() {
                        crate::pci::stop_bus_masters();
                    }
                    crate::upgrade::exec(staging, prepared, &cmdline)
                }
            }
        }
        if let Some(w) = wan {
            dp.set_wan(w.addr, w.gateway, w.mtu);
        }
        dp.housekeeping(&mut touched);
        let next_hk = dp.next_housekeeping();
        let now = timer::uptime().as_millis() as u64;
        if now >= next_links {
            next_links = now + 1000;
            poll_links(ports, sh);
        }
        for (p, &t) in touched.iter().enumerate() {
            if t && p < sh.tx_kick.len() {
                sh.tx_kick[p].signal();
            }
        }
        let now_ms = timer::uptime().as_millis() as u64;
        let due = next_hk.min(next_links);
        let delay = Duration::from_millis(due.saturating_sub(now_ms).min(1000));
        WaitAny::new(&events, timer::sleep(delay)).await;
    }
}

/// A datapath direction task: never returns (it parks once `dp_ctl`
/// stopped the NICs).
pub async fn run_dir(d: Dir, ports: &'static [Port], sh: &'static Shared, dp: SharedDatapath) {
    let rx_ports: Vec<usize> = d.rx.iter().filter(|&p| p < ports.len()).collect();
    let tx_ports: Vec<usize> = d.tx.iter().filter(|&p| p < ports.len()).collect();
    let mut events: Vec<&'static IrqEvent> = rx_ports.iter().filter_map(|&p| ports[p].irq.map(|i| i.ev)).collect();
    events.extend(tx_ports.iter().map(|&p| sh.tx_kick[p]));
    events.extend(tx_ports.iter().filter_map(|&p| ports[p].tx_irq.map(|i| i.ev)));
    let mut batch = Vec::with_capacity(datapath::RX_BUDGET);
    // Per receive port: its interrupt is masked until it is drained.
    let mut masked = alloc::vec![false; rx_ports.len()];
    loop {
        for &p in &tx_ports {
            sh.tx_kick[p].take();
            if let Some(t) = ports[p].tx_irq {
                t.ev.take(); // a TX completion: the flush below reaps it
            }
        }
        let mut touched: datapath::Touched = Default::default();
        let mut more = false;
        for (k, &p) in rx_ports.iter().enumerate() {
            let rx = &ports[p];
            // NAPI step 1: IRQ fired → clear device interrupt status.
            let fired = rx.irq.is_some_and(|i| i.ev.take());
            masked[k] |= fired;
            // Step 2: take a batch off the NIC (short lock), then forward it.
            let full = {
                let mut g = lock_nic(&rx.dev, 0);
                let Some(dev) = g.as_mut() else {
                    drop(g);
                    park().await
                };
                if masked[k] {
                    dev.ack_interrupt();
                }
                // The TX side of this NIC (the other direction) may have
                // completions, unless they have their own interrupt. Where
                // this one never reports them (GENET), only a blocked TX
                // side cares: the next flush reaps the rest, and waking it
                // for every received packet cost its core 3.6 µs each.
                if fired
                    && !d.tx.has(p)
                    && rx.tx_irq.is_none()
                    && (dev.irq_reports_tx() || rx.tx_blocked.load(Ordering::Relaxed))
                {
                    sh.tx_kick[p].signal();
                }
                let full = nic_common::poll(datapath::RX_BUDGET, || dev.receive(), |pkt| batch.push(pkt));
                // Step 5 for a self-masking device, while its lock is held:
                // drained, so re-arm. A cause that came in meanwhile fires
                // (igb), or is reported here (virtio): poll again / wake TX.
                if masked[k] && !full && let Some(i) = rx.irq && i.self_mask {
                    let (rx_more, tx_more) = dev.unmask_irq();
                    masked[k] = false;
                    if rx_more {
                        i.ev.signal();
                    }
                    if tx_more && !d.tx.has(p) && rx.tx_irq.is_none() {
                        sh.tx_kick[p].signal();
                    }
                }
                full
            };
            more |= full;
            if !batch.is_empty() {
                dp.rx_batch(p, &mut batch, &mut touched);
            }
        }
        // Step 2b (receiving on the WAN): the ingress stage's shaper
        // releases the download to the egress qdiscs.
        let ingress_wake = if d.rx.has(datapath::WAN_PORT) {
            dp.drain_ingress(&mut touched)
        } else {
            None
        };

        for (p, &t) in touched.iter().enumerate() {
            if t && !d.tx.has(p) && p < sh.tx_kick.len() {
                sh.tx_kick[p].signal();
            }
        }

        // Step 4: this direction's qdiscs → NICs.
        let mut shaper_wake: Option<u64> = None;
        let mut ring_full_backlog = false;
        let mut delay = Duration::from_millis(1000);
        for &p in &tx_ports {
            let tx = {
                let mut g = lock_nic(&ports[p].dev, 1);
                let Some(dev) = g.as_mut() else {
                    drop(g);
                    park().await
                };
                let r = datapath::flush_port(&sh.ports[p], dev, (p == 0).then_some(&sh.wg));
                ports[p].tx_blocked.store(r.ring_full_backlog, Ordering::Relaxed);
                r
            };
            shaper_wake = match (shaper_wake, tx.shaper_wake_ns) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            ring_full_backlog |= tx.ring_full_backlog && !tx.tx_armed;
            delay = delay.min(tx.look_in.unwrap_or(delay));
        }

        // Step 5: unmask (a still-pending device re-fires). On aarch64 this
        // also routes the line to this core.
        for (k, &p) in rx_ports.iter().enumerate() {
            if masked[k] && let Some(i) = ports[p].irq
                && !i.self_mask
            {
                masked[k] = false;
                arch::irqchip::enable(i.intid, Trigger::Level);
            }
        }

        // Step 6: sleep until an IRQ, a kick or the next deadline.
        if more {
            crate::executor::yield_now().await;
            continue;
        }
        for at in [shaper_wake, ingress_wake].into_iter().flatten() {
            delay = delay.min(Duration::from_nanos(at.saturating_sub(datapath::now_ns())));
        }
        // TX completion normally raises an interrupt (handled by the other
        // direction, which kicks us); poll as a fallback while a ring is
        // full with a backlog, and for devices without an IRQ.
        if ring_full_backlog || ports.iter().any(|n| n.irq.is_none()) {
            delay = delay.min(Duration::from_millis(1));
        }
        WaitAny::new(&events, timer::sleep(delay)).await;
    }
}
