//! The services task (`Priority::Service`): the router's own IP stack
//! (per link: its addresses and routes, `net::local` for UDP and ICMP, a
//! `proto_tcp::Tcp` for TCP; docs/own-tcp.md) and everything on top of it:
//!
//! - WAN: DHCPv4 client (`net::wan4`), the PPPoE client (`net::pppoe`,
//!   `wan.mode = "pppoe"`) or a static address; IPv6 (`net::wan6`: RAs,
//!   DHCPv6-PD); once up, ICMP echo to the gateway (boot self-test).
//! - LAN: DHCP server, DNS forwarder (UDP, TCP, DoT upstreams), RAs, mDNS
//!   (`net::services`, `net::dns_tcp`, `net::dot`, `net::mdns`), the
//!   multicast reports (`net::groups`), SNTP (`net::ntp`), the leases in
//!   the store.
//! - WireGuard's control plane (`net::wg`).
//! - Connection quality (`net::connection_quality`).
//! - Management web interface (`net::mgmt`), the console CLI
//!   (`crate::cli`), the guest agent (`net::qga`), the power button.
//!
//! Frames reach the router stack from the datapath through each link's
//! `local_rx` (`net::shared`, `svc_kick` wakes this task); its frames go
//! through `Datapath::send_local` or, on PPPoE, into the port's qdisc,
//! then `dp_kick` wakes the datapath. WAN
//! lease changes and reboot/upgrade requests go to the datapath as
//! `net::shared::Control` messages.

use crate::cli::{Cli, CliAction, Ctx};
use crate::net::mgmt::{Mgmt, StoreOp};
use crate::net::pppoe::Pppoe;
use crate::net::services::LanServices;
use proto_dhcp::v4::persist;
use crate::net::shared::{Shared, WanChange};
use crate::net::stack::{self, WaitAny};
use crate::{println, timer};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;
use core::net::{IpAddr, Ipv4Addr as Ipv4Address, Ipv6Addr};

/// Set once the WAN has an address: a DHCP lease or a PPPoE link (read by
/// the boot self-test).
pub static DHCP_OK: AtomicBool = AtomicBool::new(false);
/// Set once the gateway answered a ping.
pub static PING_OK: AtomicBool = AtomicBool::new(false);

const PING_IDENT: u16 = 0x22b;
const PING_COUNT: u16 = 3;
const PING_INTERVAL: Duration = Duration::from_millis(200);

/// The services' half of a link: the router stack's addresses and routes
/// there, and its TCP.
pub struct HostIf {
    /// The link's addresses and routes (the WAN's from its lease, PPPoE
    /// or static config; a network's from `stack::local_links`): the
    /// datapath gets the same view (`stack::set_wan_local_link`,
    /// `set_local_links`).
    pub link: fwd::local::LocalLink,
    /// The router's TCP on this link (docs/own-tcp.md).
    pub tcp: proto_tcp::Tcp,
    /// The link's frames the services look at first (`net::device`).
    pub tap: crate::net::device::RxTap,
    /// The link's MAC (its port's).
    pub mac: [u8; 6],
    /// The datapath does the link's link layer (every LAN link, a DHCP or
    /// static WAN: `config::wan_ip_only`; set when made, =
    /// [`crate::net::shared::LinkShared::ip_only`]); else PPPoE.
    pub ip_only: bool,
}

impl HostIf {
    pub fn new(mac: [u8; 6], ip_only: bool, mtu: u16) -> Self {
        let mut secret = [0u8; 16];
        secret[..8].copy_from_slice(&crate::entropy::u64().to_le_bytes());
        secret[8..].copy_from_slice(&crate::entropy::u64().to_le_bytes());
        let mut tcp = proto_tcp::Tcp::new(secret);
        tcp.set_mtu(mtu);
        tcp.set_rst_closed(crate::config::tcp_rst());
        Self { link: Default::default(), tcp, tap: Default::default(), mac, ip_only }
    }

    /// The link's IPv4 address (IPv6 stays).
    pub fn set_addr4(&mut self, a: Option<(Ipv4Address, u8)>) {
        self.link.v4 = a;
    }

    /// The IPv4 default route (`None`: none).
    pub fn set_default4(&mut self, gw: Option<Ipv4Address>) {
        self.link.routes4.retain(|r| r.1 != 0);
        if let Some(gw) = gw {
            self.link.routes4.push((Ipv4Address::UNSPECIFIED, 0, gw));
        }
    }

    /// The IPv6 default route.
    pub fn set_default6(&mut self, gw: Option<Ipv6Addr>) {
        self.link.routes6.retain(|r| r.1 != 0);
        if let Some(gw) = gw {
            self.link.routes6.push((Ipv6Addr::UNSPECIFIED, 0, gw));
        }
    }

    /// The link's addresses, for status output (`10.0.0.1/24`, ...).
    pub fn addrs_text(&self) -> Vec<String> {
        let v4 = self.link.v4.map(|(a, l)| alloc::format!("{a}/{l}"));
        v4.into_iter().chain(self.link.v6.iter().map(|(a, l)| alloc::format!("{a}/{l}"))).collect()
    }

    /// One of the router's unicast addresses on this link.
    pub(crate) fn is_ours(&self, a: IpAddr) -> bool {
        has_addr(&self.link, a)
    }
}

/// Whether `a` is one of the link's addresses.
fn has_addr(link: &fwd::local::LocalLink, a: IpAddr) -> bool {
    match a {
        IpAddr::V4(a) => link.v4.is_some_and(|(x, _)| x == a),
        IpAddr::V6(a) => link.v6.iter().any(|&(x, _)| x == a),
    }
}

/// The WAN gateway check: three echo requests (`net::local`) after each
/// new gateway; `PING_OK` once one is answered.
struct Pinger {
    target: Option<Ipv4Address>,
    seq: u16,
    sent_at: [Option<timer::Instant>; PING_COUNT as usize],
    next_send: timer::Instant,
    replies: u16,
}

impl Pinger {
    fn new() -> Self {
        crate::net::local::ping_bind(PING_IDENT);
        Self {
            target: None,
            seq: 0,
            sent_at: [None; PING_COUNT as usize],
            next_send: timer::Instant::now(),
            replies: 0,
        }
    }

    /// A new WAN gateway (`None` = none): ping it again from seq 0, so
    /// every WAN (re)start shows whether the gateway answers.
    fn retarget(&mut self, target: Option<Ipv4Address>) {
        if target != self.target {
            self.target = target;
            self.seq = 0;
            self.sent_at = [None; PING_COUNT as usize];
            self.next_send = timer::Instant::now();
        }
    }

    fn step(&mut self, sh: &Shared) {
        use crate::net::{datapath::WAN, local};
        let Some(target) = self.target else { return };
        let dst = core::net::IpAddr::V4(target);
        if self.seq < PING_COUNT
            && timer::Instant::now() >= self.next_send
            && let Some(src) = local::source(WAN, dst)
            && local::send_echo(sh, WAN, src, dst, PING_IDENT, self.seq, b"leatos")
        {
            self.sent_at[self.seq as usize] = Some(timer::Instant::now());
            self.seq += 1;
            self.next_send = timer::Instant::now().checked_add(PING_INTERVAL).unwrap();
        }
        while let Some(local::Pong { from, seq: seq_no, .. }) = local::ping_recv(PING_IDENT) {
            if from != dst {
                continue;
            }
            if let Some(Some(t0)) = self.sent_at.get(seq_no as usize) {
                println!(
                    "  net ping        : {from} seq={seq_no} rtt={} us",
                    t0.elapsed().as_micros()
                );
                self.replies += 1;
                PING_OK.store(true, Ordering::Release);
            }
        }
    }

    fn deadline(&self) -> Option<timer::Instant> {
        (self.target.is_some() && self.seq < PING_COUNT).then_some(self.next_send)
    }
}

/// A WAN lease change: (address/prefix, gateway, DNS servers); `None` fields = lost.
pub struct LeaseChange {
    pub addr: Option<(Ipv4Address, u8)>,
    pub gateway: Option<Ipv4Address>,
    pub dns: Vec<Ipv4Address>,
    /// Largest IP packet on the WAN.
    pub mtu: u16,
    /// How the address came (PPPoE session) for the status output; `None` = DHCP.
    pub via: Option<String>,
}

impl LeaseChange {
    pub fn lost() -> Self {
        LeaseChange {
            addr: None,
            gateway: None,
            dns: Vec::new(),
            mtu: fwd::forwarder::DEFAULT_MTU,
            via: None,
        }
    }
}

/// The WAN's DHCP client (`net::wan4`): its events applied in order; the
/// last change (`None`: nothing happened).
fn handle_wan4(name: &str, host: &mut HostIf, pinger: &mut Pinger, events: Vec<proto_dhcp::v4::client::Event>) -> Option<LeaseChange> {
    use proto_dhcp::v4::client::Event;
    let mut change = None;
    for e in events {
        change = Some(match e {
            Event::Bound(l) => lease_bound(name, host, pinger, l),
            Event::Lost => lease_lost(name, host, pinger),
        });
    }
    change
}

/// The Ethernet WAN's MTU: `wan_mtu=`, else the DHCP lease's (option 26),
/// else 1500. A lease can only lower it, and not below IPv6's minimum:
/// some servers send a meaningless 576.
fn ethernet_mtu(lease: Option<u16>) -> u16 {
    const MAX: u16 = fwd::forwarder::DEFAULT_MTU;
    crate::config::wan_mtu().or(lease.filter(|m| (1280..=MAX).contains(m))).unwrap_or(MAX)
}

/// A DHCP lease: the address, default route and MTU on the
/// router stack's WAN interface, logged, the gateway pinger aimed.
fn lease_bound(name: &str, host: &mut HostIf, pinger: &mut Pinger, lease: proto_dhcp::v4::client::Lease) -> LeaseChange {
    let address = (lease.address, lease.prefix_len);
    let router = lease.router;
    let dns_servers = lease.dns;
    let mtu = ethernet_mtu(lease.mtu);
    host.tcp.set_mtu(mtu);
    host.set_addr4(Some(address));
    host.set_default4(router);
    let dns: Vec<_> = dns_servers.iter().map(|d| alloc::format!("{d}")).collect();
    println!(
        "  net {}         : dhcp lease {}/{} gw {} dns [{}] mtu {}",
        name,
        address.0,
        address.1,
        router
            .map(|r| alloc::format!("{r}"))
            .unwrap_or_else(|| "-".into()),
        dns.join(", "),
        mtu
    );
    warn_overlap(address);
    DHCP_OK.store(true, Ordering::Release);
    pinger.retarget(router);
    LeaseChange {
        addr: Some(address),
        gateway: router,
        dns: dns_servers,
        mtu,
        via: None,
    }
}

/// The DHCP lease is gone.
fn lease_lost(name: &str, host: &mut HostIf, pinger: &mut Pinger) -> LeaseChange {
    if DHCP_OK.load(Ordering::Acquire) {
        println!("  net {}         : dhcp lease lost", name);
    }
    host.set_addr4(None);
    host.set_default4(None);
    DHCP_OK.store(false, Ordering::Release);
    pinger.retarget(None);
    LeaseChange::lost()
}

/// A WAN address inside one of the networks breaks forwarding between them.
fn warn_overlap(wan: (Ipv4Address, u8)) {
    for n in crate::config::networks() {
        let shorter = wan.1.min(n.prefix);
        let net = |a: Ipv4Address| {
            u32::from(a) & (u32::MAX.checked_shl(32 - shorter as u32).unwrap_or(0))
        };
        if net(wan.0) == net(n.addr) {
            println!(
                "  net WARNING     : WAN {}/{} overlaps network {} {}/{}: forwarding between them breaks; boot with e.g. lan=10.10.0.1/24",
                wan.0, wan.1, n.name, n.addr, n.prefix
            );
        }
    }
}

/// A static WAN (`wan.mode = "static"`): the address and default route on
/// the router-stack interface, reported like a lease that never expires.
fn configure_static(
    name: &str,
    host: &mut HostIf,
    pinger: &mut Pinger,
    s: &crate::config::WanStatic,
) -> LeaseChange {
    let cidr = (s.addr, s.prefix);
    host.set_addr4(Some(cidr));
    host.set_default4(Some(s.gateway));
    let mtu = ethernet_mtu(None);
    host.tcp.set_mtu(mtu);
    let dns: Vec<_> = s.dns.iter().map(|d| alloc::format!("{d}")).collect();
    println!(
        "  net {}         : static {}/{} gw {} dns [{}]",
        name,
        cidr.0,
        cidr.1,
        s.gateway,
        dns.join(", ")
    );
    warn_overlap(cidr);
    DHCP_OK.store(true, Ordering::Release);
    pinger.retarget(Some(s.gateway));
    LeaseChange {
        addr: Some((s.addr, s.prefix)),
        gateway: Some(s.gateway),
        dns: s.dns.clone(),
        mtu,
        via: Some(String::from("static")),
    }
}

fn lease_json(c: &LeaseChange) -> alloc::string::String {
    use proto_http::json_str;
    let Some((addr, prefix)) = c.addr else {
        return "null".into();
    };
    let dns: Vec<_> = c
        .dns
        .iter()
        .map(|d| json_str(&alloc::format!("{d}")))
        .collect();
    alloc::format!(
        "{{\"addr\":{},\"gateway\":{},\"dns\":[{}],\"mtu\":{},\"via\":{}}}",
        json_str(&alloc::format!("{addr}/{prefix}")),
        c.gateway
            .map(|g| json_str(&alloc::format!("{g}")))
            .unwrap_or_else(|| "null".into()),
        dns.join(","),
        c.mtu,
        c.via.as_deref().map(json_str).unwrap_or_else(|| "null".into())
    )
}

fn lease_text(c: &LeaseChange) -> String {
    let Some((addr, prefix)) = c.addr else {
        return String::from("no lease");
    };
    let dns: Vec<_> = c.dns.iter().map(|d| alloc::format!("{d}")).collect();
    alloc::format!(
        "{addr}/{prefix}, gateway {}, dns {}{}",
        c.gateway.map(|g| alloc::format!("{g}")).unwrap_or_else(|| "-".into()),
        if dns.is_empty() { String::from("-") } else { dns.join(", ") },
        c.via
            .as_deref()
            .map(|v| alloc::format!(", {v}, mtu {}", c.mtu))
            .unwrap_or_default()
    )
}

/// The WAN's clients a mode change starts and stops: PPPoE, the gateway
/// pinger, the DHCP client.
type WanClients<'a> = (&'a mut Option<Pppoe>, &'a mut Pinger, &'a mut Option<crate::net::wan4::Wan4>);

/// Restart the WAN on new link settings: end a PPPoE session, switch the
/// port and its router-stack interface between Ethernet (DHCP, static)
/// and PPPoE (IP only), and start what `new` needs: the DHCP client, the
/// PPPoE client, or the static address (returned as the new lease).
/// Otherwise returns the lost address, except when DHCP stays: then the
/// DHCP client's `Deconfigured` event reports it.
fn restart_wan(
    sh: &Shared,
    wan: &mut HostIf,
    (pppoe, pinger, wan4): WanClients<'_>,
    new: crate::config::WanLink,
) -> Option<LeaseChange> {
    use crate::config::WanLink;
    let port = &sh.ports[0];
    if let Some(mut p) = pppoe.take()
        && p.stop(port, wan)
    {
        sh.tx_kick[0].signal();
    }
    let dhcp = new == WanLink::Dhcp;
    let ip_only = crate::config::wan_ip_only(&new);
    // The lease belongs to the old link: ask again on the new one (the
    // client's Lost reports the address gone).
    if dhcp && !port.is_pppoe()
        && let Some(w) = wan4.as_mut()
    {
        w.reset(now_ms());
        return None;
    }
    let want_pppoe = matches!(new, WanLink::Pppoe(_));
    if port.is_pppoe() != want_pppoe || wan.ip_only != ip_only {
        port.pppoe_mode.store(want_pppoe, Ordering::Relaxed);
        let mtu = match &new {
            WanLink::Pppoe(c) => c.mtu,
            _ => fwd::forwarder::DEFAULT_MTU,
        };
        port.mtu.store(u32::from(mtu), Ordering::Relaxed);
        // Another medium (the sockets stay; new connections take the
        // MTU's MSS); with `ip_only` the datapath does the WAN's ARP / ND
        // from now on.
        wan.ip_only = ip_only;
        sh.links[0].set_ip_only(ip_only);
        wan.tcp.set_mtu(mtu);
    }
    // The DHCP client (`net::wan4`) only in DHCP mode.
    match (dhcp, wan4.is_some()) {
        (false, true) => {
            if let Some(w) = wan4.take() {
                w.stop();
            }
        }
        (true, false) => *wan4 = Some(crate::net::wan4::Wan4::new(port.mac, now_ms())),
        _ => {}
    }
    wan.set_addr4(None);
    wan.set_default4(None);
    DHCP_OK.store(false, Ordering::Release);
    pinger.retarget(None);
    match new {
        WanLink::Pppoe(c) => *pppoe = Some(Pppoe::new(c, port)),
        WanLink::Dhcp => println!("  net {}       : DHCP", port.name),
        WanLink::Static(s) => return Some(configure_static(port.name, wan, pinger, &s)),
    }
    Some(LeaseChange::lost())
}

/// A saved config becomes the running one (no trial): shaping, DHCP,
/// PPPoE and DNS are reconfigured in place. Returns the WAN change when
/// the WAN link was restarted.
fn apply_saved(
    (cfg, source): (crate::config::schema::Config, crate::config::Source),
    sh: &Shared,
    hosts: &mut [HostIf],
    clients: WanClients<'_>,
    services: &mut LanServices,
    mgmt: &mut Mgmt,
    slots: &mut Vec<Option<String>>,
) -> Option<LeaseChange> {
    let old = crate::config::qos();
    let old_tag = crate::config::wan_tci();
    let old_link = crate::config::wan_link();
    let old_nets = crate::config::networks();
    let old_missing = crate::config::missing_ports();
    crate::config::apply(cfg, source);
    if crate::config::missing_ports() != old_missing {
        stack::log_missing_ports();
    }
    let tag = crate::config::wan_tci();
    let new_link = crate::config::wan_link();
    let mut change = None;
    // Before the WAN restarts: another queue type replaces the queues with
    // what waits in them, and the PPPoE session's last frames must not go.
    // Also picks up the WAN tag's 4 bytes and PPPoE's 8 of shaper overhead.
    stack::apply_qos(sh, &old, &crate::config::qos());
    if let Some(port) = sh.ports.first()
        && (tag != old_tag || new_link != old_link)
    {
        port.set_vlan(tag);
        // The gateway there may have the old one's address, not its MAC.
        if let Some(dp) = stack::datapath() {
            dp.forget_neighbors(crate::net::datapath::WAN);
        }
        sh.place_gen.fetch_add(1, Ordering::Relaxed);
        println!(
            "  net {}       : now {}, restarting {}",
            port.name,
            tag.map_or(String::from("untagged"), stack::vlan_text),
            new_link.name()
        );
        change = restart_wan(sh, &mut hosts[0], clients, new_link);
    }
    // RX moderation per port: the datapath's link poll writes it.
    for p in &sh.ports {
        use core::sync::atomic::Ordering::Relaxed;
        p.rx_moderation_us.store(crate::config::rx_moderation_us(p.name), Relaxed);
        p.tx_moderation_us.store(crate::config::tx_moderation_us(p.name), Relaxed);
    }
    crate::drivers::rpi_firmware::follow_config();
    reapply_networks(sh, hosts, services, mgmt, slots, Some(&old_nets));
    change
}

/// The WAN's mode, its VLAN tag and `[ipv6]`.
/// The link, whether prefix delegation runs, and the length it asks for.
type Wan6Key = ((crate::config::WanLink, Option<u16>, bool), u8);

/// What prefix delegation depends on: another VLAN is another ISP router; a
/// static WAN's DNS servers or the ULA prefix are nothing to it.
fn wan6_key() -> Wan6Key {
    let mut link = crate::config::wan_link();
    if let crate::config::WanLink::Static(s) = &mut link {
        s.dns.clear();
    }
    ((link, crate::config::wan_tci(), crate::config::pd_wanted()), crate::config::get_ipv6().prefix_hint)
}

/// After a saved config: restart prefix delegation if what it depends on
/// changed (a new WAN mode or VLAN, IPv6 or PD switched). True when it did (the
/// networks follow: the old prefix is gone).
fn wan6_follow(
    w: &mut Option<crate::net::wan6::Wan6>,
    before: &Wan6Key,
    wan: &mut HostIf,
    sh: &Shared,
) -> bool {
    let key = wan6_key();
    if key == *before {
        return false;
    }
    if key.0 == before.0 {
        // Only another length.
        if let Some(w) = w {
            w.set_hint(now_ms());
        }
        return false; // `step` reports the prefix gone
    }
    if let Some(old) = w.take() {
        old.stop();
    }
    *w = crate::net::wan6::Wan6::new(sh, wan, now_ms());
    true
}

/// Milliseconds since boot (the WAN's IPv6 timers).
fn now_ms() -> u64 {
    timer::uptime().as_millis() as u64
}

/// Networks and firewall, live (docs/config-v2.md §7): a network keeps its
/// slot while its name stays; addresses for the router stack, the rest for
/// the datapath; the services follow. After a saved config (`old`: the
/// networks before, for the log) or a new WAN prefix (`net::wan6`).
fn reapply_networks(
    sh: &Shared,
    hosts: &mut [HostIf],
    services: &mut LanServices,
    mgmt: &mut Mgmt,
    slots: &mut Vec<Option<String>>,
    old: Option<&[crate::config::Lan]>,
) {
    // Without network slots (no LAN port) too: the firewall, the tunnel,
    // its routes and the WAN's IPv6 go the same way.
    let (placed, links, msg) = stack::place_networks(slots);
    *slots = placed;
    let nets = crate::config::networks();
    stack::set_host_addrs(hosts, &nets, &links, &stack::port_macs(&sh.ports));
    if let Some(dp) = stack::datapath() {
        stack::set_local_links(dp, sh, &nets, &links);
        stack::set_wan_local_link(dp, &mut hosts[0]);
    }
    let shape = |v: &[crate::config::Lan]| -> Vec<(String, usize, u16, core::net::Ipv4Addr, u8, u8)> {
        v.iter().map(|n| (n.name.clone(), n.port, n.vid, n.addr, n.prefix, n.zone)).collect()
    };
    if old.is_some_and(|o| shape(o) != shape(&nets)) {
        stack::log_networks(&nets);
    }
    sh.post_networks(msg);
    services.set_dns6(&crate::net::wan6::dns());
    services.reconfigure(hosts, &links);
    mgmt.add_sockets(hosts, &links);
}

/// Tell everyone who depends on the WAN address about a change.
fn publish_wan(
    change: &LeaseChange,
    wan: &mut HostIf,
    sh: &Shared,
    mgmt: &mut Mgmt,
    cli: &mut Cli,
    services: &mut LanServices,
) {
    sh.post_wan(WanChange {
        addr: change.addr,
        gateway: change.gateway,
        mtu: change.mtu,
    });
    if let Some(dp) = stack::datapath() {
        stack::set_wan_local_link(dp, wan);
    }
    mgmt.set_wan_lease(lease_json(change));
    cli.set_wan(lease_text(change));
    services.set_upstreams(&change.dns);
    services.set_wan_subnet(change.addr);
    services.set_wan_up(change.addr.is_some());
}

/// DNS over TCP to an outside server that a `to = "router"` redirect
/// (`[[firewall.redirect]]`, IPv4 and IPv6) handed to the router: the
/// forwarder gives the router no other TCP to a foreign address. Only port
/// 53 is let in: `proto_tcp`'s listeners take any destination address, so
/// anything else would reach every listener of the link (mgmt's :80). The
/// connection's segments go out from the address asked (its tuple).
fn redirected_tcp(l4: &[u8]) -> bool {
    l4.len() >= 4 && u16::from_be_bytes([l4[2], l4[3]]) == 53
}

/// How often [`serve_during`] runs the services without a frame waiting
/// (DNS retries, DHCP expiry, TCP timers).
const SERVE_EVERY: Duration = Duration::from_millis(1);

/// Run `work` (a long store operation) to its end, with DNS, DHCP, NTP and
/// the TCP stack served whenever it waits for the disk: the drivers yield
/// between sectors or requests. Everything else of the services task (web
/// requests, the CLI, the WAN's and WireGuard's control planes) waits, so
/// nothing else can start a store operation or change the config meanwhile.
/// Only for work whose result does not depend on leases or hosts.
async fn serve_during<F: Future>(work: F, hosts: &mut [HostIf], services: &mut LanServices, sh: &Shared) -> F::Output {
    let mut work = core::pin::pin!(work);
    let mut last = timer::Instant::now();
    core::future::poll_fn(|cx| {
        if let core::task::Poll::Ready(v) = work.as_mut().poll(cx) {
            return core::task::Poll::Ready(v);
        }
        if last.elapsed() >= SERVE_EVERY || sh.links.iter().any(|l| !l.local_rx.lock().is_empty()) {
            poll_stacks(hosts, sh);
            services.step(hosts, sh);
            poll_stacks(hosts, sh);
            last = timer::Instant::now();
        }
        core::task::Poll::Pending
    })
    .await
}

/// The router stack's receive and send for every link: frames from the
/// datapath (`local_rx`) to `net::local` (UDP, ICMP echo, IGMP / MLD
/// queries) or the link's TCP; anything else for the router is dropped
/// and counted (`local.other_dropped`). Then the TCP segments due, out
/// through `net::local::send_frame`; the TX task of each port that got
/// frames in its qdisc is woken.
fn poll_stacks(hosts: &mut [HostIf], sh: &Shared) {
    use crate::net::{device, local};
    let now = now_ms();
    for (ifx, (host, link)) in hosts.iter_mut().zip(&sh.links).enumerate() {
        if ifx == sh.tunnel {
            // It may follow the WAN's (`Datapath::set_tunnel_mtu`).
            host.tcp.set_mtu(sh.wg.mtu.load(Ordering::Relaxed));
        }
        let ifx = ifx as fwd::IfIndex;
        loop {
            let Some(pkt) = link.local_rx.lock().pop_front() else { break };
            let f = pkt.data();
            let ip = matches!(fwd::wire::ethertype(f), Some(fwd::wire::ETHERTYPE_IPV4 | fwd::wire::ETHERTYPE_IPV6));
            if !ip {
                continue; // ARP / ND were the datapath's
            }
            device::tap(&mut host.tap, link, f);
            if local::take(ifx, f, pkt.meta.enqueue_ts) {
                continue;
            }
            match fwd::tcp::parse(f) {
                Some(seg) if host.is_ours(seg.dst) || redirected_tcp(&f[seg.l4.0..seg.l4.1]) => {
                    host.tcp.receive(now, seg.src, seg.dst, &f[seg.l4.0..seg.l4.1])
                }
                _ => local::other(sh, ifx, f),
            }
        }
        let addrs = &host.link;
        host.tcp.poll(now, |e| {
            // A connection given up because the address changed: its RST
            // would carry an address that is not ours any more. (Port 53:
            // redirected DNS, see `redirected_tcp`.)
            if e.header.flags & proto_tcp::wire::RST != 0 && e.src.port() != 53 && !has_addr(addrs, e.src.ip()) {
                return true;
            }
            let off = fwd::tcp::offset(e.src.is_ipv6());
            let Some(mut pkt) = crate::net::packet::PacketBuf::alloc() else {
                device::count_tx_drop();
                return true; // lost: the retransmission timer covers it
            };
            if off + e.len() > crate::net::packet::RX_AREA {
                device::count_tx_drop();
                return true;
            }
            pkt.set_len(off + e.len());
            let d = pkt.data_mut();
            let Some(n) = e.write(&mut d[off..]).and_then(|n| fwd::tcp::frame(d, e.src.ip(), e.dst.ip(), fwd::tcp::TTL, n)) else {
                device::count_tx_drop();
                return true;
            };
            pkt.set_len(n);
            if !local::send_frame(sh, ifx, pkt) {
                device::count_tx_drop();
            }
            true
        });
    }
}

/// A new `config` record: the detail for the answer, and where the config
/// now comes from. The header names the schema version: an older kernel
/// skips a newer record and keeps the one before it.
async fn save_config(
    st: &mut crate::store::Store,
    toml: &str,
    flags: u32,
) -> Result<(String, Option<crate::config::Source>), String> {
    use crate::config::schema;
    let (slot, h) = st
        .write_record("config", schema::VERSION, schema::VERSION, toml.as_bytes(), flags)
        .await
        .map_err(|e| alloc::format!("{e}"))?;
    let slot = crate::store::slot_name(slot);
    Ok((
        alloc::format!("slot {slot}, seq {}, {} bytes", h.seq, h.len),
        Some(crate::config::Source { text: alloc::format!("stored (slot {slot}, seq {})", h.seq), crc: h.crc }),
    ))
}

/// Carry out a management request on the store (`config` area, or
/// `images` for a kernel). Returns
/// a detail for the answer and, for a save, where the config now comes
/// from (`config::source`). On the heap (`datapart::Work`).
fn store_op<'a>(st: &'a mut crate::store::Store, op: &'a StoreOp) -> crate::datapart::Work<'a, Result<(String, Option<crate::config::Source>), String>> {
    Box::pin(store_op_now(st, op))
}

async fn store_op_now(
    st: &mut crate::store::Store,
    op: &StoreOp,
) -> Result<(String, Option<crate::config::Source>), String> {
    let e = |e: crate::store::Error| alloc::format!("{e}");
    match op {
        StoreOp::Save { toml, flags, .. } => save_config(st, toml, *flags).await,
        StoreOp::Restore { .. } | StoreOp::Unifi(..) => Err(String::from("done by the services task")),
        StoreOp::SaveImage(image) => {
            use crate::upgrade::{AREA, IMAGE_FORMAT};
            let (slot, h) = st
                .write_record(AREA, IMAGE_FORMAT, IMAGE_FORMAT, image, config_store::FLAG_TRIAL)
                .await
                .map_err(e)?;
            Ok((
                alloc::format!(
                    "slot {}, seq {}, {} bytes",
                    crate::store::slot_name(slot),
                    h.seq,
                    h.len
                ),
                None,
            ))
        }
        StoreOp::Confirm(area, slot, h) => st
            .rewrite_header(area, *slot, *h)
            .await
            .map(|()| (String::from("confirmed"), None))
            .map_err(e),
        StoreOp::Revert(area, slot) => st
            .erase(area, *slot)
            .await
            .map(|()| (String::from("erased"), None))
            .map_err(e),
        StoreOp::SelfTest(extended) => st.self_test(*extended).await.map(|()| (String::from("started"), None)),
        StoreOp::Data(arg) => crate::datapart::run(st, *arg).await.map(|t| (t, None)),
        StoreOp::LogRead(before) => crate::datapart::log_disk_json(st, *before).await.map(|t| (t, None)),
    }
}

/// A backup's UniFi devices, then its leases, into the store.
async fn restore_first(
    st: &mut crate::store::Store,
    services: &mut LanServices,
    leases: &mut LeaseStore,
    b: &backup::Backup,
) -> Result<String, String> {
    if !b.unifi.is_empty() {
        let c = services.unifi().plan_restore(&b.unifi)?;
        let keys: Vec<_> = c.saved().cloned().collect();
        crate::net::unifi::store_keys(st, &keys).await?;
        services.unifi().commit(c);
    }
    leases.replace(st, b).await
}

/// A step of [`run`] on the heap: made in `run` itself it would be on the
/// stack below everything else, which a debug kernel nearly fills.
type Step<'a> = Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// The UniFi devices from before the restart.
#[inline(never)]
fn load_unifi<'a>(st: &'a mut crate::store::Store, services: &'a mut LanServices) -> Step<'a> {
    Box::pin(async move {
        let keys = crate::net::unifi::load_keys(st).await;
        services.unifi().restore(keys);
        let blocked = crate::net::unifi::load_blocked(st).await;
        services.unifi().restore_blocked(blocked);
    })
}

/// A UniFi device took its key or is gone; a client is kept away from an
/// access point, or let in again.
#[inline(never)]
fn save_unifi<'a>(st: &'a mut crate::store::Store, services: &'a mut LanServices) -> Step<'a> {
    Box::pin(async move {
        if let Some(keys) = services.unifi().unsaved() {
            let r = crate::net::unifi::store_keys(st, &keys).await;
            services.unifi().stored(r);
        }
        if let Some(list) = services.unifi().unsaved_blocked() {
            let r = crate::net::unifi::store_blocked(st, &list).await;
            services.unifi().blocked_stored(list, r);
        }
    })
}

/// Adopt or let go a UniFi device. Its key is in the store before the
/// services run again, so before it can be sent.
async fn unifi_op(
    st: &mut crate::store::Store,
    services: &mut LanServices,
    act: proto_http::api::UnifiAct,
    mac: [u8; 6],
    key: Option<unifi_proto::Key>,
) -> Result<(), String> {
    let c = services.unifi().plan(act, mac, key)?;
    let keys: Vec<_> = c.saved().cloned().collect();
    if keys != services.unifi_saved() {
        crate::net::unifi::store_keys(st, &keys).await?;
    }
    services.unifi().commit(c);
    Ok(())
}

/// How often the bound DHCP leases are compared with the stored ones.
const LEASE_CHECK: Duration = Duration::from_secs(60);
const LEASE_AREA: &str = "leases";

/// DHCP leases in the store's `leases` area (docs/config-and-storage.md,
/// format in `proto_dhcp::v4::persist`): read at boot, written when the
/// set of bound leases changed (checked every [`LEASE_CHECK`], so
/// renewals alone never write the SD card) and before a reboot or an
/// upgrade.
struct LeaseStore {
    /// Off without a store or without a `leases` area.
    enabled: bool,
    /// What the store holds (or, after a restore, what was kept of it).
    saved: Vec<persist::Network>,
    /// The record read at boot ([`Self::with_absent`]).
    absent: Vec<persist::Network>,
    /// The WAN's last delegated IPv6 prefix as stored (`net::wan6::last`).
    saved_prefix: Option<(core::net::Ipv6Addr, u8)>,
    /// The RTC's last check against SNTP as stored (`wallclock::mark`).
    saved_mark: Option<persist::RtcMark>,
    /// The record is not this router's any more (a restore that failed half
    /// way): write it at the next check whatever changed.
    stale: bool,
    next_check: timer::Instant,
}

/// A newer RTC mark is stored once it is this much newer (≤ 4 writes a
/// day; the age only widens the served dispersion).
const MARK_EVERY_SECS: i64 = 6 * 3600;

impl LeaseStore {
    async fn load(st: Option<&mut crate::store::Store>, svc: &mut LanServices) -> Self {
        let mut me = LeaseStore {
            enabled: false,
            saved: Vec::new(),
            absent: Vec::new(),
            saved_prefix: None,
            saved_mark: None,
            stale: false,
            next_check: timer::Instant::now().checked_add(LEASE_CHECK).unwrap_or(timer::Instant::now()),
        };
        let Some(st) = st else { return me };
        match st.read_current(LEASE_AREA, persist::FORMAT_V4).await {
            Err(e) => {
                println!("  leases          : not kept ({e})");
                return me;
            }
            Ok((None, _)) => println!("  leases          : none stored"),
            Ok((Some(rec), _)) => match persist::decode_record(rec.header.version, &rec.payload) {
                Ok(((nets, prefix), mark)) => {
                    crate::wallclock::restore_mark(mark);
                    me.saved_mark = mark;
                    let (kept, saved) = svc.restore_leases(&nets);
                    println!(
                        "  leases          : restored {kept} of {saved} (slot {}, seq {}){}",
                        crate::store::slot_name(rec.slot),
                        rec.header.seq,
                        prefix.map_or(String::new(), |(p, l)| alloc::format!(", last IPv6 prefix {p}/{l}"))
                    );
                    crate::net::wan6::set_last(prefix);
                    me.saved_prefix = prefix;
                    me.absent = nets;
                }
                Err(e) => println!("  leases          : stored record unreadable ({e}), starting empty"),
            },
        }
        me.enabled = !st.readonly(); // a write-protected disk: no use trying
        me.saved = me.with_absent(svc.lease_snapshot());
        me
    }

    /// `snap` plus the stored leases of configured networks whose port is
    /// missing this boot: a NIC that did not come up must not cost them.
    fn with_absent(&self, mut snap: Vec<persist::Network>) -> Vec<persist::Network> {
        let missing = crate::config::missing_networks();
        let gone = self.absent.iter().filter(|n| missing.iter().any(|(name, _)| *name == n.name));
        snap.extend(gone.cloned());
        snap
    }

    fn wake_at(&self) -> Option<timer::Instant> {
        self.enabled.then_some(self.next_check)
    }

    fn due(&self) -> bool {
        self.enabled && timer::Instant::now() >= self.next_check
    }

    /// A restored backup's leases become the record ([`StoreOp::Restore`]),
    /// for the next boot. The RTC's mark stays this router's own.
    async fn replace(&mut self, st: &mut crate::store::Store, b: &backup::Backup) -> Result<String, String> {
        self.stale = true;
        let rtc = crate::wallclock::mark();
        let (version, data) = persist::encode_record(&b.leases, b.wan_prefix, rtc);
        let (slot, h) = st
            .write_record(LEASE_AREA, version, persist::FORMAT_V4, &data, 0)
            .await
            .map_err(|e| alloc::format!("leases: {e}"))?;
        Ok(alloc::format!("{} leases in slot {}, seq {}", b.lease_count(), crate::store::slot_name(slot), h.seq))
    }

    /// The restored record waits for the reboot: what this boot has bound
    /// must not overwrite it, neither at the next check nor on the way down
    /// (`restore_hold=0`, the test's control: it does).
    fn hold(&mut self) {
        if crate::config::arg_of("restore_hold") != Some("0") {
            self.enabled = false;
        }
    }

    /// Write the bound leases if they differ from the stored ones.
    async fn save(&mut self, st: Option<&mut crate::store::Store>, svc: &LanServices) {
        self.next_check = timer::Instant::now().checked_add(LEASE_CHECK).unwrap_or(timer::Instant::now());
        let (true, Some(st)) = (self.enabled, st) else {
            return;
        };
        let snap = self.with_absent(svc.lease_snapshot());
        let prefix = crate::net::wan6::last();
        let mark = match (crate::wallclock::mark(), self.saved_mark) {
            // At once if the clock turned out right to the second only.
            (Some(m), Some(s)) if m.verified - s.verified < MARK_EVERY_SECS && (s.coarse || !m.coarse) => Some(s),
            (m, s) => m.or(s),
        };
        if !self.stale && snap == self.saved && prefix == self.saved_prefix && mark == self.saved_mark {
            return;
        }
        let (version, data) = persist::encode_record(&snap, prefix, mark);
        match st.write_record(LEASE_AREA, version, persist::FORMAT_V4, &data, 0).await {
            Ok((slot, h)) => {
                let bound = snap.iter().map(|n| n.leases.len()).sum::<usize>();
                let kept = persist::kept(&snap).iter().sum::<usize>();
                println!(
                    "  leases          : saved {}{} (slot {}, seq {}, {} bytes{})",
                    kept,
                    if kept < bound { alloc::format!(" of {bound}: a record holds no more") } else { String::new() },
                    crate::store::slot_name(slot),
                    h.seq,
                    h.len,
                    mark.map(|m| alloc::format!(", RTC checked {} at stratum {}", crate::wallclock::DateTime::from_unix_secs(m.verified), m.stratum))
                        .unwrap_or_default()
                );
                self.saved = snap;
                self.saved_prefix = prefix;
                self.saved_mark = mark;
                self.stale = false;
            }
            // Tried again at the next check.
            Err(e) => println!("  leases          : save failed: {e}"),
        }
    }
}

/// The services task: never returns.
/// Arm the power button unless `power_button=0`; whether to poll it.
fn arm_power_button() -> bool {
    if crate::config::power_button_off() {
        println!("  power button    : off (power_button=0)");
        return false;
    }
    match crate::arch::power::button_init() {
        Ok(how) => {
            println!("  power button    : {how}: shuts down cleanly");
            true
        }
        Err(why) => {
            println!("  power button    : none ({why})");
            false
        }
    }
}

pub async fn run(
    mut hosts: Vec<HostIf>,
    sh: &'static Shared,
    mut store: Option<crate::store::Store>,
) {
    let mut pinger = Pinger::new();
    let mut connection = crate::net::connection_quality::ConnectionQuality::new();
    let mut traffic = crate::net::traffic::Traffic::new();
    // Network slots as bring_up placed them (`stack::place_networks`).
    let (mut slots, links, _) = stack::place_networks(&[]);
    let mut services = LanServices::new(&mut hosts, &links);
    let mut leases = LeaseStore::load(store.as_mut(), &mut services).await;
    if let Some(st) = store.as_mut() {
        load_unifi(st, &mut services).await;
    }
    // The data partition (docs/data-partition.md): rings scanned, the boot
    // recorded, the status set.
    crate::datapart::boot(store.as_mut()).await;
    // The saved blocklist set: blocking works before the WAN is up.
    if let Some(st) = store.as_mut() {
        crate::datapart::load_blocklists(st, &mut services).await;
        crate::datapart::load_traffic(st, true).await;
        crate::datapart::load_log(st, &crate::datapart::CLIENTS, &mut services.unifi().seen, true).await;
        crate::datapart::load_log(st, &crate::datapart::FLOWS, &mut services.unifi().flows, true).await;
        crate::datapart::load_air(st, &mut services.unifi().air, true).await;
    }
    let mut mgmt = Mgmt::new(&mut hosts, &links, store.is_some());
    let mut cli = Cli::new(store.is_some());
    let mut pppoe = crate::config::pppoe().map(|c| Pppoe::new(c, &sh.ports[0]));
    // WireGuard's control plane (docs/wireguard.md, `net::wg`).
    let mut wg = crate::net::wg::Wg::new();
    wg.configure(sh);
    // The router's multicast memberships per link (IGMP / MLD reports,
    // docs/local-stack.md step 4): recomputed when the links' addresses
    // or mDNS's memberships change.
    let mut groups = crate::net::groups::Groups::new();
    let mut groups_seen = (u64::MAX, u64::MAX, u64::MAX);
    // The WAN's DHCP client over the router's own UDP (`net::local`,
    // docs/local-stack.md step 2b).
    let mut wan4 = (crate::config::wan_link() == crate::config::WanLink::Dhcp)
        .then(|| crate::net::wan4::Wan4::new(sh.ports[0].mac, now_ms()));
    // The WAN's IPv6 by prefix delegation (docs/ipv6.md step 3).
    let mut wan6 = crate::net::wan6::Wan6::new(sh, &mut hosts[0], now_ms());
    // PPPoE: IPv6CP's state the loop last acted on (step 4).
    let mut ppp6 = crate::net::wan6::ppp_link();
    // The datapath's view of an IP-only WAN from the start: its link-local
    // address is answered before any lease (prefix delegation runs from
    // it at once).
    if let Some(dp) = stack::datapath() {
        stack::set_wan_local_link(dp, &mut hosts[0]);
    }
    if let crate::config::WanLink::Static(s) = crate::config::wan_link() {
        let c = configure_static(sh.ports[0].name, &mut hosts[0], &mut pinger, &s);
        publish_wan(&c, &mut hosts[0], sh, &mut mgmt, &mut cli, &mut services);
    }
    // The power button (ACPI, docs/proxmox.md step 3): polled here, at
    // most every 250 ms (a port read, a VM exit under KVM); `svc` wakes
    // at least once a second.
    let power_button = arm_power_button();
    let mut button_seen = timer::Instant::now();
    // The QEMU guest agent on COM2 (docs/proxmox.md step 4).
    let mut qga = crate::net::qga::Qga::open();
    // Serial input wakes the task too (the CLI), and the agent's channel.
    let rx = crate::console::rx_event();
    let events: Vec<&'static crate::irq::IrqEvent> =
        [Some(sh.svc_kick), rx, qga.as_ref().and_then(|q| q.event())].into_iter().flatten().collect();

    loop {
        sh.svc_kick.take();
        if let Some(rx) = rx {
            rx.take();
        }
        poll_stacks(&mut hosts, sh);
        let change = match pppoe.as_mut() {
            Some(p) => {
                let (change, queued) = p.step(&sh.ports[0], &mut hosts[0]);
                if queued {
                    sh.tx_kick[0].signal();
                }
                if let Some(c) = &change {
                    DHCP_OK.store(c.addr.is_some(), Ordering::Release);
                    pinger.retarget(c.gateway);
                }
                if p.status_changed() || change.is_some() {
                    mgmt.set_wan_pppoe(Some(p.status_json()));
                    if change.is_none() && !DHCP_OK.load(Ordering::Acquire) {
                        cli.set_wan(p.status_text());
                    }
                }
                change
            }
            None => {
                mgmt.set_wan_pppoe(None);
                let events = wan4.as_mut().map(|w| w.step(sh, now_ms())).unwrap_or_default();
                handle_wan4(sh.ports[0].name, &mut hosts[0], &mut pinger, events)
            }
        };
        if let Some(change) = change {
            publish_wan(&change, &mut hosts[0], sh, &mut mgmt, &mut cli, &mut services);
        }
        let now6 = crate::net::wan6::ppp_link();
        if now6 != ppp6 {
            // IPv6CP came or went: prefix delegation starts with the first
            // session and keeps its prefix from one to the next; the WAN's
            // addresses and route follow.
            ppp6 = now6;
            match wan6.as_mut() {
                Some(w) if sh.ports[0].is_pppoe() => w.session(&mut hosts[0], now_ms()),
                Some(_) => {} // the WAN left PPPoE: `wan6_follow` started this one
                None => wan6 = crate::net::wan6::Wan6::new(sh, &mut hosts[0], now_ms()),
            }
            reapply_networks(sh, &mut hosts, &mut services, &mut mgmt, &mut slots, None);
        }
        pinger.step(sh);
        connection.step(sh, pinger.target);
        traffic.step(sh, &services);
        let wg_next = wg.step(sh);
        if let Some(w) = wan6.as_mut()
            && w.step(&mut hosts[0], sh, now_ms())
        {
            // A router or prefix came, changed or went: the networks follow.
            reapply_networks(sh, &mut hosts, &mut services, &mut mgmt, &mut slots, None);
        }
        // The tunnel's endpoint names (docs/wireguard-site.md §6).
        for q in wg.lookups(now_ms()) {
            services.wg_lookup(&mut hosts, sh, &q);
        }
        services.step(&mut hosts, sh);
        for a in services.take_wg_answers() {
            wg.dns_answer(sh, &a, now_ms());
        }
        // A data partition made or formatted: the set goes there now.
        if crate::datapart::take_changed() {
            services.blocklist_save_soon();
            if let Some(st) = store.as_mut() {
                crate::datapart::load_traffic(st, false).await;
                crate::datapart::load_log(st, &crate::datapart::CLIENTS, &mut services.unifi().seen, false).await;
                crate::datapart::load_log(st, &crate::datapart::FLOWS, &mut services.unifi().flows, false).await;
                crate::datapart::load_air(st, &mut services.unifi().air, false).await;
            }
        }
        // The traffic history: saved every hour, or just deleted.
        if let Some(st) = store.as_mut()
            && let Some(job) = crate::net::traffic::job(false)
        {
            serve_during(crate::datapart::traffic_job(st, job), &mut hosts, &mut services, sh).await;
        }
        // Where Wi-Fi clients were, the same.
        if let Some(st) = store.as_mut()
            && let Some(job) = services.unifi().seen.job(false)
        {
            let ok = serve_during(crate::datapart::unifi_job(st, &crate::datapart::CLIENTS, &job), &mut hosts, &mut services, sh).await;
            services.unifi().seen.job_done(&job, ok);
        }
        // What went through the UniFi devices.
        if let Some(st) = store.as_mut()
            && let Some(job) = services.unifi().flows.job(false)
        {
            let ok = serve_during(crate::datapart::unifi_job(st, &crate::datapart::FLOWS, &job), &mut hosts, &mut services, sh).await;
            services.unifi().flows.job_done(&job, ok);
        }
        if let Some(st) = store.as_mut()
            && let Some(job) = services.unifi().air.job(false)
        {
            let ok = serve_during(crate::datapart::air_job(st, &job), &mut hosts, &mut services, sh).await;
            services.unifi().air.job_done(ok);
        }
        // Lists changed: the set goes to the data partition (megabytes:
        // DNS and DHCP are served meanwhile).
        if let Some(st) = store.as_mut().filter(|s| s.data().is_some())
            && let Some(payload) = services.blocklist_save()
        {
            let note = serve_during(crate::datapart::save_blocklists(st, payload), &mut hosts, &mut services, sh).await;
            services.blocklist_saved(note);
        }
        if let Some(dp) = stack::datapath() {
            let key = (dp.local_gen(), services.mdns_generation(), sh.place_gen.load(Ordering::Relaxed));
            if key != groups_seen {
                groups_seen = key;
                let mdns = services.mdns_members();
                for ifx in 0..sh.links.len() {
                    groups.set(sh, ifx, crate::net::groups::wanted(sh, ifx, &mdns), now_ms());
                }
            }
        }
        while let Some((ifx, q)) = crate::net::local::take_query() {
            groups.query(ifx as usize, q, now_ms());
        }
        groups.step(sh, now_ms());
        let action = mgmt.step(&mut hosts, sh, Some(&services));
        if let Some((conn, op)) = mgmt.take_op()
            && let Some(st) = store.as_mut()
        {
            // Yields while the disk works: the datapath keeps running.
            let r = match &op {
                // Leases first: a power cut in between leaves this router's
                // config, which keeps only the leases that fit it. Before
                // them the UniFi devices, only ever added to.
                StoreOp::Restore { backup, flags, .. } => match restore_first(st, &mut services, &mut leases, backup).await {
                    Ok(kept) => {
                        let r = save_config(st, &backup.config.to_toml(), *flags).await;
                        if r.is_ok() {
                            leases.hold();
                        }
                        r.map(|(detail, _)| (alloc::format!("{detail}; {kept}"), None))
                    }
                    Err(e) => Err(e),
                },
                StoreOp::Unifi(act, mac, key) => unifi_op(st, &mut services, *act, *mac, *key).await.map(|()| (String::new(), None)),
                // Long ones: DNS and DHCP are served meanwhile.
                op if matches!(op, StoreOp::SaveImage(_) | StoreOp::LogRead(_)) || matches!(op, StoreOp::Data(a) if a.writes()) => {
                    serve_during(store_op(st, op), &mut hosts, &mut services, sh).await
                }
                op => store_op(st, op).await,
            };
            if let (
                Ok((_, Some(source))),
                StoreOp::Save {
                    flags: 0,
                    reboot: false,
                    cfg,
                    ..
                },
            ) = (&r, &op)
            {
                // Saved without a trial: run it now, no reboot.
                let cfg = (**cfg).clone();
                let wan6_before = wan6_key();
                let saved = apply_saved((cfg, source.clone()), sh, &mut hosts, (&mut pppoe, &mut pinger, &mut wan4), &mut services, &mut mgmt, &mut slots);
                wg.configure(sh);
                if let Some(c) = saved {
                    publish_wan(&c, &mut hosts[0], sh, &mut mgmt, &mut cli, &mut services);
                }
                if wan6_follow(&mut wan6, &wan6_before, &mut hosts[0], sh) {
                    reapply_networks(sh, &mut hosts, &mut services, &mut mgmt, &mut slots, None);
                }
            }
            let changed = !matches!(op, StoreOp::LogRead(_));
            mgmt.op_done(conn, &op, r.map(|(detail, _)| detail));
            // The store's use changed (a config, a kernel, the data
            // partition): the status follows (a dozen sector reads).
            if changed && let Some(st) = store.as_mut() {
                crate::datapart::refresh(st).await;
            }
        }
        if let Some(st) = store.as_mut()
            && services.unifi().to_store()
        {
            save_unifi(st, &mut services).await;
        }
        if leases.due() {
            leases.save(store.as_mut(), &services).await;
        }
        if crate::disk_health::due() {
            crate::disk_health::poll(store.as_mut()).await;
        }
        // The log onto the data partition (docs/data-partition.md §7).
        if let Some(st) = store.as_mut()
            && st.data().is_some()
            && crate::datapart::log_due()
        {
            crate::datapart::log_tick(st).await;
        }
        let cli_action = cli.step(&Ctx {
            hosts: &hosts,
            sh: Some(sh),
            services: Some(&services),
        });
        let mut action = action;
        match cli_action {
            Some(CliAction::Reboot) => action = Some(crate::net::mgmt::Action::Reboot),
            Some(CliAction::Storage(arg)) => {
                let work = crate::datapart::command(store.as_mut(), arg);
                // Megabytes to copy, or a write per MiB: DNS and DHCP go on meanwhile.
                let text = if arg.writes() {
                    serve_during(work, &mut hosts, &mut services, sh).await
                } else {
                    work.await
                };
                cli.storage_done(text);
            }
            Some(CliAction::LogDisk(n)) => {
                let text = match store.as_mut() {
                    Some(st) => serve_during(crate::datapart::log_disk_text(st, n), &mut hosts, &mut services, sh).await,
                    None => String::from("error: no store\n"),
                };
                cli.log_disk_done(text);
            }
            Some(CliAction::Save(_)) if mgmt.image_trial_pending() => cli.save_done(
                Err(String::from(
                    "a trial kernel is running: confirm it first (POST /api/upgrade/confirm)",
                )),
                false,
            ),
            Some(CliAction::Save(_)) if mgmt.config_trial_pending() => cli.save_done(
                Err(String::from(
                    "a config trial is running: confirm it first (POST /api/config/confirm), or wait for its revert",
                )),
                false,
            ),
            Some(CliAction::Save(_)) if mgmt.restarting() => cli.save_done(
                Err(String::from("the router is about to restart")),
                false,
            ),
            Some(CliAction::Save(cfg)) => match store.as_mut() {
                Some(st) => {
                    let mut cfg = cfg;
                    // A new password in clear is stored as a hash only.
                    crate::entropy::with(|p| cfg.hash_new_password(&crate::config::base(), p));
                    let new_password = cfg.mgmt.password_hash != crate::config::base().mgmt.password_hash;
                    crate::entropy::with(|p| cfg.generate_mesh(p));
                    // A WireGuard section without a private key gets one.
                    if crate::entropy::with(|p| cfg.generate_wireguard_key(p))
                        && let Some(k) = cfg.wireguard_public_key()
                    {
                        println!("  cli             : new WireGuard key, public key {k}");
                    }
                    let base = crate::config::base();
                    let reboot = cfg.needs_trial(&base) || cfg.needs_reboot(&base);
                    let toml = cfg.to_stored();
                    let op = StoreOp::Save {
                        toml: toml.clone().unwrap_or_default(),
                        flags: 0,
                        reboot,
                        cfg,
                    };
                    let r = match toml {
                        Ok(_) => store_op(st, &op).await,
                        Err(e) => Err(alloc::format!("{e}")),
                    };
                    match (r, op) {
                        (Ok((detail, source)), StoreOp::Save { cfg, .. }) => {
                            println!("  cli             : config saved ({detail})");
                            if new_password {
                                mgmt.end_sessions();
                            }
                            if reboot {
                                action = Some(crate::net::mgmt::Action::Reboot);
                            } else if let Some(source) = source {
                                let wan6_before = wan6_key();
                                let saved = apply_saved((*cfg, source), sh, &mut hosts, (&mut pppoe, &mut pinger, &mut wan4), &mut services, &mut mgmt, &mut slots);
                                wg.configure(sh);
                                if let Some(c) = saved {
                                    publish_wan(&c, &mut hosts[0], sh, &mut mgmt, &mut cli, &mut services);
                                }
                                if wan6_follow(&mut wan6, &wan6_before, &mut hosts[0], sh) {
                                    reapply_networks(sh, &mut hosts, &mut services, &mut mgmt, &mut slots, None);
                                }
                            }
                            cli.save_done(Ok(detail), reboot);
                        }
                        (Err(e), _) => cli.save_done(Err(e), false),
                        (Ok(_), _) => unreachable!("a save stays a save"),
                    }
                }
                None => cli.save_done(Err(String::from("no store")), false),
            },
            None => {}
        }
        if let Some(q) = qga.as_mut()
            && let Some(a) = q.step(&hosts, sh)
            && action.is_none()
        {
            action = Some(a);
        }
        if power_button
            && action.is_none()
            && button_seen.elapsed() >= Duration::from_millis(250)
        {
            button_seen = timer::Instant::now();
            if crate::arch::power::button_pressed() {
                println!("  power button    : pressed: shutting down");
                action = Some(crate::net::mgmt::Action::PowerOff);
            }
        }
        if let Some(action) = action {
            // Leases first, so the next boot (or kernel) gets them back.
            leases.save(store.as_mut(), &services).await;
            // The traffic history and the log so far onto the data partition.
            if let Some(st) = store.as_mut() {
                crate::datapart::traffic_flush(st).await;
                crate::datapart::unifi_flush(st, &crate::datapart::CLIENTS, &mut services.unifi().seen).await;
                crate::datapart::unifi_flush(st, &crate::datapart::FLOWS, &mut services.unifi().flows).await;
                crate::datapart::air_flush(st, &mut services.unifi().air).await;
                crate::datapart::log_flush(st).await;
            }
            // Then the store disk: flushed, and in standby before a power-off
            // (docs/disk-health.md §6); `disk_shutdown=0` skips it (lab control).
            if crate::config::arg_of("disk_shutdown") != Some("0")
                && let Some(st) = store.as_mut()
            {
                let off = matches!(action, crate::net::mgmt::Action::PowerOff);
                match st.shutdown(off).await {
                    Ok(done) => println!("  store disk      : {done}"),
                    Err(e) => println!("  store disk      : before stopping: {e}"),
                }
            }
            // Done with the disk: dropping it stops its DMA (AHCI port
            // engines off, NVMe disabled, virtio reset), which a kexec
            // needs: its buffers' memory goes to the next kernel.
            // (`kexec_quiesce=0`, the lab control: kept, never dropped.)
            if crate::upgrade::quiesce_on() {
                drop(store.take());
            }
            // The datapath stops the NICs and acts; nothing left to do here.
            sh.post_action(action);
            loop {
                timer::sleep(Duration::from_secs(3600)).await;
            }
        }
        poll_stacks(&mut hosts, sh);

        // More frames arrived while we worked: go round again, after
        // letting the datapath run.
        if cli.more()
            || crate::net::local::pending()
            || sh.links.iter().any(|l| !l.local_rx.lock().is_empty())
            || services.busy()
        {
            crate::executor::yield_now().await;
            continue;
        }
        let t = now_ms();
        let mut delay = hosts
            .iter()
            .filter_map(|h| h.tcp.next_deadline(t))
            .map(|d| Duration::from_millis(d.saturating_sub(t)))
            .min()
            .unwrap_or(Duration::from_secs(1));
        delay = delay.min(services.next_deadline().saturating_duration_since(timer::Instant::now()));
        if let Some(at) = leases.wake_at() {
            delay = delay.min(at.saturating_duration_since(timer::Instant::now()));
        }
        if let Some(at) = pinger.deadline() {
            delay = delay.min(at.saturating_duration_since(timer::Instant::now()));
        }
        for ns in [connection.next_ns(), traffic.next_ns()].into_iter().flatten() {
            delay = delay.min(Duration::from_nanos(ns.saturating_sub(crate::net::datapath::now_ns())));
        }
        if let Some(w) = &wan6 {
            delay = delay.min(Duration::from_millis(w.next_deadline().saturating_sub(now_ms())));
        }
        if let Some(w) = &wan4 {
            delay = delay.min(Duration::from_millis(w.next_deadline().saturating_sub(now_ms())));
        }
        delay = delay.min(Duration::from_millis(groups.next_deadline().saturating_sub(now_ms())));
        if let Some(at) = pppoe.as_ref().and_then(Pppoe::wake_at) {
            delay = delay.min(at.saturating_duration_since(timer::Instant::now()));
        }
        delay = delay.min(cli.wake_at().saturating_duration_since(timer::Instant::now()));
        if let Some(at) = wg_next {
            let now = crate::net::datapath::now_ns();
            delay = delay.min(Duration::from_nanos(at.saturating_sub(now)));
        }
        if let Some(at) = wg.next_lookup_ms() {
            delay = delay.min(Duration::from_millis(at.saturating_sub(now_ms())));
        }
        // Handshakes waiting (they arrived while we worked).
        if !sh.wg.hs_rx.lock().is_empty() {
            delay = Duration::ZERO;
        }
        if let Some(at) = mgmt.wake_at() {
            delay = delay.min(at.saturating_duration_since(timer::Instant::now()));
        }
        if qga.as_ref().is_some_and(|q| q.waiting()) {
            delay = delay.min(Duration::from_millis(20));
        }
        if mgmt.busy() {
            delay = delay.min(Duration::from_millis(10));
        }
        WaitAny::new(&events, timer::sleep(delay)).await;
    }
}
