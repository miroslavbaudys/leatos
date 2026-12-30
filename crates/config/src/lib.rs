//! Router configuration (`docs/config-and-storage.md` §5,
//! `docs/config-v2.md`): the schema of `config.toml` with its defaults,
//! validation, and TOML in/out.
//!
//! - [`parse`]: text → checked [`Config`] (size limit, schema version,
//!   TOML, unknown fields, [`Config::validate`]). Version 1 documents
//!   (`[lan]`) are no longer read: they are refused with a hint.
//! - [`Config::to_toml`]: the canonical text (what the store holds)
//! - [`parse_json`], [`Config::to_json`]: the same schema as JSON, for the
//!   web interface
//! - [`Config::needs_trial`]: does a change need confirm-or-revert?
//! - [`Config::unsupported`]: settings the kernel does not implement yet
//! - [`Config::with_assignment`], [`Config::without`], [`diff_lines`]: one
//!   setting at a time (the serial CLI); list entries by name
//!   (`network.guest.vlan`)
//! - [`bootargs`]: the kernel's boot arguments on top of a config
//! - [`Config::default`]: what the router runs without a stored config
//!
//! Every section and most fields have a default, so a file may set only
//! what it changes. Unknown fields are errors (typos are reported, not
//! ignored).
//!
//! `#![no_std]` + `alloc`, sans-IO, no unsafe.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod bootargs;
mod edit;
mod names;
mod types;
mod validate;

pub use edit::{diff_lines, flat_lines, is_secret_path, may_hold_secret};
pub use names::{HostName, LocalHost, NameVisibility, WG_EXTRA_VIEWS, WG_VIEW, WG_VIEW_NAME};
pub use types::{AnyNet, Cidr, Cidr6, Mac, Net, PortRange, RedirectTo, Target, WgEndpoint, WgKey};
pub use validate::Issue;
pub use validate::{MAX_NETWORKS, MAX_VLAN_ID};

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use serde::{Deserialize, Serialize};

/// Schema version this crate reads and writes.
pub const VERSION: u32 = 2;
/// Largest `config.toml` accepted, checked before parsing.
pub const MAX_LEN: usize = 64 * 1024;
/// The built-in zones: the WAN, and the zone of networks that set none.
pub const ZONE_WAN: &str = "wan";
pub const ZONE_LAN: &str = "lan";
/// The default LAN port and WAN port names.
pub const PORT_LAN: &str = "lan0";
pub const PORT_WAN: &str = "wan0";
/// Most physical ports (NICs) the kernel uses: the WAN and three LAN
/// ports (the apu4's four i211s). Everything sized by the port count
/// derives from this; raising it: docs/dynamic-ports.md §5.
pub const MAX_PORTS: usize = 4;
/// The port names by index, in NIC (PCI) order: `wan0`, then `lan0`,
/// `lan1`, .. (`lan{i-1}`). A port missing on a machine is not an error:
/// its networks and settings are left out there.
pub const PORT_NAMES: [&str; MAX_PORTS] = [PORT_WAN, PORT_LAN, "lan1", "lan2"];

/// A port's index in [`PORT_NAMES`] (0 = the WAN).
pub fn port_index(name: &str) -> Option<usize> {
    PORT_NAMES.iter().position(|p| *p == name)
}

/// One of [`PORT_NAMES`].
pub fn is_port_name(name: &str) -> bool {
    port_index(name).is_some()
}

/// A LAN port's name (one of [`PORT_NAMES`] but the WAN).
pub fn is_lan_port(name: &str) -> bool {
    port_index(name).is_some_and(|i| i > 0)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Always [`VERSION`].
    pub version: u32,
    #[serde(skip_serializing_if = "Wan::is_default")]
    pub wan: Wan,
    /// The router's networks; the first is "the LAN" ([`Self::lan`]).
    #[serde(rename = "network")]
    pub networks: Vec<Network>,
    /// Firewall zones beyond the built-in `lan` and `wan`.
    #[serde(rename = "zone", skip_serializing_if = "Vec::is_empty")]
    pub zones: Vec<Zone>,
    #[serde(skip_serializing_if = "Firewall::is_empty")]
    pub firewall: Firewall,
    /// Static routes to subnets behind other routers.
    #[serde(rename = "route", skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<Route>,
    pub dns: Dns,
    #[serde(skip_serializing_if = "Mdns::is_empty")]
    pub mdns: Mdns,
    /// The router's WireGuard server (docs/wireguard.md §6); none = off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wireguard: Option<Wireguard>,
    /// Always written, `enabled` included: a kernel from before IPv6 was
    /// on by default reads a missing section as off (a rollback, the
    /// other slot).
    pub ipv6: Ipv6,
    pub shaping: Shaping,
    /// Per physical port, by name (`[port.lan0]`). Tables that hold only
    /// defaults are dropped when read and not written, so text and value
    /// round-trip (a port without one gets the defaults anyway).
    #[serde(
        rename = "port",
        skip_serializing_if = "ports_all_default",
        serialize_with = "serialize_ports",
        deserialize_with = "deserialize_ports"
    )]
    pub ports: BTreeMap<String, Port>,
    pub mgmt: Mgmt,
    pub time: Time,
    /// Written only when set: kernels from before it refuse it.
    #[serde(skip_serializing_if = "ConnectionQuality::is_default")]
    pub connection_quality: ConnectionQuality,
    /// Written only when set: kernels from before it refuse it.
    #[serde(skip_serializing_if = "Traffic::is_default")]
    pub traffic: Traffic,
    /// Written only when set: kernels from before it refuse it.
    #[serde(skip_serializing_if = "Unifi::is_default")]
    pub unifi: Unifi,
    /// Written only when set: kernels from before 2026-12-19 refuse it.
    #[serde(skip_serializing_if = "System::is_default")]
    pub system: System,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            version: VERSION,
            wan: Wan::default(),
            networks: vec![Network::default()],
            zones: Vec::new(),
            firewall: Firewall::default(),
            routes: Vec::new(),
            dns: Dns::default(),
            mdns: Mdns::default(),
            wireguard: None,
            ipv6: Ipv6::default(),
            shaping: Shaping::default(),
            ports: BTreeMap::new(),
            mgmt: Mgmt::default(),
            time: Time::default(),
            connection_quality: ConnectionQuality::default(),
            traffic: Traffic::default(),
            unifi: Unifi::default(),
            system: System::default(),
        }
    }
}

// ---- networks --------------------------------------------------------------

/// One routed network: a VLAN on some ports, the router's address in it,
/// its DHCP server and its firewall zone (docs/config-v2.md §3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    /// Key: `[a-z][a-z0-9-]{0,14}`.
    pub name: String,
    /// Physical ports it is on; more than one = bridged (later).
    #[serde(default = "lan_ports")]
    pub ports: Vec<String>,
    /// 802.1Q VLAN ID on its ports; 0 = untagged.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub vlan: u16,
    /// The router's address and the subnet.
    pub ipv4: Cidr,
    /// IPv6 here while `[ipv6] enabled` (default): its ULA and global /64s,
    /// RAs, DNS and the web interface over IPv6. `false`: IPv4 only, its
    /// /64s stay unused (the others keep theirs: `<prefix>:<index>::/64`).
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub ipv6: bool,
    #[serde(default = "zone_lan")]
    pub zone: String,
    /// The DNS domain of this network's clients (`<hostname>.<domain>`,
    /// DHCP option 15); `None` = `dns.domain`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default)]
    pub dhcp: Dhcp,
}

fn lan_ports() -> Vec<String> {
    vec![PORT_LAN.into()]
}
fn zone_lan() -> String {
    ZONE_LAN.into()
}
fn is_zero(v: &u16) -> bool {
    *v == 0
}
/// `dns.stale_secs` by default: one day.
pub const DEFAULT_STALE_SECS: u32 = 86_400;
/// Upper bound of `dns.stale_secs`: a week (RFC 8767 suggests 1–3 days;
/// RRSIGs of stale answers may expire beyond).
pub const MAX_STALE_SECS: u32 = 604_800;
fn is_default_stale(v: &u32) -> bool {
    *v == DEFAULT_STALE_SECS
}
fn is_true(v: &bool) -> bool {
    *v
}
fn yes() -> bool {
    true
}

impl Default for Network {
    fn default() -> Self {
        Network {
            name: "lan".into(),
            ports: lan_ports(),
            vlan: 0,
            ipv4: Cidr::new(Ipv4Addr::new(192, 168, 1, 1), 24),
            ipv6: true,
            zone: zone_lan(),
            domain: None,
            dhcp: Dhcp::default(),
        }
    }
}

impl Network {
    /// The network's DNS domain: its own, else `dns.domain`.
    pub fn domain<'a>(&'a self, dns: &'a Dns) -> &'a str {
        self.domain.as_deref().unwrap_or(&dns.domain)
    }

    /// The dynamic pool: `dhcp.range` if set, else hosts .100–.199 of the
    /// subnet (subnets with fewer than 200 hosts: all hosts but the last).
    pub fn dhcp_range(&self) -> (Ipv4Addr, Ipv4Addr) {
        if let Some([lo, hi]) = self.dhcp.range {
            return (lo, hi);
        }
        let hosts = !self.ipv4.mask();
        let (lo, hi) = if hosts >= 200 {
            (100, 199)
        } else {
            (2, hosts.saturating_sub(1))
        };
        let last = u32::from(self.ipv4.broadcast()) - 1;
        let h = |n| Ipv4Addr::from(u32::from(self.ipv4.host(n)).min(last));
        (h(lo), h(hi))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Dhcp {
    /// Serve DHCP on this network.
    #[serde(skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// Inclusive dynamic range; unset = derived from the subnet
    /// ([`Network::dhcp_range`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub range: Option<[Ipv4Addr; 2]>,
    pub lease_secs: u32,
    /// Reservations: always the same address for a MAC.
    #[serde(rename = "static", skip_serializing_if = "Vec::is_empty")]
    pub statics: Vec<StaticLease>,
}

impl Default for Dhcp {
    fn default() -> Self {
        Dhcp {
            enabled: true,
            range: None,
            lease_secs: 12 * 3600,
            statics: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticLease {
    pub mac: Mac,
    pub ip: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
}

// ---- firewall --------------------------------------------------------------

/// What happens to traffic a zone sends to the router itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Policy {
    #[default]
    Accept,
    Drop,
    /// TCP RST / ICMP port unreachable (rate-limited).
    Reject,
}

/// Router services a zone with `input = drop/reject` may still reach.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Service {
    Dhcp,
    Dns,
    Ntp,
    Ping,
    /// The web interface.
    Mgmt,
    /// mDNS (UDP 5353): networks of the zone take part in
    /// `[[mdns.reflect]]`.
    Mdns,
    /// UniFi devices (TCP 8080, UDP 10001): `[unifi]` finds them on the
    /// zone's networks.
    Unifi,
}

/// A firewall zone (docs/config-v2.md §3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Zone {
    pub name: String,
    #[serde(default)]
    pub input: Policy,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<Service>,
    /// Zones this zone may open new flows to (replies always pass).
    #[serde(default = "to_wan")]
    pub forward_to: Vec<String>,
}

fn to_wan() -> Vec<String> {
    vec![ZONE_WAN.into()]
}

impl Zone {
    /// Built-in `lan`: everything to the router, forwards to the WAN.
    pub fn builtin_lan() -> Zone {
        Zone {
            name: ZONE_LAN.into(),
            input: Policy::Accept,
            allow: Vec::new(),
            forward_to: to_wan(),
        }
    }

    /// Built-in `wan`: nothing new to the router or onwards (rules and
    /// forwards open it).
    pub fn builtin_wan() -> Zone {
        Zone {
            name: ZONE_WAN.into(),
            input: Policy::Drop,
            allow: Vec::new(),
            forward_to: Vec::new(),
        }
    }

    /// The web interface is reachable from this zone.
    pub fn reaches_mgmt(&self) -> bool {
        self.input == Policy::Accept || self.allow.contains(&Service::Mgmt)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Proto {
    #[serde(rename = "tcp")]
    Tcp,
    #[serde(rename = "udp")]
    Udp,
    #[serde(rename = "tcp+udp")]
    TcpUdp,
    #[serde(rename = "icmp")]
    Icmp,
    #[default]
    #[serde(rename = "any")]
    Any,
}

impl Proto {
    pub fn is_any(&self) -> bool {
        *self == Proto::Any
    }
    /// Has ports (TCP and/or UDP).
    pub fn has_ports(&self) -> bool {
        matches!(self, Proto::Tcp | Proto::Udp | Proto::TcpUdp)
    }
    fn tcp(&self) -> bool {
        matches!(self, Proto::Tcp | Proto::TcpUdp)
    }
    fn udp(&self) -> bool {
        matches!(self, Proto::Udp | Proto::TcpUdp)
    }
    /// Both match some packets (TCP/UDP overlap).
    pub fn overlaps(&self, o: &Proto) -> bool {
        (self.tcp() && o.tcp()) || (self.udp() && o.udp())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Accept,
    Drop,
    Reject,
}

fn proto_tcp() -> Proto {
    Proto::Tcp
}
fn is_tcp(p: &Proto) -> bool {
    *p == Proto::Tcp
}

/// An exception to the zone policy, checked in order for new flows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// A zone or `any`.
    pub from: String,
    /// A zone, `router` (traffic to the router itself) or `any`.
    pub to: String,
    #[serde(default, skip_serializing_if = "Proto::is_any")]
    pub proto: Proto,
    /// An IPv4 or IPv6 address or prefix; a rule with IPv4 ones is for
    /// IPv4 only, one with IPv6 ones (or `dst_iid`) for IPv6 only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src: Option<AnyNet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst: Option<AnyNet>,
    /// IPv6 destination by interface identifier (`::5054:ff:fe00:10`: the
    /// low 64 bits) under any prefix: a pinhole that survives the ISP
    /// renumbering the networks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_iid: Option<Ipv6Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<PortRange>,
    pub action: Action,
}

/// Port forwarding (DNAT) from the WAN address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    pub name: String,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    #[serde(default = "proto_tcp", skip_serializing_if = "is_tcp")]
    pub proto: Proto,
    pub wan_port: PortRange,
    /// `ip` (same ports) or `ip:port` (a range maps onto port..).
    pub to: Target,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src: Option<Net>,
    /// Also from inside, via the WAN address.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub hairpin: bool,
}

fn proto_udp() -> Proto {
    Proto::Udp
}
fn is_udp(p: &Proto) -> bool {
    *p == Proto::Udp
}

/// A redirect (DNAT inside): new connections from the networks of zone
/// `from` to `dst_port` of an address outside them (the internet, or the
/// router itself) go to `to` instead; clients keep thinking they talk to
/// the server they chose. For devices with hard-coded servers (NTP, DNS).
/// The target's own connections and connections to it are left alone.
/// `to = "router"`: NTP only (UDP 123, `time.serve`), answered by the
/// router's NTP server from the address the client asked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Redirect {
    pub name: String,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// A zone or `any` (every network; never the WAN).
    pub from: String,
    #[serde(default = "proto_udp", skip_serializing_if = "is_udp")]
    pub proto: Proto,
    pub dst_port: PortRange,
    /// `ip` (same ports), `ip:port` (a range maps onto port..) or
    /// `"router"`.
    pub to: RedirectTo,
}

#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Firewall {
    #[serde(rename = "rule", skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<Rule>,
    #[serde(rename = "forward", skip_serializing_if = "Vec::is_empty")]
    pub forwards: Vec<Forward>,
    #[serde(rename = "redirect", skip_serializing_if = "Vec::is_empty")]
    pub redirects: Vec<Redirect>,
    /// Connection tracking timeouts (`[firewall.timeouts]`).
    #[serde(skip_serializing_if = "Timeouts::is_default")]
    pub timeouts: Timeouts,
}

impl Firewall {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.forwards.is_empty() && self.redirects.is_empty() && self.timeouts.is_default()
    }
}

/// Idle timeouts of tracked connections in seconds (`[firewall.timeouts]`,
/// docs/config-v2.md); a field left out keeps the router's default (the
/// RFC minimums: `DEFAULT`). Like OpenWrt's and UniFi's settings, values
/// below them are allowed.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Timeouts {
    /// TCP: only the SYN seen.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_syn_sent: Option<u32>,
    /// TCP: the SYN+ACK seen, the initiator's last ACK not yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_syn_recv: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_established: Option<u32>,
    /// TCP: a FIN from one side (half-closed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_fin_wait: Option<u32>,
    /// TCP: FINs from both sides.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_time_wait: Option<u32>,
    /// TCP: after a RST.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_close: Option<u32>,
    /// UDP without a reply yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp: Option<u32>,
    /// UDP with a reply.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_stream: Option<u32>,
    /// UDP to ports below 1024 (DNS, NTP, QUIC), without a reply yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_well_known: Option<u32>,
    /// UDP to ports below 1024, with a reply.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_well_known_stream: Option<u32>,
    /// ICMP echo.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icmp: Option<u32>,
}

impl Timeouts {
    /// The defaults in seconds, in field order (`fwd::conntrack::timeout`).
    pub const DEFAULT: [(&'static str, u32); 11] = [
        ("tcp_syn_sent", 240),
        ("tcp_syn_recv", 240),
        ("tcp_established", 7440),
        ("tcp_fin_wait", 240),
        ("tcp_time_wait", 240),
        ("tcp_close", 240),
        ("udp", 120),
        ("udp_stream", 300),
        ("udp_well_known", 30),
        ("udp_well_known_stream", 180),
        ("icmp", 60),
    ];
    /// Accepted values, seconds.
    pub const RANGE: core::ops::RangeInclusive<u32> = 5..=604_800;

    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The fields in [`Self::DEFAULT`]'s order: (name, set value).
    pub fn fields(&self) -> [(&'static str, Option<u32>); 11] {
        let v = [
            self.tcp_syn_sent,
            self.tcp_syn_recv,
            self.tcp_established,
            self.tcp_fin_wait,
            self.tcp_time_wait,
            self.tcp_close,
            self.udp,
            self.udp_stream,
            self.udp_well_known,
            self.udp_well_known_stream,
            self.icmp,
        ];
        core::array::from_fn(|i| (Self::DEFAULT[i].0, v[i]))
    }

    /// Every timeout in seconds, defaults filled in, in [`Self::DEFAULT`]'s
    /// order.
    pub fn seconds(&self) -> [u32; 11] {
        let f = self.fields();
        core::array::from_fn(|i| f[i].1.unwrap_or(Self::DEFAULT[i].1))
    }
}

// ---- routes ----------------------------------------------------------------

/// A static route (docs/config-v2.md §3a): `dst` is reached through the
/// router `via`. A `via` inside a network makes it a route on that network
/// (its DHCP clients learn it through option 121 and go there directly);
/// otherwise `via` must be on the WAN's subnet (the route is used while
/// the WAN lease's subnet holds it).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub name: String,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// Destination subnet (host bits zero) or address, IPv4 or IPv6.
    pub dst: AnyNet,
    /// The next router, of the same family. IPv6: in a network's unique
    /// local /64 (`<ula>:<i>::/64`, stable when the ISP renumbers).
    pub via: IpAddr,
}

impl Route {
    /// An IPv4 route: (destination, router).
    pub fn v4(&self) -> Option<(Cidr, Ipv4Addr)> {
        match (self.dst, self.via) {
            (AnyNet::V4(n), IpAddr::V4(v)) => Some((n.0, v)),
            _ => None,
        }
    }

    /// An IPv6 route: (destination, router).
    pub fn v6(&self) -> Option<(Cidr6, Ipv6Addr)> {
        match (self.dst, self.via) {
            (AnyNet::V6(n), IpAddr::V6(v)) => Some((n, v)),
            _ => None,
        }
    }
}

/// Where a [`Route`] leaves the router.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteVia<'a> {
    /// A network: `via` is a host on it.
    Network(&'a Network),
    /// The WAN (a gateway next to the ISP's).
    Wan,
}

// ---- services --------------------------------------------------------------

/// mDNS across networks (docs/mdns.md).
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Mdns {
    #[serde(rename = "reflect", skip_serializing_if = "Vec::is_empty")]
    pub reflect: Vec<MdnsReflect>,
    #[serde(rename = "proxy", skip_serializing_if = "Vec::is_empty")]
    pub proxy: Vec<MdnsProxy>,
}

impl Mdns {
    pub fn is_empty(&self) -> bool {
        self.reflect.is_empty() && self.proxy.is_empty()
    }
}

/// Makes the services of one network browsable over the router's unicast
/// DNS (DNS-SD in `domain`, docs/mdns.md §9) by the networks in `to` and
/// WireGuard's peers (`"wireguard"`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MdnsProxy {
    pub name: String,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// The network the services are on.
    pub from: String,
    /// Who may browse them: network names, `"wireguard"`.
    pub to: Vec<String>,
    /// DNS-SD service types: `_ipp._tcp`, `_airplay._tcp`, …
    pub services: Vec<String>,
    /// The domain `.local` becomes; default the `from` network's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

impl MdnsProxy {
    /// The domain its services are browsed in (lowercase, no final dot).
    pub fn domain_in(&self, c: &Config) -> Option<String> {
        let d = match &self.domain {
            Some(d) => d.as_str(),
            None => c.network(&self.from)?.domain(&c.dns),
        };
        Some(d.trim_end_matches('.').to_ascii_lowercase())
    }
}

/// Makes the services of one network discoverable on others: queries go
/// `to` → `from`, answers and announcements `from` → `to`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MdnsReflect {
    pub name: String,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// The network the services are on.
    pub from: String,
    /// The networks they become discoverable on.
    pub to: Vec<String>,
    /// DNS-SD service types: `_ipp._tcp`, `_airplay._tcp`, …
    pub services: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Dns {
    pub cache_entries: u32,
    /// Drop upstream answers that point into private ranges.
    pub rebind_protection: bool,
    /// Renew popular cache entries shortly before they expire (a hit in
    /// the last tenth of the TTL sends the query again in the background).
    #[serde(skip_serializing_if = "is_true")]
    pub prefetch: bool,
    /// Serve-stale (RFC 8767): keep expired answers this long (seconds) and
    /// give them, with TTL 30 s, when the upstream fails or takes over
    /// 1.8 s; 0 = off. Default one day, RFC 8767's lower bound.
    #[serde(skip_serializing_if = "is_default_stale")]
    pub stale_secs: u32,
    /// Always ask the first of `upstreams` that works, the next ones only
    /// when it fails (docs/dns-upstreams.md). Default: keep one server,
    /// ask a second one early when it is slow, change to a clearly faster
    /// one.
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub strict_order: bool,
    /// Local DNS zone of all networks: DHCP clients become
    /// `<hostname>.<domain>` (version 1: `lan.domain`).
    pub domain: String,
    /// Which networks resolve each other's local names
    /// (docs/dns-views.md): `all` (default) or by the `firewall`.
    #[serde(skip_serializing_if = "DnsViews::is_all")]
    pub views: DnsViews,
    /// Local A records beside the DHCP names, and overrides of public
    /// names for some networks.
    #[serde(rename = "host", skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<DnsHost>,
    /// Upstream resolvers instead of the WAN lease's, in order of
    /// preference ([`Upstream`]): `ip`, `ip:port`, and with the name its
    /// certificate must carry (DNS over TLS) `ip#name`, `ip:port#name`.
    /// Empty = the servers from the WAN lease (DHCP or PPPoE).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub upstreams: Vec<String>,
    /// Strict DNS over TLS (RFC 7858, RFC 8310 strict profile): every
    /// upstream query goes through TLS to `upstreams` (port 853 unless
    /// given), whose certificates must chain to Mozilla's roots (or
    /// `tls_ca`) and carry the `#name`. Never plain DNS, also not when
    /// TLS fails: clients then get SERVFAIL.
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub tls: bool,
    /// Extra trust anchors in PEM, beside Mozilla's (a private DNS-over-TLS
    /// server with its own CA).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_ca: Option<String>,
    /// Names to block (docs/dns-blocklists.md): the reply, and the
    /// config's own entries to block or let through.
    #[serde(skip_serializing_if = "DnsBlock::is_default")]
    pub block: DnsBlock,
    /// Blocklists fetched over HTTPS (docs/dns-blocklists.md §2).
    #[serde(rename = "blocklist", skip_serializing_if = "Vec::is_empty")]
    pub blocklists: Vec<DnsBlocklist>,
}

/// `[[dns.blocklist]]`: a list of names to block, fetched over HTTPS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsBlocklist {
    /// `https://` only (hosts, plain domains, adblock and dnsmasq lines).
    pub url: String,
    /// The networks it applies to (`wireguard`: the peers); empty = every
    /// network and the WireGuard peers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
}

/// `dns.block.refresh_hours` unless set.
pub const DEFAULT_BLOCK_REFRESH_HOURS: u32 = 24;

/// `[dns.block]` (docs/dns-blocklists.md §2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsBlock {
    #[serde(skip_serializing_if = "BlockReply::is_null")]
    pub reply: BlockReply,
    /// How often the lists are fetched again (1–168; ±10 % at random).
    #[serde(skip_serializing_if = "is_default_refresh")]
    pub refresh_hours: u32,
    /// Names that always resolve, with their subdomains (beat every
    /// list).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    /// Names blocked for every network and the WireGuard peers, with their
    /// subdomains.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<String>,
}

impl Default for DnsBlock {
    fn default() -> Self {
        DnsBlock {
            reply: BlockReply::Null,
            refresh_hours: DEFAULT_BLOCK_REFRESH_HOURS,
            allow: Vec::new(),
            deny: Vec::new(),
        }
    }
}

impl DnsBlock {
    pub fn is_default(&self) -> bool {
        *self == DnsBlock::default()
    }
}

fn is_default_refresh(h: &u32) -> bool {
    *h == DEFAULT_BLOCK_REFRESH_HOURS
}

/// The answer to a blocked name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BlockReply {
    /// `0.0.0.0` / `::` for A / AAAA, no data for other types.
    #[default]
    Null,
    /// NXDOMAIN.
    Nxdomain,
}

impl BlockReply {
    pub fn is_null(&self) -> bool {
        *self == BlockReply::Null
    }
}

impl Default for Dns {
    fn default() -> Self {
        Dns {
            cache_entries: 4096,
            rebind_protection: true,
            prefetch: true,
            stale_secs: DEFAULT_STALE_SECS,
            strict_order: false,
            domain: "home.arpa".into(),
            views: DnsViews::All,
            hosts: Vec::new(),
            upstreams: Vec::new(),
            tls: false,
            tls_ca: None,
            block: DnsBlock::default(),
            blocklists: Vec::new(),
        }
    }
}

/// One entry of `dns.upstreams`: `ip[:port][#name]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upstream {
    pub ip: IpAddr,
    /// Unset: 53, or 853 for DNS over TLS.
    pub port: Option<u16>,
    /// The name the server's certificate must carry: a host name, or the
    /// address itself (some resolvers have IP certificates).
    pub name: Option<String>,
}

impl Upstream {
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        let (addr, name) = match s.split_once('#') {
            Some((a, n)) => (a, Some(n)),
            None => (s, None),
        };
        let port_of = |p: &str| p.parse::<u16>().ok().filter(|&p| p != 0).ok_or("port must be 1–65535");
        // 1.1.1.1, 1.1.1.1:853, [2606:4700:4700::1111]:853, 2606:4700:4700::1111
        let (ip, port) = if let Some(rest) = addr.strip_prefix('[') {
            let (ip, after) = rest.split_once(']').ok_or("an IPv6 address with a port is written [addr]:port")?;
            let port = match after {
                "" => None,
                p => Some(port_of(p.strip_prefix(':').ok_or("an IPv6 address with a port is written [addr]:port")?)?),
            };
            (ip, port)
        } else if addr.matches(':').count() > 1 {
            (addr, None)
        } else {
            match addr.split_once(':') {
                Some((ip, p)) => (ip, Some(port_of(p)?)),
                None => (addr, None),
            }
        };
        let ip: IpAddr = ip
            .parse()
            .map_err(|_| "must be an IP address, e.g. 1.1.1.1, 1.1.1.1#cloudflare-dns.com or [2606:4700:4700::1111]:853#cloudflare-dns.com")?;
        let bad = match ip {
            IpAddr::V4(a) => a.is_unspecified() || a.is_broadcast() || a.is_multicast() || a.is_loopback(),
            IpAddr::V6(a) => a.is_unspecified() || a.is_multicast() || a.is_loopback() || a.segments()[0] & 0xffc0 == 0xfe80,
        };
        if bad {
            return Err("not a server address");
        }
        let name = match name {
            None => None,
            Some(n) if n.parse::<IpAddr>().is_ok() || validate::is_domain(n) => Some(n.to_ascii_lowercase()),
            Some(_) => return Err("the name after '#' must be a DNS name (the server's certificate name)"),
        };
        Ok(Upstream { ip, port, name })
    }

    /// The port in use: given, else 853 with TLS, 53 without.
    pub fn port(&self, tls: bool) -> u16 {
        self.port.unwrap_or(if tls { 853 } else { 53 })
    }
}

impl core::fmt::Display for Upstream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match (self.ip, self.port) {
            (IpAddr::V6(a), Some(p)) => write!(f, "[{a}]:{p}")?,
            (a, Some(p)) => write!(f, "{a}:{p}")?,
            (a, None) => write!(f, "{a}")?,
        }
        if let Some(n) = &self.name {
            write!(f, "#{n}")?;
        }
        Ok(())
    }
}

impl Dns {
    /// `upstreams`, parsed (validated configs parse completely).
    pub fn upstream_list(&self) -> Vec<Upstream> {
        self.upstreams.iter().filter_map(|u| Upstream::parse(u).ok()).collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsHost {
    /// A label (in `dns.domain`), a name in a local domain
    /// (`nas.iot.home.arpa`), or a public name to override
    /// (`files.example.com`, needs `networks`).
    pub name: String,
    pub ip: Ipv4Addr,
    /// The networks that get this answer; empty = as `dns.views` decides
    /// for the address (docs/dns-views.md).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
}

/// `dns.views` (docs/dns-views.md §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsViews {
    /// Every network resolves every local name (before views).
    #[default]
    All,
    /// A network resolves the names of the networks its zone reaches
    /// (same zone, `forward_to`, accept rules to the address).
    Firewall,
}

impl DnsViews {
    pub fn is_all(&self) -> bool {
        *self == DnsViews::All
    }
}

/// Egress AQM (`docs/bufferbloat-cake.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Qdisc {
    #[default]
    #[serde(rename = "cake")]
    Cake,
    #[serde(rename = "fq_codel")]
    FqCodel,
    /// FQ-CoDel with one queue.
    #[serde(rename = "codel")]
    Codel,
}

/// CAKE's flow and host fairness.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Isolation {
    #[default]
    #[serde(rename = "triple-isolate")]
    Triple,
    #[serde(rename = "dual-srchost")]
    DualSrcHost,
    #[serde(rename = "dual-dsthost")]
    DualDstHost,
    #[serde(rename = "flows")]
    Flows,
}

/// Shaping and AQM; the same settings as the boot arguments `shape_up=`,
/// `shape_down=`, `shape_overhead=`, `ecn_up=`, `ecn_down=`, `qdisc=`,
/// `isolation=`, `queue_ms=`, `ack_filter=`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Shaping {
    /// WAN egress rate in kbit/s; unset = not shaped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub up_kbit: Option<u64>,
    /// LAN egress (download) rate in kbit/s; unset = not shaped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub down_kbit: Option<u64>,
    /// Per-packet link overhead in bytes.
    pub overhead: u32,
    /// ECN marking instead of dropping. Default: off for upload, on for
    /// download (see `kernel/src/config.rs`).
    pub ecn_up: bool,
    pub ecn_down: bool,
    pub qdisc: Qdisc,
    pub isolation: Isolation,
    /// Queue limit of a shaped queue as time at its rate, in ms: a full
    /// queue waits about this long (bounds TCP slow start's overshoot).
    /// 0 = the fixed limit (384 full-size packets) whatever the rate.
    /// Left out at the default, so older kernels still read the config.
    #[serde(skip_serializing_if = "is_default_queue_ms")]
    pub queue_ms: u32,
    /// CAKE's ACK filter on the upload (WAN egress): drop queued TCP ACKs
    /// that a newer one of the same connection makes redundant. Left out
    /// when off, so older kernels still read the config.
    #[serde(skip_serializing_if = "is_false")]
    pub ack_filter: bool,
}

/// Default [`Shaping::queue_ms`].
pub const DEFAULT_QUEUE_MS: u32 = 100;

fn is_default_queue_ms(ms: &u32) -> bool {
    *ms == DEFAULT_QUEUE_MS
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl Default for Shaping {
    fn default() -> Self {
        Shaping {
            up_kbit: None,
            down_kbit: None,
            overhead: 0,
            ecn_up: false,
            ecn_down: true,
            qdisc: Qdisc::Cake,
            isolation: Isolation::Triple,
            queue_ms: DEFAULT_QUEUE_MS,
            ack_filter: false,
        }
    }
}

// ---- ports -----------------------------------------------------------------

/// Settings of one physical port (`[port.<name>]`, a name in [`PORT_NAMES`]); a
/// port without a table gets the defaults. Applied live.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Port {
    /// RX interrupt moderation of the port's NIC: at least this many µs
    /// between two RX interrupts under load; a packet after a quiet
    /// interval still interrupts at once. 0 = none (the default), at most
    /// [`MAX_RX_MODERATION_US`]. Affects only what the port receives;
    /// igb (i210 / i211 / 82576) only, other NICs ignore it
    /// (docs/igb-interrupt-moderation.md). The boot argument `igb_itr_us=`
    /// sets it for every port.
    pub rx_moderation_us: u32,
    /// TX-completion interrupt moderation, µs, same range: igb `EITR1`,
    /// only where TX completions have their own MSI-X vector (x86_64). That
    /// vector is armed only while transmitting is blocked (ring full), so a
    /// longer interval delays the refill of a full ring.
    pub tx_moderation_us: u32,
    /// Pin this port name to the NIC with this MAC address (ports by MAC,
    /// docs/proxmox.md step 6): bring-up gives the pinned NICs their
    /// names and the rest the remaining names in PCI order
    /// ([`assign_ports`]). A pinned MAC no NIC has is logged and its name
    /// goes to the next NIC in PCI order. Applied at boot, so a change
    /// boots as a trial ([`Config::needs_trial`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<Mac>,
}

impl Config {
    /// The ports pinned to a MAC (`[port.<name>] mac`), as (port index,
    /// MAC), in index order.
    pub fn port_pins(&self) -> Vec<(usize, Mac)> {
        let mut v: Vec<(usize, Mac)> = self
            .ports
            .iter()
            .filter_map(|(name, p)| Some((port_index(name)?, p.mac?)))
            .collect();
        v.sort();
        v
    }
}

/// Which NIC each port gets ([`assign_ports`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortAssignment {
    /// Per port (index into [`PORT_NAMES`]), the NIC (index into the
    /// detected NICs, PCI order) it is on; as many ports as NICs, at most
    /// [`MAX_PORTS`], contiguous from `wan0`.
    pub nics: Vec<usize>,
    /// NICs without a port (past the cap), in PCI order.
    pub unused: Vec<usize>,
    /// What the pins could not do, for the boot log.
    pub notes: Vec<PinNote>,
}

/// A pin [`assign_ports`] could not follow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PinNote {
    /// No NIC has the port's MAC: the name went to a NIC in PCI order.
    Missing { port: usize, mac: Mac },
    /// The NIC is there, but the machine has fewer ports than the pinned
    /// name's index: the NIC took a free name in PCI order instead.
    PastPorts { port: usize, nic: usize },
}

/// Ports by MAC: `macs` are the detected NICs' MACs in PCI order, `pins`
/// the configured (port index, MAC) pairs ([`Config::port_pins`]). The
/// machine has `min(macs.len(), MAX_PORTS)` ports, named contiguously
/// from `wan0`. A pinned NIC gets its port; every other port gets the
/// next free NIC in PCI order (pinned NICs first if their port is past
/// the count, then unpinned ones). Without pins this is PCI order, as
/// before. NICs left over are `unused`.
pub fn assign_ports(macs: &[Mac], pins: &[(usize, Mac)]) -> PortAssignment {
    let n = macs.len().min(MAX_PORTS);
    let mut slots: Vec<Option<usize>> = vec![None; n];
    let mut taken = vec![false; macs.len()];
    let mut notes = Vec::new();
    let mut displaced = Vec::new();
    for &(port, mac) in pins {
        match (0..macs.len()).find(|&i| !taken[i] && macs[i] == mac) {
            None => notes.push(PinNote::Missing { port, mac }),
            Some(nic) if port < n && slots[port].is_none() => {
                slots[port] = Some(nic);
                taken[nic] = true;
            }
            Some(nic) => {
                notes.push(PinNote::PastPorts { port, nic });
                displaced.push(nic);
                taken[nic] = true;
            }
        }
    }
    // Free ports: displaced pinned NICs first (a pin says "use this NIC"),
    // then the rest in PCI order.
    let mut rest = displaced.into_iter().chain((0..macs.len()).filter(|&i| !taken[i]).collect::<Vec<_>>());
    for slot in slots.iter_mut().filter(|s| s.is_none()) {
        *slot = rest.next();
    }
    let mut unused: Vec<usize> = rest.collect();
    unused.sort();
    PortAssignment { nics: slots.into_iter().flatten().collect(), unused, notes }
}

/// The largest [`Port::rx_moderation_us`] / [`Port::tx_moderation_us`]:
/// the igb `EITR` interval field's maximum.
pub const MAX_RX_MODERATION_US: u32 = 8191;

fn ports_all_default(m: &BTreeMap<String, Port>) -> bool {
    m.values().all(|p| *p == Port::default())
}

fn serialize_ports<S: serde::Serializer>(m: &BTreeMap<String, Port>, s: S) -> Result<S::Ok, S::Error> {
    s.collect_map(m.iter().filter(|(_, p)| **p != Port::default()))
}

fn deserialize_ports<'de, D: serde::Deserializer<'de>>(d: D) -> Result<BTreeMap<String, Port>, D::Error> {
    let mut m = BTreeMap::<String, Port>::deserialize(d)?;
    m.retain(|_, p| *p != Port::default());
    Ok(m)
}

impl Config {
    /// The settings of port `name` (defaults without a `[port.<name>]`).
    pub fn port(&self, name: &str) -> Port {
        self.ports.get(name).cloned().unwrap_or_default()
    }
}

// ---- WAN -------------------------------------------------------------------

/// The WAN link. Same settings as the boot arguments `wan_vlan=`,
/// `wan_pcp=`, `wan_mode=`, `pppoe_user=`, `pppoe_pass=`, … Fields at
/// their defaults are left out of the canonical form, so a config that
/// does not use them stays readable by older kernels (rollback).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Wan {
    /// The physical port.
    #[serde(skip_serializing_if = "is_wan0")]
    pub port: String,
    /// 802.1Q VLAN ID (1–4094) the ISP expects on the WAN; unset =
    /// untagged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vlan: Option<u16>,
    /// Priority (PCP, 0–7) in the tag of frames sent on the WAN VLAN.
    pub vlan_pcp: u8,
    /// How the WAN gets its address.
    #[serde(skip_serializing_if = "WanMode::is_dhcp")]
    pub mode: WanMode,
    #[serde(skip_serializing_if = "Pppoe::is_default")]
    pub pppoe: Pppoe,
    /// `mode = "static"`.
    #[serde(rename = "static", skip_serializing_if = "Option::is_none")]
    pub static_ip: Option<WanStatic>,
}

fn is_wan0(p: &str) -> bool {
    p == PORT_WAN
}

impl Default for Wan {
    fn default() -> Self {
        Wan {
            port: PORT_WAN.into(),
            vlan: None,
            vlan_pcp: 0,
            mode: WanMode::Dhcp,
            pppoe: Pppoe::default(),
            static_ip: None,
        }
    }
}

impl Wan {
    pub fn is_default(&self) -> bool {
        *self == Wan::default()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum WanMode {
    /// DHCPv4 client on the WAN Ethernet.
    #[default]
    #[serde(rename = "dhcp")]
    Dhcp,
    /// PPPoE session (`[wan.pppoe]`); DHCP is not used.
    #[serde(rename = "pppoe")]
    Pppoe,
    /// Fixed address (`[wan.static]`).
    #[serde(rename = "static")]
    Static,
}

impl WanMode {
    pub fn is_dhcp(&self) -> bool {
        *self == WanMode::Dhcp
    }
}

/// A fixed WAN address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WanStatic {
    pub ipv4: Cidr,
    pub gateway: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<Ipv4Addr>,
}

/// PPPoE credentials and link settings (`wan.mode = "pppoe"`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Pppoe {
    pub username: String,
    /// A secret: stored in clear (PAP and CHAP need it), but left out of
    /// what the web interface and the CLI show ([`Config::without_secrets`]);
    /// a save without it keeps the current one ([`Config::keep_secrets`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Service-Name to ask the access concentrator for; empty = any.
    pub service: String,
    /// Only use the access concentrator with this name; empty = the first
    /// that answers.
    pub ac_name: String,
    /// MRU asked for and largest IP packet sent (1280–1500). Above 1492:
    /// RFC 4638 ("baby jumbo" frames), used only if the access concentrator
    /// agrees and a full-size echo passes; else 1492.
    pub mtu: u16,
    /// Seconds between LCP echo requests (0 = no keepalive).
    pub lcp_echo_interval: u32,
    /// Unanswered echo requests before the session is restarted.
    pub lcp_echo_failure: u32,
}

impl Default for Pppoe {
    fn default() -> Self {
        Pppoe {
            username: String::new(),
            password: None,
            service: String::new(),
            ac_name: String::new(),
            mtu: 1492,
            lcp_echo_interval: 10,
            lcp_echo_failure: 5,
        }
    }
}

impl Pppoe {
    pub fn is_default(&self) -> bool {
        *self == Pppoe::default()
    }
}

// ---- WireGuard -------------------------------------------------------------

/// `[wireguard]`: a WireGuard server on the router, link `wg0` with its own
/// address and zone (docs/wireguard.md §2, §6). The WAN zone admits UDP
/// `listen_port` while the section exists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Wireguard {
    /// UDP port on the WAN (below the router's client ports, 60000).
    pub listen_port: u16,
    /// The router's private key (base64, a [`WgKey`]). A secret: never
    /// shown, kept when a save leaves it out; missing or empty, a new one
    /// is generated at save ([`Config::generate_wireguard_key`]), which
    /// ends every session.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    /// The router's address on `wg0`, with the tunnel subnet.
    pub address: Cidr,
    /// The router's IPv6 address on `wg0`, with its prefix.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address6: Option<Cidr6>,
    /// Firewall zone of the peers (`lan` by default: like a device at home).
    pub zone: String,
    /// Tunnel MTU (1280–1440); default: 1420, or the WAN's
    /// MTU − 60 if that is less.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    #[serde(rename = "peer", skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<WgPeer>,
}

impl Default for Wireguard {
    fn default() -> Self {
        Wireguard {
            listen_port: 51820,
            private_key: None,
            address: Cidr::new(Ipv4Addr::new(10, 99, 0, 1), 24),
            address6: None,
            zone: ZONE_LAN.into(),
            mtu: None,
            peers: Vec::new(),
        }
    }
}

/// `[[wireguard.peer]]`: a phone, laptop or other site.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WgPeer {
    pub name: String,
    pub public_key: WgKey,
    /// Optional extra symmetric key (base64). A secret like the private
    /// key; an empty string removes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
    /// What the peer may send from and is routed to: its address in the
    /// tunnel subnet (`10.99.0.2`), and for another site its networks.
    #[serde(default)]
    pub allowed_ips: Vec<AnyNet>,
    /// Where to reach it first (an IP address or a host name, and a port);
    /// only needed for the router to start a handshake (site-to-site, the
    /// uplink). Otherwise learned from its packets; a name is resolved by
    /// the router (docs/wireguard-site.md §6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<WgEndpoint>,
    /// Persistent keepalive in seconds (0 = off): keeps a NAT in front of
    /// the peer open.
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub keepalive: u16,
    /// Firewall zone of this peer (its `allowed_ips`); unset or empty =
    /// `wireguard.zone`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// Our address on this peer's network: the router is one client of a
    /// VPN server (docs/wireguard-client.md). What the networks send to
    /// its `allowed_ips` leaves masqueraded to it, the peer opens nothing
    /// here, and the router keeps the session up; needs an `endpoint`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<Ipv4Addr>,
    /// The networks' internet goes through this peer, masqueraded to the
    /// router's tunnel address (docs/wireguard-uplink.md); at most one
    /// peer, with an IPv4 `endpoint`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub uplink: bool,
    /// With `uplink`: only these networks (names); empty = every network.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uplink_networks: Vec<String>,
}

impl WgPeer {
    /// The router keeps this peer's session up itself: the uplink, and a VPN
    /// server it is a client of.
    pub fn kept_up(&self) -> bool {
        self.uplink || self.address.is_some()
    }

    /// The persistent keepalive in seconds: as set, or 25 for a session
    /// the router keeps up ([`Self::kept_up`]; through NATs on the way).
    pub fn keepalive_secs(&self) -> u16 {
        if self.keepalive == 0 && self.kept_up() { 25 } else { self.keepalive }
    }

    /// With `uplink`: network `name`'s internet goes through it.
    pub fn uplinks(&self, name: &str) -> bool {
        self.uplink && (self.uplink_networks.is_empty() || self.uplink_networks.iter().any(|n| n == name))
    }

    /// Its zone: its own, else the tunnel's (`w.zone`).
    pub fn zone_in<'a>(&'a self, w: &'a Wireguard) -> &'a str {
        self.zone.as_deref().filter(|z| !z.is_empty()).unwrap_or(&w.zone)
    }
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

// ---- system ----------------------------------------------------------------

/// The machine itself.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct System {
    /// The cores' clock in MHz on a board whose clock the router can set
    /// (Raspberry Pi: its firmware); 0 = the board's full rate. Kept within
    /// what the board states; other machines ignore it. Applied live.
    #[serde(skip_serializing_if = "is_zero_u32")]
    pub cpu_mhz: u32,
    /// The fan's speed in percent where the router drives one (the CM4 IO
    /// board), full when the CPU is hot all the same; 0 = by the CPU's
    /// temperature. Applied live. Written only when set: kernels older
    /// than the setting refuse it.
    #[serde(skip_serializing_if = "is_zero_u32")]
    pub fan_percent: u32,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// [`System::fan_percent`] when not 0: slower, many fans stop.
pub const FAN_PERCENT: core::ops::RangeInclusive<u32> = 20..=100;

impl System {
    fn is_default(&self) -> bool {
        *self == System::default()
    }
}

/// [`System::cpu_mhz`] when not 0. The board's own range is narrower; a
/// config may come from another board, so that one is not an error.
pub const CPU_MHZ: core::ops::RangeInclusive<u32> = 100..=5000;

#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Mgmt {
    /// Also serve the web interface on the WAN. Development only.
    pub on_wan: bool,
    /// The web interface's password (user `admin`) as a PBKDF2-SHA256
    /// hash (`auth::hash_password`). A secret like the PPPoE password:
    /// never shown, kept when a save leaves it out, an empty string
    /// removes it. The boot argument `mgmt_pass=` wins over it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password_hash: Option<String>,
    /// A new password in clear, only on the way in (the web form, the
    /// CLI): the kernel replaces it with `password_hash` before the config
    /// is stored or used ([`Config::hash_new_password`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

/// IPv6 on the router's networks (docs/ipv6.md, M7): link-local and a ULA
/// /64 per network, a global /64 from the ISP's delegated prefix, Router
/// Advertisements, DNS and the web interface over IPv6, forwarding with a
/// stateful firewall. On by default since 2026-11-27.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Ipv6 {
    pub enabled: bool,
    /// The networks' unique local /48 (RFC 4193): network `i` (in config
    /// order) gets `<prefix>:<i>::/64`. Unset = derived from the WAN MAC.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ula_prefix: Option<Cidr6>,
    /// Ask the ISP for a prefix by DHCPv6 (prefix delegation) on a DHCP
    /// or static Ethernet WAN; network `i` gets its `<prefix>:<i>::/64`.
    #[serde(skip_serializing_if = "is_true")]
    pub dhcpv6_pd: bool,
    /// The prefix length asked for (a hint: the ISP decides), 48–64.
    #[serde(skip_serializing_if = "is_56")]
    pub prefix_hint: u8,
}

impl Default for Ipv6 {
    fn default() -> Self {
        Ipv6 { enabled: true, ula_prefix: None, dhcpv6_pd: true, prefix_hint: 56 }
    }
}

fn is_56(v: &u8) -> bool {
    *v == 56
}


/// The wall clock: SNTP servers, asked over the WAN, and the NTP server
/// for the networks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Time {
    /// Host names (resolved through the router's DNS forwarder) or IPv4
    /// addresses, in order of preference; empty = no SNTP. Same as the
    /// boot argument `ntp=a,b`.
    pub ntp_servers: Vec<String>,
    /// Answer NTP on UDP 123 on every network (where the zone's input
    /// allows `ntp`) once synced, and hand out the router's address in
    /// DHCP option 42. Boot argument `ntp_serve=0|1`. Written only when
    /// off, so an older kernel still reads the default.
    #[serde(skip_serializing_if = "is_true")]
    pub serve: bool,
}

impl Default for Time {
    fn default() -> Self {
        Time {
            ntp_servers: alloc::vec!["pool.ntp.org".into()],
            serve: true,
        }
    }
}

// ---- connection quality ----------------------------------------------------

/// Pings once a second to the WAN's gateway and the internet, and a list of
/// the times they were slow (docs/connection-quality.md). Applied live.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectionQuality {
    /// Off by default: the targets see that the line is up.
    pub enabled: bool,
    /// Addresses on the internet that answer pings; IPv6's while the WAN
    /// has a global IPv6 address.
    pub target: Ipv4Addr,
    pub target6: Ipv6Addr,
}

impl Default for ConnectionQuality {
    fn default() -> Self {
        ConnectionQuality {
            enabled: false,
            target: Ipv4Addr::new(1, 1, 1, 1),
            target6: Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
        }
    }
}

impl ConnectionQuality {
    fn is_default(&self) -> bool {
        *self == ConnectionQuality::default()
    }
}

// ---- traffic ---------------------------------------------------------------

/// Traffic per device (docs/traffic.md). Applied live.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Traffic {
    /// Off by default: it records how much each device at home uses.
    pub enabled: bool,
    #[serde(skip_serializing_if = "is_30")]
    pub keep_days: u32,
    /// Networks not recorded (names; `wireguard`: the peers).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
}

impl Traffic {
    /// Accepted `keep_days`.
    pub const KEEP_DAYS: core::ops::RangeInclusive<u32> = 1..=31;

    fn is_default(&self) -> bool {
        *self == Traffic::default()
    }
}

fn is_30(v: &u32) -> bool {
    *v == 30
}

impl Default for Traffic {
    fn default() -> Self {
        Traffic { enabled: false, keep_days: 30, exclude: Vec::new() }
    }
}

// ---- UniFi devices ---------------------------------------------------------

/// UniFi switches and access points without a UniFi controller
/// (docs/unifi-devices.md). Applied live.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Unifi {
    /// Off by default: the router then takes reports on TCP 8080 and is
    /// `unifi` in the DNS of its networks.
    pub enabled: bool,
    /// The SSH password of the configured devices (user `leatos`) as a
    /// SHA-512 crypt hash. A secret like `mgmt.password_hash`. Without one
    /// nobody can log in to them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_password_hash: Option<String>,
    /// The same in clear, so that the web interface can show it. A secret
    /// like the PPPoE password. Missing: only the hash is known (from before
    /// it was kept). Empty, only on the way in: no login.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_password: Option<String>,
    /// Devices this router configures. An adopted one that is not here is
    /// only watched.
    #[serde(rename = "device", skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<UnifiDevice>,
    /// Two letters (`CZ`, [`country_number`]): the rules the radios keep.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// Wi-Fi networks of the configured access points.
    #[serde(rename = "wifi", skip_serializing_if = "Vec::is_empty")]
    pub wifis: Vec<UnifiWifi>,
    /// The hidden network access points without a cable use; made up when a
    /// device first needs it ([`Config::generate_mesh`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mesh: Option<UnifiMesh>,
    /// Where Wi-Fi clients were is kept for so many days, on the data
    /// partition; 0: for a day, in memory only. Without: 30.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub history_days: Option<u32>,
    /// A Wi-Fi client heard worse than this (dBm) for minutes is disconnected
    /// if another access point heard it clearly better before; without: never.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reconnect_below: Option<i32>,
    /// Which radios get another channel at night if others use theirs a lot;
    /// without: none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub choose_channels: Option<ChooseChannels>,
    /// Ask Ubiquiti once a day whether there is newer firmware for the
    /// devices (nothing is installed); without: yes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware_check: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChooseChannels {
    /// Those without a channel set.
    Automatic,
    All,
}

impl Unifi {
    pub const MAX_HISTORY_DAYS: u32 = 31;
    pub const RECONNECT_BELOW: core::ops::RangeInclusive<i32> = -90..=-60;

    pub fn history_days(&self) -> u32 {
        self.history_days.unwrap_or(30)
    }

    pub fn firmware_check(&self) -> bool {
        self.enabled && self.firmware_check.unwrap_or(true)
    }

    /// A device is to use the mesh link.
    pub fn meshed(&self) -> bool {
        self.devices.iter().any(|d| d.mesh_parent || d.mesh_connect)
    }
}

/// A Wi-Fi network.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiWifi {
    pub ssid: String,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// WPA2. A secret like the PPPoE password; without one the network is
    /// not sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Without: the access point's untagged one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Without: every one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bands: Option<Vec<WifiBand>>,
    /// Access points; without: all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devices: Option<Vec<Mac>>,
    /// Its name is not announced.
    #[serde(default, skip_serializing_if = "is_false")]
    pub hidden: bool,
    /// Clients of one access point do not reach each other.
    #[serde(default, skip_serializing_if = "is_false")]
    pub isolated: bool,
    /// For simple devices (lamps, plugs, ...).
    #[serde(default, skip_serializing_if = "is_false")]
    pub iot: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WifiBand {
    #[serde(rename = "2.4")]
    Ghz2,
    #[serde(rename = "5")]
    Ghz5,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiMesh {
    pub ssid: String,
    /// A secret, as [`UnifiWifi::password`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

/// How a radio of an access point is set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiRadio {
    pub band: WifiBand,
    /// Without: the access point chooses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<u8>,
    /// MHz: 20 or 40, on 5 GHz also 80. Without: 20 and 40.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power: Option<WifiPower>,
}

/// Without: the access point chooses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WifiPower {
    Low,
    Medium,
    High,
}

/// Countries with the same rules for Wi-Fi (ETSI), which is what the
/// channels are checked against, and their ISO 3166 numbers.
const COUNTRIES: &[(&str, u16)] = &[
    ("AT", 40), ("BE", 56), ("BG", 100), ("CH", 756), ("CY", 196), ("CZ", 203), ("DE", 276), ("DK", 208),
    ("EE", 233), ("ES", 724), ("FI", 246), ("FR", 250), ("GB", 826), ("GR", 300), ("HR", 191), ("HU", 348),
    ("IE", 372), ("IS", 352), ("IT", 380), ("LI", 438), ("LT", 440), ("LU", 442), ("LV", 428), ("MT", 470),
    ("NL", 528), ("NO", 578), ("PL", 616), ("PT", 620), ("RO", 642), ("SE", 752), ("SI", 705), ("SK", 703),
];

/// Seconds ahead of UTC there at that Unix time.
pub fn utc_offset(country: &str, unix: i64) -> i64 {
    let hours = match country {
        "IS" => return 0, // no summer time
        "GB" | "IE" | "PT" => 0,
        "BG" | "CY" | "EE" | "FI" | "GR" | "LT" | "LV" | "RO" => 2,
        _ => 1,
    };
    // Summer time in all of Europe: from the last Sunday of March, 01:00 UTC,
    // to that of October. Days since 1 March of year 0 (Howard Hinnant).
    let day = unix.div_euclid(86_400);
    let z = day + 719_468;
    let in_era = z.rem_euclid(146_097);
    let year = (in_era - in_era / 1460 + in_era / 36_524 - in_era / 146_096) / 365;
    let first_march = day - (in_era - (365 * year + year / 4 - year / 100));
    // The last Sunday up to a day; 1970-01-01 was a Thursday.
    let sunday = |d: i64| d - (d + 4).rem_euclid(7);
    let at = |d: i64| sunday(d) * 86_400 + 3600;
    let summer = (at(first_march + 30)..at(first_march + 244)).contains(&unix);
    (hours + i64::from(summer)) * 3600
}

/// 203 = `CZ`.
pub fn country_code(number: u16) -> Option<&'static str> {
    COUNTRIES.iter().find(|c| c.1 == number).map(|c| c.0)
}

/// `CZ` = 203.
pub fn country_number(code: &str) -> Option<u16> {
    COUNTRIES.iter().find(|c| c.0 == code).map(|c| c.1)
}

/// A UniFi device's settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiDevice {
    pub mac: Mac,
    /// Shown instead of its own.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// The network of its own address, with a VLAN; without: the untagged
    /// one, where it is adopted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub management: Option<String>,
    /// Configure it though its model was never tried with leatos.
    #[serde(default, skip_serializing_if = "is_false")]
    pub untested: bool,
    /// An access point others without a cable can connect to.
    #[serde(default, skip_serializing_if = "is_false")]
    pub mesh_parent: bool,
    /// One without a cable: it connects to another one; others can connect
    /// to it, too.
    #[serde(default, skip_serializing_if = "is_false")]
    pub mesh_connect: bool,
    /// Wi-Fi clients an access point does not take: they have to use another.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refuse: Vec<Mac>,
    /// Its status light.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub leds: bool,
    /// Of a switch: it leaves one of the cables that form a loop unused.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub spanning_tree: bool,
    /// The switch with the lowest is the root; without: 32768.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spanning_tree_priority: Option<u16>,
    /// Ports not listed are in the switch's untagged network and carry all
    /// others tagged.
    #[serde(rename = "port", default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<UnifiPort>,
    /// Of an access point; bands not listed are automatic.
    #[serde(rename = "radio", default, skip_serializing_if = "Vec::is_empty")]
    pub radios: Vec<UnifiRadio>,
}

/// A switch port.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiPort {
    /// From 1, as on the switch.
    pub port: u8,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// `false`: switched off, no link.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// The untagged network; without: the switch's untagged one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Networks carried tagged; without: all others, `[]`: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tagged: Option<Vec<String>>,
    /// `false`: feeds no device. Only on a port with PoE.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub poe: bool,
}

impl Unifi {
    fn is_default(&self) -> bool {
        *self == Unifi::default()
    }
}

impl Config {
    /// UniFi devices are looked for on this network: on, and its zone lets
    /// them reach the router.
    pub fn unifi_on(&self, n: &Network) -> bool {
        self.unifi.enabled
            && self.zone(&n.zone).is_none_or(|z| z.input == Policy::Accept || z.allow.contains(&Service::Unifi))
    }
}

// ---- parsing ---------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    TooLarge {
        len: usize,
    },
    /// Not TOML, a wrong type or an unknown field: the parser's message,
    /// with line and column.
    Syntax(String),
    /// Written by a newer leatos.
    NewerVersion(u32),
    /// An older schema this leatos no longer reads (version 1: `[lan]`).
    OldVersion(u32),
    /// Parsed, but the settings are inconsistent (or, from
    /// [`Config::unsupported`], not implemented yet).
    Invalid(Vec<Issue>),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::TooLarge { len } => {
                write!(f, "config is {len} bytes, at most {MAX_LEN} allowed")
            }
            Error::Syntax(m) => f.write_str(m.trim_end()),
            Error::NewerVersion(v) => {
                write!(
                    f,
                    "config version {v} is newer than this LeatOS supports ({VERSION})"
                )
            }
            Error::OldVersion(v) => {
                write!(
                    f,
                    "config version {v} is no longer supported (version {VERSION} needed): \
                     write [lan] as [[network]] with name = \"lan\", lan.domain as dns.domain \
                     (docs/config-v2.md)"
                )
            }
            Error::Invalid(issues) => {
                for (i, x) in issues.iter().enumerate() {
                    if i > 0 {
                        f.write_str("\n")?;
                    }
                    write!(f, "{x}")?;
                }
                Ok(())
            }
        }
    }
}

/// The `version` field and whether there is a `[lan]`, ignoring
/// everything else: a document without a version is the current one,
/// unless it has version 1's `[lan]`.
#[derive(Deserialize)]
struct VersionOnly {
    version: Option<u32>,
    lan: Option<serde::de::IgnoredAny>,
}

impl VersionOnly {
    fn check(&self) -> Result<(), Error> {
        match self.version {
            None if self.lan.is_some() => Err(Error::OldVersion(1)),
            None | Some(VERSION) => Ok(()),
            Some(v) if v > VERSION => Err(Error::NewerVersion(v)),
            Some(v) if v >= 1 => Err(Error::OldVersion(v)),
            Some(_) => Err(Error::Invalid(vec![Issue {
                path: "version".into(),
                msg: alloc::format!("must be {VERSION}"),
            }])),
        }
    }
}

/// The parser's message without the value it is about (`invalid type: string
/// "…", expected a boolean`): errors go to the log, the value may be a
/// password.
fn without_value(m: &str) -> String {
    let cut = ["invalid type: ", "invalid value: "].iter().find(|p| m.starts_with(**p)).and_then(|p| {
        let from = p.len() + m[p.len()..].find(['`', '"'])?;
        let to = m.rfind(", expected")?;
        (from < to).then(|| alloc::format!("{}{}", m[..from].trim_end(), &m[to..]))
    });
    cut.unwrap_or_else(|| m.into())
}

fn toml_error(text: &str, e: &toml::de::Error) -> Error {
    Error::Syntax(toml_message(text, e))
}

/// A TOML error with its place, but without the line itself: that may hold
/// a password. (`e`'s own text quotes it.) For a file with a config in it.
pub fn toml_message(text: &str, e: &toml::de::Error) -> String {
    let m = without_value(e.message()).trim_end().replace('\n', ", ");
    let before = e.span().and_then(|s| text.get(..s.start));
    match before {
        Some(b) => {
            let line = b.matches('\n').count() + 1;
            let column = b.rsplit('\n').next().unwrap_or_default().chars().count() + 1;
            alloc::format!("line {line}, column {column}: {m}")
        }
        None => m,
    }
}

/// `config.toml` → a checked [`Config`].
pub fn parse(text: &str) -> Result<Config, Error> {
    if text.len() > MAX_LEN {
        return Err(Error::TooLarge { len: text.len() });
    }
    let syntax = |e: toml::de::Error| toml_error(text, &e);
    toml::from_str::<VersionOnly>(text).map_err(syntax)?.check()?;
    let c = toml::from_str::<Config>(text).map_err(syntax)?;
    c.validate().map_err(Error::Invalid)?;
    Ok(c)
}

/// JSON (the web interface's form) → a checked [`Config`]: the same
/// schema, defaults and checks as [`parse`].
pub fn parse_json(text: &str) -> Result<Config, Error> {
    if text.len() > MAX_LEN {
        return Err(Error::TooLarge { len: text.len() });
    }
    let syntax = |e: serde_json::Error| Error::Syntax(without_value(&e.to_string()));
    serde_json::from_str::<VersionOnly>(text).map_err(syntax)?.check()?;
    let c = serde_json::from_str::<Config>(text).map_err(syntax)?;
    c.validate().map_err(Error::Invalid)?;
    Ok(c)
}

impl Config {
    /// The canonical `config.toml`.
    pub fn to_toml(&self) -> String {
        // Serialisation fails only for types TOML cannot express; the
        // schema has none (tested).
        toml::to_string(self).unwrap_or_default()
    }

    /// [`Self::to_toml`] for the store: refused when longer than [`parse`]
    /// takes, or invalid with what was added since it was parsed (the
    /// stored secrets, generated keys), as the next boot would run the
    /// defaults instead. A config that came as JSON or in a shorter form can
    /// grow past the length.
    pub fn to_stored(&self) -> Result<String, Error> {
        self.validate().map_err(Error::Invalid)?;
        let text = self.to_toml();
        if text.len() > MAX_LEN {
            return Err(Error::TooLarge { len: text.len() });
        }
        Ok(text)
    }

    /// The config as JSON (the web interface's shape).
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// Entries that can never work, so a save with them is refused. Not
    /// part of validation: a stored config that has them (saved by an older
    /// kernel) still loads, without those entries' effect. Call after
    /// [`Self::keep_secrets`]. A check added later belongs here, not in
    /// [`Self::validate`]: there it would make the router boot into the
    /// defaults after an upgrade.
    pub fn unusable(&self) -> Vec<Issue> {
        validate::unusable(self)
    }

    /// Settings this kernel does not implement yet (docs/config-v2.md §9):
    /// a save or a stored config with them is refused. Implemented:
    /// networks on one LAN port each (`lan0`–`lan2`: routed ports,
    /// untagged or VLANs), zones, DHCP per network, rules, port forwards,
    /// redirects, mDNS reflection, DNS hosts and views, a static WAN. Not
    /// yet: a network on several ports (a bridge), other port names,
    /// another WAN port.
    pub fn unsupported(&self) -> Vec<Issue> {
        let mut out = Vec::new();
        let mut add = |path: String, what: &str| {
            out.push(Issue {
                path,
                msg: alloc::format!("{what}: not supported by this kernel yet"),
            })
        };
        for n in &self.networks {
            if n.ports.len() > 1 {
                add(alloc::format!("network.{}.ports", n.name), "a network on several ports (bridge)");
            } else if n.ports.iter().any(|p| !is_lan_port(p)) {
                let what = alloc::format!("ports other than {}", PORT_NAMES[1..].join(", "));
                add(alloc::format!("network.{}.ports", n.name), &what);
            }
        }
        if self.wan.port != PORT_WAN {
            add("wan.port".into(), "a WAN port other than wan0");
        }
        out
    }

    /// Applied by rebooting into the saved config: a bridge (a network
    /// on several ports, built at boot; not supported yet). Networks
    /// themselves (added, removed, moved to another port, VLAN, address,
    /// zone), zones, DHCP and everything else apply live
    /// (docs/config-v2.md §7): every NIC is up from boot.
    pub fn needs_reboot(&self, old: &Config) -> bool {
        let bridges = |c: &Config| -> Vec<(String, Vec<String>)> {
            c.networks
                .iter()
                .filter(|n| n.ports.len() > 1)
                .map(|n| (n.name.clone(), n.ports.clone()))
                .collect()
        };
        bridges(self) != bridges(old)
    }

    /// The first network ("the LAN"), where boot argument `lan=`
    /// applies. `None` only for an unchecked config without networks.
    pub fn lan(&self) -> Option<&Network> {
        self.networks.first()
    }

    pub fn network(&self, name: &str) -> Option<&Network> {
        self.networks.iter().find(|n| n.name == name)
    }

    /// Where a route leaves: the network whose subnet holds `via`, else
    /// the WAN.
    pub fn route_via(&self, r: &Route) -> RouteVia<'_> {
        let n = match r.via {
            IpAddr::V4(v) => self.networks.iter().find(|n| n.ipv4.contains(v)),
            // Network i's unique local /64 is <ula>:<i>::/64.
            IpAddr::V6(v) if v.segments()[0] & 0xfe00 == 0xfc00 => self.networks.get(usize::from(v.segments()[3])),
            IpAddr::V6(_) => None,
        };
        match n {
            Some(n) => RouteVia::Network(n),
            None => RouteVia::Wan,
        }
    }

    /// The enabled routes through a router on network `net`, as DHCP
    /// option 121 sends them: (subnet, prefix length, router).
    pub fn network_routes(&self, net: &str) -> Vec<(Ipv4Addr, u8, Ipv4Addr)> {
        self.routes
            .iter()
            .filter(|r| r.enabled && matches!(self.route_via(r), RouteVia::Network(n) if n.name == net))
            .filter_map(Route::v4)
            .map(|(d, via)| (d.network(), d.prefix, via))
            .collect()
    }

    /// A zone's policy, built-in ones included.
    pub fn zone(&self, name: &str) -> Option<Zone> {
        if name == ZONE_WAN {
            return Some(Zone::builtin_wan());
        }
        match self.zones.iter().find(|z| z.name == name) {
            Some(z) => Some(z.clone()),
            None if name == ZONE_LAN => Some(Zone::builtin_lan()),
            None => None,
        }
    }

    /// Networks the web interface is reachable from.
    fn mgmt_networks(&self) -> impl Iterator<Item = &Network> {
        self.networks
            .iter()
            .filter(|n| self.zone(&n.zone).is_some_and(|z| z.reaches_mgmt()))
    }

    /// Changing from `old` to `self` could cut the user off from the web
    /// interface: a network it is reachable from changes address, VLAN,
    /// ports or zone (or goes away), such a zone's input policy changes,
    /// rules for traffic to the router change, management settings
    /// change, or the WAN changes while the interface is served on it. The
    /// WireGuard tunnel counts by its zones; changes of `[wireguard]` itself
    /// are no trial (docs/wireguard.md §6).
    /// Such a save boots as a trial that must be confirmed
    /// (docs/config-and-storage.md §6, docs/config-v2.md §7).
    pub fn needs_trial(&self, old: &Config) -> bool {
        let link = |n: &Network| (n.ipv4, n.vlan, n.ports.clone(), n.zone.clone());
        // Only the networks the user may be connected through now: a new
        // network cannot cut anyone off.
        let nets = old
            .mgmt_networks()
            .any(|n| Some(link(n)) != self.network(&n.name).map(link));
        // Only what the zone may do at the router: which other zones it may
        // open connections to (`forward_to`) cuts nobody off from here.
        let input = |c: &Config, zone: &str| c.zone(zone).map(|z| (z.input, z.allow));
        let tunnel = old.wg_views().into_iter().map(|(_, z)| z).filter(|z| old.zone(z).is_some_and(|z| z.reaches_mgmt()));
        let zones = old.mgmt_networks().map(|n| n.zone.as_str()).chain(tunnel).any(|z| input(old, z) != input(self, z));
        let to_router = |c: &Config| -> Vec<Rule> {
            c.firewall
                .rules
                .iter()
                .filter(|r| r.to == "router" || r.to == "any")
                .cloned()
                .collect()
        };
        // Ports by MAC apply at boot and may move the WAN or the network in
        // use to another NIC: a trial.
        nets || zones
            || self.port_pins() != old.port_pins()
            || to_router(self) != to_router(old)
            || self.mgmt.on_wan != old.mgmt.on_wan
            || (self.wan != old.wan && (self.mgmt.on_wan || old.mgmt.on_wan))
    }

    /// This config without secrets (the PPPoE password): what the web
    /// interface and the CLI show and export.
    pub fn without_secrets(&self) -> Config {
        let mut c = self.clone();
        c.wan.pppoe.password = None;
        c.mgmt.password_hash = None;
        c.mgmt.password = None;
        c.unifi.ssh_password_hash = None;
        c.unifi.ssh_password = None;
        c.unifi.wifis.iter_mut().for_each(|w| w.password = None);
        if let Some(m) = c.unifi.mesh.as_mut() {
            m.password = None;
        }
        if let Some(w) = c.wireguard.as_mut() {
            w.private_key = None;
            for p in &mut w.peers {
                p.preshared_key = None;
            }
        }
        c
    }

    /// Makes up the mesh link's name and password, as a UniFi controller
    /// does, once a device needs one. Call after [`Self::keep_secrets`].
    pub fn generate_mesh(&mut self, pool: &mut auth::Pool) {
        if self.unifi.mesh.is_some() || !self.unifi.meshed() {
            return;
        }
        let mut k = [0u8; 24];
        pool.fill(&mut k);
        let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
        self.unifi.mesh = Some(UnifiMesh { ssid: format!("vwire-{}", hex(&k[..8])), password: Some(hex(&k[8..])) });
    }

    /// A missing or empty `wireguard.private_key` (a new section, or `""` to
    /// replace the key) becomes a fresh key from `pool`, clamped as `wg
    /// genkey` does. Call after [`Self::keep_secrets`]. Returns whether a
    /// key was made (every session ends; peers need the new public key).
    pub fn generate_wireguard_key(&mut self, pool: &mut auth::Pool) -> bool {
        let Some(w) = self.wireguard.as_mut() else {
            return false;
        };
        if w.private_key.as_deref().is_some_and(|k| !k.is_empty()) {
            return false;
        }
        let mut k = [0u8; 32];
        pool.fill(&mut k);
        k[0] &= 248;
        k[31] = (k[31] & 127) | 64;
        w.private_key = Some(WgKey(k).to_string());
        k.fill(0);
        true
    }

    /// The router's WireGuard public key (from a valid private key).
    pub fn wireguard_public_key(&self) -> Option<WgKey> {
        let k: WgKey = self.wireguard.as_ref()?.private_key.as_deref()?.parse().ok()?;
        Some(WgKey(proto_wg::noise::public_key(&k.0)))
    }

    /// A new password in clear (`mgmt.password`) becomes `password_hash`
    /// (fresh salt from `pool`); an empty `password_hash` means none.
    /// `unifi.ssh_password` stays, and its hash changes only with it (a new
    /// hash configures every device again). `current`: the config this one
    /// replaces. Returns whether the web password changed (sessions should
    /// end).
    pub fn hash_new_password(&mut self, current: &Config, pool: &mut auth::Pool) -> bool {
        let (u, cur) = (&mut self.unifi, &current.unifi);
        if u.ssh_password == cur.ssh_password && u.ssh_password_hash != cur.ssh_password_hash && cur.ssh_password.is_some() {
            // Only the hash was set: the password is not known any more.
            u.ssh_password = None;
        }
        match u.ssh_password.as_deref() {
            Some("") => (u.ssh_password, u.ssh_password_hash) = (None, None),
            Some(p) if u.ssh_password != cur.ssh_password || u.ssh_password_hash.is_none() => {
                if !u.ssh_password_hash.as_deref().is_some_and(|h| auth::crypt::verify(p, h)) {
                    u.ssh_password_hash = Some(auth::crypt::sha512_crypt(p, pool));
                }
            }
            None if u.ssh_password_hash.as_deref() == Some("") => u.ssh_password_hash = None,
            _ => {}
        }
        let m = &mut self.mgmt;
        if m.password_hash.as_deref() == Some("") {
            m.password_hash = None;
        }
        match m.password.take() {
            Some(p) => {
                m.password_hash = Some(auth::hash_password(&p, pool, auth::ITERATIONS));
                true
            }
            None => false,
        }
    }

    /// A submitted config left secrets out (it came from
    /// [`Self::without_secrets`]): keep `current`'s. An empty string
    /// clears one.
    pub fn keep_secrets(&mut self, current: &Config) {
        if self.wan.pppoe.password.is_none() {
            self.wan.pppoe.password = current.wan.pppoe.password.clone();
        }
        if self.mgmt.password_hash.is_none() {
            self.mgmt.password_hash = current.mgmt.password_hash.clone();
        }
        if self.unifi.ssh_password_hash.is_none() {
            if self.unifi.ssh_password.is_none() {
                self.unifi.ssh_password = current.unifi.ssh_password.clone();
            }
            self.unifi.ssh_password_hash = current.unifi.ssh_password_hash.clone();
        }
        // By name: a network that is renamed needs its password again.
        for w in self.unifi.wifis.iter_mut().filter(|w| w.password.is_none()) {
            w.password = current.unifi.wifis.iter().find(|c| c.ssid == w.ssid).and_then(|c| c.password.clone());
        }
        // Left out while still in use: another one would cut off who uses it.
        if self.unifi.mesh.is_none() && self.unifi.meshed() {
            self.unifi.mesh = current.unifi.mesh.clone();
        }
        if let (Some(m), Some(cur)) = (self.unifi.mesh.as_mut(), current.unifi.mesh.as_ref())
            && m.password.is_none()
            && m.ssid == cur.ssid
        {
            m.password = cur.password.clone();
        }
        if let (Some(w), Some(cur)) = (self.wireguard.as_mut(), current.wireguard.as_ref()) {
            if w.private_key.is_none() {
                w.private_key = cur.private_key.clone();
            }
            // By public key: a peer renamed keeps its pre-shared key, a new
            // peer under an old name does not inherit it.
            for p in &mut w.peers {
                if p.preshared_key.is_none() {
                    p.preshared_key = cur
                        .peers
                        .iter()
                        .find(|c| c.public_key == p.public_key)
                        .and_then(|c| c.preshared_key.clone());
                }
            }
        }
    }

    /// Cross-field checks; every problem found, not just the first.
    pub fn validate(&self) -> Result<(), Vec<Issue>> {
        validate::check(self)
    }
}

#[cfg(test)]
mod tests;
