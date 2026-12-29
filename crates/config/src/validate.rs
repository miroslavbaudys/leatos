//! Cross-field checks of a parsed [`Config`] (docs/config-v2.md §4).
//!
//! Issue paths name list entries by their key when it is usable
//! (`network.guest.dhcp.range[0]`, `firewall.rule.ssh.dst_port`), else by
//! index (`network[2].name`); reservations by index
//! (`network.lan.dhcp.static[3].ip`).

use crate::{
    Cidr, Config, Network, Policy, Proto, Service, VERSION, WanMode, ZONE_WAN,
};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr};
use crate::Cidr6;

/// Most reservations accepted, over all networks (bounded work and memory
/// in the DHCP servers).
pub const MAX_STATICS: usize = 1024;
pub const MAX_NETWORKS: usize = 16;
pub const MAX_ZONES: usize = 16;
pub const MAX_RULES: usize = 256;
pub const MAX_FORWARDS: usize = 128;
pub const MAX_REDIRECTS: usize = 32;
/// Static routes (each link's router stack holds the ones of its link, and
/// DHCP option 121 must fit one option: 16 × 9 bytes + the default).
pub const MAX_ROUTES: usize = 16;
pub const MAX_DNS_HOSTS: usize = 256;
/// `dns.block.allow` / `deny` entries at most, each.
pub const MAX_DNS_BLOCK_NAMES: usize = 1024;
/// `[[dns.blocklist]]` entries: a 16-bit source mask per entry, source 0
/// = `[dns.block]` (docs/dns-blocklists.md §3.2).
pub const MAX_DNS_BLOCKLISTS: usize = 15;
pub const MAX_BLOCKLIST_URL: usize = 512;
/// `dns.upstreams` entries.
pub const MAX_DNS_UPSTREAMS: usize = 4;
/// `dns.tls_ca`: size and certificates.
pub const MAX_TLS_CA_LEN: usize = 16 * 1024;
pub const MAX_TLS_CAS: usize = 8;
pub const MAX_MDNS_RULES: usize = 32;
/// `[[wireguard.peer]]` entries, and `allowed_ips` per peer.
pub const MAX_WG_PEERS: usize = 32;
pub const MAX_WG_ALLOWED_IPS: usize = 16;
/// Most ports a network may be on (a bridge, later; not
/// [`crate::MAX_PORTS`], the ports the kernel uses).
pub const MAX_NETWORK_PORTS: usize = 8;
const MIN_LEASE_SECS: u32 = 60;
const MAX_LEASE_SECS: u32 = 30 * 86400;
/// Addresses one network's DHCP pool may have: the server's per-request
/// work grows with the pool, and a lease snapshot holds 4096 of all networks
/// together (`proto_dhcp::v4::persist::MAX_LEASES`, beyond that the largest
/// give way; docs/security-audit.md §5 item 5).
pub const MAX_DHCP_POOL: u32 = 4096;
const MIN_RATE_KBIT: u64 = 64;
const MAX_RATE_KBIT: u64 = 10_000_000;
const MAX_OVERHEAD: u32 = 256;
/// `shaping.queue_ms`: below one CoDel target's worth of bursts the queue
/// overflows on ordinary bursts; above a second it bounds nothing.
const MIN_QUEUE_MS: u32 = 10;
const MAX_QUEUE_MS: u32 = 1000;
/// Highest usable 802.1Q VLAN ID (4095 is reserved, 0 means untagged).
pub const MAX_VLAN_ID: u16 = 4094;
/// Longest PPPoE user name, password, service or AC name.
pub const MAX_PPPOE_STRING: usize = 255;
/// Most SNTP servers accepted.
pub const MAX_NTP_SERVERS: usize = 4;
/// The router's own client ports start here (`fwd`'s
/// `ROUTER_CLIENT_PORTS`): no port forward there.
pub const ROUTER_PORTS: u16 = 60_000;
/// Names that mean something else where zones are expected.
const RESERVED: [&str; 3] = ["wan", "router", "any"];

/// One problem: where (`network.lan.dhcp.static[2].ip`) and what.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issue {
    pub path: String,
    pub msg: String,
}

impl fmt::Display for Issue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.msg)
    }
}

struct Issues(Vec<Issue>);

impl Issues {
    fn add(&mut self, path: impl Into<String>, msg: impl Into<String>) {
        self.0.push(Issue {
            path: path.into(),
            msg: msg.into(),
        });
    }
}

/// A key: `[a-z][a-z0-9-]{0,max-1}`.
pub(crate) fn is_key(s: &str, max: usize) -> bool {
    let b = s.as_bytes();
    (1..=max).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Paths for the entries of a keyed list (`network`, `zone`, …): by key
/// where it is valid and unique, else by index.
fn entry_paths<'a>(list: &str, names: impl Iterator<Item = &'a str>, max: usize) -> Vec<String> {
    let names: Vec<&str> = names.collect();
    names
        .iter()
        .enumerate()
        .map(|(i, n)| {
            if is_key(n, max) && names.iter().filter(|m| *m == n).count() == 1 {
                format!("{list}.{n}")
            } else {
                format!("{list}[{i}]")
            }
        })
        .collect()
}

/// Names must be keys, unique and not reserved.
fn check_names<'a>(
    x: &mut Issues,
    paths: &[String],
    names: impl Iterator<Item = &'a str>,
    max: usize,
    reserved: &[&str],
) {
    let mut seen = BTreeSet::new();
    for (p, n) in paths.iter().zip(names) {
        if !is_key(n, max) {
            x.add(
                format!("{p}.name"),
                format!("must be 1–{max} of a-z, 0-9, '-', starting with a letter"),
            );
        } else if reserved.contains(&n) {
            x.add(format!("{p}.name"), format!("\"{n}\" is reserved"));
        }
        if !seen.insert(n) {
            x.add(format!("{p}.name"), format!("\"{n}\" is used twice"));
        }
    }
}

pub(crate) fn check(c: &Config) -> Result<(), Vec<Issue>> {
    let mut x = Issues(Vec::new());
    if c.version != VERSION {
        x.add("version", format!("must be {VERSION}"));
    }
    wan(c, &mut x);
    mgmt(c, &mut x);
    networks(c, &mut x);
    zones(c, &mut x);
    rules(c, &mut x);
    forwards(c, &mut x);
    redirects(c, &mut x);
    unifi(c, &mut x);
    timeouts(c, &mut x);
    routes(c, &mut x);
    dns(c, &mut x);
    mdns(c, &mut x);
    wireguard(c, &mut x);
    ipv6(c, &mut x);
    let s = &c.shaping;
    for (name, rate) in [
        ("shaping.up_kbit", s.up_kbit),
        ("shaping.down_kbit", s.down_kbit),
    ] {
        if let Some(r) = rate
            && !(MIN_RATE_KBIT..=MAX_RATE_KBIT).contains(&r)
        {
            x.add(
                name,
                format!("must be {MIN_RATE_KBIT}–{MAX_RATE_KBIT} kbit/s (omit it to not shape)"),
            );
        }
    }
    if s.queue_ms != 0 && !(MIN_QUEUE_MS..=MAX_QUEUE_MS).contains(&s.queue_ms) {
        x.add(
            "shaping.queue_ms",
            format!("must be {MIN_QUEUE_MS}–{MAX_QUEUE_MS} ms, or 0 for the fixed limit"),
        );
    }
    if s.overhead > MAX_OVERHEAD {
        x.add(
            "shaping.overhead",
            format!("must be at most {MAX_OVERHEAD} bytes"),
        );
    }
    let mut pinned: BTreeMap<crate::Mac, &str> = BTreeMap::new();
    for (name, p) in &c.ports {
        if let Some(mac) = p.mac {
            if mac.is_multicast() || mac.is_zero() {
                x.add(format!("port.{name}.mac"), "must be a unicast MAC address (a NIC's)");
            } else if let Some(other) = pinned.insert(mac, name) {
                x.add(format!("port.{name}.mac"), format!("{mac} is already port.{other}.mac"));
            }
        }
        if !crate::is_port_name(name) {
            x.add(
                format!("port.{name}"),
                format!("no such port (one of {})", crate::PORT_NAMES.join(", ")),
            );
        } else {
            for (field, us) in [("rx_moderation_us", p.rx_moderation_us), ("tx_moderation_us", p.tx_moderation_us)] {
                if us > crate::MAX_RX_MODERATION_US {
                    x.add(
                        format!("port.{name}.{field}"),
                        format!("must be at most {} µs (0 = no moderation)", crate::MAX_RX_MODERATION_US),
                    );
                }
            }
        }
    }
    if c.system.cpu_mhz != 0 && !crate::CPU_MHZ.contains(&c.system.cpu_mhz) {
        x.add(
            "system.cpu_mhz",
            format!("must be 0 (full rate) or {}-{} MHz", crate::CPU_MHZ.start(), crate::CPU_MHZ.end()),
        );
    }
    if c.system.fan_percent != 0 && !crate::FAN_PERCENT.contains(&c.system.fan_percent) {
        x.add(
            "system.fan_percent",
            format!("must be 0 (by temperature) or {}-{} %", crate::FAN_PERCENT.start(), crate::FAN_PERCENT.end()),
        );
    }
    let t = c.connection_quality.target;
    if t.is_unspecified() || t.is_loopback() || t.is_multicast() || t.is_broadcast() || t.is_link_local() {
        x.add("connection_quality.target", "must be the address of a host on the internet");
    }
    let t = c.connection_quality.target6;
    // Global unicast (2000::/3).
    if t.segments()[0] & 0xe000 != 0x2000 {
        x.add("connection_quality.target6", "must be the global IPv6 address of a host on the internet");
    }
    let r = crate::Traffic::KEEP_DAYS;
    if !r.contains(&c.traffic.keep_days) {
        x.add("traffic.keep_days", format!("must be {}-{} days", r.start(), r.end()));
    }
    for (i, n) in c.traffic.exclude.iter().enumerate() {
        if c.view_index(n).is_none() {
            x.add(format!("traffic.exclude[{i}]"), format!("no network \"{n}\""));
        } else if c.traffic.exclude[..i].contains(n) {
            x.add(format!("traffic.exclude[{i}]"), format!("\"{n}\" is listed twice"));
        }
    }
    let ntp = &c.time.ntp_servers;
    if ntp.len() > MAX_NTP_SERVERS {
        x.add(
            "time.ntp_servers",
            format!("at most {MAX_NTP_SERVERS} servers"),
        );
    }
    for (i, n) in ntp.iter().enumerate() {
        if n.parse::<core::net::IpAddr>().is_err() && !is_domain(n) {
            x.add(
                format!("time.ntp_servers[{i}]"),
                "must be a host name or an IP address",
            );
        }
    }
    if x.0.is_empty() { Ok(()) } else { Err(x.0) }
}

// ---- WAN -------------------------------------------------------------------

fn wan(c: &Config, x: &mut Issues) {
    let w = &c.wan;
    if !is_key(&w.port, 15) {
        x.add("wan.port", "must be a port name such as wan0");
    }
    if let Some(v) = w.vlan
        && !(1..=MAX_VLAN_ID).contains(&v)
    {
        x.add(
            "wan.vlan",
            format!("must be 1–{MAX_VLAN_ID} (omit it for an untagged WAN)"),
        );
    }
    if w.vlan_pcp > 7 {
        x.add("wan.vlan_pcp", "must be 0–7");
    }
    pppoe(c, x);
    match (&w.static_ip, w.mode) {
        (None, WanMode::Static) => x.add("wan.static", "required for wan.mode = \"static\""),
        (Some(s), _) => {
            if !(8..=30).contains(&s.ipv4.prefix) {
                x.add("wan.static.ipv4", "prefix length must be 8–30");
            } else {
                if !s.ipv4.is_host(s.ipv4.addr) {
                    x.add(
                        "wan.static.ipv4",
                        "is the network or broadcast address of its subnet",
                    );
                }
                if !s.ipv4.is_host(s.gateway) || s.gateway == s.ipv4.addr {
                    x.add(
                        "wan.static.gateway",
                        format!("must be another host in {}", subnet(&s.ipv4)),
                    );
                }
            }
            if s.dns.len() > MAX_NTP_SERVERS {
                x.add("wan.static.dns", format!("at most {MAX_NTP_SERVERS} servers"));
            }
        }
        _ => {}
    }
}

fn ipv6(c: &Config, x: &mut Issues) {
    if let Some(p) = c.ipv6.ula_prefix {
        let fc00 = u128::from(p.addr) >> 121 == 0x7e; // fc00::/7
        if p.prefix != 48 || !fc00 || p.addr != p.network() {
            x.add("ipv6.ula_prefix", "must be a unique local /48 such as fd12:3456:789a::/48");
        }
    }
    if c.networks.len() > 0xffff {
        x.add("ipv6", "too many networks for /64 subnets");
    }
    if !(48..=64).contains(&c.ipv6.prefix_hint) {
        x.add("ipv6.prefix_hint", "must be 48–64");
    }
}

fn mgmt(c: &Config, x: &mut Issues) {
    let m = &c.mgmt;
    if let Some(h) = &m.password_hash
        && !h.is_empty()
        && !auth::is_hash(h)
    {
        x.add(
            "mgmt.password_hash",
            alloc::format!(
                "not a password hash, or more than {} iterations (set mgmt.password instead)",
                auth::MAX_ITERATIONS
            ),
        );
    }
    if let Some(p) = &m.password {
        if !(8..=128).contains(&p.chars().count()) {
            x.add("mgmt.password", "must be 8–128 characters");
        }
        if p.chars().any(char::is_control) {
            x.add("mgmt.password", "must not contain control characters");
        }
    }
}

fn pppoe(c: &Config, x: &mut Issues) {
    // The user name is optional: some ISPs (O2 CZ on VLAN 848) ask for no
    // authentication at all.
    let p = &c.wan.pppoe;
    let fields = [
        ("wan.pppoe.username", p.username.as_str()),
        ("wan.pppoe.password", p.password.as_deref().unwrap_or("")),
        ("wan.pppoe.service", p.service.as_str()),
        ("wan.pppoe.ac_name", p.ac_name.as_str()),
    ];
    for (path, v) in fields {
        // PAP carries them with one length byte.
        if v.len() > MAX_PPPOE_STRING {
            x.add(path, format!("at most {MAX_PPPOE_STRING} bytes"));
        }
        if v.chars().any(char::is_control) {
            x.add(path, "must not contain control characters");
        }
    }
    if !(1280..=1500).contains(&p.mtu) {
        x.add("wan.pppoe.mtu", "must be 1280–1500 (above 1492: RFC 4638, if the ISP and the modem carry it)");
    }
    if p.lcp_echo_interval > 3600 {
        x.add("wan.pppoe.lcp_echo_interval", "must be 0–3600 seconds (0 = off)");
    }
    if !(1..=100).contains(&p.lcp_echo_failure) {
        x.add("wan.pppoe.lcp_echo_failure", "must be 1–100");
    }
}

// ---- networks --------------------------------------------------------------

fn subnet(c: &Cidr) -> String {
    format!("{}/{}", c.network(), c.prefix)
}

fn net_paths(c: &Config) -> Vec<String> {
    entry_paths("network", c.networks.iter().map(|n| n.name.as_str()), 15)
}

fn networks(c: &Config, x: &mut Issues) {
    let nets = &c.networks;
    if nets.is_empty() {
        x.add("network", "at least one network is needed");
        return;
    }
    if nets.len() > MAX_NETWORKS {
        x.add("network", format!("at most {MAX_NETWORKS} networks"));
    }
    let paths = net_paths(c);
    check_names(x, &paths, nets.iter().map(|n| n.name.as_str()), 15, &RESERVED);

    // Ports and VLANs: (port, vid) once; one untagged network per port.
    let mut on_port: BTreeMap<(&str, u16), usize> = BTreeMap::new();
    for (i, (n, p)) in nets.iter().zip(&paths).enumerate() {
        if n.vlan > MAX_VLAN_ID {
            x.add(format!("{p}.vlan"), format!("must be 0–{MAX_VLAN_ID} (0 = untagged)"));
        }
        if n.ports.is_empty() || n.ports.len() > MAX_NETWORK_PORTS {
            x.add(format!("{p}.ports"), format!("1–{MAX_NETWORK_PORTS} ports"));
        }
        let mut mine = BTreeSet::new();
        for (j, port) in n.ports.iter().enumerate() {
            let pp = format!("{p}.ports[{j}]");
            if !is_key(port, 15) {
                x.add(&pp, "must be a port name such as lan0");
                continue;
            }
            if *port == c.wan.port {
                x.add(&pp, format!("{port} is the WAN port"));
            }
            if !mine.insert(port.as_str()) {
                x.add(&pp, format!("{port} is listed twice"));
            }
            if let Some(k) = on_port.insert((port.as_str(), n.vlan), i).filter(|k| *k != i) {
                let what = if n.vlan == 0 {
                    String::from("untagged")
                } else {
                    format!("VLAN {}", n.vlan)
                };
                x.add(
                    &pp,
                    format!("{port} already carries {what} for {}", paths[k]),
                );
            }
        }
        if n.zone == ZONE_WAN {
            x.add(format!("{p}.zone"), "a network cannot be in the wan zone");
        } else if c.zone(&n.zone).is_none() {
            x.add(format!("{p}.zone"), format!("no zone \"{}\"", n.zone));
        }
        if n.domain.as_deref().is_some_and(|d| !is_domain(d)) {
            x.add(
                format!("{p}.domain"),
                "must be a DNS name (letters, digits, '-', labels separated by '.')",
            );
        } else if let Some(why) = n.domain.as_deref().and_then(special_use) {
            x.add(format!("{p}.domain"), why);
        }
        address(n, p, x);
    }

    // Subnets must not overlap each other or a static WAN.
    let mut subnets: Vec<(String, Cidr)> = nets
        .iter()
        .zip(&paths)
        .map(|(n, p)| (format!("{p}.ipv4"), n.ipv4))
        .collect();
    if let Some(s) = static_wan(c) {
        subnets.push(("wan.static.ipv4".into(), s.ipv4));
    }
    for i in 0..subnets.len() {
        for j in i + 1..subnets.len() {
            let (a, b) = (&subnets[i].1, &subnets[j].1);
            let short = if a.prefix <= b.prefix { a } else { b };
            let other = if a.prefix <= b.prefix { b } else { a };
            if short.contains(other.network()) {
                x.add(
                    &subnets[j].0,
                    format!("{} overlaps {} ({})", subnet(b), subnets[i].0, subnet(a)),
                );
            }
        }
    }

    // Reservations: MACs unique over all networks, bounded in total.
    let total: usize = nets.iter().map(|n| n.dhcp.statics.len()).sum();
    if total > MAX_STATICS {
        x.add("network", format!("at most {MAX_STATICS} reservations in all"));
    }
    let mut macs = BTreeMap::new();
    for (n, p) in nets.iter().zip(&paths) {
        for (i, s) in n.dhcp.statics.iter().enumerate() {
            let sp = format!("{p}.dhcp.static[{i}]");
            if let Some(prev) = macs.insert(s.mac, sp.clone()) {
                x.add(
                    format!("{sp}.mac"),
                    format!("{} is already reserved in {prev}", s.mac),
                );
            }
        }
    }
}

/// One network's address and DHCP settings.
fn address(n: &Network, p: &str, x: &mut Issues) {
    let net = n.ipv4;
    if !(8..=29).contains(&net.prefix) {
        x.add(format!("{p}.ipv4"), "prefix length must be 8–29");
        return; // the other checks depend on a sane subnet
    }
    if !net.is_host(net.addr) {
        x.add(
            format!("{p}.ipv4"),
            format!(
                "{} is the network or broadcast address of {}",
                net.addr,
                subnet(&net)
            ),
        );
    }
    let d = &n.dhcp;
    let sub = subnet(&net);
    if let Some([lo, hi]) = d.range {
        for (i, ip) in [lo, hi].into_iter().enumerate() {
            if !net.is_host(ip) {
                x.add(
                    format!("{p}.dhcp.range[{i}]"),
                    format!("{ip} is not a host address in {sub}"),
                );
            }
        }
        if u32::from(lo) > u32::from(hi) {
            x.add(format!("{p}.dhcp.range"), "first address is above the last");
        } else if u32::from(hi) - u32::from(lo) >= MAX_DHCP_POOL {
            x.add(format!("{p}.dhcp.range"), format!("at most {MAX_DHCP_POOL} addresses"));
        }
    }
    if !(MIN_LEASE_SECS..=MAX_LEASE_SECS).contains(&d.lease_secs) {
        x.add(
            format!("{p}.dhcp.lease_secs"),
            format!("must be {MIN_LEASE_SECS}–{MAX_LEASE_SECS}"),
        );
    }
    let mut ips = BTreeMap::new();
    let mut names = BTreeMap::new();
    for (i, s) in d.statics.iter().enumerate() {
        let sp = format!("{p}.dhcp.static[{i}]");
        if s.mac.is_zero() || s.mac.is_multicast() {
            x.add(format!("{sp}.mac"), "must be a unicast MAC address");
        }
        if !net.is_host(s.ip) {
            x.add(
                format!("{sp}.ip"),
                format!("{} is not a host address in {sub}", s.ip),
            );
        } else if s.ip == net.addr {
            x.add(format!("{sp}.ip"), "is the router's own address");
        }
        if let Some(j) = ips.insert(s.ip, i) {
            x.add(
                format!("{sp}.ip"),
                format!("{} is already reserved in {p}.dhcp.static[{j}]", s.ip),
            );
        }
        if let Some(h) = &s.hostname {
            if !is_label(h) {
                x.add(
                    format!("{sp}.hostname"),
                    "must be one DNS label (1–63 letters, digits or '-')",
                );
            }
            if let Some(j) = names.insert(h.to_ascii_lowercase().to_string(), i) {
                x.add(
                    format!("{sp}.hostname"),
                    format!("\"{h}\" is already used in {p}.dhcp.static[{j}]"),
                );
            }
        }
    }
}

// ---- firewall --------------------------------------------------------------

fn timeouts(c: &Config, x: &mut Issues) {
    let r = crate::Timeouts::RANGE;
    for (name, v) in c.firewall.timeouts.fields() {
        if let Some(v) = v.filter(|v| !r.contains(v)) {
            x.add(
                format!("firewall.timeouts.{name}"),
                format!("{v} s: must be {}–{} s (7 days)", r.start(), r.end()),
            );
        }
    }
}

fn zones(c: &Config, x: &mut Issues) {
    if c.zones.len() > MAX_ZONES {
        x.add("zone", format!("at most {MAX_ZONES} zones"));
    }
    let paths = entry_paths("zone", c.zones.iter().map(|z| z.name.as_str()), 15);
    check_names(x, &paths, c.zones.iter().map(|z| z.name.as_str()), 15, &RESERVED);
    for (z, p) in c.zones.iter().zip(&paths) {
        let mut seen = BTreeSet::new();
        for (i, t) in z.forward_to.iter().enumerate() {
            if *t == z.name {
                x.add(
                    format!("{p}.forward_to[{i}]"),
                    "networks of one zone always reach each other",
                );
            } else if c.zone(t).is_none() {
                x.add(format!("{p}.forward_to[{i}]"), format!("no zone \"{t}\""));
            }
            if !seen.insert(t) {
                x.add(format!("{p}.forward_to[{i}]"), format!("\"{t}\" is listed twice"));
            }
        }
        let mut seen = BTreeSet::new();
        for (i, s) in z.allow.iter().enumerate() {
            if !seen.insert(s) {
                x.add(format!("{p}.allow[{i}]"), "listed twice");
            }
        }
        if z.input == Policy::Accept && !z.allow.is_empty() {
            x.add(
                format!("{p}.allow"),
                "only with input = \"drop\" or \"reject\" (accept allows everything)",
            );
        }
    }
}

fn net_ok(x: &mut Issues, path: String, n: &Option<crate::Net>) {
    if let Some(n) = n
        && !n.is_network()
    {
        x.add(
            path,
            format!(
                "host bits set: did you mean {}/{}?",
                n.0.network(),
                n.0.prefix
            ),
        );
    }
}

fn rules(c: &Config, x: &mut Issues) {
    let r = &c.firewall.rules;
    if r.len() > MAX_RULES {
        x.add("firewall.rule", format!("at most {MAX_RULES} rules"));
    }
    let paths = entry_paths("firewall.rule", r.iter().map(|r| r.name.as_str()), 32);
    check_names(x, &paths, r.iter().map(|r| r.name.as_str()), 32, &[]);
    for (r, p) in r.iter().zip(&paths) {
        if r.from != "any" && c.zone(&r.from).is_none() {
            x.add(format!("{p}.from"), format!("no zone \"{}\" (or \"any\")", r.from));
        }
        if !matches!(r.to.as_str(), "any" | "router") && c.zone(&r.to).is_none() {
            x.add(
                format!("{p}.to"),
                format!("no zone \"{}\" (or \"router\", \"any\")", r.to),
            );
        }
        if r.dst_port.is_some() && !r.proto.has_ports() {
            x.add(
                format!("{p}.dst_port"),
                "needs proto = \"tcp\", \"udp\" or \"tcp+udp\"",
            );
        }
        for (f, n) in [("src", &r.src), ("dst", &r.dst)] {
            if let Some(n) = n
                && !n.is_network()
            {
                x.add(format!("{p}.{f}"), format!("host bits set: did you mean {}?", n.network_text()));
            }
        }
        let v4 = r.src.is_some_and(|n| n.v4().is_some()) || r.dst.is_some_and(|n| n.v4().is_some());
        let v6 = r.src.is_some_and(|n| n.v6().is_some()) || r.dst.is_some_and(|n| n.v6().is_some()) || r.dst_iid.is_some();
        if v4 && v6 {
            x.add(format!("{p}.dst"), "IPv4 and IPv6 addresses in one rule: make two rules");
        }
        if let Some(i) = r.dst_iid {
            let b = u128::from(i);
            if b >> 64 != 0 || b == 0 {
                x.add(format!("{p}.dst_iid"), "an interface identifier: the low 64 bits only, e.g. ::5054:ff:fe00:10");
            }
            if r.to == "router" {
                x.add(format!("{p}.dst_iid"), "not for rules to the router");
            }
        }
    }
}

fn forwards(c: &Config, x: &mut Issues) {
    let f = &c.firewall.forwards;
    if f.len() > MAX_FORWARDS {
        x.add("firewall.forward", format!("at most {MAX_FORWARDS} forwards"));
    }
    let paths = entry_paths("firewall.forward", f.iter().map(|f| f.name.as_str()), 32);
    check_names(x, &paths, f.iter().map(|f| f.name.as_str()), 32, &[]);
    for (i, (fw, p)) in f.iter().zip(&paths).enumerate() {
        if !fw.proto.has_ports() {
            x.add(format!("{p}.proto"), "must be \"tcp\", \"udp\" or \"tcp+udp\"");
        }
        target_ok(c, x, format!("{p}.to"), &fw.to, fw.wan_port.span());
        if fw.wan_port.hi >= ROUTER_PORTS {
            x.add(
                format!("{p}.wan_port"),
                format!("{ROUTER_PORTS}–65535 are the router's own (DNS, time)"),
            );
        }
        net_ok(x, format!("{p}.src"), &fw.src);
        if c.mgmt.on_wan && fw.proto.overlaps(&Proto::Tcp) && fw.wan_port.contains(80) {
            x.add(
                format!("{p}.wan_port"),
                "80 is the web interface on the WAN (mgmt.on_wan)",
            );
        }
        for (j, other) in f.iter().enumerate().take(i) {
            if fw.proto.overlaps(&other.proto) && fw.wan_port.overlaps(&other.wan_port) {
                x.add(
                    format!("{p}.wan_port"),
                    format!("overlaps {}", paths[j]),
                );
            }
        }
    }
}

/// The target must be a host on one of the networks (not the router).
fn target_ok(c: &Config, x: &mut Issues, path: String, to: &crate::Target, span: u16) {
    match c.networks.iter().find(|n| n.ipv4.prefix <= 30 && n.ipv4.is_host(to.ip)) {
        None => x.add(path.clone(), format!("{} is in none of the networks", to.ip)),
        Some(n) if n.ipv4.addr == to.ip => x.add(path.clone(), "is the router's own address"),
        Some(_) => {}
    }
    if let Some(tp) = to.port
        && u32::from(tp) + u32::from(span) > 65535
    {
        x.add(path, "the port range would end above 65535");
    }
}

fn redirects(c: &Config, x: &mut Issues) {
    let r = &c.firewall.redirects;
    if r.len() > MAX_REDIRECTS {
        x.add("firewall.redirect", format!("at most {MAX_REDIRECTS} redirects"));
    }
    let paths = entry_paths("firewall.redirect", r.iter().map(|r| r.name.as_str()), 32);
    check_names(x, &paths, r.iter().map(|r| r.name.as_str()), 32, &[]);
    for (i, (rd, p)) in r.iter().zip(&paths).enumerate() {
        if rd.from == crate::ZONE_WAN {
            x.add(format!("{p}.from"), "redirects are for the networks, not the WAN");
        } else if rd.from != "any" && c.zone(&rd.from).is_none() {
            x.add(format!("{p}.from"), format!("no zone \"{}\" (or \"any\")", rd.from));
        }
        if !rd.proto.has_ports() {
            x.add(format!("{p}.proto"), "must be \"tcp\", \"udp\" or \"tcp+udp\"");
        }
        match rd.to {
            crate::RedirectTo::Host(to) => target_ok(c, x, format!("{p}.to"), &to, rd.dst_port.span()),
            // The router answers only NTP and DNS as the server asked (its
            // other services answer from their own address).
            crate::RedirectTo::Router => {
                let ntp = rd.proto == crate::Proto::Udp && rd.dst_port == crate::PortRange::one(123);
                let dns = rd.proto.has_ports() && rd.dst_port == crate::PortRange::one(53);
                if !ntp && !dns {
                    x.add(
                        format!("{p}.to"),
                        "\"router\" is for NTP (proto \"udp\", dst_port 123) or DNS (dst_port 53) only",
                    );
                } else if ntp && !c.time.serve {
                    x.add(format!("{p}.to"), "\"router\" needs time.serve (the router's NTP server)");
                }
            }
        }
        for (j, other) in r.iter().enumerate().take(i) {
            let zones = rd.from == "any" || other.from == "any" || rd.from == other.from;
            if zones && rd.proto.overlaps(&other.proto) && rd.dst_port.overlaps(&other.dst_port) {
                x.add(format!("{p}.dst_port"), format!("overlaps {}", paths[j]));
            }
        }
    }
}

/// The ports UniFi devices report to must reach the router.
/// Most UniFi devices configured (`unifi_control::MAX_DEVICES`), and the
/// highest port number.
const MAX_UNIFI: usize = 64;

fn unifi_devices(c: &Config, x: &mut Issues) {
    let u = &c.unifi;
    if u.ssh_password_hash.as_deref().is_some_and(|h| !h.is_empty() && !auth::crypt::is_sha512_crypt(h)) {
        x.add("unifi.ssh_password_hash", "must be a SHA-512 crypt hash ($6$...)");
    }
    if let Some(p) = u.ssh_password.as_deref().filter(|p| !p.is_empty())
        && (!(8..=auth::crypt::MAX_PASSWORD).contains(&p.len()) || p.chars().any(char::is_control))
    {
        x.add("unifi.ssh_password", format!("must be 8–{} characters", auth::crypt::MAX_PASSWORD));
    }
    if u.devices.len() > MAX_UNIFI {
        x.add("unifi.device", format!("at most {MAX_UNIFI} devices"));
    }
    let name = |x: &mut Issues, p: String, n: &str| {
        if n.len() > 32 || n.chars().any(|c| !(' '..='~').contains(&c)) || n.trim() != n {
            x.add(p, "at most 32 letters, digits, spaces and signs (ASCII)");
        }
    };
    for (i, d) in u.devices.iter().enumerate() {
        let at = format!("unifi.device[{i}]");
        if d.mac.is_multicast() || d.mac.is_zero() {
            x.add(format!("{at}.mac"), "not a device's address");
        } else if u.devices[..i].iter().any(|o| o.mac == d.mac) {
            x.add(format!("{at}.mac"), format!("{} is listed twice", d.mac));
        }
        name(x, format!("{at}.name"), &d.name);
        if let Some(m) = &d.management {
            let why = match c.network(m) {
                None => Some(format!("there is no network \"{m}\"")),
                Some(n) if n.vlan == 0 => Some("must be a network with a VLAN; leave it out for the untagged one".into()),
                Some(n) if !n.dhcp.enabled => Some(format!("\"{m}\" has no DHCP: the device would have no address")),
                Some(n) if u.enabled && !c.unifi_on(n) => Some(format!("the zone of \"{m}\" does not allow \"unifi\"")),
                Some(_) => None,
            };
            if let Some(why) = why {
                x.add(format!("{at}.management"), why);
            }
        }
        if d.mesh_connect && d.management.is_some() {
            x.add(format!("{at}.mesh_connect"), "an access point without a cable has its own address in the untagged network: leave out management");
        }
        if d.spanning_tree_priority.is_some_and(|p| p % 4096 != 0) {
            x.add(format!("{at}.spanning_tree_priority"), "a multiple of 4096, from 0 to 61440");
        }
        if d.refuse.len() > MAX_REFUSED {
            x.add(format!("{at}.refuse"), format!("at most {MAX_REFUSED} clients"));
        }
        for (k, m) in d.refuse.iter().enumerate() {
            if m.is_multicast() || m.is_zero() {
                x.add(format!("{at}.refuse"), format!("{m} is not a client's address"));
            } else if d.refuse[..k].contains(m) {
                x.add(format!("{at}.refuse"), format!("{m} is listed twice"));
            } else if u.devices.iter().any(|o| o.mac == *m) {
                x.add(format!("{at}.refuse"), format!("{m} is a UniFi device, not a client"));
            }
        }
        for (k, r) in d.radios.iter().enumerate() {
            let at = format!("{at}.radio[{k}]");
            if d.radios[..k].iter().any(|o| o.band == r.band) {
                x.add(format!("{at}.band"), "is listed twice");
            }
            let ghz5 = r.band == crate::WifiBand::Ghz5;
            let width = r.width.unwrap_or(if ghz5 { 40 } else { 20 });
            if !matches!((ghz5, width), (_, 20 | 40) | (true, 80)) {
                x.add(format!("{at}.width"), "must be 20 or 40, on 5 GHz also 80");
            } else if let Some(c) = r.channel {
                // 5 GHz: whole blocks within 36-64 and 100-140.
                let last = [140, 136, 128][usize::from(width / 40)];
                let fits = if ghz5 { ((36..=64).contains(&c) || (100..=last).contains(&c)) && c % 4 == 0 } else { (1..=13).contains(&c) };
                if !fits {
                    x.add(format!("{at}.channel"), format!("channel {c} cannot be used here with {width} MHz"));
                }
            }
        }
        for (k, p) in d.ports.iter().enumerate() {
            let at = format!("{at}.port[{k}]");
            if p.port == 0 || usize::from(p.port) > MAX_UNIFI {
                x.add(format!("{at}.port"), format!("must be 1–{MAX_UNIFI}"));
            } else if d.ports[..k].iter().any(|o| o.port == p.port) {
                x.add(format!("{at}.port"), format!("port {} is listed twice", p.port));
            }
            name(x, format!("{at}.name"), &p.name);
            if let Some(n) = p.network.as_deref().filter(|n| c.network(n).is_none()) {
                x.add(format!("{at}.network"), format!("there is no network \"{n}\""));
            }
            for (j, n) in p.tagged.iter().flatten().enumerate() {
                let msg = if c.network(n).is_none() {
                    format!("there is no network \"{n}\"")
                } else if p.network.as_ref() == Some(n) {
                    format!("\"{n}\" is this port's untagged network")
                } else if p.tagged.iter().flatten().take(j).any(|o| o == n) {
                    format!("\"{n}\" is listed twice")
                } else {
                    continue;
                };
                x.add(format!("{at}.tagged"), msg);
            }
        }
    }
}

/// Most clients an access point refuses.
const MAX_REFUSED: usize = 32;

/// Most Wi-Fi networks.
const MAX_WIFIS: usize = 16;

fn unifi_wifi(c: &Config, x: &mut Issues) {
    let u = &c.unifi;
    if u.history_days() > crate::Unifi::MAX_HISTORY_DAYS {
        x.add("unifi.history_days", format!("must be 0-{} days", crate::Unifi::MAX_HISTORY_DAYS));
    }
    let r = crate::Unifi::RECONNECT_BELOW;
    if u.reconnect_below.is_some_and(|v| !r.contains(&v)) {
        x.add("unifi.reconnect_below", format!("must be {} to {} dBm", r.start(), r.end()));
    }
    let ascii = |s: &str| s.bytes().all(|b| (b' '..=b'~').contains(&b)) && s.trim() == s;
    let name = |x: &mut Issues, at: &str, s: &str| {
        if !(1..=32).contains(&s.len()) || !ascii(s) {
            x.add(format!("{at}.ssid"), "must be 1–32 letters, digits, spaces and signs (ASCII)");
        }
    };
    // Missing: said where it is needed (a config without secrets is read, too).
    let password = |x: &mut Issues, at: &str, p: &Option<String>| {
        if p.as_deref().is_some_and(|p| !(8..=63).contains(&p.len()) || !ascii(p)) {
            x.add(format!("{at}.password"), "must be 8–63 letters, digits, spaces and signs (ASCII), without a space at either end");
        }
    };
    match u.country.as_deref() {
        Some(k) if crate::country_number(k).is_none() => x.add("unifi.country", "must be two capital letters of a European country (CZ)"),
        None if !u.wifis.is_empty() || u.mesh.is_some() || u.meshed() => x.add("unifi.country", "is needed for Wi-Fi: it decides the channels and power allowed"),
        _ => {}
    }
    if u.wifis.len() > MAX_WIFIS {
        x.add("unifi.wifi", format!("at most {MAX_WIFIS} networks"));
    }
    for (i, w) in u.wifis.iter().enumerate() {
        let at = format!("unifi.wifi[{i}]");
        name(x, &at, &w.ssid);
        if u.wifis[..i].iter().any(|o| o.ssid == w.ssid) {
            x.add(format!("{at}.ssid"), format!("{} is listed twice", w.ssid));
        }
        password(x, &at, &w.password);
        if let Some(n) = w.network.as_deref().filter(|n| c.network(n).is_none()) {
            x.add(format!("{at}.network"), format!("there is no network \"{n}\""));
        }
        if w.bands.as_ref().is_some_and(|b| b.is_empty() || b.len() > 2 || b.len() == 2 && b[0] == b[1]) {
            x.add(format!("{at}.bands"), "must be \"2.4\", \"5\" or both; leave it out for every band");
        }
    }
    if let Some(m) = &u.mesh {
        name(x, "unifi.mesh", &m.ssid);
        password(x, "unifi.mesh", &m.password);
        if u.wifis.iter().any(|w| w.ssid == m.ssid) {
            x.add("unifi.mesh.ssid", "is also a Wi-Fi network");
        }
    }
}

fn unifi(c: &Config, x: &mut Issues) {
    unifi_devices(c, x);
    unifi_wifi(c, x);
    if !c.unifi.enabled {
        return;
    }
    if !c.networks.is_empty() && !c.networks.iter().any(|n| c.unifi_on(n)) {
        x.add("unifi.enabled", "no network's zone allows \"unifi\" (zone.<name>.allow)");
    }
    let r = &c.firewall.redirects;
    let paths = entry_paths("firewall.redirect", r.iter().map(|r| r.name.as_str()), 32);
    for (rd, p) in r.iter().zip(&paths).filter(|(rd, _)| rd.enabled) {
        for (proto, port) in [(crate::Proto::Tcp, 8080), (crate::Proto::Udp, 10001)] {
            if rd.proto.overlaps(&proto) && rd.dst_port.overlaps(&crate::PortRange::one(port)) {
                x.add(format!("{p}.dst_port"), format!("takes port {port}, which UniFi devices need (unifi.enabled)"));
            }
        }
    }
}

// ---- routes ----------------------------------------------------------------

fn routes(c: &Config, x: &mut Issues) {
    let r = &c.routes;
    if r.len() > MAX_ROUTES {
        x.add("route", format!("at most {MAX_ROUTES} routes"));
    }
    let paths = entry_paths("route", r.iter().map(|r| r.name.as_str()), 32);
    check_names(x, &paths, r.iter().map(|r| r.name.as_str()), 32, &[]);
    let mut subnets: Vec<(String, Cidr)> =
        c.networks.iter().zip(net_paths(c)).map(|(n, np)| (format!("{np}.ipv4"), n.ipv4)).collect();
    if let Some(s) = static_wan(c) {
        subnets.push(("wan.static.ipv4".into(), s.ipv4));
    }
    for (i, (rt, p)) in r.iter().zip(&paths).enumerate() {
        let dp = format!("{p}.dst");
        let vp = format!("{p}.via");
        if let Some((dst6, via6)) = rt.v6() {
            route6(c, x, rt, (dst6, via6), (&dp, &vp));
            if let Some(j) = r[..i].iter().position(|o| o.dst == rt.dst) {
                x.add(&dp, format!("the same destination as {}", paths[j]));
            }
            continue;
        }
        let Some((dst, via)) = rt.v4() else {
            x.add(&vp, "of another address family than dst");
            continue;
        };
        if dst.prefix == 0 {
            x.add(&dp, "the default route is the WAN's");
        } else if !rt.dst.is_network() {
            x.add(&dp, format!("host bits set: did you mean {}?", rt.dst.network_text()));
        } else if let Some(why) = special(&dst) {
            x.add(&dp, format!("{} is {why}", subnet(&dst)));
        }
        // Inside a network's subnet: that stays connected. Around one is
        // fine (the subnet is the longer match).
        for (np, net) in &subnets {
            if inside(&dst, net) {
                x.add(&dp, format!("{} is inside {np} ({})", subnet(&dst), subnet(net)));
            }
        }
        if let Some(j) = r[..i].iter().position(|o| o.dst == rt.dst) {
            x.add(&dp, format!("the same destination as {}", paths[j]));
        }
        match c.route_via(rt) {
            crate::RouteVia::Network(n) => {
                if n.ipv4.addr == via {
                    x.add(&vp, "is the router's own address");
                } else if !n.ipv4.is_host(via) {
                    x.add(&vp, format!("is not a host address in {}", subnet(&n.ipv4)));
                }
            }
            // Only the WAN's (DHCP) subnet could hold it, and the route
            // would take that over.
            crate::RouteVia::Wan if dst.prefix > 0 && dst.contains(via) => {
                x.add(&vp, "is inside the destination itself");
            }
            crate::RouteVia::Wan => match (static_wan(c), c.wan.mode) {
                (_, WanMode::Pppoe) => x.add(
                    &vp,
                    format!("{via} is in none of the networks (a PPPoE WAN has no other routers)"),
                ),
                (Some(s), _) if !s.ipv4.is_host(via) || s.ipv4.addr == via => x.add(
                    &vp,
                    format!("must be a host in one of the networks or in the WAN's {}", subnet(&s.ipv4)),
                ),
                _ if special(&Cidr::new(via, 32)).is_some() || via.is_broadcast() => {
                    x.add(&vp, "must be a unicast address")
                }
                _ => {}
            },
        }
    }
}

/// An IPv6 route: a global or unique local destination outside the
/// networks' unique local /48's own /64s, through a host in a network's
/// unique local /64 (`<ula>:<i>::/64`: network `i`).
fn route6(c: &Config, x: &mut Issues, rt: &crate::Route, (dst, via): (Cidr6, Ipv6Addr), (dp, vp): (&str, &str)) {
    let first = dst.addr.segments()[0];
    if dst.prefix == 0 {
        x.add(dp, "the default route is the WAN's");
    } else if dst.addr != dst.network() {
        x.add(dp, format!("host bits set: did you mean {}/{}?", dst.network(), dst.prefix));
    } else if !(first & 0xe000 == 0x2000 || first & 0xfe00 == 0xfc00) {
        x.add(dp, "must be a global (2000::/3) or unique local (fc00::/7) prefix");
    }
    let s = via.segments();
    if s[0] & 0xfe00 != 0xfc00 {
        x.add(vp, "an IPv6 route's router must be in a network's unique local /64 (<ula>:<network index>::/64)");
    } else if !matches!(c.route_via(rt), crate::RouteVia::Network(_)) {
        x.add(vp, format!("no network {} (its unique local /64 has subnet id {:x})", s[3], s[3]));
    } else if let crate::RouteVia::Network(n) = c.route_via(rt)
        && !n.ipv6
    {
        x.add(vp, format!("network {} has IPv6 off", n.name));
    } else if u128::from(via) as u64 == 1 {
        x.add(vp, "is the router's own address");
    } else if let Some(u) = c.ipv6.ula_prefix
        && Cidr6::new(via, 48).network() != u.network()
    {
        x.add(vp, format!("not in ipv6.ula_prefix {u}"));
    }
}

/// `[wan.static]` while it is in use; with another `wan.mode` it is only
/// kept.
fn static_wan(c: &Config) -> Option<&crate::WanStatic> {
    c.wan.static_ip.as_ref().filter(|_| c.wan.mode == WanMode::Static)
}

/// Address ranges no route may point into.
fn special(c: &Cidr) -> Option<&'static str> {
    let ranges = [
        (Cidr::new(Ipv4Addr::new(0, 0, 0, 0), 8), "\"this network\" (0.0.0.0/8)"),
        (Cidr::new(Ipv4Addr::new(127, 0, 0, 0), 8), "loopback"),
        (Cidr::new(Ipv4Addr::new(169, 254, 0, 0), 16), "link-local"),
        (Cidr::new(Ipv4Addr::new(224, 0, 0, 0), 3), "multicast or reserved"),
    ];
    ranges.into_iter().find(|(r, _)| inside(c, r)).map(|(_, w)| w)
}

/// `a` is `b` or a part of it.
fn inside(a: &Cidr, b: &Cidr) -> bool {
    a.prefix >= b.prefix && b.contains(a.network())
}

/// The network whose unique local /64 (`<ula>:<i>::/64`) holds `p`.
fn network6<'a>(c: &'a Config, ula: Ipv6Addr, p: &Cidr6) -> Option<&'a Network> {
    let same = p.prefix >= 64 && p.addr.segments()[..3] == ula.segments()[..3];
    let n = c.networks.get(usize::from(p.addr.segments()[3]))?;
    (same && c.ipv6.enabled && n.ipv6).then_some(n)
}

// ---- WireGuard -------------------------------------------------------------

/// docs/wireguard.md §6: keys, the tunnel subnet apart from the networks
/// and the WAN, peers' `allowed_ips` apart from each other, the networks
/// and the router's own address, the port free on the WAN.
fn wireguard(c: &Config, x: &mut Issues) {
    use crate::{AnyNet, WgKey};
    let Some(w) = &c.wireguard else { return };
    const KEY: &str = "must be a WireGuard key: 44 characters of base64 ending in '='";
    if w.listen_port == 0 || w.listen_port >= ROUTER_PORTS {
        x.add("wireguard.listen_port", format!("must be 1–{}", ROUTER_PORTS - 1));
    }
    for (i, f) in c.firewall.forwards.iter().enumerate() {
        if f.proto.overlaps(&Proto::Udp) && f.wan_port.contains(w.listen_port) {
            let name = if f.name.is_empty() { format!("[{i}]") } else { format!(".{}", f.name) };
            x.add("wireguard.listen_port", format!("is forwarded by firewall.forward{name}"));
        }
    }
    if w.private_key.as_deref().is_some_and(|k| !k.is_empty() && k.parse::<WgKey>().is_err()) {
        x.add("wireguard.private_key", format!("{KEY} (leave it out to generate one)"));
    }
    let a = w.address;
    if !(8..=30).contains(&a.prefix) {
        x.add("wireguard.address", "prefix length must be 8–30");
    } else if !a.is_host(a.addr) {
        x.add(
            "wireguard.address",
            format!("{} is the network or broadcast address of {}", a.addr, subnet(&a)),
        );
    }
    if let Some(what) = special(&a) {
        x.add("wireguard.address", format!("{} is {what}", subnet(&a)));
    }
    let mut taken: Vec<(String, Cidr)> = c.networks.iter().map(|n| (format!("network.{}", n.name), n.ipv4)).collect();
    if let Some(st) = static_wan(c) {
        taken.push(("wan.static.ipv4".into(), st.ipv4));
    }
    let overlaps = |p: &Cidr, q: &Cidr| inside(p, q) || inside(q, p);
    for (name, net) in &taken {
        if overlaps(&a, net) {
            x.add("wireguard.address", format!("{} overlaps {name} ({})", subnet(&a), subnet(net)));
        }
    }
    if let Some(a6) = w.address6 {
        let seg0 = a6.addr.segments()[0];
        if !(48..=126).contains(&a6.prefix) {
            x.add("wireguard.address6", "prefix length must be 48–126");
        } else if a6.addr == a6.network() {
            x.add("wireguard.address6", "must be the router's address, not the prefix (host bits set)");
        }
        if seg0 & 0xff00 == 0xff00 || seg0 & 0xffc0 == 0xfe80 || a6.addr.is_unspecified() || a6.addr.is_loopback() {
            x.add("wireguard.address6", "must be a unicast address (a ULA such as fd…, or global)");
        }
    }
    match c.zone(&w.zone) {
        None => x.add("wireguard.zone", format!("there is no zone \"{}\"", w.zone)),
        Some(_) if w.zone == ZONE_WAN => x.add("wireguard.zone", "the tunnel cannot be in the wan zone"),
        Some(_) => {}
    }
    if let Some(m) = w.mtu
        && !(1280..=1440).contains(&m)
    {
        x.add("wireguard.mtu", "must be 1280–1440 (leave it out for 1420, or less if the WAN needs it)");
    }
    if w.peers.len() > MAX_WG_PEERS {
        x.add("wireguard.peer", format!("at most {MAX_WG_PEERS} peers"));
    }
    let paths = entry_paths("wireguard.peer", w.peers.iter().map(|p| p.name.as_str()), 32);
    check_names(x, &paths, w.peers.iter().map(|p| p.name.as_str()), 32, &[]);
    let weak_probe = proto_wg::Identity::new([1; 32]);
    // Every peer's prefixes so far: (peer path, prefix).
    let mut claimed: Vec<(&str, AnyNet)> = Vec::new();
    for (i, (peer, p)) in w.peers.iter().zip(&paths).enumerate() {
        if let Some(j) = w.peers[..i].iter().position(|o| o.public_key == peer.public_key) {
            x.add(format!("{p}.public_key"), format!("is also {}.public_key", paths[j]));
        }
        // A low-order point gives an all-zero result with every clamped
        // scalar, so any fixed key tells, with or without the router's.
        if !proto_wg::Remote::new(&weak_probe, peer.public_key.0, None).usable() {
            x.add(format!("{p}.public_key"), "is a weak key (a low-order point): no handshake possible");
        }
        if let Some(k) = peer.preshared_key.as_deref()
            && !k.is_empty()
            && k.parse::<WgKey>().is_err()
        {
            x.add(format!("{p}.preshared_key"), format!("{KEY} (`wg genpsk` makes one)"));
        }
        if peer.allowed_ips.is_empty() {
            x.add(format!("{p}.allowed_ips"), "at least one address (its address in the tunnel subnet)");
        }
        if peer.allowed_ips.len() > MAX_WG_ALLOWED_IPS {
            x.add(format!("{p}.allowed_ips"), format!("at most {MAX_WG_ALLOWED_IPS} entries"));
        }
        for (k, net) in peer.allowed_ips.iter().enumerate() {
            let q = format!("{p}.allowed_ips[{k}]");
            if !net.is_network() {
                x.add(&q, format!("host bits set: did you mean {}?", net.network_text()));
                continue;
            }
            match net {
                AnyNet::V4(n) => {
                    let n = n.0;
                    if n.prefix == 0 {
                        x.add(&q, "0.0.0.0/0 would route the whole internet to this peer");
                        continue;
                    }
                    if let Some(what) = special(&n) {
                        x.add(&q, format!("{} is {what}", subnet(&n)));
                    }
                    if n.contains(a.addr) {
                        x.add(&q, format!("holds the router's own address {}", a.addr));
                    } else if !inside(&n, &a) {
                        for (name, t) in &taken {
                            if overlaps(&n, t) {
                                x.add(&q, format!("overlaps {name} ({})", subnet(t)));
                            }
                        }
                    }
                }
                AnyNet::V6(n) => {
                    if n.prefix == 0 {
                        x.add(&q, "::/0 would route the whole internet to this peer");
                        continue;
                    }
                    if let Some(a6) = w.address6 {
                        let mask = |l: u8| if l == 0 { 0 } else { u128::MAX << (128 - u32::from(l.min(128))) };
                        if u128::from(a6.addr) & mask(n.prefix) == u128::from(n.network()) {
                            x.add(&q, format!("holds the router's own address {}", a6.addr));
                        }
                    }
                }
            }
            for (other, prev) in &claimed {
                if any_overlaps(net, prev) {
                    x.add(&q, format!("overlaps {other} ({prev})"));
                }
            }
            // Routed into the tunnel (site-to-site): not also a `[[route]]`'s.
            let route_paths = entry_paths("route", c.routes.iter().map(|r| r.name.as_str()), 32);
            for (r, rp) in c.routes.iter().zip(&route_paths) {
                if any_overlaps(net, &r.dst) {
                    x.add(&q, format!("overlaps {rp}.dst ({})", r.dst));
                }
            }
        }
        for net in &peer.allowed_ips {
            claimed.push((p.as_str(), *net));
        }
        match &peer.endpoint {
            Some(crate::WgEndpoint::Addr(e))
                if e.port() == 0 || e.ip().is_unspecified() || e.ip().is_multicast() || e.ip().is_loopback() =>
            {
                x.add(format!("{p}.endpoint"), "must be a unicast address with a port (198.51.100.7:51820)");
            }
            Some(crate::WgEndpoint::Name(n, port)) if *port == 0 || !is_domain(n) || !n.contains('.') => {
                x.add(
                    format!("{p}.endpoint"),
                    "must be a host name with a port (office.example.net:51820) or an address",
                );
            }
            _ => {}
        }
        if peer.kept_up()
            && !matches!(peer.endpoint, Some(crate::WgEndpoint::Addr(core::net::SocketAddr::V4(_)) | crate::WgEndpoint::Name(..)))
        {
            let what = if peer.uplink { "the uplink" } else { "a peer with an address of ours" };
            x.add(
                format!("{p}.endpoint"),
                format!("{what} needs an IPv4 endpoint or a host name: the router starts its session"),
            );
        }
        if let Some(ours) = peer.address {
            check_wg_client(x, w, i, ours, p, &a, &taken);
        }
        if peer.uplink {
            if let Some(j) = w.peers[..i].iter().position(|o| o.uplink) {
                x.add(format!("{p}.uplink"), format!("only one uplink: {} is one", paths[j]));
            }
        } else if !peer.uplink_networks.is_empty() {
            x.add(format!("{p}.uplink_networks"), "only for the uplink (uplink = true)");
        }
        for (k, n) in peer.uplink_networks.iter().enumerate() {
            let q = format!("{p}.uplink_networks[{k}]");
            if !c.networks.iter().any(|m| m.name == *n) {
                x.add(&q, format!("there is no network \"{n}\""));
            } else if peer.uplink_networks[..k].contains(n) {
                x.add(&q, "listed twice");
            }
        }
        if let Some(z) = peer.zone.as_deref().filter(|z| !z.is_empty()) {
            match c.zone(z) {
                None => x.add(format!("{p}.zone"), format!("there is no zone \"{z}\"")),
                Some(_) if z == ZONE_WAN => x.add(format!("{p}.zone"), "a peer cannot be in the wan zone"),
                Some(_) => {}
            }
        }
    }
    let mut zones: Vec<&str> = w.peers.iter().map(|p| p.zone_in(w)).filter(|&z| z != w.zone).collect();
    zones.sort_unstable();
    zones.dedup();
    if zones.len() > crate::names::WG_EXTRA_VIEWS {
        x.add("wireguard.peer", format!("peers in at most {} zones besides wireguard.zone", crate::names::WG_EXTRA_VIEWS));
    }
}

/// `address` of peer `i` (at `p`): our address on a VPN server's network.
/// `a`: the tunnel's own subnet; `taken`: the networks and the static WAN.
fn check_wg_client(x: &mut Issues, w: &crate::Wireguard, i: usize, ours: Ipv4Addr, p: &str, a: &Cidr, taken: &[(String, Cidr)]) {
    use crate::AnyNet;
    let q = format!("{p}.address");
    let peer = &w.peers[i];
    let host = Cidr::new(ours, 32);
    if let Some(what) = special(&host) {
        x.add(&q, format!("{ours} is {what}"));
    }
    if a.contains(ours) {
        x.add(&q, format!("{ours} is in the router's own tunnel (wireguard.address, {})", subnet(a)));
    }
    for (name, t) in taken {
        if t.contains(ours) {
            x.add(&q, format!("{ours} is in {name} ({})", subnet(t)));
        }
    }
    for (j, o) in w.peers.iter().enumerate().filter(|&(j, _)| j != i) {
        let holds = |n: &AnyNet| matches!(n, AnyNet::V4(n) if n.0.contains(ours));
        if o.allowed_ips.iter().any(holds) {
            x.add(&q, format!("{ours} is in the allowed_ips of {}", o.name));
        } else if j < i && o.address == Some(ours) {
            x.add(&q, format!("{ours} is also our address at {}", o.name));
        }
    }
    if peer.uplink {
        x.add(&q, "not with uplink = true, which uses the router's tunnel address");
    }
    if !peer.allowed_ips.iter().any(|n| matches!(n, AnyNet::V4(_))) {
        x.add(&q, "needs an IPv4 network in allowed_ips: what to reach through this peer");
    }
    for (k, n) in peer.allowed_ips.iter().enumerate() {
        if let AnyNet::V4(n) = n
            && (inside(&n.0, a) || inside(a, &n.0))
        {
            x.add(format!("{p}.allowed_ips[{k}]"), "with an address, only networks outside the router's own tunnel (wireguard.address)");
        }
    }
}

/// Two prefixes of the same family share addresses.
fn any_overlaps(a: &crate::AnyNet, b: &crate::AnyNet) -> bool {
    use crate::AnyNet;
    match (a, b) {
        (AnyNet::V4(p), AnyNet::V4(q)) => inside(&p.0, &q.0) || inside(&q.0, &p.0),
        (AnyNet::V6(p), AnyNet::V6(q)) => {
            let l = p.prefix.min(q.prefix);
            let mask = if l == 0 { 0 } else { u128::MAX << (128 - u32::from(l)) };
            u128::from(p.network()) & mask == u128::from(q.network()) & mask
        }
        _ => false,
    }
}

// ---- DNS -------------------------------------------------------------------

fn dns(c: &Config, x: &mut Issues) {
    let d = &c.dns;
    if !(16..=65536).contains(&d.cache_entries) {
        x.add("dns.cache_entries", "must be 16–65536");
    }
    if d.stale_secs > crate::MAX_STALE_SECS {
        x.add("dns.stale_secs", "must be 0 (off) to 604800 (a week)");
    }
    if !is_domain(&d.domain) {
        x.add(
            "dns.domain",
            "must be a DNS name (letters, digits, '-', labels separated by '.')",
        );
    } else if let Some(why) = special_use(&d.domain) {
        x.add("dns.domain", why);
    }
    if d.hosts.len() > MAX_DNS_HOSTS {
        x.add("dns.host", format!("at most {MAX_DNS_HOSTS} records"));
    }
    upstreams(d, x);
    dns_hosts(c, x);
    dns_block(d, x);
    dns_blocklists(c, x);
}

/// `[dns.block]` (docs/dns-blocklists.md §2): names of two labels or more,
/// each once, none both allowed and denied.
fn dns_block(d: &crate::Dns, x: &mut Issues) {
    let b = &d.block;
    for (what, names) in [("allow", &b.allow), ("deny", &b.deny)] {
        if names.len() > MAX_DNS_BLOCK_NAMES {
            x.add(format!("dns.block.{what}"), format!("at most {MAX_DNS_BLOCK_NAMES} names"));
        }
        let mut seen = BTreeSet::new();
        for (i, n) in names.iter().enumerate() {
            let path = format!("dns.block.{what}[{i}]");
            let lower = n.trim_end_matches('.').to_ascii_lowercase();
            if !is_block_name(&lower) {
                x.add(path, "must be a DNS name of two labels or more (example.com)");
            } else if !seen.insert(lower.clone()) {
                x.add(path, format!("\"{n}\" is listed twice"));
            } else if what == "deny" && b.allow.iter().any(|a| a.trim_end_matches('.').eq_ignore_ascii_case(&lower)) {
                x.add(path, format!("\"{n}\" is also in dns.block.allow"));
            }
        }
    }
}

/// `[[dns.blocklist]]`: HTTPS URLs, each once; networks that exist.
fn dns_blocklists(c: &Config, x: &mut Issues) {
    let b = &c.dns.block;
    if !(1..=168).contains(&b.refresh_hours) {
        x.add("dns.block.refresh_hours", "must be 1–168");
    }
    let lists = &c.dns.blocklists;
    if lists.len() > MAX_DNS_BLOCKLISTS {
        x.add("dns.blocklist", format!("at most {MAX_DNS_BLOCKLISTS} lists"));
    }
    let mut urls = BTreeSet::new();
    for (i, l) in lists.iter().enumerate() {
        let path = format!("dns.blocklist[{i}]");
        if l.url.len() > MAX_BLOCKLIST_URL {
            x.add(format!("{path}.url"), format!("at most {MAX_BLOCKLIST_URL} bytes"));
        } else {
            match proto_http::client::Url::parse(&l.url) {
                Err(e) => x.add(format!("{path}.url"), e.to_string()),
                Ok(u) if !urls.insert(u.to_string()) => x.add(format!("{path}.url"), "listed twice"),
                Ok(_) => {}
            }
        }
        let mut seen = BTreeSet::new();
        for (j, n) in l.networks.iter().enumerate() {
            if c.view_index(n).is_none() {
                x.add(format!("{path}.networks[{j}]"), format!("no network \"{n}\""));
            } else if !seen.insert(n) {
                x.add(format!("{path}.networks[{j}]"), format!("\"{n}\" is listed twice"));
            }
        }
    }
}

/// A name `proto_dns::block` takes: labels of letters, digits, `-`, `_`,
/// at least two, the last not all digits (no address).
fn is_block_name(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    s.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| {
            (1..=63).contains(&l.len()) && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        })
        && !labels[labels.len() - 1].bytes().all(|c| c.is_ascii_digit())
}

/// `[[dns.host]]` (docs/dns-views.md §5): names, networks, overlaps.
fn dns_hosts(c: &Config, x: &mut Issues) {
    use crate::HostName;
    let hosts = c.local_hosts();
    for (i, (h, l)) in c.dns.hosts.iter().zip(&hosts).enumerate() {
        let path = format!("dns.host[{i}]");
        let mut seen = BTreeSet::new();
        for (j, n) in h.networks.iter().enumerate() {
            if c.view_index(n).is_none() {
                x.add(format!("{path}.networks[{j}]"), format!("no network \"{n}\""));
            } else if !seen.insert(n) {
                x.add(format!("{path}.networks[{j}]"), format!("\"{n}\" is listed twice"));
            }
        }
        if !is_domain(&h.name) {
            x.add(format!("{path}.name"), "must be a DNS name");
            continue;
        }
        match &l.name {
            HostName::Local { domain, label } if label.is_empty() => {
                x.add(format!("{path}.name"), format!("\"{domain}\" is a local domain itself"));
                continue;
            }
            HostName::Override(n) if n.ends_with(".arpa") => {
                x.add(format!("{path}.name"), "reverse names are made from the records");
                continue;
            }
            HostName::Override(n) if let Some(why) = special_use(n) => {
                x.add(format!("{path}.name"), why);
                continue;
            }
            HostName::Override(_) if h.networks.is_empty() => x.add(
                format!("{path}.networks"),
                "a name outside the local domains overrides a public name: list the networks that get it",
            ),
            _ => {}
        }
        // Each name once per network.
        let mask = |l: &crate::LocalHost| l.networks.unwrap_or(u32::MAX);
        if let Some(j) = hosts[..i].iter().position(|o| o.name == l.name && mask(o) & mask(l) != 0) {
            x.add(
                format!("{path}.name"),
                format!("\"{}\" is already in dns.host[{j}] for some of the same networks", h.name),
            );
        }
        // A reservation's hostname: only for some networks (they take it over).
        if let (HostName::Local { domain, label }, None) = (&l.name, l.networks)
            && let Some(n) = c.networks.iter().find(|n| {
                n.domain(&c.dns).eq_ignore_ascii_case(domain)
                    && n.dhcp.statics.iter().any(|s| s.hostname.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(label)))
            })
        {
            x.add(
                format!("{path}.name"),
                format!(
                    "\"{}\" is a reservation's hostname in network {}: list the networks this record is for",
                    h.name, n.name
                ),
            );
        }
    }
}

/// `dns.upstreams`, `dns.tls`, `dns.tls_ca`.
fn upstreams(d: &crate::Dns, x: &mut Issues) {
    if d.upstreams.len() > MAX_DNS_UPSTREAMS {
        x.add("dns.upstreams", format!("at most {MAX_DNS_UPSTREAMS} servers"));
    }
    let mut seen = BTreeMap::new();
    for (i, u) in d.upstreams.iter().enumerate() {
        let path = format!("dns.upstreams[{i}]");
        match crate::Upstream::parse(u) {
            Err(e) => x.add(path, e),
            Ok(up) => {
                if d.tls && up.name.is_none() {
                    x.add(
                        path,
                        format!("DNS over TLS needs the name on the server's certificate: \"{}#dns.example\"", up.ip),
                    );
                } else if let Some(j) = seen.insert((up.ip, up.port(d.tls)), i) {
                    x.add(path, format!("the same server as dns.upstreams[{j}]"));
                }
            }
        }
    }
    if d.tls && d.upstreams.is_empty() {
        x.add(
            "dns.upstreams",
            "DNS over TLS needs servers with their certificate names, e.g. \"1.1.1.1#cloudflare-dns.com\"",
        );
    }
    if let Some(pem) = &d.tls_ca {
        use rustls_pki_types::CertificateDer;
        use rustls_pki_types::pem::PemObject;
        let certs: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(pem.as_bytes()).collect();
        match certs {
            _ if pem.len() > MAX_TLS_CA_LEN => x.add("dns.tls_ca", format!("at most {MAX_TLS_CA_LEN} bytes")),
            Err(_) => x.add("dns.tls_ca", "must be PEM certificates (-----BEGIN CERTIFICATE-----)"),
            Ok(c) if c.is_empty() => x.add("dns.tls_ca", "no certificate in it (-----BEGIN CERTIFICATE-----)"),
            Ok(c) if c.len() > MAX_TLS_CAS => x.add("dns.tls_ca", format!("at most {MAX_TLS_CAS} certificates")),
            Ok(_) => {}
        }
    }
}

/// [`Config::unusable`].
pub(crate) fn unusable(c: &Config) -> Vec<Issue> {
    let mut x = Issues(Vec::new());
    dns_servers(c, &mut x);
    unusable_addresses(c, &mut x);
    unusable_wireguard(c, &mut x);
    same_names(c, &mut x);
    for (i, w) in c.unifi.wifis.iter().enumerate() {
        let Some(l) = &w.devices else { continue };
        let why = if l.is_empty() {
            "no access point: leave it out for all of them"
        } else if l.iter().any(|m| m.is_zero() || m.is_multicast()) {
            "must be the MAC addresses of access points"
        } else if (1..l.len()).any(|k| l[..k].contains(&l[k])) {
            "an access point is listed twice"
        } else {
            continue;
        };
        x.add(format!("unifi.wifi[{i}].devices"), why);
    }
    x.0
}

/// Addresses nothing can be reached at, and routes into a network.
fn unusable_addresses(c: &Config, x: &mut Issues) {
    for (n, p) in c.networks.iter().zip(net_paths(c)) {
        if let Some(why) = special(&n.ipv4) {
            x.add(format!("{p}.ipv4"), format!("{} is {why}", subnet(&n.ipv4)));
        }
    }
    if let Some(s) = static_wan(c)
        && let Some(why) = special(&s.ipv4)
    {
        x.add("wan.static.ipv4", format!("{} is {why}", subnet(&s.ipv4)));
    }
    let paths = entry_paths("route", c.routes.iter().map(|r| r.name.as_str()), 32);
    for (r, p) in c.routes.iter().zip(&paths) {
        // `via` is in the /48, also when it is not in the config.
        if let Some((dst, via)) = r.v6()
            && let Some(n) = network6(c, via, &dst)
        {
            x.add(format!("{p}.dst"), format!("{dst} is inside network {}", n.name));
        }
    }
}

fn unusable_wireguard(c: &Config, x: &mut Issues) {
    let Some(w) = &c.wireguard else { return };
    if w.listen_port == 68 && c.wan.mode == WanMode::Dhcp {
        x.add("wireguard.listen_port", "68 is the DHCP client's (wan.mode = \"dhcp\")");
    }
    let ula = c.ipv6.ula_prefix.map(|u| u.network());
    let taken = |p: &Cidr6| ula.and_then(|u| network6(c, u, p)).map(|n| format!("is inside network {}'s unique local /64", n.name));
    if let Some(why) = w.address6.as_ref().and_then(taken) {
        x.add("wireguard.address6", why);
    }
    let own = c.wireguard_public_key();
    let paths = entry_paths("wireguard.peer", w.peers.iter().map(|p| p.name.as_str()), 32);
    for (peer, p) in w.peers.iter().zip(&paths) {
        if Some(peer.public_key) == own {
            x.add(format!("{p}.public_key"), "is the router's own public key");
        }
        for (k, net) in peer.allowed_ips.iter().enumerate() {
            if let Some(why) = net.v6().as_ref().and_then(taken) {
                x.add(format!("{p}.allowed_ips[{k}]"), why);
            }
        }
    }
}

/// Reservations and WireGuard peers of one name in one domain: only the
/// last would resolve, for whoever sees both.
fn same_names(c: &Config, x: &mut Issues) {
    let views = c.name_visibility();
    let mut seen: BTreeMap<(String, String), Vec<(u32, String)>> = BTreeMap::new();
    let mut add = |domain: &str, name: &str, ip: Ipv4Addr, path: String| {
        let by = views.seen_by(ip);
        let key = (domain.trim_end_matches('.').to_ascii_lowercase(), name.to_ascii_lowercase());
        let others = seen.entry(key).or_default();
        if let Some((_, other)) = others.iter().find(|(o, _)| o & by != 0) {
            x.add(path.as_str(), format!("\"{name}\" in {domain} is already {other}"));
        }
        others.push((by, path));
    };
    for (n, p) in c.networks.iter().zip(net_paths(c)) {
        for (i, s) in n.dhcp.statics.iter().enumerate() {
            if let Some(h) = &s.hostname {
                add(n.domain(&c.dns), h, s.ip, format!("{p}.dhcp.static[{i}].hostname"));
            }
        }
    }
    let Some(w) = &c.wireguard else { return };
    let paths = entry_paths("wireguard.peer", w.peers.iter().map(|p| p.name.as_str()), 32);
    for (peer, p) in w.peers.iter().zip(&paths) {
        // Its name is that of its address in the tunnel.
        let ip = peer.allowed_ips.iter().filter_map(|n| n.v4()).find(|n| n.0.prefix == 32 && w.address.contains(n.0.addr));
        if let Some(n) = ip {
            add(&c.dns.domain, &peer.name, n.0.addr, format!("{p}.name"));
        }
    }
}

/// DNS servers that can never be asked, and damaged trust anchors.
fn dns_servers(c: &Config, x: &mut Issues) {
    let mut seen = BTreeMap::new();
    for (i, u) in c.dns.upstreams.iter().enumerate() {
        let Ok(up) = crate::Upstream::parse(u) else { continue };
        let path = format!("dns.upstreams[{i}]");
        // The resolver knows a server by its address.
        if let Some(j) = seen.insert(up.ip, i) {
            x.add(path, format!("the same address as dns.upstreams[{j}]: only one port per server"));
        } else if c.dns.tls
            && let Some(n) = &up.name
            && rustls_pki_types::ServerName::try_from(n.as_str()).is_err()
        {
            x.add(path, format!("no certificate can carry the name \"{n}\" (a port goes before the '#')"));
        }
    }
    if let Some(pem) = &c.dns.tls_ca {
        use rustls_pki_types::pem::PemObject;
        let damaged = |r: Result<rustls_pki_types::CertificateDer<'static>, _>| r.is_ok_and(|d| webpki::anchor_from_trusted_cert(&d).is_err());
        if let Some(i) = rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()).position(damaged) {
            x.add("dns.tls_ca", format!("certificate {} is damaged, or not a certificate", i + 1));
        }
    }
}

// ---- mDNS ------------------------------------------------------------------

fn mdns(c: &Config, x: &mut Issues) {
    let r = &c.mdns.reflect;
    if r.len() > MAX_MDNS_RULES {
        x.add("mdns.reflect", format!("at most {MAX_MDNS_RULES} entries"));
    }
    let paths = entry_paths("mdns.reflect", r.iter().map(|r| r.name.as_str()), 32);
    check_names(x, &paths, r.iter().map(|r| r.name.as_str()), 32, &[]);
    // A network takes part only if its zone lets mDNS reach the router.
    let zone_ok = |x: &mut Issues, path: String, net: &str| {
        let Some(n) = c.network(net) else {
            x.add(path, format!("no network \"{net}\""));
            return;
        };
        if let Some(z) = c.zone(&n.zone)
            && z.input != Policy::Accept
            && !z.allow.contains(&Service::Mdns)
        {
            x.add(path, format!("zone \"{}\" must allow \"mdns\" (zone.{}.allow)", z.name, z.name));
        }
    };
    let mut types = BTreeSet::new();
    for (e, p) in r.iter().zip(&paths) {
        zone_ok(x, format!("{p}.from"), &e.from);
        if e.to.is_empty() {
            x.add(format!("{p}.to"), "at least one network");
        }
        let mut seen = BTreeSet::new();
        for (i, t) in e.to.iter().enumerate() {
            let path = format!("{p}.to[{i}]");
            if *t == e.from {
                x.add(path, "the services are already on that network");
            } else if !seen.insert(t) {
                x.add(path, format!("\"{t}\" is listed twice"));
            } else {
                zone_ok(x, path, t);
            }
        }
        services(x, p, &e.services, e.enabled, &mut types);
    }
    if types.len() > proto_mdns::MAX_SERVICES {
        x.add("mdns.reflect", format!("at most {} service types in all", proto_mdns::MAX_SERVICES));
    }
    mdns_proxy(c, x, &zone_ok);
}

/// An entry's service types: at least one, each valid and listed once;
/// those of enabled entries go into `types`.
fn services(x: &mut Issues, p: &str, list: &[String], enabled: bool, types: &mut BTreeSet<String>) {
    if list.is_empty() {
        x.add(format!("{p}.services"), "at least one service type, e.g. \"_ipp._tcp\"");
    }
    let mut seen = BTreeSet::new();
    for (i, s) in list.iter().enumerate() {
        let path = format!("{p}.services[{i}]");
        match proto_mdns::ServiceType::parse(s) {
            None => x.add(path, "must be a service type like \"_ipp._tcp\" or \"_sleep-proxy._udp\""),
            Some(t) => {
                let t = t.to_string();
                if !seen.insert(t.clone()) {
                    x.add(path, format!("\"{s}\" is listed twice"));
                }
                if enabled {
                    types.insert(t);
                }
            }
        }
    }
}

/// `[[mdns.proxy]]` (docs/mdns.md §9): `from` like a reflector's source;
/// `to` networks or `wireguard`; the domain under a local domain (never
/// forwarded upstream) and one network's alone.
fn mdns_proxy(c: &Config, x: &mut Issues, zone_ok: &dyn Fn(&mut Issues, String, &str)) {
    let r = &c.mdns.proxy;
    if r.len() > MAX_MDNS_RULES {
        x.add("mdns.proxy", format!("at most {MAX_MDNS_RULES} entries"));
    }
    let paths = entry_paths("mdns.proxy", r.iter().map(|r| r.name.as_str()), 32);
    check_names(x, &paths, r.iter().map(|r| r.name.as_str()), 32, &[]);
    let locals = c.local_domains();
    let mut types = BTreeSet::new();
    // Domain → the network whose services it holds (enabled entries).
    let mut owners: Vec<(String, &str)> = Vec::new();
    for (e, p) in r.iter().zip(&paths) {
        zone_ok(x, format!("{p}.from"), &e.from);
        if e.to.is_empty() {
            x.add(format!("{p}.to"), "at least one network or \"wireguard\"");
        }
        let mut seen = BTreeSet::new();
        for (i, t) in e.to.iter().enumerate() {
            let path = format!("{p}.to[{i}]");
            if *t == e.from {
                x.add(path, "the services are already on that network");
            } else if !seen.insert(t) {
                x.add(path, format!("\"{t}\" is listed twice"));
            } else if c.view_index(t).is_none() {
                let wg = if c.wireguard.is_some() { " or \"wireguard\"" } else { "" };
                x.add(path, format!("no network \"{t}\" (a network name{wg})"));
            }
        }
        services(x, p, &e.services, e.enabled, &mut types);
        let dpath = if e.domain.is_some() { format!("{p}.domain") } else { format!("{p}.from") };
        let Some(d) = e.domain_in(c) else { continue };
        if !is_domain(&d) {
            x.add(dpath, "must be a domain name like \"iot.home.arpa\"");
            continue;
        }
        if let Some(why) = special_use(&d).filter(|_| d != "home.arpa") {
            x.add(dpath, why);
            continue;
        }
        let local = locals.iter().any(|l| d == *l || d.strip_suffix(l.as_str()).is_some_and(|r| r.ends_with('.')));
        if !local {
            x.add(dpath, format!("\"{d}\" must be a local domain or under one ({})", locals.join(", ")));
            continue;
        }
        if e.enabled {
            match owners.iter().find(|(o, _)| *o == d) {
                Some((_, net)) if *net != e.from => x.add(
                    dpath,
                    format!("\"{d}\" already holds the services of network \"{net}\": set a domain of its own"),
                ),
                Some(_) => {}
                None => owners.push((d, e.from.as_str())),
            }
        }
    }
    if types.len() > proto_mdns::MAX_SERVICES {
        x.add("mdns.proxy", format!("at most {} service types in all", proto_mdns::MAX_SERVICES));
    }
}

/// One DNS label: 1–63 ASCII letters, digits or `-`, not starting or
/// ending with `-`.
fn is_label(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=63).contains(&b.len())
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
}

/// Why `name` cannot be a local domain or an override: it is or lies under
/// a special-use name the resolver answers itself (`proto_dns::special`,
/// RFC 6761, 6762, 7686) or under `arpa` other than `home.arpa` (RFC 8375).
fn special_use(name: &str) -> Option<&'static str> {
    let under = |d: &str| {
        name.len() >= d.len()
            && name[name.len() - d.len()..].eq_ignore_ascii_case(d)
            && (name.len() == d.len() || name.as_bytes()[name.len() - d.len() - 1] == b'.')
    };
    if ["localhost", "local", "onion", "invalid"].iter().any(|d| under(d)) {
        Some("a special-use name (localhost, local, onion, invalid) the router answers itself")
    } else if under("arpa") && !under("home.arpa") {
        Some("under arpa only home.arpa is for local names")
    } else {
        None
    }
}

pub(crate) fn is_domain(s: &str) -> bool {
    (1..=253).contains(&s.len()) && s.split('.').all(is_label)
}
