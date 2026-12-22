//! Boot arguments (docs/boot-arguments.md) that set config fields: the
//! kernel puts them on top of the stored config at every boot and save
//! ([`apply`]), and the web page marks what they set ([`overrides`]).
//! Arguments without a config field are read in the kernel's `config.rs`
//! with [`arg`] and [`arg_u64`].

use crate::Config;
use alloc::string::String;
use alloc::vec::Vec;

#[cfg(test)]
mod tests;

/// The value of `key=value` in `bootargs`, the first one's.
pub fn arg<'a>(bootargs: &'a str, key: &str) -> Option<&'a str> {
    // `key=value` only: `lan=` must not match `lan_x=`.
    bootargs
        .split_whitespace()
        .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('='))
}

/// [`arg`] as a number; `None` also if it is none.
pub fn arg_u64(bootargs: &str, key: &str) -> Option<u64> {
    arg(bootargs, key).and_then(|v| v.parse().ok())
}

/// The boot arguments `args` on top of `c` (the defaults or the stored
/// config). Invalid values are ignored. `ports`: the names of the ports this
/// machine has.
pub fn apply(c: &mut Config, args: &str, ports: &[&str]) {
    if let Some(net) = arg(args, "lan")
        .and_then(|v| v.parse::<crate::Cidr>().ok())
        .filter(|n| (8..=29).contains(&n.prefix))
        && let Some(lan) = c.networks.first_mut()
    {
        lan.ipv4 = net;
        // Settings tied to the old subnet would point outside the new one.
        if lan
            .dhcp
            .range
            .is_some_and(|[lo, hi]| !net.is_host(lo) || !net.is_host(hi))
        {
            lan.dhcp.range = None;
        }
        lan.dhcp
            .statics
            .retain(|s| net.is_host(s.ip) && s.ip != net.addr);
    }
    match arg_u64(args, "wan_vlan") {
        Some(0) => c.wan.vlan = None,
        Some(v) if v <= u64::from(crate::MAX_VLAN_ID) => c.wan.vlan = Some(v as u16),
        _ => {}
    }
    if let Some(p) = arg_u64(args, "wan_pcp").filter(|&p| p <= 7) {
        c.wan.vlan_pcp = p as u8;
    }
    match arg(args, "wan_mode") {
        Some("pppoe") => c.wan.mode = crate::WanMode::Pppoe,
        Some("dhcp") => c.wan.mode = crate::WanMode::Dhcp,
        Some("static") => c.wan.mode = crate::WanMode::Static,
        _ => {}
    }
    // A static WAN: `wan_ip=a.b.c.d/len wan_gw=a.b.c.d [wan_dns=a,b]`
    // (`wan_dns=` = none). Each replaces its field of a stored
    // `[wan.static]`; without one, address and gateway are both needed.
    let ip = arg(args, "wan_ip").and_then(|v| v.parse::<crate::Cidr>().ok());
    let gw = arg(args, "wan_gw").and_then(|v| v.parse::<core::net::Ipv4Addr>().ok());
    let dns = arg(args, "wan_dns").map(|l| {
        l.split(',')
            .filter_map(|d| d.parse::<core::net::Ipv4Addr>().ok())
            .collect::<Vec<_>>()
    });
    match (&mut c.wan.static_ip, ip, gw) {
        (Some(s), ip, gw) => {
            if let Some(ip) = ip {
                s.ipv4 = ip;
            }
            if let Some(gw) = gw {
                s.gateway = gw;
            }
            if let Some(dns) = dns {
                s.dns = dns;
            }
        }
        (None, Some(ipv4), Some(gateway)) => {
            c.wan.static_ip = Some(crate::WanStatic {
                ipv4,
                gateway,
                dns: dns.unwrap_or_default(),
            })
        }
        _ => {}
    }
    let p = &mut c.wan.pppoe;
    if let Some(u) = arg(args, "pppoe_user") {
        p.username = String::from(u);
    }
    if let Some(pw) = arg(args, "pppoe_pass") {
        p.password = Some(String::from(pw));
    }
    if let Some(v) = arg(args, "pppoe_service") {
        p.service = String::from(v);
    }
    if let Some(v) = arg(args, "pppoe_ac") {
        p.ac_name = String::from(v);
    }
    if let Some(m) = arg_u64(args, "pppoe_mtu").filter(|m| (1280..=1500).contains(m)) {
        p.mtu = m as u16;
    }
    if let Some(e) = arg_u64(args, "pppoe_echo").filter(|e| *e <= 3600) {
        p.lcp_echo_interval = e as u32;
    }
    let s = &mut c.shaping;
    if let Some(r) = arg_u64(args, "shape_up") {
        s.up_kbit = Some(r).filter(|&r| r > 0);
    }
    if let Some(r) = arg_u64(args, "shape_down") {
        s.down_kbit = Some(r).filter(|&r| r > 0);
    }
    if let Some(o) = arg_u64(args, "shape_overhead") {
        s.overhead = o as u32;
    }
    if let Some(ms) = arg_u64(args, "queue_ms") {
        s.queue_ms = ms.min(u32::MAX as u64) as u32;
    }
    if let Some(v) = arg_u64(args, "ack_filter") {
        s.ack_filter = v != 0;
    }
    if let Some(v) = arg_u64(args, "ipv6") {
        c.ipv6.enabled = v != 0;
    }
    // `cpu_clock=0` is not a rate (the kernel's `cpu_clock_off`).
    if let Some(v) = arg_u64(args, "cpu_clock") {
        c.system.cpu_mhz = v as u32;
    }
    if let Some(us) = arg_u64(args, "igb_itr_us") {
        // Every port this machine has, so no entry for a port it lacks.
        let us = us.min(crate::MAX_RX_MODERATION_US as u64) as u32;
        for &name in ports {
            c.ports.entry(String::from(name)).or_default().rx_moderation_us = us;
        }
    }
    if let Some(v) = arg_u64(args, "ecn_up").or(arg_u64(args, "ecn")) {
        s.ecn_up = v != 0;
    }
    if let Some(v) = arg_u64(args, "ecn_down").or(arg_u64(args, "ecn")) {
        s.ecn_down = v != 0;
    }
    match arg(args, "qdisc") {
        Some("cake") => s.qdisc = crate::Qdisc::Cake,
        Some("fq_codel") => s.qdisc = crate::Qdisc::FqCodel,
        Some("codel") => s.qdisc = crate::Qdisc::Codel,
        _ => {}
    }
    match arg(args, "isolation") {
        Some("triple-isolate") => s.isolation = crate::Isolation::Triple,
        Some("dual-srchost") => s.isolation = crate::Isolation::DualSrcHost,
        Some("dual-dsthost") => s.isolation = crate::Isolation::DualDstHost,
        Some("flows") => s.isolation = crate::Isolation::Flows,
        _ => {}
    }
    if arg(args, "mgmt") == Some("wan") {
        c.mgmt.on_wan = true;
    }
    if let Some(list) = arg(args, "ntp") {
        // `ntp=` alone (or `ntp=off`): no SNTP.
        c.time.ntp_servers = list
            .split(',')
            .filter(|n| !n.is_empty() && *n != "off")
            .map(String::from)
            .collect();
    }
    if let Some(v) = arg_u64(args, "ntp_serve") {
        c.time.serve = v != 0;
    }
    if let Some(v) = arg_u64(args, "connection_quality") {
        c.connection_quality.enabled = v != 0;
    }
    if let Some(t) = arg(args, "connection_target").and_then(|v| v.parse().ok()) {
        c.connection_quality.target = t;
    }
    if let Some(t) = arg(args, "connection_target6").and_then(|v| v.parse().ok()) {
        c.connection_quality.target6 = t;
    }
    if let Some(v) = arg_u64(args, "traffic") {
        c.traffic.enabled = v != 0;
    }
    // `dns=1.1.1.1#cloudflare-dns.com,1.0.0.1#cloudflare-dns.com`; `dns=`
    // alone: the WAN lease's servers again. Entries that do not parse are
    // ignored.
    if let Some(list) = arg(args, "dns") {
        c.dns.upstreams = list
            .split(',')
            .filter(|u| crate::Upstream::parse(u).is_ok())
            .map(String::from)
            .collect();
    }
    if let Some(v) = arg_u64(args, "dns_tls") {
        c.dns.tls = v != 0;
    }
    if let Some(v) = arg_u64(args, "dns_prefetch") {
        c.dns.prefetch = v != 0;
    }
    // `fixed` (the lab's negative control) is no setting: see the kernel's `dns()`.
    match arg(args, "dns_order") {
        Some("strict") => c.dns.strict_order = true,
        Some("adaptive") => c.dns.strict_order = false,
        _ => {}
    }
    // Seconds; validated with the rest (at most a week).
    if let Some(v) = arg_u64(args, "dns_stale") {
        c.dns.stale_secs = v.min(crate::MAX_STALE_SECS as u64) as u32;
    }
    // Strict fails closed: servers without a certificate name cannot be
    // used over TLS and are left out, never asked in plain text; with none
    // left, every query gets SERVFAIL.
    if c.dns.tls {
        c.dns.upstreams.retain(|u| crate::Upstream::parse(u).is_ok_and(|u| u.name.is_some()));
    }
}

/// The config fields `args` set on top of `base` ([`apply`], same keys), as
/// (field path, the argument, a password masked): such a field ignores the
/// stored value, so the web form must say so.
pub fn overrides<'a>(base: &Config, args: &'a str, ports: &[&str]) -> Vec<(String, &'a str)> {
    const MAP: &[(&str, &str)] = &[
        ("lan", "network.*.ipv4"),
        ("wan_vlan", "wan.vlan"),
        ("wan_pcp", "wan.vlan_pcp"),
        ("wan_mode", "wan.mode"),
        ("pppoe_user", "wan.pppoe.username"),
        ("pppoe_pass", "wan.pppoe.password"),
        ("pppoe_service", "wan.pppoe.service"),
        ("pppoe_ac", "wan.pppoe.ac_name"),
        ("pppoe_mtu", "wan.pppoe.mtu"),
        ("pppoe_echo", "wan.pppoe.lcp_echo_interval"),
        ("wan_ip", "wan.static.ipv4"),
        ("wan_gw", "wan.static.gateway"),
        ("wan_dns", "wan.static.dns"),
        ("shape_up", "shaping.up_kbit"),
        ("shape_down", "shaping.down_kbit"),
        ("shape_overhead", "shaping.overhead"),
        ("ecn_up", "shaping.ecn_up"),
        ("ecn_down", "shaping.ecn_down"),
        ("ecn", "shaping.ecn_up"),
        ("ecn", "shaping.ecn_down"),
        ("qdisc", "shaping.qdisc"),
        ("isolation", "shaping.isolation"),
        ("queue_ms", "shaping.queue_ms"),
        ("ack_filter", "shaping.ack_filter"),
        ("ntp", "time.ntp_servers"),
        ("ntp_serve", "time.serve"),
        ("connection_quality", "connection_quality.enabled"),
        ("connection_target", "connection_quality.target"),
        ("connection_target6", "connection_quality.target6"),
        ("traffic", "traffic.enabled"),
        ("dns", "dns.upstreams"),
        ("dns_tls", "dns.tls"),
        ("dns_prefetch", "dns.prefetch"),
        ("dns_stale", "dns.stale_secs"),
        ("dns_order", "dns.strict_order"),
        ("ipv6", "ipv6.enabled"),
        ("cpu_clock", "system.cpu_mhz"),
    ];
    let mut v = Vec::new();
    for kv in args.split_whitespace() {
        let key = kv.split('=').next().unwrap_or("");
        for &(k, path) in MAP {
            // ecn= only where no ecn_up= / ecn_down= takes precedence.
            let shadowed = k == "ecn" && arg(args, path.trim_start_matches("shaping.")).is_some();
            // `lan=` sets the first network.
            let path = match base.lan() {
                Some(n) => path.replace('*', &n.name),
                None => String::from(path),
            };
            if k == key && !shadowed && !v.iter().any(|(p, _)| *p == path) {
                v.push((path, if k == "pppoe_pass" { "pppoe_pass=***" } else { kv }));
            }
        }
    }
    if arg(args, "mgmt") == Some("wan") {
        v.push((String::from("mgmt.on_wan"), "mgmt=wan"));
    }
    // `igb_itr_us=` sets every port this machine has (a port it lacks has
    // no field to override).
    if let Some(kv) = args.split_whitespace().find(|kv| kv.split('=').next() == Some("igb_itr_us")) {
        for name in ports {
            v.push((alloc::format!("port.{name}.rx_moderation_us"), kv));
        }
    }
    v
}

/// A command line for logs, `mgmt_pass=` and `pppoe_pass=` values masked. Formats without
/// allocating (the boot report prints it before the heap exists).
pub struct Redacted<'a>(pub &'a str);

impl core::fmt::Display for Redacted<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for (i, kv) in self.0.split_whitespace().enumerate() {
            let kv = if kv.starts_with("mgmt_pass=") {
                "mgmt_pass=***"
            } else if kv.starts_with("pppoe_pass=") {
                "pppoe_pass=***"
            } else {
                kv
            };
            write!(f, "{}{kv}", if i > 0 { " " } else { "" })?;
        }
        Ok(())
    }
}
