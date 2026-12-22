use super::*;
use crate::{Isolation, PORT_NAMES, Qdisc, WanMode, diff_lines, parse};
use alloc::format;
use alloc::string::ToString;
use alloc::vec;

fn with(base: &Config, args: &str) -> Config {
    let mut c = base.clone();
    apply(&mut c, args, &PORT_NAMES[..2]);
    c
}

/// The defaults with `args` on top.
fn on_defaults(args: &str) -> Config {
    with(&Config::default(), args)
}

#[test]
fn arguments_are_whole_words_and_the_first_one_counts() {
    let a = " lan_x=1  lan=2\tlan=3 empty= flag n=007 bad=1x neg=-1";
    assert_eq!(arg(a, "lan"), Some("2"));
    assert_eq!(arg(a, "lan_x"), Some("1"));
    assert_eq!(arg(a, "an"), None, "not the end of another name");
    assert_eq!(arg(a, "empty"), Some(""));
    assert_eq!(arg(a, "flag"), None, "no value");
    assert_eq!(arg_u64(a, "n"), Some(7));
    for k in ["bad", "neg", "empty", "flag", "none"] {
        assert_eq!(arg_u64(a, k), None, "{k}");
    }
    // A value may hold `=` (a password).
    assert_eq!(arg("p=a=b", "p"), Some("a=b"));
}

/// Every argument with a config field: a value, and the fields it changes in
/// the defaults (the masked ones too).
const EVERY: &[(&str, &[&str])] = &[
    ("lan=10.1.2.1/24", &["network.lan.ipv4"]),
    ("wan_vlan=848", &["wan.vlan"]),
    ("wan_pcp=1", &["wan.vlan_pcp"]),
    ("wan_mode=pppoe", &["wan.mode"]),
    ("pppoe_user=u", &["wan.pppoe.username"]),
    ("pppoe_pass=geheim", &["wan.pppoe.password"]),
    ("pppoe_service=s", &["wan.pppoe.service"]),
    ("pppoe_ac=a", &["wan.pppoe.ac_name"]),
    ("pppoe_mtu=1400", &["wan.pppoe.mtu"]),
    ("pppoe_echo=0", &["wan.pppoe.lcp_echo_interval"]),
    ("shape_up=18000", &["shaping.up_kbit"]),
    ("shape_down=90000", &["shaping.down_kbit"]),
    ("shape_overhead=38", &["shaping.overhead"]),
    ("ecn_up=1", &["shaping.ecn_up"]),
    ("ecn_down=0", &["shaping.ecn_down"]),
    ("qdisc=codel", &["shaping.qdisc"]),
    ("isolation=flows", &["shaping.isolation"]),
    ("queue_ms=50", &["shaping.queue_ms"]),
    ("ack_filter=1", &["shaping.ack_filter"]),
    ("ntp=a.example", &["time.ntp_servers"]),
    ("ntp_serve=0", &["time.serve"]),
    ("connection_quality=1", &["connection_quality.enabled"]),
    ("connection_target=9.9.9.9", &["connection_quality.target"]),
    ("connection_target6=2620:fe::fe", &["connection_quality.target6"]),
    ("traffic=1", &["traffic.enabled"]),
    ("dns=9.9.9.9", &["dns.upstreams"]),
    ("dns_tls=1", &["dns.tls"]),
    ("dns_prefetch=0", &["dns.prefetch"]),
    ("dns_stale=60", &["dns.stale_secs"]),
    ("dns_order=strict", &["dns.strict_order"]),
    ("ipv6=0", &["ipv6.enabled"]),
    ("cpu_clock=1000", &["system.cpu_mhz"]),
    ("mgmt=wan", &["mgmt.on_wan"]),
    ("igb_itr_us=100", &["port.wan0.rx_moderation_us", "port.lan0.rx_moderation_us"]),
];

/// The PPPoE fields are written only in that mode: the comparison needs it.
fn comparable(mut c: Config) -> Config {
    c.wan.mode = WanMode::Pppoe;
    c.wan.pppoe.username = format!("{}.", c.wan.pppoe.username);
    c
}

#[test]
fn each_argument_sets_its_field_and_no_other_and_the_form_says_so() {
    let mut base = Config::default();
    // Port entries that are there already: a new one writes all its fields.
    for p in &PORT_NAMES[..2] {
        base.ports.entry(p.to_string()).or_default().tx_moderation_us = 5;
    }
    // The same for this section.
    base.connection_quality.target = "8.8.8.8".parse().unwrap();
    for &(a, fields) in EVERY {
        let c = with(&base, a);
        assert_ne!(c, base, "{a} changes nothing");
        // The form marks exactly these fields.
        let over = overrides(&base, a, &PORT_NAMES[..2]);
        let marked: Vec<&str> = over.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(marked, fields, "{a}");
        // And exactly these differ (the mode by itself, see `comparable`).
        if a.starts_with("wan_mode") {
            assert_eq!(c.wan.mode, WanMode::Pppoe);
            continue;
        }
        let diff = diff_lines(&comparable(base.clone()), &comparable(c));
        assert!(!diff.is_empty(), "{a}: no field differs");
        for l in &diff {
            let path = l[2..].split(" = ").next().unwrap();
            assert!(fields.iter().any(|f| path.starts_with(f)), "{a} also changes {path}: {diff:?}");
        }
    }
}

#[test]
fn a_stored_config_keeps_what_no_argument_names() {
    let stored = with(&Config::default(), "wan_vlan=848 shape_up=18000 dns=9.9.9.9 ntp=a.example ipv6=0");
    assert_eq!(with(&stored, ""), stored);
    // Arguments without a config field, or that only look like one.
    assert_eq!(with(&stored, "heap=list cores=1 mgmt=lan mgmt_pass=x wan_vlan_x=5 lan qdiscs=codel"), stored);
    // Back to the defaults, one field at a time.
    let c = with(&stored, "wan_vlan=0 shape_up=0 dns= ntp=off ipv6=1");
    assert_eq!((c.wan.vlan, c.shaping.up_kbit, c.ipv6.enabled), (None, None, true));
    assert!(c.dns.upstreams.is_empty() && c.time.ntp_servers.is_empty());
}

#[test]
fn invalid_values_are_ignored() {
    let base = Config::default();
    for a in [
        "lan=10.1.2.1", "lan=10.1.2.1/7", "lan=10.1.2.1/30", "lan=x/24", "lan=",
        "wan_vlan=4095", "wan_vlan=x", "wan_pcp=8", "wan_mode=bridge", "wan_mode=",
        "pppoe_mtu=1279", "pppoe_mtu=1501", "pppoe_echo=3601", "shape_up=fast", "shape_down=-1",
        "qdisc=fifo", "isolation=none", "ecn=yes", "dns_order=fixed", "ipv6=on", "igb_itr_us=x",
        "dns=nonsense,also#bad", "mgmt=yes", "connection_quality=on", "connection_target=example.org",
        // Half a static WAN.
        "wan_ip=192.0.2.2/24", "wan_gw=192.0.2.1", "wan_dns=9.9.9.9",
    ] {
        assert_eq!(with(&base, a), base, "{a}");
    }
    // The limits themselves are in.
    for (a, m) in [("pppoe_mtu=1280", 1280), ("pppoe_mtu=1500", 1500)] {
        assert_eq!(on_defaults(a).wan.pppoe.mtu, m);
    }
    assert_eq!(on_defaults("wan_vlan=4094").wan.vlan, Some(4094));
    // Too large: the largest.
    let c = on_defaults("dns_stale=99999999999 igb_itr_us=100000 queue_ms=99999999999");
    assert_eq!(c.dns.stale_secs, crate::MAX_STALE_SECS);
    assert_eq!(c.ports["lan0"].rx_moderation_us, crate::MAX_RX_MODERATION_US);
    assert_eq!(c.shaping.queue_ms, u32::MAX);
}

#[test]
fn a_new_lan_drops_what_only_fits_the_old_one() {
    let stored = parse(
        r#"
[[network]]
name = "home"
ipv4 = "10.10.0.1/24"
[network.dhcp]
range = ["10.10.0.50", "10.10.0.150"]
[[network.dhcp.static]]
mac = "52:54:00:00:00:05"
ip = "10.10.0.10"
[[network.dhcp.static]]
mac = "52:54:00:00:00:06"
ip = "10.10.0.200"
[[network]]
name = "guest"
vlan = 20
ipv4 = "10.20.0.1/24"
"#,
    )
    .unwrap();
    // Elsewhere: range and reservations go, the other network stays.
    let c = with(&stored, "lan=192.168.7.1/24");
    let lan = &c.networks[0];
    assert_eq!((lan.name.as_str(), lan.ipv4.to_string()), ("home", "192.168.7.1/24".into()));
    assert_eq!((lan.dhcp.range, lan.dhcp.statics.len()), (None, 0));
    assert_eq!(c.networks[1], stored.networks[1]);
    assert!(c.validate().is_ok(), "{:?}", c.validate());
    // The same subnet, the router on a reserved address: only that one goes.
    let c = with(&stored, "lan=10.10.0.10/24");
    assert_eq!(c.networks[0].dhcp.range, stored.networks[0].dhcp.range);
    let kept: Vec<_> = c.networks[0].dhcp.statics.iter().map(|s| s.ip.octets()[3]).collect();
    assert_eq!(kept, [200]);
    // Smaller: the range's end and one reservation are outside.
    let c = with(&stored, "lan=10.10.0.1/25");
    assert_eq!((c.networks[0].dhcp.range, c.networks[0].dhcp.statics.len()), (None, 1));
    // The form names the network as stored.
    assert_eq!(overrides(&stored, "lan=10.10.0.1/25", &[]), [("network.home.ipv4".to_string(), "lan=10.10.0.1/25")]);
}

#[test]
fn static_wan_from_arguments() {
    let ip = |s: &str| s.parse::<core::net::Ipv4Addr>().unwrap();
    let c = on_defaults("wan_mode=static wan_ip=192.0.2.2/24 wan_gw=192.0.2.1 wan_dns=9.9.9.9,x,1.1.1.1");
    let s = c.wan.static_ip.as_ref().unwrap();
    assert_eq!((c.wan.mode, s.ipv4.to_string(), s.gateway), (WanMode::Static, "192.0.2.2/24".into(), ip("192.0.2.1")));
    assert_eq!(s.dns, [ip("9.9.9.9"), ip("1.1.1.1")]);
    // On a stored one each replaces its own field.
    let d = with(&c, "wan_gw=192.0.2.254");
    let t = d.wan.static_ip.as_ref().unwrap();
    assert_eq!((t.ipv4, t.gateway, &t.dns), (s.ipv4, ip("192.0.2.254"), &s.dns));
    let d = with(&c, "wan_dns= wan_ip=192.0.2.9/25");
    let t = d.wan.static_ip.as_ref().unwrap();
    assert_eq!((t.ipv4.to_string(), t.gateway, t.dns.len()), ("192.0.2.9/25".into(), s.gateway, 0));
}

#[test]
fn ecn_sets_both_directions_but_its_own_arguments_win() {
    let c = on_defaults("ecn=1");
    assert!(c.shaping.ecn_up && c.shaping.ecn_down);
    // In any order.
    for a in ["ecn=1 ecn_up=0", "ecn_up=0 ecn=1"] {
        let c = on_defaults(a);
        assert_eq!((c.shaping.ecn_up, c.shaping.ecn_down), (false, true), "{a}");
        let mut over = overrides(&Config::default(), a, &[]);
        over.sort();
        let want = [("shaping.ecn_down".to_string(), "ecn=1"), ("shaping.ecn_up".to_string(), "ecn_up=0")];
        assert_eq!(over, want, "{a}");
    }
}

#[test]
fn named_choices() {
    for (v, q) in [("cake", Qdisc::Cake), ("fq_codel", Qdisc::FqCodel), ("codel", Qdisc::Codel)] {
        assert_eq!(with(&on_defaults("qdisc=codel"), &format!("qdisc={v}")).shaping.qdisc, q);
    }
    for (v, i) in [
        ("triple-isolate", Isolation::Triple),
        ("dual-srchost", Isolation::DualSrcHost),
        ("dual-dsthost", Isolation::DualDstHost),
        ("flows", Isolation::Flows),
    ] {
        assert_eq!(with(&on_defaults("isolation=flows"), &format!("isolation={v}")).shaping.isolation, i);
    }
    let pppoe = on_defaults("wan_mode=pppoe");
    assert_eq!(with(&pppoe, "wan_mode=dhcp").wan.mode, WanMode::Dhcp);
    assert!(!with(&on_defaults("dns_order=strict"), "dns_order=adaptive").dns.strict_order);
}

#[test]
fn dns_over_tls_never_falls_back_to_servers_without_a_name() {
    // They cannot be checked: left out, not asked in plain text.
    let named = "1.1.1.1#cloudflare-dns.com";
    let c = on_defaults(&format!("dns={named},9.9.9.9 dns_tls=1"));
    assert_eq!((c.dns.tls, c.dns.upstreams), (true, vec![named.to_string()]));
    // Also with TLS on in the stored config and the servers from here.
    let stored = on_defaults("dns_tls=1");
    let c = with(&stored, "dns=9.9.9.9");
    assert!(c.dns.tls && c.dns.upstreams.is_empty());
    // Without TLS both stay.
    assert_eq!(on_defaults(&format!("dns={named},9.9.9.9")).dns.upstreams.len(), 2);
}

#[test]
fn port_settings_only_for_the_ports_there_are() {
    for n in [1, 4] {
        let mut c = Config::default();
        apply(&mut c, "igb_itr_us=50", &PORT_NAMES[..n]);
        let mut names: Vec<&str> = c.ports.keys().map(String::as_str).collect();
        names.sort_by_key(|p| PORT_NAMES.iter().position(|q| q == p));
        assert_eq!(names, PORT_NAMES[..n]);
        assert!(c.ports.values().all(|p| p.rx_moderation_us == 50));
        assert_eq!(overrides(&c, "igb_itr_us=50", &PORT_NAMES[..n]).len(), n);
    }
}

#[test]
fn passwords_are_never_shown() {
    let a = "cores=1  pppoe_user=u pppoe_pass=geheim mgmt_pass=geheim2 lan=10.1.2.1/24";
    assert_eq!(Redacted(a).to_string(), "cores=1 pppoe_user=u pppoe_pass=*** mgmt_pass=*** lan=10.1.2.1/24");
    let over = overrides(&Config::default(), a, &PORT_NAMES);
    assert!(over.contains(&("wan.pppoe.password".to_string(), "pppoe_pass=***")));
    assert!(!format!("{over:?}").contains("geheim"));
}
