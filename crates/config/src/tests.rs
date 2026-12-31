use crate::*;
use alloc::string::String;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

const FULL: &str = r#"
version = 2

[[network]]
name = "lan"
ipv4 = "10.10.0.1/24"

[network.dhcp]
range = ["10.10.0.50", "10.10.0.150"]
lease_secs = 3600

[[network.dhcp.static]]
mac = "52:54:00:00:00:05"
ip = "10.10.0.10"
hostname = "nas"

[[network.dhcp.static]]
mac = "AA:BB:CC:DD:EE:01"
ip = "10.10.0.60"

[dns]
domain = "home.lan"
cache_entries = 1000
rebind_protection = false

[shaping]
up_kbit = 18000
down_kbit = 90000
overhead = 20
ecn_up = true
ecn_down = false
qdisc = "fq_codel"
isolation = "dual-dsthost"

[mgmt]
on_wan = true

[time]
ntp_servers = ["ntp.isp.example", "192.0.2.123"]

[wan]
vlan = 848
vlan_pcp = 1
"#;

fn ip(a: u8, b: u8, c: u8, d: u8) -> core::net::Ipv4Addr {
    core::net::Ipv4Addr::new(a, b, c, d)
}

/// A one-network document (the LAN on `ipv4`), then `rest`.
fn lan_doc(ipv4: &str, rest: &str) -> String {
    alloc::format!("[[network]]\nname = \"lan\"\nipv4 = \"{ipv4}\"\n{rest}")
}

fn paths(e: Error) -> Vec<String> {
    match e {
        Error::Invalid(v) => v.into_iter().map(|i| i.path).collect(),
        other => panic!("expected Invalid, got {other:?}"),
    }
}

/// Issue paths, none if the config is valid.
fn issues(f: impl FnOnce(&mut Config)) -> Vec<String> {
    let mut c = Config::default();
    f(&mut c);
    parse(&c.to_toml()).err().map(paths).unwrap_or_default()
}

fn invalid(f: impl FnOnce(&mut Config)) -> Vec<String> {
    let mut c = Config::default();
    f(&mut c);
    paths(parse(&c.to_toml()).unwrap_err())
}

#[test]
fn full_document_parses() {
    let c = parse(FULL).unwrap();
    assert_eq!(c.networks[0].ipv4, Cidr::new(ip(10, 10, 0, 1), 24));
    assert_eq!(c.dns.domain, "home.lan");
    assert_eq!(c.networks[0].dhcp_range(), (ip(10, 10, 0, 50), ip(10, 10, 0, 150)));
    assert_eq!(c.networks[0].dhcp.lease_secs, 3600);
    assert_eq!(
        c.networks[0].dhcp.statics,
        vec![
            StaticLease {
                mac: Mac([0x52, 0x54, 0, 0, 0, 5]),
                ip: ip(10, 10, 0, 10),
                hostname: Some("nas".into())
            },
            StaticLease {
                mac: Mac([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 1]),
                ip: ip(10, 10, 0, 60),
                hostname: None
            },
        ]
    );
    assert_eq!(
        c.dns,
        Dns {
            cache_entries: 1000,
            rebind_protection: false,
            domain: "home.lan".into(),
            hosts: vec![],
            ..Dns::default()
        }
    );
    assert_eq!(
        c.shaping,
        Shaping {
            up_kbit: Some(18000),
            down_kbit: Some(90000),
            overhead: 20,
            ecn_up: true,
            ecn_down: false,
            qdisc: Qdisc::FqCodel,
            isolation: Isolation::DualDstHost,
            queue_ms: DEFAULT_QUEUE_MS,
            ack_filter: false,
        }
    );
    assert!(c.mgmt.on_wan);
    assert_eq!(c.time.ntp_servers, ["ntp.isp.example", "192.0.2.123"]);
    assert_eq!(
        c.wan,
        Wan {
            vlan: Some(848),
            vlan_pcp: 1,
            ..Wan::default()
        }
    );
}

#[test]
fn round_trips() {
    for c in [Config::default(), parse(FULL).unwrap()] {
        let text = c.to_toml();
        assert!(!text.is_empty());
        assert_eq!(parse(&text).unwrap(), c, "{text}");
    }
    // Canonical form: MACs lower case.
    assert!(
        parse(FULL)
            .unwrap()
            .to_toml()
            .contains("\"aa:bb:cc:dd:ee:01\"")
    );
}

#[test]
fn defaults_are_valid_and_match_the_kernel() {
    let c = Config::default();
    assert_eq!(c.validate(), Ok(()));
    assert_eq!(c.networks[0].ipv4.to_string(), "192.168.1.1/24");
    assert_eq!(
        c.networks[0].dhcp_range(),
        (ip(192, 168, 1, 100), ip(192, 168, 1, 199))
    );
    assert_eq!(c.networks[0].dhcp.lease_secs, 43200);
    assert_eq!((c.shaping.ecn_up, c.shaping.ecn_down), (false, true));
    assert_eq!(
        (c.shaping.qdisc, c.shaping.isolation),
        (Qdisc::Cake, Isolation::Triple)
    );
    assert_eq!(
        c.dns,
        Dns {
            cache_entries: 4096,
            rebind_protection: true,
            domain: "home.arpa".into(),
            hosts: vec![],
            ..Dns::default()
        }
    );
    assert!(!c.mgmt.on_wan);
    assert_eq!(c.time.ntp_servers, ["pool.ntp.org"]);
}

#[test]
fn sparse_files_fill_in_defaults() {
    assert_eq!(parse("").unwrap(), Config::default());
    let c = parse("[shaping]\nup_kbit = 18000\n").unwrap();
    assert_eq!(c.shaping.up_kbit, Some(18000));
    assert_eq!(c.shaping.down_kbit, None);
    assert_eq!(c.networks, Config::default().networks);
    let c = parse(&lan_doc("10.0.0.1/16", "")).unwrap();
    assert_eq!(c.dns.domain, "home.arpa");
    assert_eq!(c.networks[0].dhcp_range(), (ip(10, 0, 0, 100), ip(10, 0, 0, 199)));
}

#[test]
fn derived_range_in_small_subnets() {
    let mut l = Network {
        ipv4: Cidr::new(ip(10, 0, 0, 1), 29), // hosts .1–.6
        ..Network::default()
    };
    assert_eq!(l.dhcp_range(), (ip(10, 0, 0, 2), ip(10, 0, 0, 6)));
    l.ipv4 = Cidr::new(ip(10, 0, 0, 129), 25); // .128/25: hosts .129–.254
    assert_eq!(l.dhcp_range(), (ip(10, 0, 0, 130), ip(10, 0, 0, 254)));
}

#[test]
fn syntax_errors_name_the_line() {
    let e = parse("[[network]]\nipv4 = 10.10.0.1\n").unwrap_err();
    let Error::Syntax(m) = &e else {
        panic!("{e:?}")
    };
    assert!(m.contains("line 2"), "{m}");

    let e = parse(&FULL.replace("domain", "domian")).unwrap_err();
    let m = e.to_string();
    assert!(
        m.contains("unknown field `domian`") && m.contains("line 22"),
        "{m}"
    );

    let e = parse(&lan_doc("10.10.0.1", "")).unwrap_err();
    assert!(e.to_string().contains("expected a.b.c.d/len"), "{e}");
    let e =
        parse(&lan_doc("192.168.1.1/24", "[[network.dhcp.static]]\nmac = \"52:54:00:00:05\"\nip = \"192.168.1.5\"\n")).unwrap_err();
    assert!(e.to_string().contains("six bytes"), "{e}");
    let e = parse("[shaping]\nqdisc = \"pfifo\"\n").unwrap_err();
    assert!(matches!(e, Error::Syntax(_)), "{e:?}");
    // Negative rate: not representable in u64.
    assert!(matches!(
        parse("[shaping]\nup_kbit = -5\n"),
        Err(Error::Syntax(_))
    ));
    // Reservations need mac and ip.
    assert!(matches!(
        parse(&lan_doc("192.168.1.1/24", "[[network.dhcp.static]]\nip = \"192.168.1.5\"\n")),
        Err(Error::Syntax(_))
    ));
}

#[test]
fn size_and_version_limits() {
    let big = "#".repeat(MAX_LEN + 1);
    assert_eq!(parse(&big), Err(Error::TooLarge { len: MAX_LEN + 1 }));
    let max = "#".repeat(MAX_LEN);
    assert!(parse(&max).is_ok());

    // A newer document is reported as newer, even with fields we don't know.
    let newer = "version = 3\n[firewall]\nzones = []\n";
    assert_eq!(parse(newer), Err(Error::NewerVersion(3)));
    assert_eq!(paths(parse("version = 0\n").unwrap_err()), ["version"]);
    // Version 1 is no longer read, with or without its version line.
    assert_eq!(parse("version = 1\n[lan]\nipv4 = \"10.0.0.1/16\"\n"), Err(Error::OldVersion(1)));
    assert_eq!(parse("[lan]\ndomain = \"x\"\n"), Err(Error::OldVersion(1)));
    assert_eq!(parse(&lan_doc("10.0.0.1/24", "")).map(|_| ()).err(), None);
    assert!(parse("version = 1\n").unwrap_err().to_string().contains("[[network]]"));
    assert!(matches!(parse("version = 2\n[lan]\nipv4 = \"10.0.0.1/24\"\n"), Err(Error::Syntax(_))));
    // Missing version = current.
    assert_eq!(
        parse("[dns]\ncache_entries = 100\n").unwrap().version,
        VERSION
    );
}

#[test]
fn lan_checks() {
    assert_eq!(invalid(|c| c.networks[0].ipv4.prefix = 30), ["network.lan.ipv4"]);
    assert_eq!(invalid(|c| c.networks[0].ipv4.prefix = 7), ["network.lan.ipv4"]);
    assert_eq!(
        invalid(|c| c.networks[0].ipv4.addr = ip(192, 168, 1, 0)),
        ["network.lan.ipv4"]
    );
    assert_eq!(
        invalid(|c| c.networks[0].ipv4.addr = ip(192, 168, 1, 255)),
        ["network.lan.ipv4"]
    );
    for bad in [
        "",
        "-lan",
        "lan-",
        "my_lan",
        "a..b",
        "lan.",
        &"x".repeat(64),
    ] {
        assert_eq!(
            invalid(|c| c.dns.domain = bad.into()),
            ["dns.domain"],
            "{bad:?}"
        );
    }
    assert!(parse("[dns]\ndomain = \"home.example-1.lan\"\n").is_ok());
    // Special-use names (proto_dns::special), and arpa but home.arpa.
    for bad in ["localhost", "local", "Home.Local", "onion", "x.invalid", "ip6.arpa", "10.in-addr.arpa", "arpa"] {
        assert_eq!(invalid(|c| c.dns.domain = bad.into()), ["dns.domain"], "{bad:?}");
        assert_eq!(invalid(|c| c.networks[0].domain = Some(bad.into())), ["network.lan.domain"], "{bad:?}");
    }
    for good in ["home.arpa", "iot.home.arpa", "home.test", "notlocal", "localhost-lab.lan"] {
        assert!(issues(|c| c.dns.domain = good.into()).is_empty(), "{good:?}");
    }
}

#[test]
fn dhcp_checks() {
    let r = |lo, hi| move |c: &mut Config| c.networks[0].dhcp.range = Some([lo, hi]);
    assert_eq!(
        invalid(r(ip(192, 168, 0, 10), ip(192, 168, 1, 20))),
        ["network.lan.dhcp.range[0]"]
    );
    assert_eq!(
        invalid(r(ip(192, 168, 1, 10), ip(192, 168, 1, 255))),
        ["network.lan.dhcp.range[1]"]
    );
    assert_eq!(
        invalid(r(ip(192, 168, 1, 50), ip(192, 168, 1, 40))),
        ["network.lan.dhcp.range"]
    );
    // At most MAX_DHCP_POOL addresses (a /16 network: 4096 fit, 4097 do not).
    let wide = |lo, hi| {
        move |c: &mut Config| {
            c.networks[0].ipv4 = "10.0.0.1/16".parse().unwrap();
            c.networks[0].dhcp.range = Some([lo, hi]);
        }
    };
    assert_eq!(issues(wide(ip(10, 0, 0, 100), ip(10, 0, 16, 99))), Vec::<String>::new());
    assert_eq!(invalid(wide(ip(10, 0, 0, 100), ip(10, 0, 16, 100))), ["network.lan.dhcp.range"]);
    assert_eq!(
        invalid(|c| c.networks[0].dhcp.lease_secs = 59),
        ["network.lan.dhcp.lease_secs"]
    );
    assert_eq!(
        invalid(|c| c.networks[0].dhcp.lease_secs = 31 * 86400),
        ["network.lan.dhcp.lease_secs"]
    );

    // A changed subnet must carry the range along: the derived one does.
    let c = parse(&lan_doc("10.1.2.1/24", "")).unwrap();
    assert_eq!(c.networks[0].dhcp_range().0, ip(10, 1, 2, 100));
}

#[test]
fn reservation_checks() {
    let s = |mac: [u8; 6], ip, name: Option<&str>| StaticLease {
        mac: Mac(mac),
        ip,
        hostname: name.map(Into::into),
    };
    let m1 = [0x52, 0x54, 0, 0, 0, 1];
    let m2 = [0x52, 0x54, 0, 0, 0, 2];
    let with = |v: Vec<StaticLease>| move |c: &mut Config| c.networks[0].dhcp.statics = v;

    // A valid pair, one inside the dynamic range (allowed: the server skips it).
    let mut c = Config::default();
    c.networks[0].dhcp.statics = vec![
        s(m1, ip(192, 168, 1, 10), Some("nas")),
        s(m2, ip(192, 168, 1, 150), Some("tv")),
    ];
    assert_eq!(parse(&c.to_toml()).unwrap(), c);

    assert_eq!(
        invalid(with(vec![s([0; 6], ip(192, 168, 1, 10), None)])),
        ["network.lan.dhcp.static[0].mac"]
    );
    assert_eq!(
        invalid(with(vec![s([1, 0, 0, 0, 0, 1], ip(192, 168, 1, 10), None)])),
        ["network.lan.dhcp.static[0].mac"]
    );
    assert_eq!(
        invalid(with(vec![s(m1, ip(10, 0, 0, 10), None)])),
        ["network.lan.dhcp.static[0].ip"]
    );
    assert_eq!(
        invalid(with(vec![s(m1, ip(192, 168, 1, 1), None)])),
        ["network.lan.dhcp.static[0].ip"]
    );
    assert_eq!(
        invalid(with(vec![s(m1, ip(192, 168, 1, 255), None)])),
        ["network.lan.dhcp.static[0].ip"]
    );
    assert_eq!(
        invalid(with(vec![
            s(m1, ip(192, 168, 1, 10), None),
            s(m1, ip(192, 168, 1, 11), None)
        ])),
        ["network.lan.dhcp.static[1].mac"]
    );
    assert_eq!(
        invalid(with(vec![
            s(m1, ip(192, 168, 1, 10), None),
            s(m2, ip(192, 168, 1, 10), None)
        ])),
        ["network.lan.dhcp.static[1].ip"]
    );
    assert_eq!(
        invalid(with(vec![
            s(m1, ip(192, 168, 1, 10), Some("NAS")),
            s(m2, ip(192, 168, 1, 11), Some("nas"))
        ])),
        ["network.lan.dhcp.static[1].hostname"]
    );
    assert_eq!(
        invalid(with(vec![s(m1, ip(192, 168, 1, 10), Some("my nas"))])),
        ["network.lan.dhcp.static[0].hostname"]
    );
    assert_eq!(
        invalid(with(vec![s(m1, ip(192, 168, 1, 10), Some("nas.lan"))])),
        ["network.lan.dhcp.static[0].hostname"]
    );

    // Too many.
    let many = (0..=validate::MAX_STATICS as u32)
        .map(|i| {
            let b = i.to_be_bytes();
            s(
                [0x02, 0, b[0], b[1], b[2], b[3]],
                ip(10, 0, b[2], b[3]),
                None,
            )
        })
        .collect::<Vec<_>>();
    let mut c = Config::default();
    c.networks[0].ipv4 = Cidr::new(ip(10, 0, 0, 1), 8);
    c.networks[0].dhcp.statics = many;
    let p = c
        .validate()
        .unwrap_err()
        .into_iter()
        .map(|i| i.path)
        .collect::<Vec<_>>();
    assert!(p.contains(&"network".into()), "{p:?}");
}

#[test]
fn shaping_and_dns_checks() {
    assert_eq!(
        invalid(|c| c.shaping.up_kbit = Some(10)),
        ["shaping.up_kbit"]
    );
    assert_eq!(
        invalid(|c| c.shaping.down_kbit = Some(20_000_000)),
        ["shaping.down_kbit"]
    );
    assert_eq!(invalid(|c| c.shaping.overhead = 300), ["shaping.overhead"]);
    assert_eq!(invalid(|c| c.shaping.queue_ms = 5), ["shaping.queue_ms"]);
    assert_eq!(invalid(|c| c.shaping.queue_ms = 1001), ["shaping.queue_ms"]);
    for ok in [0, 10, 1000] {
        let mut c = Config::default();
        c.shaping.queue_ms = ok;
        assert_eq!(c.validate(), Ok(()), "queue_ms {ok}");
    }
    assert_eq!(invalid(|c| c.dns.cache_entries = 0), ["dns.cache_entries"]);
    let c = parse("[shaping]\nqdisc = \"codel\"\nisolation = \"flows\"\n").unwrap();
    assert_eq!(
        (c.shaping.qdisc, c.shaping.isolation),
        (Qdisc::Codel, Isolation::Flows)
    );
}

#[test]
fn dns_strict_order_is_off_by_default() {
    let c = parse("version = 2\n").unwrap();
    assert!(!c.dns.strict_order);
    assert!(!c.to_toml().contains("strict_order"), "the default is written as nothing");
    let on = parse("version = 2\n[dns]\nstrict_order = true\n").unwrap();
    assert!(on.dns.strict_order);
    assert!(on.to_toml().contains("strict_order = true"));
}

#[test]
fn dns_prefetch_is_on_by_default() {
    let c = Config::default();
    assert!(c.dns.prefetch);
    assert!(!c.to_toml().contains("prefetch"), "the default is written as nothing");
    let off = parse("version = 2\n[dns]\nprefetch = false\n").unwrap();
    assert!(!off.dns.prefetch);
    let toml = off.to_toml();
    assert!(toml.contains("prefetch = false"), "{toml}");
    assert_eq!(parse(&toml).unwrap(), off);
}

#[test]
fn dns_serve_stale_window() {
    let c = Config::default();
    assert_eq!(c.dns.stale_secs, 86_400);
    assert!(!c.to_toml().contains("stale"), "the default is written as nothing");
    let off = parse("version = 2\n[dns]\nstale_secs = 0\n").unwrap();
    assert_eq!(off.dns.stale_secs, 0);
    assert_eq!(parse(&off.to_toml()).unwrap(), off);
    assert_eq!(invalid(|c| c.dns.stale_secs = 604_801), ["dns.stale_secs"]);
    assert!(issues(|c| c.dns.stale_secs = 604_800).is_empty());
}

#[test]
fn dns_block() {
    let c = Config::default();
    assert!(!c.to_toml().contains("block"), "the default is written as nothing");
    let doc = "version = 2\n[dns.block]\nreply = \"nxdomain\"\nallow = [\"s.youtube.com\"]\ndeny = [\"ads.example.com\", \"under_score.example.\"]\n";
    let b = parse(doc).unwrap();
    assert_eq!(b.dns.block.reply, BlockReply::Nxdomain);
    assert_eq!((b.dns.block.allow.len(), b.dns.block.deny.len()), (1, 2));
    assert_eq!(parse(&b.to_toml()).unwrap(), b);
    assert!(parse("version = 2\n[dns.block]\nreply = \"refused\"\n").is_err());
    assert!(parse("version = 2\n[dns.block]\nurl = \"x\"\n").is_err());
    let set = |allow: &[&str], deny: &[&str]| {
        let (allow, deny): (Vec<String>, Vec<String>) =
            (allow.iter().map(|s| (*s).into()).collect(), deny.iter().map(|s| (*s).into()).collect());
        move |c: &mut Config| {
            c.dns.block.allow = allow;
            c.dns.block.deny = deny;
        }
    };
    assert_eq!(invalid(set(&[], &["com"])), ["dns.block.deny[0]"]);
    assert_eq!(invalid(set(&["1.2.3.4"], &[])), ["dns.block.allow[0]"]);
    assert_eq!(invalid(set(&[], &["a b.example"])), ["dns.block.deny[0]"]);
    assert_eq!(invalid(set(&[], &["x.example", "X.example."])), ["dns.block.deny[1]"]);
    assert_eq!(invalid(set(&["x.example"], &["x.example"])), ["dns.block.deny[0]"]);
    let many: Vec<String> = (0..1025).map(|i| alloc::format!("n{i}.example")).collect();
    assert_eq!(invalid(move |c| c.dns.block.deny = many), ["dns.block.deny"]);
    assert!(issues(set(&["ok.example"], &["a.example", "b.example"])).is_empty());
}

#[test]
fn dns_blocklists() {
    let doc = "version = 2\n[dns.block]\nrefresh_hours = 6\n[[dns.blocklist]]\nurl = \"https://big.oisd.nl/domainswild2\"\n\
               [[dns.blocklist]]\nurl = \"https://lists.example/x.txt\"\nnetworks = [\"lan\"]\n";
    let b = parse(doc).unwrap();
    assert_eq!((b.dns.block.refresh_hours, b.dns.blocklists.len()), (6, 2));
    assert_eq!(parse(&b.to_toml()).unwrap(), b);
    assert!(issues(|c| c.dns = b.dns.clone()).is_empty());
    assert_eq!(b.blocklists(), [(String::from("https://big.oisd.nl/domainswild2"), None), (String::from("https://lists.example/x.txt"), Some(1))]);
    let list = |url: &str, nets: &[&str]| crate::DnsBlocklist { url: url.into(), networks: nets.iter().map(|s| (*s).into()).collect() };
    assert_eq!(invalid(|c| c.dns.blocklists = alloc::vec![list("http://a.example/l", &[])]), ["dns.blocklist[0].url"]);
    assert_eq!(invalid(|c| c.dns.blocklists = alloc::vec![list("https://u@a.example/l", &[])]), ["dns.blocklist[0].url"]);
    assert_eq!(invalid(|c| c.dns.blocklists = alloc::vec![list("https://a.example/l", &["nope"])]), ["dns.blocklist[0].networks[0]"]);
    assert_eq!(
        invalid(|c| c.dns.blocklists = alloc::vec![list("https://a.example/l", &[]), list("HTTPS://A.example/l", &[])]),
        ["dns.blocklist[1].url"]
    );
    let long = alloc::format!("https://a.example/{}", "x".repeat(600));
    assert_eq!(invalid(move |c| c.dns.blocklists = alloc::vec![list(&long, &[])]), ["dns.blocklist[0].url"]);
    let many = (0..16).map(|i| list(&alloc::format!("https://a.example/{i}"), &[])).collect();
    assert_eq!(invalid(move |c| c.dns.blocklists = many), ["dns.blocklist"]);
    assert_eq!(invalid(|c| c.dns.block.refresh_hours = 0), ["dns.block.refresh_hours"]);
}

#[test]
fn dns_upstreams_and_tls() {
    // Cloudflare over TLS, as written by hand.
    let c = parse(
        "version = 2\n[dns]\ntls = true\nupstreams = [\"1.1.1.1#cloudflare-dns.com\", \"1.0.0.1:853#Cloudflare-DNS.com\"]\n",
    )
    .unwrap();
    let ups = c.dns.upstream_list();
    assert_eq!(ups.len(), 2);
    assert_eq!((ups[0].ip, ups[0].port(true), ups[0].name.as_deref()), (core::net::IpAddr::V4(ip(1, 1, 1, 1)), 853, Some("cloudflare-dns.com")));
    assert_eq!((ups[1].port, ups[1].name.as_deref()), (Some(853), Some("cloudflare-dns.com")), "names lowercased");
    assert_eq!(alloc::format!("{}", ups[1]), "1.0.0.1:853#cloudflare-dns.com");
    assert!(c.unsupported().is_empty(), "implemented: {:?}", c.unsupported());
    assert!(c.to_toml().contains("tls = true"));
    assert_eq!(parse(&c.to_toml()).unwrap(), c, "round trip");
    let json = c.to_json();
    assert_eq!(parse_json(&json).unwrap(), c, "JSON round trip");
    // Plain upstreams: any port, a name allowed (used once TLS is on).
    let plain = parse("version = 2\n[dns]\nupstreams = [\"9.9.9.9\", \"192.168.1.53:5353\", \"8.8.8.8#dns.google\"]\n").unwrap();
    assert_eq!(plain.dns.upstream_list()[1].port(false), 5353);
    assert_eq!(plain.dns.upstream_list()[0].port(false), 53);
    // Defaults: the lease's servers, written as nothing.
    assert!(!Config::default().to_toml().contains("upstreams"));

    let set = |ups: &[&str], tls: bool| {
        issues(|c| {
            c.dns.upstreams = ups.iter().map(|s| String::from(*s)).collect();
            c.dns.tls = tls;
        })
    };
    assert_eq!(set(&["1.1.1.1"], true), ["dns.upstreams[0]"], "TLS needs the certificate name");
    assert_eq!(set(&[], true), ["dns.upstreams"], "TLS needs servers");
    assert_eq!(set(&["1.1.1"], false), ["dns.upstreams[0]"]);
    assert_eq!(set(&["0.0.0.0"], false), ["dns.upstreams[0]"]);
    assert_eq!(set(&["127.0.0.1"], false), ["dns.upstreams[0]"]);
    assert_eq!(set(&["1.1.1.1:0"], false), ["dns.upstreams[0]"]);
    assert_eq!(set(&["1.1.1.1#bad name"], false), ["dns.upstreams[0]"]);
    assert_eq!(set(&["1.1.1.1#a", "1.1.1.1#b"], true), ["dns.upstreams[1]"], "same server twice");
    assert_eq!(set(&["1.1.1.1", "1.1.1.1:53"], false), ["dns.upstreams[1]"], "53 is the default");
    assert_eq!(set(&["1.1.1.1#a", "1.1.1.2#a", "1.1.1.3#a", "1.1.1.4#a", "1.1.1.5#a"], true), ["dns.upstreams"]);
    assert!(set(&["1.1.1.1#1.1.1.1"], true).is_empty(), "an IP certificate name");

    let ca = |pem: &str| issues(|c| c.dns.tls_ca = Some(String::from(pem)));
    assert_eq!(ca("not pem"), ["dns.tls_ca"]);
    assert_eq!(ca("-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n"), ["dns.tls_ca"]);
    assert!(ca("-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n").is_empty());
}

#[test]
fn dns_servers_that_can_never_be_asked_are_not_saved() {
    let bad = |ups: &[&str], tls: bool| {
        let mut c = Config::default();
        c.dns.upstreams = ups.iter().map(|s| String::from(*s)).collect();
        c.dns.tls = tls;
        // A stored one still loads: a router must not boot into the defaults for it.
        assert_eq!(parse(&c.to_toml()).unwrap(), c);
        c.unusable().into_iter().map(|i| i.path).collect::<Vec<_>>()
    };
    // Names no certificate can carry.
    assert_eq!(bad(&["1.1.1.1#853"], true), ["dns.upstreams[0]"]);
    assert_eq!(bad(&["1.1.1.1#dns.google", "8.8.8.8#dns.0x1f"], true), ["dns.upstreams[1]"]);
    assert!(bad(&["1.1.1.1#853"], false).is_empty(), "not used without TLS");
    // Servers are told apart by their address.
    assert_eq!(bad(&["1.1.1.1#a", "1.1.1.1:8853#a"], true), ["dns.upstreams[1]"]);
    assert_eq!(bad(&["1.1.1.1", "9.9.9.9", "1.1.1.1:5353"], false), ["dns.upstreams[2]"]);
    let good = ["1.1.1.1#cloudflare-dns.com", "1.0.0.1#1.0.0.1", "[2606:4700:4700::1111]:853#2606:4700:4700::1111", "9.9.9.9#dns9"];
    assert!(bad(&good, true).is_empty());
}

#[test]
fn wan_checks() {
    assert_eq!(invalid(|c| c.wan.vlan = Some(0)), ["wan.vlan"]);
    assert_eq!(invalid(|c| c.wan.vlan = Some(4095)), ["wan.vlan"]);
    assert_eq!(invalid(|c| c.wan.vlan_pcp = 8), ["wan.vlan_pcp"]);
    for v in [1, 848, MAX_VLAN_ID] {
        let mut c = Config::default();
        c.wan.vlan = Some(v);
        assert_eq!(parse(&c.to_toml()).unwrap(), c);
    }
    assert!(parse("[wan]\nvlan = 70000\n").is_err(), "beyond u16");
    assert!(parse("[wan]\nvlan_id = 848\n").is_err(), "unknown field");
}

#[test]
fn pppoe_checks() {
    let pppoe = |c: &mut Config| {
        c.wan.mode = WanMode::Pppoe;
        c.wan.pppoe.username = "alice@isp.example".into();
    };
    // No user name: valid (ISPs without PPPoE authentication).
    let mut anon = Config::default();
    anon.wan.mode = WanMode::Pppoe;
    assert_eq!(parse(&anon.to_toml()).unwrap(), anon);
    // Up to 1500 with RFC 4638; above, or below IPv4's minimum for PPPoE use: refused.
    assert_eq!(invalid(|c| {
        pppoe(c);
        c.wan.pppoe.mtu = 1501;
    }), ["wan.pppoe.mtu"]);
    assert_eq!(invalid(|c| {
        pppoe(c);
        c.wan.pppoe.mtu = 1279;
    }), ["wan.pppoe.mtu"]);
    let mut j = Config::default();
    pppoe(&mut j);
    j.wan.pppoe.mtu = 1500;
    assert!(j.validate().is_ok(), "{:?}", j.validate());
    assert_eq!(invalid(|c| {
        pppoe(c);
        c.wan.pppoe.password = Some("x".repeat(256));
    }), ["wan.pppoe.password"]);
    assert_eq!(invalid(|c| {
        pppoe(c);
        c.wan.pppoe.service = "a\nb".into();
    }), ["wan.pppoe.service"]);
    assert_eq!(invalid(|c| {
        pppoe(c);
        c.wan.pppoe.lcp_echo_failure = 0;
    }), ["wan.pppoe.lcp_echo_failure"]);
    let text = r#"
[wan]
vlan = 848
mode = "pppoe"

[wan.pppoe]
username = "alice@isp.example"
password = "s3cret"
"#;
    let c = parse(text).unwrap();
    assert_eq!(c.wan.mode, WanMode::Pppoe);
    assert_eq!(c.wan.pppoe.password.as_deref(), Some("s3cret"));
    assert_eq!((c.wan.pppoe.mtu, c.wan.pppoe.lcp_echo_interval, c.wan.pppoe.lcp_echo_failure), (1492, 10, 5));
    assert_eq!(parse(&c.to_toml()).unwrap(), c, "the store keeps the password");
    assert_eq!(paths(parse("[wan]\nmode = \"static\"\n").unwrap_err()), ["wan.static"]);
    assert!(parse("[wan.pppoe]\nuser = \"x\"\n").is_err(), "unknown field");
}

#[test]
fn pppoe_password_is_a_secret() {
    let mut c = Config::default();
    c.wan.mode = WanMode::Pppoe;
    c.wan.pppoe.username = "alice".into();
    c.wan.pppoe.password = Some("s3cret".into());
    let shown = c.without_secrets();
    for text in [shown.to_toml(), shown.to_json(), flat_lines(&shown).join("\n")] {
        assert!(!text.contains("s3cret"), "{text}");
        assert!(text.contains("alice"));
    }
    assert!(diff_lines(&Config::default(), &shown).iter().all(|l| !l.contains("s3cret")));
    // The form sends the config back without it: the password stays.
    let mut back = parse_json(&shown.to_json()).unwrap();
    back.keep_secrets(&c);
    assert_eq!(back, c);
    // An explicit empty one clears it.
    let mut cleared = shown.with_assignment(r#"wan.pppoe.password = """#).unwrap();
    cleared.keep_secrets(&c);
    assert_eq!(cleared.wan.pppoe.password.as_deref(), Some(""));
}

#[test]
fn static_wan_through_assignments() {
    // The CLI's path: the whole table at once (both fields are required),
    // then single fields; the mode switches separately.
    let c = Config::default();
    let s = c
        .with_assignment(r#"wan.static = { ipv4 = "203.0.113.50/24", gateway = "203.0.113.1" }"#)
        .unwrap();
    assert_eq!(s.wan.static_ip.as_ref().unwrap().gateway, ip(203, 0, 113, 1));
    assert!(c.with_assignment(r#"wan.static.ipv4 = "203.0.113.50/24""#).is_err(), "gateway missing");
    let s = s.with_assignment(r#"wan.static.dns = ["203.0.113.1"]"#).unwrap();
    let s = s.with_assignment(r#"wan.mode = "static""#).unwrap();
    assert!(s.validate().is_ok(), "{:?}", s.validate());
    assert_eq!(s.unsupported(), vec![]);
    let t = s.to_toml();
    assert!(t.contains("mode = \"static\"") && t.contains("[wan.static]"), "{t}");
    assert_eq!(parse(&t).unwrap(), s);
    // Back to DHCP: the static settings stay for later, unused.
    let d = s.with_assignment(r#"wan.mode = "dhcp""#).unwrap();
    assert!(d.validate().is_ok());
    assert!(d.wan.static_ip.is_some());
}

#[test]
fn dhcp_wan_leaves_pppoe_out_of_the_canonical_form() {
    // Kernels from before PPPoE know [wan] with vlan/vlan_pcp only.
    let mut c = Config::default();
    c.wan.vlan = Some(848);
    let t = c.to_toml();
    assert!(!t.contains("mode") && !t.contains("pppoe"), "{t}");
    let p = c.with_assignment(r#"wan.mode = "pppoe""#).unwrap();
    assert!(p.to_toml().contains("mode = \"pppoe\""));
    assert_eq!(p.without("wan.mode").unwrap(), c);
    assert_eq!(c.without("wan.pppoe.mtu").unwrap(), c);
    let u = c.with_assignment(r#"wan.pppoe.username = "bob""#).unwrap();
    assert_eq!(u.wan.pppoe.username, "bob");
    assert_eq!(u.without("wan.pppoe.username").unwrap(), c);
    assert_eq!(u.without("wan.pppoe").unwrap(), c);
}

#[test]
fn untagged_wan_is_left_out_of_the_canonical_form() {
    // Kernels from before `[wan]` reject unknown sections: a config that
    // does not use it must not contain it (rollback after an upgrade).
    let c = Config::default();
    assert!(!c.to_toml().contains("[wan]"), "{}", c.to_toml());
    assert!(!c.to_json().contains("\"wan\""), "{}", c.to_json());
    assert!(!flat_lines(&c).iter().any(|l| l.starts_with("wan.")));
    let t = c.with_assignment("wan.vlan = 848").unwrap();
    assert_eq!(t.wan.vlan, Some(848));
    assert!(t.to_toml().contains("[wan]"));
    assert!(diff_lines(&c, &t).contains(&"+ wan.vlan = 848".to_string()));
    // Unsetting it (or anything in an absent section) gives the default back.
    assert_eq!(t.without("wan.vlan").unwrap(), c);
    assert_eq!(t.without("wan").unwrap(), c);
    assert_eq!(c.without("wan.vlan").unwrap(), c);
    assert_eq!(c.without("wan.vlan_pcp").unwrap(), c);
    assert!(c.without("wan.nosuch").is_err());
    // The web form sends the section with defaults: still the same config.
    assert_eq!(parse_json(r#"{"wan":{"vlan_pcp":0}}"#).unwrap(), c);
}

#[test]
fn time_checks() {
    assert_eq!(
        invalid(|c| c.time.ntp_servers = vec!["a.example".into(); 5]),
        ["time.ntp_servers"]
    );
    assert_eq!(
        invalid(|c| c.time.ntp_servers = vec!["ok.example".into(), "bad name".into(), "".into()]),
        ["time.ntp_servers[1]", "time.ntp_servers[2]"]
    );
    // Empty: no SNTP.
    let c = parse("[time]\nntp_servers = []\n").unwrap();
    assert!(c.time.ntp_servers.is_empty());
    assert!(!c.needs_trial(&Config::default()));
}

#[test]
fn all_issues_are_reported() {
    let p = invalid(|c| {
        c.networks[0].dhcp.lease_secs = 1;
        c.dns.cache_entries = 1;
        c.shaping.overhead = 999;
    });
    assert_eq!(
        p,
        [
            "network.lan.dhcp.lease_secs",
            "dns.cache_entries",
            "shaping.overhead"
        ]
    );
    let e = parse("[dns]\ncache_entries = 1\n").unwrap_err();
    assert_eq!(e.to_string(), "dns.cache_entries: must be 16–65536");
}

#[test]
fn value_types() {
    assert_eq!(
        "10.0.0.1/8".parse::<Cidr>(),
        Ok(Cidr::new(ip(10, 0, 0, 1), 8))
    );
    assert!("10.0.0.1/33".parse::<Cidr>().is_err());
    assert!("10.0.0/8".parse::<Cidr>().is_err());
    assert!("10.0.0.1/".parse::<Cidr>().is_err());
    let c = Cidr::new(ip(192, 168, 7, 77), 22);
    assert_eq!(
        (c.network(), c.broadcast(), c.netmask()),
        (
            ip(192, 168, 4, 0),
            ip(192, 168, 7, 255),
            ip(255, 255, 252, 0)
        )
    );
    assert!(c.contains(ip(192, 168, 5, 1)) && !c.contains(ip(192, 168, 8, 1)));
    assert_eq!(Cidr::new(ip(1, 2, 3, 4), 0).mask(), 0);

    assert_eq!(
        "00:0D:b9:5a:3e:e4".parse::<Mac>().unwrap().to_string(),
        "00:0d:b9:5a:3e:e4"
    );
    for bad in [
        "00:0d:b9:5a:3e",
        "00:0d:b9:5a:3e:e4:00",
        "00-0d-b9-5a-3e-e4",
        "0:0d:b9:5a:3e:e4",
        "00:0d:b9:5a:3e:zz",
        "+0:0d:b9:5a:3e:e4",
    ] {
        assert!(bad.parse::<Mac>().is_err(), "{bad}");
    }
}

#[test]
fn json_round_trips_with_the_same_checks() {
    let mut c = Config::default();
    c.networks[0].dhcp.statics.push(StaticLease {
        mac: Mac([0x52, 0x54, 0, 0, 0, 7]),
        ip: ip(192, 168, 1, 7),
        hostname: Some("printer".into()),
    });
    c.shaping.up_kbit = Some(18000);
    let j = c.to_json();
    assert!(j.contains(r#""ipv4":"192.168.1.1/24""#), "{j}");
    assert!(j.contains(r#""mac":"52:54:00:00:00:07""#), "{j}");
    assert_eq!(parse_json(&j).unwrap(), c);
    // Sparse documents get defaults, as in TOML.
    let s = parse_json(r#"{"network":[{"name":"lan","ipv4":"10.1.0.1/16"}]}"#).unwrap();
    assert_eq!(s.networks[0].ipv4, Cidr::new(ip(10, 1, 0, 1), 16));
    assert_eq!(s.dns, Config::default().dns);
    // Unknown fields, bad values, inconsistencies and newer versions fail.
    assert!(matches!(
        parse_json(r#"{"bogus":1}"#),
        Err(Error::Syntax(_))
    ));
    assert!(matches!(
        parse_json(r#"{"network":[{"name":"lan","ipv4":"10.1.0.1"}]}"#),
        Err(Error::Syntax(_))
    ));
    let e =
        parse_json(r#"{"network":[{"name":"lan","ipv4":"10.1.0.1/24","dhcp":{"range":["10.2.0.1","10.2.0.9"]}}]}"#);
    assert!(
        paths(e.unwrap_err())
            .iter()
            .any(|p| p.starts_with("network.lan.dhcp.range"))
    );
    assert_eq!(parse_json(r#"{"version":3}"#), Err(Error::NewerVersion(3)));
    // Version 1 JSON (an old export) is refused like TOML.
    assert_eq!(parse_json(r#"{"version":1,"lan":{"ipv4":"10.1.0.1/16"}}"#), Err(Error::OldVersion(1)));
    assert_eq!(parse_json(r#"{"lan":{"ipv4":"10.1.0.1/16"}}"#), Err(Error::OldVersion(1)));
    let big = alloc::format!(r#"{{"dns":{{"domain":"{}"}}}}"#, "x".repeat(MAX_LEN));
    assert!(matches!(parse_json(&big), Err(Error::TooLarge { .. })));
}

#[test]
fn trial_for_changes_that_can_lock_the_user_out() {
    let old = Config::default();
    let mut c = old.clone();
    assert!(!c.needs_trial(&old));
    c.dns.cache_entries = 100;
    c.shaping.down_kbit = Some(90000);
    c.dns.domain = "home".into();
    assert!(
        !c.needs_trial(&old),
        "harmless changes apply without a trial"
    );
    let mut lan = old.clone();
    lan.networks[0].ipv4.prefix = 16;
    assert!(lan.needs_trial(&old));
    let mut m = old.clone();
    m.mgmt.on_wan = true;
    assert!(m.needs_trial(&old));
    // The WAN VLAN only matters for access while mgmt is on the WAN.
    let mut w = old.clone();
    w.wan.vlan = Some(848);
    assert!(!w.needs_trial(&old));
    let mut on = m.clone();
    on.wan.vlan = Some(848);
    assert!(on.needs_trial(&m));
}

#[test]
fn assignments_edit_one_setting() {
    let c = Config::default();
    let d = c.with_assignment("dns.cache_entries = 1234").unwrap();
    assert_eq!(d.dns.cache_entries, 1234);
    assert_eq!(d.dns.rebind_protection, c.dns.rebind_protection, "siblings kept");
    let d = d
        .with_assignment(r#"time.ntp_servers = ["a.example", "192.0.2.1"]"#)
        .unwrap()
        .with_assignment("shaping.up_kbit = 18000")
        .unwrap()
        .with_assignment(r#"network.lan.dhcp.static = [{ mac = "52:54:00:00:00:05", ip = "192.168.1.10", hostname = "nas" }]"#)
        .unwrap();
    assert_eq!(d.time.ntp_servers, ["a.example", "192.0.2.1"]);
    assert_eq!(d.shaping.up_kbit, Some(18000));
    assert_eq!(d.networks[0].dhcp.statics[0].hostname.as_deref(), Some("nas"));
    // Whole sections can be given as inline tables, and merge.
    let e = d.with_assignment("shaping = { overhead = 20 }").unwrap();
    assert_eq!((e.shaping.overhead, e.shaping.up_kbit), (20, Some(18000)));
    // Not validated yet: out-of-range values pass, save catches them.
    assert!(c.with_assignment("dns.cache_entries = 5").unwrap().validate().is_err());
}

#[test]
fn assignment_errors() {
    let c = Config::default();
    for bad in [
        "dns.cache_entries",              // no value
        "nosuch.x = 1",                   // unknown section
        "dns.nosuch = 1",                 // unknown field
        "dns.cache_entries = \"many\"",   // wrong type
        "shaping.qdisc = \"pfifo\"",      // unknown variant
        "network.lan.ipv4 = \"10.0.0.1\"",        // bad value
        "version = 1",
        "dns.cache_entries = ",
    ] {
        assert!(
            matches!(c.with_assignment(bad), Err(Error::Syntax(_))),
            "{bad} must fail"
        );
    }
}

#[test]
fn unset_restores_defaults() {
    let c = Config::default()
        .with_assignment("dns.cache_entries = 1234")
        .unwrap()
        .with_assignment("shaping.up_kbit = 18000")
        .unwrap();
    let d = c.without("dns.cache_entries").unwrap().without("shaping.up_kbit").unwrap();
    assert_eq!(d, Config::default());
    assert_eq!(Config::default().without("shaping.down_kbit").unwrap(), Config::default());
    assert!(c.without("dns.nosuch").is_err());
    assert!(c.without("nosuch.x").is_err());
    assert!(c.without("version").is_err());
    assert!(c.without("dns.").is_err());
    // A whole section.
    assert_eq!(c.without("dns").unwrap().dns, Dns::default());
}

#[test]
fn diff_shows_changed_settings() {
    let a = Config::default();
    assert!(diff_lines(&a, &a).is_empty());
    let b = a
        .with_assignment("dns.cache_entries = 1234")
        .unwrap()
        .with_assignment(r#"network.lan.dhcp.static = [{ mac = "52:54:00:00:00:05", ip = "192.168.1.10" }]"#)
        .unwrap();
    let d = diff_lines(&a, &b);
    assert!(d.contains(&"- dns.cache_entries = 4096".to_string()), "{d:?}");
    assert!(d.contains(&"+ dns.cache_entries = 1234".to_string()), "{d:?}");
    assert!(d.contains(&"+ network.lan.dhcp.static[0].ip = \"192.168.1.10\"".to_string()), "{d:?}");
    assert!(!flat_lines(&a).iter().any(|l| l.starts_with("version")));
}

// ---- version 2 ---------------------------------------------------------------

const FULL_V2: &str = r#"
version = 2

[wan]
vlan = 848
mode = "pppoe"
[wan.pppoe]
username = "user@isp.example"

[[network]]
name = "lan"
ipv4 = "10.10.0.1/24"
[network.dhcp]
lease_secs = 3600
[[network.dhcp.static]]
mac = "52:54:00:00:00:05"
ip = "10.10.0.10"
hostname = "nas"

[[network]]
name = "guest"
vlan = 20
ipv4 = "10.20.0.1/24"
zone = "guest"

[[network]]
name = "iot"
ports = ["lan0"]
vlan = 30
ipv4 = "10.30.0.1/24"
zone = "iot"
[network.dhcp]
enabled = false

[[zone]]
name = "guest"
input = "drop"
allow = ["dhcp", "dns", "ping"]

[[zone]]
name = "iot"
input = "reject"
allow = ["dhcp", "dns"]
forward_to = []

[[firewall.rule]]
name = "printer"
from = "guest"
to = "lan"
proto = "tcp"
dst = "10.10.0.20"
dst_port = 9100
action = "accept"

[[firewall.rule]]
name = "no-ssh"
from = "any"
to = "router"
proto = "tcp"
dst_port = "22"
action = "reject"
enabled = false

[[firewall.forward]]
name = "nas-https"
wan_port = 8443
to = "10.10.0.10:443"
src = "198.51.100.0/24"

[[firewall.forward]]
name = "games"
proto = "tcp+udp"
wan_port = "27000-27010"
to = "10.10.0.30"
hairpin = false

[[firewall.redirect]]
name = "ntp"
from = "any"
dst_port = 123
to = "10.10.0.10"

[dns]
domain = "home"
[[dns.host]]
name = "router"
ip = "10.10.0.1"
"#;

#[test]
fn v2_document_parses_and_round_trips() {
    let c = parse(FULL_V2).unwrap();
    assert_eq!(c.networks.len(), 3);
    let g = c.network("guest").unwrap();
    assert_eq!((g.vlan, g.zone.as_str(), g.ports.clone()), (20, "guest", vec![String::from("lan0")]));
    assert!(c.network("iot").is_some_and(|n| !n.dhcp.enabled));
    assert_eq!(c.zone("guest").unwrap().allow, [Service::Dhcp, Service::Dns, Service::Ping]);
    assert_eq!(c.zone("iot").unwrap().forward_to, Vec::<String>::new());
    assert_eq!(c.zone("lan"), Some(Zone::builtin_lan()), "built in");
    assert_eq!(c.zone("wan"), Some(Zone::builtin_wan()));
    let r = &c.firewall.rules;
    assert_eq!(r[0].dst_port, Some(PortRange::one(9100)), "integer port");
    assert_eq!(r[0].dst, Some(AnyNet::V4(Net(Cidr::new(ip(10, 10, 0, 20), 32)))));
    assert!(!r[1].enabled);
    let f = &c.firewall.forwards;
    assert_eq!((f[0].proto, f[0].wan_port, f[0].to), (Proto::Tcp, PortRange::one(8443), Target { ip: ip(10, 10, 0, 10), port: Some(443) }));
    assert_eq!((f[1].proto, f[1].wan_port.span(), f[1].hairpin), (Proto::TcpUdp, 10, false));
    let rd = &c.firewall.redirects[0];
    assert_eq!((rd.from.as_str(), rd.proto, rd.dst_port, rd.to), ("any", Proto::Udp, PortRange::one(123), RedirectTo::Host(Target { ip: ip(10, 10, 0, 10), port: None })), "UDP by default");
    assert_eq!(c.dns.domain, "home");

    let text = c.to_toml();
    assert!(text.starts_with("version = 2"), "{text}");
    assert_eq!(parse(&text).unwrap(), c, "{text}");
    assert_eq!(parse_json(&c.to_json()).unwrap(), c);
    // Defaults stay out of the canonical form.
    for absent in ["hairpin = true", "proto = \"any\"", "proto = \"udp\"", "vlan = 0"] {
        assert!(!text.contains(absent), "{absent} in {text}");
    }
    // `enabled = true` only in `[ipv6]`, which is always written.
    assert_eq!(text.matches("enabled = true").count(), 1, "{text}");
    assert!(text.contains("[ipv6]\nenabled = true\n"), "{text}");
}

#[test]
fn always_written_as_version_2() {
    for c in [Config::default(), parse(FULL).unwrap()] {
        let t = c.to_toml();
        assert!(t.starts_with("version = 2") && t.contains("[[network]]"), "{t}");
        assert_eq!(parse(&t), Ok(c));
    }
    assert!(Config::default().unsupported().is_empty());
}

fn with_v2(f: impl FnOnce(&mut Config)) -> Vec<String> {
    let mut c = parse(FULL_V2).unwrap();
    f(&mut c);
    match c.validate() {
        Ok(()) => Vec::new(),
        Err(v) => v.into_iter().map(|i| i.path).collect(),
    }
}

#[test]
fn network_checks() {
    assert!(with_v2(|_| {}).is_empty());
    assert_eq!(with_v2(|c| c.networks[1].name = "lan".into()), ["network[1].name"]);
    assert_eq!(with_v2(|c| c.networks[1].name = "wan".into()), ["network.wan.name"]);
    assert_eq!(with_v2(|c| c.networks[1].name = "Guest_1".into()), ["network[1].name"]);
    assert_eq!(with_v2(|c| c.networks.clear())[0], "network");
    assert_eq!(with_v2(|c| c.networks[1].ipv4 = Cidr::new(ip(10, 10, 0, 129), 25)), ["network.guest.ipv4"]);
    assert_eq!(with_v2(|c| c.networks[2].vlan = 20), ["network.iot.ports[0]"]);
    assert_eq!(with_v2(|c| c.networks[1].vlan = 0), ["network.guest.ports[0]"], "two untagged on lan0");
    assert_eq!(with_v2(|c| c.networks[1].vlan = 4095), ["network.guest.vlan"]);
    assert_eq!(with_v2(|c| c.networks[1].ports = vec!["wan0".into()]), ["network.guest.ports[0]"]);
    assert_eq!(with_v2(|c| c.networks[1].ports = vec!["lan1".into(), "lan1".into()]), ["network.guest.ports[1]"]);
    assert_eq!(with_v2(|c| c.networks[1].ports.clear()), ["network.guest.ports"]);
    assert_eq!(with_v2(|c| c.networks[1].zone = "nosuch".into()), ["network.guest.zone"]);
    assert_eq!(with_v2(|c| c.networks[1].zone = "wan".into()), ["network.guest.zone"]);
    // The same MAC reserved in two networks.
    assert_eq!(
        with_v2(|c| {
            let mut s = c.networks[0].dhcp.statics[0].clone();
            s.ip = ip(10, 20, 0, 5);
            c.networks[1].dhcp.statics.push(s);
        }),
        ["network.guest.dhcp.static[0].mac"]
    );
    // Another port, the same VLAN: fine (separate segments).
    assert!(with_v2(|c| c.networks[2].ports = vec!["lan1".into()]).is_empty());
    // A static WAN may not overlap a network.
    assert_eq!(
        with_v2(|c| {
            c.wan.mode = WanMode::Static;
            c.wan.static_ip = Some(WanStatic { ipv4: Cidr::new(ip(10, 20, 0, 77), 30), gateway: ip(10, 20, 0, 78), dns: vec![] });
        }),
        ["wan.static.ipv4"]
    );
    assert_eq!(
        with_v2(|c| {
            c.wan.mode = WanMode::Static;
            c.wan.static_ip = Some(WanStatic { ipv4: Cidr::new(ip(203, 0, 113, 2), 30), gateway: ip(203, 0, 113, 3), dns: vec![] });
        }),
        ["wan.static.gateway"],
        "the broadcast address"
    );
}

#[test]
fn zone_rule_and_forward_checks() {
    assert!(with_v2(|c| c.zones.push(Zone { name: "lan".into(), input: Policy::Drop, allow: vec![Service::Mgmt], forward_to: vec!["wan".into()] })).is_empty(), "lan may be redefined");
    assert_eq!(with_v2(|c| c.zones[0].name = "visitors".into()), ["network.guest.zone", "firewall.rule.printer.from"], "references follow names");
    assert!(with_v2(|c| c.zones[0].name = "wan".into()).contains(&"zone.wan.name".into()));
    assert_eq!(with_v2(|c| c.zones[1].forward_to = vec!["iot".into()]), ["zone.iot.forward_to[0]"]);
    assert_eq!(with_v2(|c| c.zones[1].forward_to = vec!["nosuch".into()]), ["zone.iot.forward_to[0]"]);
    assert_eq!(with_v2(|c| c.zones[1].forward_to = vec!["wan".into(), "wan".into()]), ["zone.iot.forward_to[1]"]);
    assert_eq!(with_v2(|c| c.zones[0].input = Policy::Accept), ["zone.guest.allow"]);
    assert_eq!(with_v2(|c| c.zones[0].allow.push(Service::Dns)), ["zone.guest.allow[3]"]);

    assert_eq!(with_v2(|c| c.firewall.rules[0].from = "router".into()), ["firewall.rule.printer.from"]);
    assert_eq!(with_v2(|c| c.firewall.rules[0].to = "nosuch".into()), ["firewall.rule.printer.to"]);
    assert_eq!(with_v2(|c| c.firewall.rules[0].proto = Proto::Icmp), ["firewall.rule.printer.dst_port"]);
    assert_eq!(with_v2(|c| c.firewall.rules[0].src = Some("10.20.0.5/24".parse().unwrap())), ["firewall.rule.printer.src"]);
    assert_eq!(with_v2(|c| c.firewall.rules[1].name = "printer".into()), ["firewall.rule[1].name"]);
    // IPv6 rules (docs/ipv6.md step 5b).
    let v6 = |s: &str| -> Option<AnyNet> { Some(s.parse().unwrap()) };
    assert!(with_v2(|c| { c.firewall.rules[0].src = None; c.firewall.rules[0].dst = v6("2001:db8:100::/56") }).is_empty());
    assert!(with_v2(|c| { c.firewall.rules[0].dst = None; c.firewall.rules[0].dst_iid = Some("::5054:ff:fe00:10".parse().unwrap()) }).is_empty());
    assert_eq!(with_v2(|c| { c.firewall.rules[0].src = None; c.firewall.rules[0].dst = v6("2001:db8:100::5/56") }), ["firewall.rule.printer.dst"], "host bits");
    assert_eq!(with_v2(|c| { c.firewall.rules[0].src = v6("2001:db8::/32"); c.firewall.rules[0].dst = v6("10.10.0.20") }), ["firewall.rule.printer.dst"], "two families");
    assert_eq!(with_v2(|c| { c.firewall.rules[0].dst = None; c.firewall.rules[0].dst_iid = Some("2001:db8::10".parse().unwrap()) }), ["firewall.rule.printer.dst_iid"], "prefix bits");
    assert_eq!(with_v2(|c| { c.firewall.rules[0].dst = None; c.firewall.rules[0].dst_iid = Some("::".parse().unwrap()) }), ["firewall.rule.printer.dst_iid"], "zero");

    let fw = |f: fn(&mut Forward)| with_v2(move |c| f(&mut c.firewall.forwards[0]));
    assert_eq!(fw(|f| f.to.ip = ip(192, 0, 2, 1)), ["firewall.forward.nas-https.to"]);
    assert_eq!(fw(|f| f.to.ip = ip(10, 10, 0, 1)), ["firewall.forward.nas-https.to"], "the router");
    assert_eq!(fw(|f| f.proto = Proto::Icmp), ["firewall.forward.nas-https.proto"]);
    assert_eq!(fw(|f| f.wan_port = PortRange { lo: 27005, hi: 27005 }), ["firewall.forward.games.wan_port"]);
    assert!(fw(|f| { f.proto = Proto::Udp; f.wan_port = PortRange::one(8443) }).is_empty());
    assert_eq!(fw(|f| { f.wan_port = PortRange { lo: 8443, hi: 8450 }; f.to.port = Some(65533); }), ["firewall.forward.nas-https.to"]);
    assert_eq!(fw(|f| f.wan_port = PortRange { lo: 59_990, hi: 60_010 }), ["firewall.forward.nas-https.wan_port"], "the router's ports");
    assert!(fw(|f| f.wan_port = PortRange::one(51_820)).is_empty(), "WireGuard's port is fine");
    assert_eq!(
        with_v2(|c| {
            c.mgmt.on_wan = true;
            c.firewall.forwards[0].wan_port = PortRange { lo: 1, hi: 1024 };
        }),
        ["firewall.forward.nas-https.wan_port"]
    );
    assert!(parse(&FULL_V2.replace("wan_port = 8443", "wan_port = 0")).is_err());
    assert!(parse(&FULL_V2.replace("wan_port = 8443", "wan_port = \"9-8\"")).is_err());
    assert_eq!(with_v2(|c| c.dns.hosts[0].name = "bad name".into()), ["dns.host[0].name"]);
}

#[test]
fn redirect_checks() {
    let rd = |f: fn(&mut Config)| with_v2(f);
    fn ntp(c: &mut Config) -> &mut Redirect {
        &mut c.firewall.redirects[0]
    }
    assert_eq!(rd(|c| ntp(c).from = "wan".into()), ["firewall.redirect.ntp.from"], "not from the WAN");
    assert_eq!(rd(|c| ntp(c).from = "nosuch".into()), ["firewall.redirect.ntp.from"]);
    assert!(rd(|c| ntp(c).from = "guest".into()).is_empty());
    assert!(rd(|c| ntp(c).from = "lan".into()).is_empty(), "the built-in lan zone");
    assert_eq!(rd(|c| ntp(c).proto = Proto::Icmp), ["firewall.redirect.ntp.proto"]);
    fn to(c: &mut Config, ip: core::net::Ipv4Addr, port: Option<u16>) {
        ntp(c).to = RedirectTo::Host(Target { ip, port });
    }
    assert_eq!(rd(|c| to(c, ip(192, 0, 2, 1), None)), ["firewall.redirect.ntp.to"], "outside the networks");
    assert_eq!(rd(|c| to(c, ip(10, 10, 0, 1), None)), ["firewall.redirect.ntp.to"], "the router's address");
    assert_eq!(rd(|c| { ntp(c).dst_port = PortRange { lo: 100, hi: 200 }; to(c, ip(10, 10, 0, 10), Some(65500)) }), ["firewall.redirect.ntp.to"]);
    assert!(rd(|c| to(c, ip(10, 10, 0, 10), Some(1123))).is_empty());
    // The router itself: NTP (while it serves NTP) and DNS only.
    assert!(rd(|c| ntp(c).to = RedirectTo::Router).is_empty());
    assert_eq!(rd(|c| { ntp(c).to = RedirectTo::Router; ntp(c).proto = Proto::TcpUdp }), ["firewall.redirect.ntp.to"]);
    assert_eq!(rd(|c| { ntp(c).to = RedirectTo::Router; ntp(c).dst_port = PortRange { lo: 123, hi: 124 } }), ["firewall.redirect.ntp.to"]);
    assert_eq!(rd(|c| { ntp(c).to = RedirectTo::Router; c.time.serve = false }), ["firewall.redirect.ntp.to"]);
    assert_eq!(rd(|c| { ntp(c).to = RedirectTo::Router; ntp(c).dst_port = PortRange::one(80) }), ["firewall.redirect.ntp.to"]);
    for proto in [Proto::Udp, Proto::Tcp, Proto::TcpUdp] {
        let dns = |c: &mut Config, proto| {
            ntp(c).to = RedirectTo::Router;
            ntp(c).dst_port = PortRange::one(53);
            ntp(c).proto = proto;
        };
        assert!(with_v2(move |c| dns(c, proto)).is_empty(), "DNS over {proto:?}");
        assert!(with_v2(move |c| { dns(c, proto); c.time.serve = false }).is_empty(), "DNS needs no NTP server");
    }
    assert_eq!(rd(|c| { ntp(c).to = RedirectTo::Router; ntp(c).dst_port = PortRange { lo: 53, hi: 54 } }), ["firewall.redirect.ntp.to"]);
    assert!(rd(|c| c.time.serve = false).is_empty(), "control: a host target needs no NTP server");
    // Overlaps: same port from zones that meet.
    let second = |from: &str, proto: Proto| {
        let from = String::from(from);
        with_v2(move |c| {
            let mut r = c.firewall.redirects[0].clone();
            r.name = "ntp2".into();
            r.from = from;
            r.proto = proto;
            c.firewall.redirects.push(r);
        })
    };
    assert_eq!(second("any", Proto::Udp), ["firewall.redirect.ntp2.dst_port"]);
    assert_eq!(second("guest", Proto::TcpUdp), ["firewall.redirect.ntp2.dst_port"], "any covers guest");
    assert!(second("guest", Proto::Tcp).is_empty(), "another protocol");
    assert_eq!(rd(|c| { let r = c.firewall.redirects[0].clone(); c.firewall.redirects.push(r) }), ["firewall.redirect[1].name", "firewall.redirect[1].dst_port"]);
    assert!(parse(&FULL_V2.replace("dst_port = 123\n", "")).is_err(), "dst_port is required");
}

#[test]
fn firewall_entries_with_builtin_zones() {
    // The built-in zones only, but a port forward, redirect or rule.
    for entry in [
        "[[firewall.forward]]\nname = \"web\"\nwan_port = 8080\nto = \"192.168.1.10:80\"\n",
        "[[firewall.redirect]]\nname = \"ntp\"\nfrom = \"any\"\ndst_port = 123\nto = \"192.168.1.10\"\n",
        "[[firewall.redirect]]\nname = \"ntp\"\nfrom = \"any\"\ndst_port = 123\nto = \"router\"\n",
        "[[firewall.rule]]\nname = \"ssh\"\nfrom = \"lan\"\nto = \"router\"\naction = \"drop\"\n",
    ] {
        let c = parse(&alloc::format!("version = 2\n{entry}")).unwrap();
        assert_eq!(c.validate(), Ok(()));
        let text = c.to_toml();
        assert_eq!(parse(&text).unwrap(), c, "kept: {text}");
    }
}

#[test]
fn trials_in_version_2() {
    let old = parse(FULL_V2).unwrap();
    let t = |f: fn(&mut Config)| {
        let mut c = old.clone();
        f(&mut c);
        c.needs_trial(&old)
    };
    assert!(!t(|_| {}));
    // Networks the user cannot be on (zones without mgmt) change freely.
    assert!(!t(|c| c.networks[1].vlan = 21));
    assert!(!t(|c| c.networks.pop().map(drop).unwrap_or(())));
    assert!(!t(|c| c.firewall.forwards.clear()));
    assert!(!t(|c| c.firewall.rules[0].dst_port = Some(PortRange::one(631))));
    assert!(!t(|c| {
        let mut n = c.networks[1].clone();
        n.name = "lab".into();
        n.vlan = 40;
        n.ipv4 = Cidr::new(ip(10, 40, 0, 1), 24);
        n.zone = "lan".into();
        c.networks.push(n);
    }), "a new network");
    // The management network, its zone and rules to the router do not.
    assert!(t(|c| c.networks[0].vlan = 10));
    assert!(t(|c| c.networks[0].zone = "guest".into()));
    assert!(t(|c| c.networks.remove(0).name.clear()));
    assert!(t(|c| c.zones.push(Zone { name: "lan".into(), input: Policy::Drop, allow: vec![Service::Dns], forward_to: vec!["wan".into()] })));
    assert!(t(|c| c.firewall.rules[1].enabled = true));
    // What the zone may open connections to is not about the router: live.
    let lan = |c: &mut Config, input, to: &[&str]| {
        let mut z = c.zone("lan").unwrap();
        (z.input, z.forward_to) = (input, to.iter().map(|&z| z.into()).collect());
        c.zones.retain(|z| z.name != "lan");
        c.zones.push(z);
    };
    let mut to_guest = old.clone();
    lan(&mut to_guest, Policy::Accept, &["wan", "guest"]);
    assert_eq!(to_guest.validate(), Ok(()));
    assert!(to_guest != old && !to_guest.needs_trial(&old) && !to_guest.needs_reboot(&old));
    let mut closed = to_guest.clone();
    lan(&mut closed, Policy::Drop, &["wan", "guest"]);
    assert!(closed.needs_trial(&to_guest));
    // A zone opened to the web interface: its networks count from then on.
    let mut open = old.clone();
    open.zones[0].allow.push(Service::Mgmt);
    let mut moved = open.clone();
    moved.networks[1].vlan = 21;
    assert!(moved.needs_trial(&open));
}

#[test]
fn cli_edits_list_entries_by_name() {
    let c = Config::default();
    let g = c
        .with_assignment(r#"network.guest = { ipv4 = "10.20.0.1/24", vlan = 20, zone = "lan" }"#)
        .unwrap();
    assert_eq!(g.networks.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(), ["lan", "guest"]);
    assert_eq!(g.network("guest").unwrap().ports, ["lan0"], "defaults filled in");
    assert_eq!(g.validate(), Ok(()));
    let g2 = g.with_assignment("network.guest.vlan = 30").unwrap();
    assert_eq!(g2.network("guest").unwrap().vlan, 30);
    assert!(diff_lines(&g, &g2).contains(&"+ network.guest.vlan = 30".to_string()));
    // Entries keep their order; new ones go last.
    let z = g2
        .with_assignment(r#"network.aaa = { ipv4 = "10.50.0.1/24", vlan = 50 }"#)
        .unwrap();
    assert_eq!(z.networks.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(), ["lan", "guest", "aaa"]);
    // lan.… is the first network, lan.domain is dns.domain.
    let l = z.with_assignment(r#"lan.ipv4 = "10.9.0.1/24""#).unwrap();
    assert_eq!(l.networks[0].ipv4, Cidr::new(ip(10, 9, 0, 1), 24));
    let d = l.with_assignment(r#"lan.domain = "home""#).unwrap();
    assert_eq!(d.dns.domain, "home");
    assert_eq!(d.without("lan.domain").unwrap().dns.domain, "home.arpa");
    assert!(l.with_assignment("lan = 5").is_err());
    // Unset: entries go, fields return to their type's default.
    assert_eq!(g2.without("network.guest.vlan").unwrap().network("guest").unwrap().vlan, 0);
    assert_eq!(g2.without("network.guest").unwrap(), c);
    assert!(g2.without("network.nosuch").is_err());
    assert!(g2.without("network.nosuch.vlan").is_err());
    assert!(g2.without("network.guest.nosuch").is_err());
    assert!(c.without("lan").is_err());
    // Rules: required fields, order.
    let r = c
        .with_assignment(r#"firewall.rule.b = { from = "lan", to = "router", action = "drop" }"#)
        .unwrap()
        .with_assignment(r#"firewall.rule.a = { from = "lan", to = "router", proto = "tcp", dst_port = 22, action = "accept" }"#)
        .unwrap();
    assert_eq!(r.firewall.rules.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), ["b", "a"]);
    assert_eq!(r.without("firewall.rule.a.dst_port").unwrap().firewall.rules[1].dst_port, None);
    assert!(matches!(c.with_assignment(r#"firewall.rule.x = { from = "lan" }"#), Err(Error::Syntax(_))), "missing fields");
    assert_eq!(r.without("firewall").unwrap(), c);
    // Redirects: keyed by name, UDP by default.
    let d = c
        .with_assignment(r#"firewall.redirect.ntp = { from = "any", dst_port = 123, to = "192.168.1.10" }"#)
        .unwrap();
    assert_eq!(d.validate(), Ok(()));
    assert_eq!(d.firewall.redirects[0].proto, Proto::Udp);
    let d2 = d.with_assignment(r#"firewall.redirect.ntp.proto = "tcp+udp""#).unwrap();
    assert_eq!(d2.without("firewall.redirect.ntp.proto").unwrap(), d);
    assert!(diff_lines(&c, &d).contains(&"+ firewall.redirect.ntp.dst_port = \"123\"".to_string()), "{:?}", diff_lines(&c, &d));
    assert_eq!(d.without("firewall.redirect.ntp").unwrap(), c);
    assert_eq!(c.without("zone").unwrap(), c);
}

#[test]
fn v2_value_types() {
    assert_eq!("8000-8100".parse::<PortRange>(), Ok(PortRange { lo: 8000, hi: 8100 }));
    assert_eq!(PortRange { lo: 8000, hi: 8100 }.to_string(), "8000-8100");
    assert_eq!(PortRange::one(22).to_string(), "22");
    for bad in ["0", "65536", "9-8", "a", "1-", ""] {
        assert!(bad.parse::<PortRange>().is_err(), "{bad}");
    }
    assert_eq!("10.0.0.1:443".parse::<Target>().unwrap().to_string(), "10.0.0.1:443");
    assert_eq!("10.0.0.1".parse::<Target>().unwrap().port, None);
    assert!("10.0.0.1:0".parse::<Target>().is_err());
    assert_eq!("10.0.0.1".parse::<Net>().unwrap().to_string(), "10.0.0.1");
    assert_eq!("10.0.0.0/8".parse::<Net>().unwrap().to_string(), "10.0.0.0/8");
    assert!(!"10.0.0.1/8".parse::<Net>().unwrap().is_network());
    assert!(Proto::TcpUdp.overlaps(&Proto::Udp) && !Proto::Tcp.overlaps(&Proto::Udp));
}

#[test]
fn what_the_kernel_supports() {
    // Networks on lan0, VLANs, zones, DHCP off: supported.
    let c = parse(FULL_V2).unwrap();
    assert_eq!(c.unsupported(), vec![]);
    // Routed LAN ports are in; a bridge and unknown port names are not.
    let mut d = c.clone();
    d.networks[1].ports = vec!["lan1".into()];
    assert_eq!(d.unsupported(), vec![]);
    d.networks[1].ports = vec!["lan2".into()];
    assert_eq!(d.unsupported(), vec![]);
    d.networks[1].ports = vec!["lan3".into()];
    assert_eq!(d.unsupported()[0].path, "network.guest.ports");
    d.networks[1].ports = vec!["lan1".into(), "lan2".into()];
    assert_eq!(d.unsupported()[0].path, "network.guest.ports");
    assert!(d.unsupported()[0].msg.contains("bridge"), "{:?}", d.unsupported());
    let mut s = c.clone();
    s.wan.mode = WanMode::Static;
    s.wan.static_ip = Some(WanStatic { ipv4: Cidr::new(ip(203, 0, 113, 50), 24), gateway: ip(203, 0, 113, 1), dns: vec![] });
    assert_eq!(s.unsupported(), vec![]);
    assert!(s.validate().is_ok(), "{:?}", s.validate());
}

#[test]
fn only_bridges_reboot() {
    let old = parse(FULL_V2).unwrap();
    let r = |f: fn(&mut Config)| {
        let mut c = old.clone();
        f(&mut c);
        c.needs_reboot(&old)
    };
    assert!(!r(|_| {}));
    assert!(!r(|c| c.networks[1].dhcp.lease_secs = 600), "DHCP: live");
    assert!(!r(|c| c.zones[0].allow.push(Service::Ntp)), "zone policy: live");
    assert!(!r(|c| c.zones[1].forward_to = vec!["wan".into()]));
    assert!(!r(|c| c.dns.cache_entries = 100));
    // Networks and zones change live now (docs/config-v2.md §7).
    assert!(!r(|c| c.networks[1].vlan = 21));
    assert!(!r(|c| c.networks[1].ipv4.prefix = 16));
    assert!(!r(|c| c.networks[1].zone = "lan".into()));
    assert!(!r(|c| { c.networks.pop(); }));
    assert!(!r(|c| c.zones.push(Zone { name: "lab".into(), ..Zone::builtin_lan() })));
    // Another port: live too (every NIC is up from boot); a bridge would
    // be built at boot.
    assert!(!r(|c| c.networks[1].ports = vec!["lan1".into()]));
    assert!(r(|c| c.networks[1].ports = vec!["lan1".into(), "lan2".into()]));
}

#[test]
fn a_password_hash_with_too_many_iterations_is_refused() {
    // docs/security-audit.md §5 item 11.
    let with = |n: u32| alloc::format!("pbkdf2-sha256${n}${}${}", "ab".repeat(16), "cd".repeat(32));
    assert_eq!(issues(|c| c.mgmt.password_hash = Some(with(auth::ITERATIONS))), Vec::<String>::new());
    assert_eq!(invalid(|c| c.mgmt.password_hash = Some(with(10_000_000))), ["mgmt.password_hash"]);
}

#[test]
fn management_password_is_hashed_and_secret() {
    let mut pool = auth::Pool::new(b"t");
    let mut c = Config::default().with_assignment(r#"mgmt.password = "correct horse""#).unwrap();
    assert_eq!(c.validate(), Ok(()));
    assert!(c.hash_new_password(&Config::default(), &mut pool));
    assert!(c.mgmt.password.is_none());
    let h = c.mgmt.password_hash.clone().unwrap();
    assert!(auth::verify("correct horse", &h));
    // Stored, never shown.
    let t = c.to_toml();
    assert!(t.contains("password_hash") && !t.contains("correct horse"), "{t}");
    assert_eq!(parse(&t).unwrap(), c);
    let shown = c.without_secrets();
    for text in [shown.to_toml(), shown.to_json(), flat_lines(&shown).join("\n")] {
        assert!(!text.contains("pbkdf2") && !text.contains("correct horse"), "{text}");
    }
    // A form save without it keeps it; another one replaces it; "" removes it.
    let mut back = parse_json(&shown.to_json()).unwrap();
    back.keep_secrets(&c);
    assert_eq!(back.mgmt.password_hash, c.mgmt.password_hash);
    assert!(!back.hash_new_password(&Config::default(), &mut pool));
    let mut cleared = parse_json(r#"{"mgmt":{"password_hash":""}}"#).unwrap();
    cleared.keep_secrets(&c);
    cleared.hash_new_password(&Config::default(), &mut pool);
    assert_eq!(cleared.mgmt.password_hash, None);
    // A password change is not a trial (on_wan still is).
    assert!(!c.needs_trial(&Config::default()));
    assert!(c.unsupported().is_empty(), "the kernel supports it");
    // Validation.
    assert_eq!(invalid(|c| c.mgmt.password = Some("short".into())), ["mgmt.password"]);
    assert_eq!(paths(parse("version = 2\n[mgmt]\npassword_hash = \"plain\"\n").unwrap_err()), ["mgmt.password_hash"]);
    assert_eq!(c.without("mgmt.password_hash").unwrap().mgmt.password_hash, None);
}

// ---- mDNS ------------------------------------------------------------------

const MDNS: &str = r#"
[[mdns.reflect]]
name = "iot-to-lan"
from = "iot"
to = ["lan", "guest"]
services = ["_ipp._tcp", "_AirPlay._tcp"]
"#;

/// FULL_V2 with the zones allowing mDNS and [`MDNS`] added.
fn with_mdns() -> Config {
    let text = FULL_V2.replace(r#"allow = ["dhcp", "dns", "ping"]"#, r#"allow = ["dhcp", "dns", "ping", "mdns"]"#)
        .replace(r#"allow = ["dhcp", "dns"]"#, r#"allow = ["dhcp", "dns", "mdns"]"#);
    parse(&(text + MDNS)).unwrap()
}

fn mdns_issues(f: impl FnOnce(&mut Config)) -> Vec<String> {
    let mut c = with_mdns();
    f(&mut c);
    match c.validate() {
        Ok(()) => Vec::new(),
        Err(v) => v.into_iter().map(|i| i.path).collect(),
    }
}

#[test]
fn mdns_parses_and_round_trips() {
    let c = with_mdns();
    let r = &c.mdns.reflect[0];
    assert_eq!((r.name.as_str(), r.from.as_str(), r.enabled), ("iot-to-lan", "iot", true));
    assert_eq!(r.to, ["lan", "guest"]);
    assert_eq!(c.zone("iot").unwrap().allow, [Service::Dhcp, Service::Dns, Service::Mdns]);
    assert_eq!(parse(&c.to_toml()).unwrap(), c);
    assert_eq!(parse_json(&c.to_json()).unwrap(), c);
    // Not written when empty.
    assert!(!Config::default().to_toml().contains("mdns"));
    assert!(parse("version = 2\n[mdns]\nreflector = true\n").is_err(), "unknown field");
}

#[test]
fn mdns_checks() {
    assert!(mdns_issues(|_| {}).is_empty());
    assert_eq!(mdns_issues(|c| c.mdns.reflect[0].from = "dmz".into()), ["mdns.reflect.iot-to-lan.from"]);
    assert_eq!(mdns_issues(|c| c.mdns.reflect[0].to.push("nope".into())), ["mdns.reflect.iot-to-lan.to[2]"]);
    assert_eq!(mdns_issues(|c| c.mdns.reflect[0].to.push("iot".into())), ["mdns.reflect.iot-to-lan.to[2]"], "to itself");
    assert_eq!(mdns_issues(|c| c.mdns.reflect[0].to.push("lan".into())), ["mdns.reflect.iot-to-lan.to[2]"], "twice");
    assert_eq!(mdns_issues(|c| c.mdns.reflect[0].to.clear()), ["mdns.reflect.iot-to-lan.to"]);
    assert_eq!(mdns_issues(|c| c.mdns.reflect[0].services.clear()), ["mdns.reflect.iot-to-lan.services"]);
    for bad in ["ipp._tcp", "_ipp", "_ipp._sctp", "_ipp._tcp.local", "_x y._tcp"] {
        assert_eq!(mdns_issues(|c| c.mdns.reflect[0].services.push(bad.into())), ["mdns.reflect.iot-to-lan.services[2]"], "{bad}");
    }
    assert_eq!(mdns_issues(|c| c.mdns.reflect[0].services.push("_IPP._TCP".into())), ["mdns.reflect.iot-to-lan.services[2]"], "twice, any case");
    // Names: keys, unique.
    assert_eq!(mdns_issues(|c| c.mdns.reflect[0].name = "Bad Name".into()), ["mdns.reflect[0].name"]);
    assert_eq!(
        mdns_issues(|c| c.mdns.reflect.push(c.mdns.reflect[0].clone())),
        ["mdns.reflect[1].name"]
    );
    assert_eq!(mdns_issues(|c| {
        let e = c.mdns.reflect[0].clone();
        c.mdns.reflect = (0..33).map(|i| MdnsReflect { name: alloc::format!("r{i}"), ..e.clone() }).collect();
    }), ["mdns.reflect"]);
}

#[test]
fn mdns_needs_the_zones_to_allow_it() {
    // The iot zone (input = reject) without "mdns": the source is refused.
    let issues = mdns_issues(|c| c.zones.iter_mut().find(|z| z.name == "iot").unwrap().allow.retain(|s| *s != Service::Mdns));
    assert_eq!(issues, ["mdns.reflect.iot-to-lan.from"]);
    // Guest (input = drop) without it: that target is refused.
    let issues = mdns_issues(|c| c.zones.iter_mut().find(|z| z.name == "guest").unwrap().allow.retain(|s| *s != Service::Mdns));
    assert_eq!(issues, ["mdns.reflect.iot-to-lan.to[1]"]);
    // The built-in lan zone accepts everything; redefined as drop it needs it.
    let issues = mdns_issues(|c| c.zones.push(Zone { name: "lan".into(), input: Policy::Drop, allow: vec![Service::Mgmt], forward_to: vec!["wan".into()] }));
    assert_eq!(issues, ["mdns.reflect.iot-to-lan.to[0]"]);
    // Message names the zone and where to fix it.
    let mut c = with_mdns();
    c.zones[0].allow.retain(|s| *s != Service::Mdns);
    let e = c.validate().unwrap_err();
    assert!(e[0].msg.contains("zone \"guest\" must allow \"mdns\""), "{}", e[0].msg);
}

#[test]
fn mdns_too_many_service_types() {
    let issues = mdns_issues(|c| {
        c.mdns.reflect[0].services = (0..proto_mdns::MAX_SERVICES + 1).map(|i| alloc::format!("_s{i}._tcp")).collect();
    });
    assert_eq!(issues, ["mdns.reflect"]);
    // Disabled entries do not count.
    let issues = mdns_issues(|c| {
        c.mdns.reflect[0].services = (0..proto_mdns::MAX_SERVICES + 1).map(|i| alloc::format!("_s{i}._tcp")).collect();
        c.mdns.reflect[0].enabled = false;
    });
    assert!(issues.is_empty());
}

#[test]
fn mdns_is_supported() {
    let mut c = with_mdns();
    c.dns.hosts.clear();
    assert!(c.unsupported().is_empty());
}

#[test]
fn mdns_cli_paths() {
    let c = with_mdns();
    let d = c.with_assignment(r#"mdns.reflect.iot-to-lan.services = ["_ipp._tcp"]"#).unwrap();
    assert_eq!(d.mdns.reflect[0].services, ["_ipp._tcp"]);
    let d = d.with_assignment(r#"mdns.reflect.cast = { from = "guest", to = ["lan"], services = ["_googlecast._tcp"] }"#).unwrap();
    assert_eq!(d.mdns.reflect.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["iot-to-lan", "cast"]);
    assert!(diff_lines(&c, &d).iter().any(|l| l.contains("mdns.reflect.cast")), "{:?}", diff_lines(&c, &d));
    let e = d.without("mdns.reflect.iot-to-lan").unwrap();
    assert_eq!(e.mdns.reflect.len(), 1);
    assert!(e.without("mdns").unwrap().mdns.is_empty());
    assert!(c.with_assignment(r#"mdns.reflect.iot-to-lan.to = ["dmz"]"#).unwrap().validate().is_err(), "checked on save");
}

// ---- per-network DNS domain ------------------------------------------------

#[test]
fn network_domain() {
    let text = FULL_V2.replace("zone = \"guest\"\n\n[[network]]", "zone = \"guest\"\ndomain = \"guest.home\"\n\n[[network]]");
    let c = parse(&text).unwrap();
    assert_eq!(c.networks[0].domain, None);
    assert_eq!(c.networks[0].domain(&c.dns), "home", "falls back to dns.domain");
    assert_eq!(c.networks[1].domain.as_deref(), Some("guest.home"));
    assert_eq!(c.networks[1].domain(&c.dns), "guest.home");
    assert_eq!(parse(&c.to_toml()).unwrap(), c);
    assert_eq!(parse_json(&c.to_json()).unwrap(), c);
    // Not written when unset.
    assert!(!Config::default().to_toml().contains("\ndomain = \"home.arpa\"\n[[network"));
    assert!(!parse(FULL_V2).unwrap().to_toml().contains("guest.home"));
    // Validation and editing by path.
    for bad in ["", "a b", "-x.home", "x..home", "x_y"] {
        assert_eq!(invalid(|c| c.networks[0].domain = Some(bad.into())), ["network.lan.domain"], "{bad:?}");
    }
    let d = c.with_assignment(r#"network.iot.domain = "iot.home""#).unwrap();
    assert_eq!(d.networks[2].domain(&d.dns), "iot.home");
    assert_eq!(d.without("network.iot.domain").unwrap().networks[2].domain, None);
}

// ---- DNS views (docs/dns-views.md) ----

/// The home topology (target/apu4/config-home.toml, trimmed): lan sees
/// everything, iot has no forwarding but a rule to Home Assistant,
/// powerstream forwards to the WAN only.
const HOME_VIEWS: &str = r#"
version = 2

[[network]]
name = "lan"
ipv4 = "192.168.1.1/24"

[[network]]
name = "iot"
vlan = 2
ipv4 = "192.168.2.1/24"
zone = "iot"
domain = "iot.home.arpa"

[[network]]
name = "powerstream"
vlan = 3
ipv4 = "192.168.3.1/24"
zone = "powerstream"
domain = "ps.home.arpa"

[[zone]]
name = "lan"
input = "accept"
forward_to = ["wan", "iot", "powerstream"]

[[zone]]
name = "iot"
input = "drop"
allow = ["dhcp", "dns"]
forward_to = []

[[zone]]
name = "powerstream"
input = "drop"
allow = ["dhcp", "dns"]
forward_to = ["wan"]

[[firewall.rule]]
name = "homeassistant"
from = "iot"
to = "lan"
dst = "192.168.1.200"
action = "accept"

[[firewall.rule]]
name = "no-rfc1918-wan-10"
from = "any"
to = "wan"
dst = "10.0.0.0/8"
action = "reject"

[dns]
domain = "home.arpa"
views = "firewall"
"#;

#[test]
fn dns_views_follow_the_firewall_on_the_home_topology() {
    const LAN: u32 = 1;
    const IOT: u32 = 2;
    const PS: u32 = 4;
    let c = parse(HOME_VIEWS).unwrap();
    assert_eq!(c.unsupported(), vec![]);
    let v = c.name_visibility();
    assert_eq!(v.all_networks(), LAN | IOT | PS);
    assert_eq!(v.seen_by(ip(192, 168, 1, 50)), LAN, "a LAN laptop: lan only");
    assert_eq!(v.seen_by(ip(192, 168, 1, 200)), LAN | IOT, "Home Assistant: the iot rule reaches it");
    assert_eq!(v.seen_by(ip(192, 168, 2, 10)), LAN | IOT, "an iot device: lan forwards to iot");
    assert_eq!(v.seen_by(ip(192, 168, 3, 5)), LAN | PS);
    assert_eq!(v.seen_by(ip(8, 8, 8, 8)), LAN | IOT | PS, "outside every network");
    // Controls: views = all; the rule disabled; a drop rule instead.
    let mut all = c.clone();
    all.dns.views = DnsViews::All;
    assert_eq!(all.name_visibility().seen_by(ip(192, 168, 1, 50)), LAN | IOT | PS);
    assert!(!all.to_toml().contains("views"), "the default is not written");
    let mut off = c.clone();
    off.firewall.rules[0].enabled = false;
    assert_eq!(off.name_visibility().seen_by(ip(192, 168, 1, 200)), LAN);
    let mut drop = c.clone();
    drop.firewall.rules[0].action = Action::Drop;
    assert_eq!(drop.name_visibility().seen_by(ip(192, 168, 1, 200)), LAN);
    // A rule without dst opens the whole network; from/to any.
    let mut wide = c.clone();
    wide.firewall.rules[0].dst = None;
    assert_eq!(wide.name_visibility().seen_by(ip(192, 168, 1, 50)), LAN | IOT);
    wide.firewall.rules[0].from = "any".into();
    assert_eq!(wide.name_visibility().seen_by(ip(192, 168, 1, 50)), LAN | IOT | PS);
    let mut to_any = c.clone();
    to_any.firewall.rules[0].to = "any".into();
    assert_eq!(to_any.name_visibility().seen_by(ip(192, 168, 1, 200)), LAN | IOT);
    assert_eq!(to_any.name_visibility().seen_by(ip(192, 168, 3, 200)), LAN | PS, "dst still limits");
    // Rules to the router reach no names.
    let mut router = c.clone();
    router.firewall.rules[0].to = "router".into();
    router.firewall.rules[0].dst = None;
    assert_eq!(router.name_visibility().seen_by(ip(192, 168, 1, 200)), LAN);
    // JSON keeps it.
    assert_eq!(parse_json(&c.to_json()).unwrap(), c);
}

#[test]
fn dns_host_names_resolve_to_a_domain_or_an_override() {
    let mut c = parse(HOME_VIEWS).unwrap();
    let h = |name: &str, nets: &[&str]| DnsHost {
        name: name.into(),
        ip: ip(192, 168, 1, 10),
        networks: nets.iter().map(|n| String::from(*n)).collect(),
    };
    c.dns.hosts = vec![
        h("nas", &[]),
        h("Boiler.IoT.home.arpa", &["iot", "lan"]),
        h("a.b.home.arpa", &[]),
        h("files.example.com", &["lan"]),
    ];
    assert_eq!(c.local_domains(), ["home.arpa", "iot.home.arpa", "ps.home.arpa"]);
    let local = |d: &str, l: &str| HostName::Local { domain: d.into(), label: l.into() };
    let got: Vec<(HostName, Option<u32>)> = c.local_hosts().into_iter().map(|l| (l.name, l.networks)).collect();
    assert_eq!(
        got,
        [
            (local("home.arpa", "nas"), None),
            (local("iot.home.arpa", "boiler"), Some(3)),
            (local("home.arpa", "a.b"), None),
            (HostName::Override("files.example.com".into()), Some(1)),
        ]
    );
    assert_eq!(c.validate(), Ok(()));
    let t = c.to_toml();
    assert!(t.contains("networks = [\"lan\"]") && parse(&t).unwrap() == c);
    assert_eq!(parse_json(&c.to_json()).unwrap(), c);
}

#[test]
fn dns_host_checks() {
    fn check(hosts: &[(&str, &[&str])]) -> Vec<String> {
        let mut c = parse(HOME_VIEWS).unwrap();
        c.networks[0].dhcp.statics.push(StaticLease {
            mac: "52:54:00:00:00:05".parse().unwrap(),
            ip: ip(192, 168, 1, 10),
            hostname: Some("NAS".into()),
        });
        c.dns.hosts = hosts
            .iter()
            .map(|(n, nets)| DnsHost {
                name: (*n).into(),
                ip: ip(192, 168, 1, 11),
                networks: nets.iter().map(|n| String::from(*n)).collect(),
            })
            .collect();
        match c.validate() {
            Ok(()) => Vec::new(),
            Err(v) => v.into_iter().map(|i| i.path).collect(),
        }
    }
    assert_eq!(check(&[("srv", &[]), ("srv", &["lan"])]), ["dns.host[1].name"], "overlap");
    assert_eq!(check(&[("srv", &["lan"]), ("SRV.home.arpa", &["iot", "lan"])]), ["dns.host[1].name"]);
    assert_eq!(check(&[("srv", &["lan"]), ("srv", &["iot"])]), Vec::<String>::new(), "other answer per network");
    assert_eq!(check(&[("srv", &[]), ("srv.iot.home.arpa", &[])]), Vec::<String>::new(), "other domain");
    assert_eq!(check(&[("srv", &["guest"])]), ["dns.host[0].networks[0]"]);
    assert_eq!(check(&[("srv", &["lan", "lan"])]), ["dns.host[0].networks[1]"]);
    assert_eq!(check(&[("example.com", &[])]), ["dns.host[0].networks"], "override needs networks");
    assert_eq!(check(&[("example.com", &["iot"])]), Vec::<String>::new());
    assert_eq!(check(&[("iot.home.arpa", &[])]), ["dns.host[0].name"], "a domain itself");
    assert_eq!(check(&[("1.1.168.192.in-addr.arpa", &["lan"])]), ["dns.host[0].name"]);
    assert_eq!(check(&[("bad name", &[])]), ["dns.host[0].name"]);
    assert_eq!(check(&[("nas", &[])]), ["dns.host[0].name"], "a reservation's hostname for everyone");
    assert_eq!(check(&[("nas", &["iot"])]), Vec::<String>::new(), "for some networks: takes it over");
    assert_eq!(check(&[("router", &[])]), Vec::<String>::new());
    // Special-use names are the resolver's (proto_dns::special).
    // (A dotless name is a host in dns.domain: `localhost.home.arpa`.)
    for n in ["app.localhost", "x.onion", "printer.local", "a.invalid"] {
        assert_eq!(check(&[(n, &["lan"])]), ["dns.host[0].name"], "{n}");
    }
    assert_eq!(check(&[("printer.test", &["lan"]), ("localhost", &[])]), Vec::<String>::new());
}

#[test]
fn dns_views_and_hosts_from_the_cli() {
    let c = parse(HOME_VIEWS).unwrap();
    let c = c.with_assignment(r#"dns.views = "all""#).unwrap();
    assert_eq!(c.dns.views, DnsViews::All);
    let c = c.with_assignment(r#"dns.views = "firewall""#).unwrap();
    assert_eq!(c.dns.views, DnsViews::Firewall);
    assert!(c.with_assignment(r#"dns.views = "some""#).is_err());
    let c = c
        .with_assignment(r#"dns.host = [{ name = "nas", ip = "192.168.1.10", networks = ["lan"] }, { name = "nas", ip = "192.168.2.10", networks = ["iot"] }]"#)
        .unwrap();
    assert_eq!(c.dns.hosts.len(), 2);
    assert_eq!(c.dns.hosts[1].networks, ["iot"]);
    let d = diff_lines(&parse(HOME_VIEWS).unwrap(), &c);
    assert!(d.iter().any(|l| l.starts_with("+ dns.host[1].networks")), "{d:?}");
    // Validation (at `config save`) refuses an overlapping name.
    let overlap = c.with_assignment(r#"dns.host = [{ name = "nas", ip = "192.168.1.10" }, { name = "nas", ip = "192.168.2.10" }]"#).unwrap();
    assert_eq!(overlap.validate().unwrap_err()[0].path, "dns.host[1].name");
    // Unset: back to none.
    assert!(c.without("dns.host").unwrap().dns.hosts.is_empty());
    assert_eq!(c.without("dns.views").unwrap().dns.views, DnsViews::All);
}

fn route(name: &str, dst: &str, via: core::net::Ipv4Addr) -> Route {
    Route { name: name.into(), enabled: true, dst: dst.parse().unwrap(), via: via.into() }
}

#[test]
fn routes_parse_round_trip_and_feed_option_121() {
    let doc = lan_doc(
        "192.168.1.1/24",
        "[[route]]\nname = \"lab\"\ndst = \"10.20.0.0/24\"\nvia = \"192.168.1.2\"\n\n\
         [[route]]\nname = \"vpn\"\nenabled = false\ndst = \"10.30.0.0/16\"\nvia = \"192.168.1.3\"\n\n\
         [[route]]\nname = \"modem\"\ndst = \"192.168.100.1\"\nvia = \"100.64.0.2\"\n",
    );
    let c = parse(&doc).unwrap();
    assert_eq!(c.routes.len(), 3);
    assert_eq!(c.routes[2].v4().unwrap().0.prefix, 32, "an address is a /32");
    assert_eq!(parse(&c.to_toml()).unwrap(), c, "{}", c.to_toml());
    assert!(!c.to_toml().contains("[[route]]\nname = \"lab\"\nenabled"), "{}", c.to_toml());
    assert_eq!(c.to_toml().matches("enabled = true").count(), 1, "only [ipv6]'s");
    assert_eq!(c.route_via(&c.routes[0]), RouteVia::Network(&c.networks[0]));
    assert_eq!(c.route_via(&c.routes[2]), RouteVia::Wan);
    // Only enabled routes through this network's routers.
    assert_eq!(c.network_routes("lan"), vec![(ip(10, 20, 0, 0), 24, ip(192, 168, 1, 2))]);
    assert_eq!(c.network_routes("nosuch"), vec![]);
    assert_eq!(parse_json(&c.to_json()).unwrap(), c);
    assert!(!Config::default().to_toml().contains("route"));
}

#[test]
fn route_checks() {
    let gw = ip(192, 168, 1, 2);
    let one = |dst: &'static str, via| issues(move |c| c.routes.push(route("r", dst, via)));
    assert!(one("10.20.0.0/24", gw).is_empty());
    assert!(one("10.0.0.0/8", gw).is_empty());
    assert!(one("192.168.0.0/16", gw).is_empty(), "around the LAN: the LAN is the longer match");
    assert_eq!(one("10.20.0.5/24", gw), ["route.r.dst"], "host bits");
    assert_eq!(one("0.0.0.0/0", gw), ["route.r.dst"], "the default route");
    assert_eq!(one("192.168.1.128/25", gw), ["route.r.dst"], "inside the LAN");
    assert_eq!(one("192.168.1.0/24", gw), ["route.r.dst"], "the LAN itself");
    assert_eq!(one("127.0.0.0/8", gw), ["route.r.dst"]);
    assert_eq!(one("224.0.0.0/4", gw), ["route.r.dst"]);
    assert_eq!(one("10.20.0.0/24", ip(192, 168, 1, 1)), ["route.r.via"], "the router itself");
    assert_eq!(one("10.20.0.0/24", ip(192, 168, 1, 255)), ["route.r.via"], "broadcast");
    // Through the WAN (DHCP): anything unicast, not inside dst.
    assert!(one("10.20.0.0/24", ip(100, 64, 0, 2)).is_empty());
    assert_eq!(one("100.64.0.0/10", ip(100, 64, 0, 2)), ["route.r.via"]);
    assert_eq!(one("10.20.0.0/24", ip(127, 0, 0, 1)), ["route.r.via"]);
    assert_eq!(
        issues(|c| {
            c.wan.mode = WanMode::Pppoe;
            c.routes.push(route("r", "10.20.0.0/24", ip(100, 64, 0, 2)));
        }),
        ["route.r.via"],
        "PPPoE has no other routers"
    );
    assert!(
        issues(|c| {
            c.wan.mode = WanMode::Pppoe;
            c.routes.push(route("r", "10.20.0.0/24", gw));
        })
        .is_empty(),
        "a LAN route with PPPoE"
    );
    // Names, duplicates, the limit.
    assert_eq!(
        issues(|c| {
            c.routes.push(route("a", "10.20.0.0/24", gw));
            c.routes.push(route("b", "10.20.0.0/24", ip(192, 168, 1, 3)));
        }),
        ["route.b.dst"]
    );
    assert_eq!(
        issues(|c| {
            c.routes.push(route("a", "10.20.0.0/24", gw));
            c.routes.push(route("a", "10.21.0.0/24", gw));
        }),
        ["route[1].name"]
    );
    assert_eq!(
        issues(|c| {
            for k in 0..=validate::MAX_ROUTES as u8 {
                c.routes.push(route(&alloc::format!("r{k}"), &alloc::format!("10.{k}.0.0/16"), gw));
            }
        }),
        ["route"]
    );
}

#[test]
fn routes_by_name_on_the_cli() {
    let c = Config::default()
        .with_assignment(r#"route.lab = { dst = "10.20.0.0/24", via = "192.168.1.2" }"#)
        .unwrap();
    assert_eq!(c.routes, vec![route("lab", "10.20.0.0/24", ip(192, 168, 1, 2))]);
    let c = c.with_assignment("route.lab.enabled = false").unwrap();
    assert!(!c.routes[0].enabled);
    let c = c.without("route.lab.enabled").unwrap();
    assert!(c.routes[0].enabled);
    assert!(c.with_assignment(r#"route.lab.via = "192.168.1.1""#).unwrap().validate().is_err());
    assert!(c.without("route.lab").unwrap().routes.is_empty());
}

#[test]
fn routed_subnets_belong_to_their_routers_network_in_dns_views() {
    const LAN: u32 = 1;
    let mut c = parse(HOME_VIEWS).unwrap();
    // Behind a router on the iot network: iot's names.
    let iot = c.networks[1].ipv4.host(2);
    c.routes.push(route("behind-iot", "10.40.0.0/16", iot));
    c.routes.push(route("behind-lan", "10.40.1.0/24", ip(192, 168, 1, 2)));
    c.validate().unwrap();
    let v = c.name_visibility();
    assert_eq!(v.seen_by(ip(10, 40, 9, 9)), v.seen_by(c.networks[1].ipv4.host(10)), "as iot");
    assert_eq!(v.seen_by(ip(10, 40, 1, 9)), LAN, "the longer route wins");
    c.routes[0].enabled = false;
    assert_eq!(c.name_visibility().seen_by(ip(10, 40, 9, 9)), LAN | 2 | 4, "a disabled route: outside");
}

/// `shaping.queue_ms` is left out at its default (older kernels refuse
/// unknown fields), written when set, and read back.
#[test]
fn queue_ms_written_only_when_set() {
    let d = Config::default();
    assert!(!d.to_toml().contains("queue_ms"), "{}", d.to_toml());
    let c = parse("[shaping]\nqueue_ms = 50\n").unwrap();
    assert_eq!(c.shaping.queue_ms, 50);
    assert!(c.to_toml().contains("queue_ms = 50"));
    assert_eq!(parse(&c.to_toml()).unwrap().shaping.queue_ms, 50);
}

/// The port names: `wan0`, then `lan{i-1}` up to the cap; every name
/// below the cap is accepted in `[[network]] ports` and `[port.<name>]`,
/// the first name past it (and the WAN as a network's port) is not.
#[test]
fn port_names_up_to_the_cap() {
    assert_eq!(PORT_NAMES.len(), MAX_PORTS);
    assert_eq!(PORT_NAMES[0], PORT_WAN);
    for (i, name) in PORT_NAMES.iter().enumerate() {
        assert_eq!(port_index(name), Some(i));
        assert!(is_port_name(name));
        if i > 0 {
            assert_eq!(*name, alloc::format!("lan{}", i - 1));
            assert!(is_lan_port(name));
        }
    }
    assert!(!is_lan_port(PORT_WAN));
    let past = alloc::format!("lan{}", MAX_PORTS - 1);
    assert!(!is_port_name(&past) && port_index(&past).is_none());

    let base = parse(FULL_V2).unwrap();
    for name in &PORT_NAMES[1..] {
        let mut c = base.clone();
        c.networks[1].ports = vec![String::from(*name)];
        c.ports.insert(String::from(*name), Port { rx_moderation_us: 10, ..Port::default() });
        assert_eq!(c.unsupported(), vec![], "{name}");
        assert_eq!(c.validate(), Ok(()), "{name}");
        assert_eq!(parse(&c.to_toml()).unwrap(), c, "{name}: round trip");
    }
    let mut c = base.clone();
    c.networks[1].ports = vec![past.clone()];
    assert_eq!(c.unsupported()[0].path, "network.guest.ports");
    assert!(c.unsupported()[0].msg.contains("lan0, lan1, lan2"), "{:?}", c.unsupported());
    c.networks[1].ports = vec![String::from(PORT_WAN)];
    assert_eq!(c.unsupported()[0].path, "network.guest.ports");
    assert_eq!(
        invalid(|c| {
            c.ports.insert(past.clone(), Port { rx_moderation_us: 10, ..Port::default() });
        }),
        [alloc::format!("port.{past}")]
    );
}

/// `[port.<name>]`: defaults for ports without a table, written only
/// when there is one, round trip, port names and range checked, the CLI's
/// `config set` on a table that is not written yet.
#[test]
fn port_settings() {
    assert!(!Config::default().to_toml().contains("[port."), "{}", Config::default().to_toml());
    let c = parse("[port.lan0]\nrx_moderation_us = 100\n[port.lan1]\nrx_moderation_us = 50\n").unwrap();
    assert_eq!(
        ["wan0", "lan0", "lan1", "lan2"].map(|p| c.port(p).rx_moderation_us),
        [0, 100, 50, 0]
    );
    assert!(c.to_toml().contains("[port.lan0]\nrx_moderation_us = 100"), "{}", c.to_toml());
    assert_eq!(parse(&c.to_toml()).unwrap(), c);
    // A table with only defaults (an empty field on the web form) is not
    // written; the port gets the same values without it.
    let e = parse("[port.wan0]\n[port.lan0]\nrx_moderation_us = 100\n").unwrap();
    assert!(!e.to_toml().contains("wan0"), "{}", e.to_toml());
    // ... and dropped when read, so text and value round-trip (found by the
    // `config` fuzz target).
    assert_eq!(e.ports.keys().collect::<Vec<_>>(), ["lan0"]);
    assert_eq!(parse(&e.to_toml()).unwrap(), e);
    assert!(!parse("[port.wan0]\nrx_moderation_us = 0\n").unwrap().to_toml().contains("[port."));
    assert!(parse("[port.lan0]\nrx_moderation = 1\n").is_err(), "unknown field");
    assert_eq!(
        invalid(|c| {
            c.ports.insert("eth0".into(), Port { rx_moderation_us: 10, ..Port::default() });
        }),
        ["port.eth0"]
    );
    assert_eq!(
        invalid(|c| {
            c.ports.insert("lan2".into(), Port { rx_moderation_us: MAX_RX_MODERATION_US + 1, ..Port::default() });
        }),
        ["port.lan2.rx_moderation_us"]
    );
    let mut ok = Config::default();
    ok.ports.insert("wan0".into(), Port { rx_moderation_us: MAX_RX_MODERATION_US, tx_moderation_us: MAX_RX_MODERATION_US, mac: None });
    assert_eq!(ok.validate(), Ok(()));
    assert_eq!(
        invalid(|c| {
            c.ports.insert("lan1".into(), Port { tx_moderation_us: MAX_RX_MODERATION_US + 1, ..Port::default() });
        }),
        ["port.lan1.tx_moderation_us"]
    );
    let t = parse("[port.lan0]\ntx_moderation_us = 20\n").unwrap();
    assert_eq!((t.port("lan0").tx_moderation_us, t.port("lan0").rx_moderation_us), (20, 0));
    assert_eq!(parse(&t.to_toml()).unwrap(), t);
    let d = Config::default().with_assignment("port.lan1.rx_moderation_us = 25").unwrap();
    assert_eq!((d.port("lan1").rx_moderation_us, d.port("lan0").rx_moderation_us), (25, 0));
}

/// `shaping.ack_filter` likewise: left out while off.
#[test]
fn ack_filter_written_only_when_on() {
    assert!(!Config::default().to_toml().contains("ack_filter"));
    let c = parse("[shaping]\nack_filter = true\n").unwrap();
    assert!(c.shaping.ack_filter);
    assert!(c.to_toml().contains("ack_filter = true"));
    assert!(parse(&c.to_toml()).unwrap().shaping.ack_filter);
}

#[test]
fn ipv6_section_round_trips_and_validates_the_ula() {
    // On by default, and always written with `enabled`: an older kernel
    // (a rollback) reads a missing section as off.
    let d = Config::default();
    assert!(d.ipv6.enabled);
    assert!(d.to_toml().contains("[ipv6]\nenabled = true\n"), "{}", d.to_toml());
    assert!(parse(&lan_doc("10.10.0.1/24", "")).unwrap().ipv6.enabled, "missing = on");
    let off = parse(&lan_doc("10.10.0.1/24", "[ipv6]\nenabled = false\n")).unwrap();
    assert!(!off.ipv6.enabled);
    assert!(off.to_toml().contains("enabled = false"));
    assert_eq!(parse(&off.to_toml()).unwrap(), off);
    let c = parse(&lan_doc("10.10.0.1/24", "[ipv6]\nenabled = true\nula_prefix = \"fd12:3456:789a::/48\"\n")).unwrap();
    assert!(c.ipv6.enabled);
    assert_eq!(c.ipv6.ula_prefix.unwrap().to_string(), "fd12:3456:789a::/48");
    assert_eq!(parse(&c.to_toml()).unwrap(), c);
    let ula = |s: &str| {
        invalid(|c| {
            c.ipv6.enabled = true;
            c.ipv6.ula_prefix = Some(s.parse().unwrap());
        })
    };
    for bad in ["2001:db8::/48", "fd12:3456:789a::/56", "fd12:3456:789a:1::/48", "fe80::/48"] {
        assert_eq!(ula(bad), vec![String::from("ipv6.ula_prefix")], "{bad}");
    }
    assert!(issues(|c| c.ipv6.ula_prefix = Some("fc00:1:2::/48".parse().unwrap())).is_empty());
    assert!(parse(&lan_doc("10.10.0.1/24", "[ipv6]\nula_prefix = \"fd::/129\"\n")).is_err());
    assert!(parse(&lan_doc("10.10.0.1/24", "[ipv6]\nbogus = 1\n")).is_err());
}

#[test]
fn network_ipv6_switch() {
    let c = parse(&lan_doc("10.10.0.1/24", "")).unwrap();
    assert!(c.networks[0].ipv6);
    assert!(!c.to_toml().contains("ipv6 ="), "on by default, not written");
    let mut d = c.clone();
    d.networks[0].ipv6 = false;
    let t = d.to_toml();
    assert!(t.contains("ipv6 = false"), "{t}");
    assert_eq!(parse(&t).unwrap(), d);
    // The CLI: by name and `lan.`, unset = back on.
    let off = c.with_assignment("network.lan.ipv6 = false").unwrap();
    assert_eq!(off, d);
    assert_eq!(c.with_assignment("lan.ipv6 = false").unwrap(), d);
    assert_eq!(off.without("network.lan.ipv6").unwrap(), c);
    assert_eq!(c.without("network.lan.ipv6").unwrap(), c, "already on");
}

#[test]
fn ipv6_prefix_delegation_settings() {
    let c = Config::default();
    assert!(c.ipv6.dhcpv6_pd && c.ipv6.prefix_hint == 56);
    let c = parse(&lan_doc("10.10.0.1/24", "[ipv6]\nenabled = true\ndhcpv6_pd = false\nprefix_hint = 60\n")).unwrap();
    assert!(!c.ipv6.dhcpv6_pd);
    assert_eq!(c.ipv6.prefix_hint, 60);
    assert_eq!(parse(&c.to_toml()).unwrap(), c);
    for bad in [47, 65] {
        assert_eq!(invalid(|c| c.ipv6.prefix_hint = bad), vec![String::from("ipv6.prefix_hint")], "{bad}");
    }
    // Defaults are not written out.
    let t = Config::default().to_toml();
    assert!(!t.contains("dhcpv6_pd") && !t.contains("prefix_hint"), "{t}");
}

#[test]
fn ipv6_rule_fields_roundtrip() {
    let t = r#"
[[firewall.rule]]
name = "qbit6"
from = "wan"
to = "lan"
proto = "tcp+udp"
dst_iid = "::5054:ff:fe00:10"
dst_port = 9524
action = "accept"

[[firewall.rule]]
name = "admin6"
from = "wan"
to = "lan"
src = "2001:db8:9::/48"
dst = "2001:db8:100::10"
action = "accept"
"#;
    let c: Config = toml::from_str(&alloc::format!("version = 2\n{t}")).unwrap();
    let r = &c.firewall.rules;
    assert_eq!(r[0].dst_iid, Some("::5054:ff:fe00:10".parse().unwrap()));
    assert_eq!(r[1].src.unwrap().v6().unwrap().prefix, 48);
    assert_eq!(r[1].dst.unwrap().v6().unwrap().prefix, 128, "a bare address is /128");
    let back = toml::to_string(&c).unwrap();
    assert!(back.contains("dst_iid = \"::5054:ff:fe00:10\""), "{back}");
    assert!(back.contains("dst = \"2001:db8:100::10\""), "{back}");
}

#[test]
fn ipv6_upstreams_ntp_and_routes() {
    use core::net::IpAddr;
    // DNS upstreams: [addr]:port#name, a bare address, the name check.
    let u = Upstream::parse("[2606:4700:4700::1111]:853#cloudflare-dns.com").unwrap();
    assert_eq!((u.ip, u.port, u.name.as_deref()), ("2606:4700:4700::1111".parse::<IpAddr>().unwrap(), Some(853), Some("cloudflare-dns.com")));
    assert_eq!(alloc::format!("{u}"), "[2606:4700:4700::1111]:853#cloudflare-dns.com");
    let u = Upstream::parse("2001:4860:4860::8888").unwrap();
    assert_eq!((u.port, alloc::format!("{u}")), (None, String::from("2001:4860:4860::8888")));
    assert!(Upstream::parse("[2606:4700:4700::1111]853").is_err());
    assert!(Upstream::parse("fe80::1").is_err(), "link-local");
    assert!(Upstream::parse("::1").is_err());
    assert!(Upstream::parse("[2606:4700:4700::1111]:853#2606:4700:4700::1111").is_ok(), "an IP certificate name");
    // NTP: IPv6 literals.
    assert!(issues(|c| c.time.ntp_servers = vec!["2001:db8::123".into()]).is_empty());
    // Routes: IPv6 through a host in network 0's unique local /64.
    let r6 = |dst: &str, via: &str| Route { name: "r6".into(), enabled: true, dst: dst.parse().unwrap(), via: via.parse().unwrap() };
    let one = |r: Route| issues(move |c| c.routes.push(r));
    assert!(one(r6("fd00:30::/64", "fd12:3456:789a::5")).is_empty());
    assert!(one(r6("2001:db8:500::/48", "fd12:3456:789a::5")).is_empty());
    assert_eq!(one(r6("fd00:30::5/64", "fd12:3456:789a::5")), ["route.r6.dst"], "host bits");
    assert_eq!(one(r6("::/0", "fd12:3456:789a::5")), ["route.r6.dst"], "default");
    assert_eq!(one(r6("fe80::/64", "fd12:3456:789a::5")), ["route.r6.dst"], "link-local");
    assert_eq!(one(r6("fd00:30::/64", "2001:db8::5")), ["route.r6.via"], "not unique local");
    assert_eq!(one(r6("fd00:30::/64", "fd12:3456:789a:7::5")), ["route.r6.via"], "no network 7");
    assert_eq!(one(r6("fd00:30::/64", "fd12:3456:789a::1")), ["route.r6.via"], "the router");
    assert_eq!(one(r6("fd00:30::/64", "192.168.1.2")), ["route.r6.via"], "mixed families");
    let off = r6("fd00:30::/64", "fd12:3456:789a::5");
    assert_eq!(issues(move |c| {
        c.networks[0].ipv6 = false;
        c.routes.push(off);
    }), ["route.r6.via"], "network with IPv6 off");
    let c = parse(&lan_doc("192.168.1.1/24", "[[route]]\nname = \"r6\"\ndst = \"fd00:30::/64\"\nvia = \"fd12:3456:789a::5\"\n")).unwrap();
    assert!(c.routes[0].v6().is_some() && c.routes[0].v4().is_none());
    assert_eq!(c.route_via(&c.routes[0]), RouteVia::Network(&c.networks[0]));
    assert!(c.network_routes("lan").is_empty(), "no option 121 for IPv6");
    assert_eq!(parse(&c.to_toml()).unwrap(), c);
}

/// Ports by MAC (`[port.<name>] mac`, `assign_ports`): pins win, the rest
/// keep PCI order, a missing MAC falls back to PCI order, extra NICs are
/// unused; validation and the trial.
#[test]
fn ports_by_mac() {
    let m = |b: u8| Mac([0x52, 0x54, 0, 0, 0, b]);
    // No pins: PCI order, as before; past the cap unused.
    let a = assign_ports(&[m(1), m(2), m(3)], &[]);
    assert_eq!((a.nics, a.unused, a.notes), (vec![0, 1, 2], vec![], vec![]));
    let five = [m(1), m(2), m(3), m(4), m(5)];
    let a = assign_ports(&five, &[]);
    assert_eq!((a.nics, a.unused), (vec![0, 1, 2, 3], vec![4]));
    // The Proxmox case: the 5th NIC is scanned first; pinning wan0 and
    // lan0 puts them back, the unpinned rest keeps PCI order.
    let scanned = [m(5), m(1), m(2), m(3), m(4)];
    let a = assign_ports(&scanned, &[(0, m(1)), (1, m(2))]);
    assert_eq!((a.nics, a.unused, a.notes), (vec![1, 2, 0, 3], vec![4], vec![]));
    // Swapped WAN and LAN: the pins swap them back (negative control: the
    // same NICs without pins keep the swapped order).
    let a = assign_ports(&[m(2), m(1)], &[(0, m(1)), (1, m(2))]);
    assert_eq!(a.nics, vec![1, 0]);
    assert_eq!(assign_ports(&[m(2), m(1)], &[]).nics, vec![0, 1]);
    // A pinned NIC beyond the cap is preferred over an unpinned one.
    let a = assign_ports(&five, &[(3, m(5))]);
    assert_eq!((a.nics, a.unused), (vec![0, 1, 2, 4], vec![3]));
    // A pinned MAC no NIC has: noted, the name goes by PCI order.
    let a = assign_ports(&[m(7), m(2)], &[(0, m(1))]);
    assert_eq!((a.nics, a.notes), (vec![0, 1], vec![PinNote::Missing { port: 0, mac: m(1) }]));
    // Pinned to a port past the count (2 NICs, lan2): the NIC takes a free
    // name first.
    let a = assign_ports(&[m(1), m(2)], &[(3, m(1))]);
    assert_eq!((a.nics, a.notes), (vec![0, 1], vec![PinNote::PastPorts { port: 3, nic: 0 }]));
    let a = assign_ports(&[m(1), m(2)], &[(0, m(2)), (3, m(1))]);
    assert_eq!(a.nics, vec![1, 0]);
    // Every assignment is a permutation of a subset (fuzz-like sweep).
    for pins in [vec![], vec![(0, m(3))], vec![(2, m(1)), (0, m(5))], vec![(1, m(9))]] {
        for k in 0..=5 {
            let a = assign_ports(&five[..k], &pins);
            let mut all: Vec<usize> = a.nics.iter().chain(&a.unused).copied().collect();
            all.sort();
            assert_eq!(all, (0..k).collect::<Vec<_>>(), "{pins:?} {k}");
            assert_eq!(a.nics.len(), k.min(MAX_PORTS));
        }
    }

    // Config: written, round trip, pins in index order.
    let c = parse("[port.lan0]\nmac = \"52:54:00:00:00:02\"\n[port.wan0]\nmac = \"52:54:00:00:00:01\"\n").unwrap();
    assert_eq!(c.port_pins(), vec![(0, m(1)), (1, m(2))]);
    assert!(c.to_toml().contains("[port.wan0]\nrx_moderation_us = 0\ntx_moderation_us = 0\nmac = \"52:54:00:00:00:01\""), "{}", c.to_toml());
    assert_eq!(parse(&c.to_toml()).unwrap(), c);
    // Validation: unicast, not zero, each MAC once.
    for bad in ["01:00:5e:00:00:01", "00:00:00:00:00:00"] {
        assert_eq!(
            invalid(|c| {
                c.ports.insert("wan0".into(), Port { mac: Some(bad.parse().unwrap()), ..Port::default() });
            }),
            ["port.wan0.mac"]
        );
    }
    assert_eq!(
        invalid(|c| {
            c.ports.insert("wan0".into(), Port { mac: Some(m(1)), ..Port::default() });
            c.ports.insert("lan0".into(), Port { mac: Some(m(1)), ..Port::default() });
        }),
        ["port.wan0.mac"]
    );
    // A pin change boots as a trial; another port setting does not.
    let base = parse(FULL_V2).unwrap();
    let mut p = base.clone();
    p.ports.insert("wan0".into(), Port { mac: Some(m(1)), ..Port::default() });
    assert!(p.needs_trial(&base));
    let mut q = base.clone();
    q.ports.insert("wan0".into(), Port { rx_moderation_us: 50, ..Port::default() });
    assert!(!q.needs_trial(&base));
}

// ---- WireGuard ---------------------------------------------------------------

/// RFC 7748 §6.1's Alice: private key and its public key, as `wg` writes them.
const WG_PRIVATE: &str = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
const WG_PUBLIC: &str = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";
const PHONE_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const LAPTOP_KEY: &str = "//////////////////////////////////////////8=";

const WG_DOC: &str = r#"
version = 2

[[network]]
name = "lan"
ipv4 = "10.10.0.1/24"

[wireguard]
listen_port = 51820
private_key = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo="
address = "10.99.0.1/24"
address6 = "fd00:99::1/64"

[[wireguard.peer]]
name = "phone"
public_key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
preshared_key = "//////////////////////////////////////////8="
allowed_ips = ["10.99.0.2", "fd00:99::2"]
keepalive = 25

[[wireguard.peer]]
name = "office"
public_key = "//////////////////////////////////////////8="
allowed_ips = ["10.99.0.3", "172.16.5.0/24"]
endpoint = "198.51.100.7:51820"
"#;

fn wg(c: &mut Config) -> &mut Wireguard {
    c.wireguard.get_or_insert_with(|| Wireguard {
        private_key: Some(WG_PRIVATE.into()),
        peers: vec![WgPeer {
            name: "phone".into(),
            public_key: PHONE_KEY.parse().unwrap(),
            preshared_key: None,
            allowed_ips: vec!["10.99.0.2".parse().unwrap()],
            endpoint: None,
            keepalive: 0,
            zone: None,
            address: None,
            uplink: false,
            uplink_networks: Vec::new(),
        }],
        ..Wireguard::default()
    })
}

#[test]
fn wg_keys_in_base64() {
    for (text, bytes) in [
        (PHONE_KEY, core::array::from_fn::<u8, 32, _>(|i| i as u8)),
        (LAPTOP_KEY, [0xff; 32]),
    ] {
        let k: WgKey = text.parse().unwrap();
        assert_eq!(k.0, bytes);
        assert_eq!(k.to_string(), text);
    }
    for bad in [
        "",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",   // no padding
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8==", // 45
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=",  // low bits set
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh-=",  // URL alphabet
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGx=dHh8=",
    ] {
        assert!(bad.parse::<WgKey>().is_err(), "{bad:?}");
    }
}

#[test]
fn wg_document_parses_and_round_trips() {
    let c = parse(WG_DOC).unwrap();
    let w = c.wireguard.as_ref().unwrap();
    assert_eq!(w.listen_port, 51820);
    assert_eq!(w.zone, "lan");
    assert_eq!(w.peers.len(), 2);
    assert_eq!(w.peers[0].keepalive, 25);
    assert_eq!(w.peers[1].endpoint, Some("198.51.100.7:51820".parse().unwrap()));
    assert_eq!(parse(&c.to_toml()).unwrap(), c);
    assert_eq!(parse_json(&c.to_json()).unwrap(), c);
    assert_eq!(c.wireguard_public_key().unwrap().to_string(), WG_PUBLIC);
    // The kernel implements it (M12 step 4).
    assert!(c.unsupported().is_empty());
    // No section: off, not written.
    assert!(Config::default().wireguard.is_none());
    assert!(!Config::default().to_toml().contains("wireguard"));
    // A sparse section fills in the defaults.
    let c = parse(&lan_doc("10.10.0.1/24", "[wireguard]\n")).unwrap();
    assert_eq!(c.wireguard, Some(Wireguard::default()));
}

#[test]
fn wg_secrets() {
    let c = parse(WG_DOC).unwrap();
    let shown = c.without_secrets();
    let text = shown.to_toml();
    assert!(!text.contains(WG_PRIVATE) && !text.contains("preshared_key"), "{text}");
    assert!(text.contains(PHONE_KEY), "public keys are shown");
    // A save of what was shown keeps the stored secrets.
    let mut back = parse(&text).unwrap();
    back.keep_secrets(&c);
    assert_eq!(back, c);
    // Matched by public key: a peer renamed keeps its pre-shared key, a new
    // key under the old name does not inherit it.
    let mut renamed = shown.clone();
    renamed.wireguard.as_mut().unwrap().peers[0].name = "phone2".into();
    renamed.keep_secrets(&c);
    assert!(renamed.wireguard.as_ref().unwrap().peers[0].preshared_key.is_some());
    let mut rekeyed = shown.clone();
    rekeyed.wireguard.as_mut().unwrap().peers[0].public_key = "AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".parse().unwrap();
    rekeyed.keep_secrets(&c);
    assert!(rekeyed.wireguard.as_ref().unwrap().peers[0].preshared_key.is_none());
    // An empty string clears the pre-shared key.
    let mut cleared = shown;
    cleared.wireguard.as_mut().unwrap().peers[0].preshared_key = Some(String::new());
    cleared.keep_secrets(&c);
    assert_eq!(cleared.wireguard.as_ref().unwrap().peers[0].preshared_key.as_deref(), Some(""));
    assert!(cleared.validate().is_ok());
}

#[test]
fn wg_key_generation() {
    let mut pool = auth::Pool::new(&[7; 32]);
    // No section: nothing.
    let mut c = Config::default();
    assert!(!c.generate_wireguard_key(&mut pool));
    // A new section without a key: one is made, clamped, valid.
    let mut c = parse(&lan_doc("10.10.0.1/24", "[wireguard]\n")).unwrap();
    assert!(c.wireguard_public_key().is_none());
    assert!(c.generate_wireguard_key(&mut pool));
    let k: WgKey = c.wireguard.as_ref().unwrap().private_key.as_deref().unwrap().parse().unwrap();
    assert_eq!(k.0[0] & 7, 0);
    assert_eq!(k.0[31] & 0xc0, 0x40);
    assert!(c.wireguard_public_key().is_some());
    assert!(c.validate().is_ok());
    // A key is kept; an empty one is replaced.
    let first = c.clone();
    assert!(!c.generate_wireguard_key(&mut pool));
    assert_eq!(c, first);
    c.wireguard.as_mut().unwrap().private_key = Some(String::new());
    assert!(c.generate_wireguard_key(&mut pool));
    assert_ne!(c.wireguard_public_key(), first.wireguard_public_key());
    // The order on save: keep_secrets first, so a shown config keeps its key.
    let mut saved = first.without_secrets();
    saved.keep_secrets(&first);
    assert!(!saved.generate_wireguard_key(&mut pool));
    assert_eq!(saved, first);
}

#[test]
fn wg_checks() {
    assert!(issues(|c| {
        wg(c);
    })
    .is_empty());
    let one = |f: fn(&mut Wireguard)| issues(|c| f(wg(c)));
    assert_eq!(one(|w| w.listen_port = 0), ["wireguard.listen_port"]);
    assert_eq!(one(|w| w.listen_port = 60_000), ["wireguard.listen_port"]);
    assert_eq!(one(|w| w.private_key = Some("nope".into())), ["wireguard.private_key"]);
    assert!(one(|w| w.private_key = None).is_empty(), "made at save");
    assert_eq!(one(|w| w.address = "10.99.0.0/24".parse().unwrap()), ["wireguard.address"]);
    assert_eq!(one(|w| w.address = "10.99.0.1/31".parse().unwrap()), ["wireguard.address"]);
    assert_eq!(one(|w| w.address = "127.0.0.1/8".parse().unwrap()), ["wireguard.address"]);
    assert_eq!(one(|w| w.address6 = Some("fd00:99::/64".parse().unwrap())), ["wireguard.address6"]);
    assert_eq!(one(|w| w.address6 = Some("fe80::1/64".parse().unwrap())), ["wireguard.address6"]);
    assert!(one(|w| w.address6 = Some("fd00:99::1/64".parse().unwrap())).is_empty());
    assert_eq!(one(|w| w.zone = "vpn".into()), ["wireguard.zone"]);
    assert_eq!(one(|w| w.zone = "wan".into()), ["wireguard.zone"]);
    assert_eq!(one(|w| w.mtu = Some(1500)), ["wireguard.mtu"]);
    assert!(one(|w| w.mtu = Some(1420)).is_empty());
    // The tunnel subnet apart from the networks.
    let lan = Config::default().networks[0].ipv4;
    let c = issues(|c| wg(c).address = lan);
    assert!(c.contains(&String::from("wireguard.address")), "{c:?}");
    // Peers.
    let peer = |f: fn(&mut WgPeer)| issues(|c| f(&mut wg(c).peers[0]));
    assert_eq!(peer(|p| p.name = "Phone".into()), ["wireguard.peer[0].name"]);
    assert_eq!(peer(|p| p.preshared_key = Some("x".into())), ["wireguard.peer.phone.preshared_key"]);
    assert!(peer(|p| p.preshared_key = Some(LAPTOP_KEY.into())).is_empty());
    assert!(peer(|p| p.public_key = WG_PUBLIC.parse().unwrap()).is_empty(), "refused by a save only");
    assert_eq!(peer(|p| p.public_key = WgKey([0; 32])), ["wireguard.peer.phone.public_key"]);
    // Weak keys are refused also before the router has a key of its own.
    let weak = issues(|c| {
        let w = wg(c);
        w.private_key = None;
        w.peers[0].public_key = WgKey([0; 32]);
    });
    assert_eq!(weak, ["wireguard.peer.phone.public_key"]);
    assert_eq!(peer(|p| p.allowed_ips.clear()), ["wireguard.peer.phone.allowed_ips"]);
    assert_eq!(peer(|p| p.allowed_ips = vec!["10.99.0.1".parse().unwrap()]), ["wireguard.peer.phone.allowed_ips[0]"]);
    assert_eq!(
        peer(|p| p.allowed_ips = vec!["10.99.0.0/24".parse().unwrap()]),
        ["wireguard.peer.phone.allowed_ips[0]"],
        "holds the router's address"
    );
    assert_eq!(peer(|p| p.allowed_ips = vec!["10.99.0.5/24".parse().unwrap()]), ["wireguard.peer.phone.allowed_ips[0]"]);
    assert_eq!(peer(|p| p.allowed_ips = vec!["0.0.0.0/0".parse().unwrap()]), ["wireguard.peer.phone.allowed_ips[0]"]);
    let on_lan = issues(|c| {
        let a = c.networks[0].ipv4.addr;
        wg(c).peers[0].allowed_ips.push(a.to_string().parse().unwrap());
    });
    assert_eq!(on_lan, ["wireguard.peer.phone.allowed_ips[1]"]);
    assert!(peer(|p| p.allowed_ips.push("172.16.5.0/24".parse().unwrap())).is_empty(), "another site's network");
    assert_eq!(peer(|p| p.endpoint = Some("0.0.0.0:51820".parse().unwrap())), ["wireguard.peer.phone.endpoint"]);
    assert_eq!(peer(|p| p.endpoint = Some("198.51.100.7:0".parse().unwrap())), ["wireguard.peer.phone.endpoint"]);
    // A zone of its own: one that exists, not the WAN's; empty = the tunnel's.
    assert_eq!(peer(|p| p.zone = Some("vpn".into())), ["wireguard.peer.phone.zone"]);
    assert_eq!(peer(|p| p.zone = Some("wan".into())), ["wireguard.peer.phone.zone"]);
    assert!(peer(|p| p.zone = Some("lan".into())).is_empty());
    assert!(peer(|p| p.zone = Some(String::new())).is_empty());
    // Two peers: names, keys and prefixes apart.
    let two = |f: fn(&mut WgPeer)| {
        issues(|c| {
            let w = wg(c);
            let mut p = w.peers[0].clone();
            p.name = "laptop".into();
            p.public_key = LAPTOP_KEY.parse().unwrap();
            p.allowed_ips = vec!["10.99.0.3".parse().unwrap()];
            f(&mut p);
            w.peers.push(p);
        })
    };
    assert!(two(|_| {}).is_empty());
    assert_eq!(two(|p| p.name = "phone".into()), ["wireguard.peer[1].name"]);
    assert_eq!(two(|p| p.public_key = PHONE_KEY.parse().unwrap()), ["wireguard.peer.laptop.public_key"]);
    assert_eq!(two(|p| p.allowed_ips = vec!["10.99.0.2/31".parse().unwrap()]), ["wireguard.peer.laptop.allowed_ips[0]"]);
    // The port: not forwarded.
    let c = issues(|c| {
        wg(c);
        c.firewall.forwards.push(Forward {
            name: "game".into(),
            enabled: true,
            proto: Proto::Udp,
            wan_port: PortRange { lo: 51000, hi: 52000 },
            to: "192.168.1.20".parse().unwrap(),
            src: None,
            hairpin: false,
        });
    });
    assert!(c.contains(&String::from("wireguard.listen_port")), "{c:?}");
    // Limits.
    assert_eq!(
        issues(|c| {
            let w = wg(c);
            let p = w.peers[0].clone();
            for i in 1..=crate::validate::MAX_WG_PEERS {
                let mut q = p.clone();
                q.name = alloc::format!("p{i}");
                let mut k = [9u8; 32];
                k[0] = i as u8;
                q.public_key = WgKey(k);
                q.allowed_ips = vec![alloc::format!("10.99.0.{}", 10 + i).parse().unwrap()];
                w.peers.push(q);
            }
        }),
        ["wireguard.peer"]
    );
}

#[test]
fn wg_cli_paths_and_secrets() {
    let c = parse(WG_DOC).unwrap();
    // Peers by name.
    let c2 = c.with_assignment("wireguard.peer.phone.keepalive = 15").unwrap();
    assert_eq!(c2.wireguard.as_ref().unwrap().peers[0].keepalive, 15);
    let c3 = c
        .with_assignment(&alloc::format!(
            "wireguard.peer.laptop = {{ public_key = \"{}\", allowed_ips = [\"10.99.0.9\"] }}",
            "AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
        ))
        .unwrap();
    let names: Vec<&str> = c3.wireguard.as_ref().unwrap().peers.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["phone", "office", "laptop"], "order kept, new last");
    assert!(c3.validate().is_ok());
    let c4 = c3.without("wireguard.peer.office").unwrap();
    assert_eq!(c4.wireguard.as_ref().unwrap().peers.len(), 2);
    let c5 = c.without("wireguard.peer.phone.preshared_key").unwrap();
    assert!(c5.wireguard.as_ref().unwrap().peers[0].preshared_key.is_none());
    assert_eq!(c.without("wireguard.mtu").unwrap(), c);
    // The uplink by name (the office peer has an endpoint), and off again.
    let up = c.with_assignment("wireguard.peer.office.uplink = true").unwrap();
    let up = up.with_assignment("wireguard.peer.office.uplink_networks = [\"lan\"]").unwrap();
    assert!(up.validate().is_ok(), "{:?}", up.validate());
    assert!(up.wireguard.as_ref().unwrap().peers[1].uplinks("lan"));
    let off = up.without("wireguard.peer.office.uplink").unwrap().without("wireguard.peer.office.uplink_networks").unwrap();
    assert_eq!(off, c);
    assert!(c.with_assignment("wireguard.peer.phone.uplink = true").unwrap().validate().is_err(), "no endpoint");
    let c6 = c.without("wireguard.listen_port").unwrap();
    assert_eq!(c6.wireguard.as_ref().unwrap().listen_port, 51820);
    assert!(c.without("wireguard").unwrap().wireguard.is_none());
    // A section from nothing.
    let c7 = Config::default().with_assignment("wireguard.listen_port = 51821").unwrap();
    assert_eq!(c7.wireguard.as_ref().unwrap().listen_port, 51821);
    // Secrets are recognised in flat paths (the CLI's diff masks them).
    for l in flat_lines(&c) {
        let path = l.split(" = ").next().unwrap();
        let secret = l.contains(WG_PRIVATE) || l.contains("preshared_key");
        assert_eq!(is_secret_path(path), secret, "{l}");
    }
    for p in ["wan.pppoe.password", "mgmt.password_hash", "mgmt.password", "wireguard.private_key"] {
        assert!(is_secret_path(p));
    }
    assert!(!is_secret_path("wireguard.peer.phone.public_key"));
}

#[test]
fn wg_dns_views() {
    const LAN: u32 = 1;
    const WG: u32 = 1 << WG_VIEW;
    let mut c = parse(WG_DOC).unwrap();
    c.dns.views = DnsViews::Firewall;
    let v = c.name_visibility();
    assert_eq!(v.all_networks(), LAN | WG, "the tunnel is a viewer");
    // Zone lan (default): the peers see the LAN's names, the LAN theirs.
    assert_eq!(v.seen_by(ip(10, 10, 0, 20)), LAN | WG);
    assert_eq!(v.seen_by(ip(10, 99, 0, 2)), LAN | WG);
    // A zone of its own that forwards nowhere: the peers see only their
    // own names, the LAN (which does not forward to it) none of them.
    let mut closed = c.clone();
    closed.wireguard.as_mut().unwrap().zone = "vpn".into();
    closed.zones.push(Zone { name: "vpn".into(), input: Policy::Accept, allow: vec![], forward_to: vec![] });
    assert!(closed.validate().is_ok());
    let v = closed.name_visibility();
    assert_eq!(v.seen_by(ip(10, 10, 0, 20)), LAN);
    assert_eq!(v.seen_by(ip(10, 99, 0, 2)), WG);
    // Without the section: no tunnel bit.
    let mut none = c.clone();
    none.wireguard = None;
    assert_eq!(none.name_visibility().all_networks(), LAN);
    // `[[dns.host]] networks = ["wireguard"]`: with the section only.
    let host = |c: &Config| {
        let mut c = c.clone();
        c.dns.hosts.push(DnsHost {
            name: "nas".into(),
            ip: ip(10, 10, 0, 5),
            networks: vec![WG_VIEW_NAME.into()],
        });
        c
    };
    let with = host(&c);
    assert!(with.validate().is_ok(), "{:?}", with.validate());
    assert_eq!(with.local_hosts()[0].networks, Some(WG));
    assert_eq!(
        host(&none).validate().unwrap_err().iter().map(|i| i.path.as_str()).collect::<Vec<_>>(),
        ["dns.host[0].networks[0]"]
    );
}

#[test]
fn wg_endpoint_by_name() {
    use crate::WgEndpoint;
    let with = |ep: &str| WG_DOC.replace("endpoint = \"198.51.100.7:51820\"", &alloc::format!("endpoint = \"{ep}\""));
    // A name and port: kept (lower case), written back the same, valid.
    let c = parse(&with("Office.Example.NET:51821")).unwrap();
    let ep = c.wireguard.as_ref().unwrap().peers[1].endpoint.clone();
    assert_eq!(ep, Some(WgEndpoint::Name("office.example.net".into(), 51821)));
    assert_eq!(ep.as_ref().map(WgEndpoint::port), Some(51821));
    assert!(ep.as_ref().unwrap().addr().is_none());
    assert!(c.to_toml().contains("endpoint = \"office.example.net:51821\""), "{}", c.to_toml());
    assert_eq!(parse(&c.to_toml()).unwrap(), c, "round trip");
    // Addresses stay addresses (IPv6 in brackets).
    assert!(matches!("[2001:db8::7]:51820".parse::<WgEndpoint>(), Ok(WgEndpoint::Addr(_))));
    assert!(matches!("198.51.100.7:51820".parse::<WgEndpoint>(), Ok(WgEndpoint::Addr(_))));
    // Not an endpoint at all: no port, IPv6 without brackets, an address
    // with a bad port.
    for bad in ["office.example.net", "2001:db8::7:51820", "198.51.100.7:99999", ":51820"] {
        assert!(bad.parse::<WgEndpoint>().is_err(), "{bad}");
    }
    // Refused by validation: port 0, no dot, a bad label.
    for bad in ["office.example.net:0", "office:51820", "-office.example.net:51820", "office..example.net:51820"] {
        assert_eq!(paths(parse(&with(bad)).unwrap_err()), ["wireguard.peer.office.endpoint"], "{bad}");
    }
    // The uplink may use a name.
    let up = with("vps.example.net:51820").replace("endpoint = \"vps.example.net:51820\"\n", "endpoint = \"vps.example.net:51820\"\nuplink = true\n");
    assert!(parse(&up).is_ok(), "{:?}", parse(&up).err());
}

#[test]
fn wg_site_subnets_apart_from_the_routes() {
    // The office's 172.16.5.0/24 is routed into the tunnel: a `[[route]]`
    // to it, or around or inside it, is refused; one elsewhere is fine.
    let with_route = |dst: &str| {
        parse(&alloc::format!("{WG_DOC}\n[[route]]\nname = \"r\"\ndst = \"{dst}\"\nvia = \"10.10.0.9\"\n"))
    };
    assert!(with_route("172.17.0.0/16").is_ok());
    for dst in ["172.16.5.0/24", "172.16.0.0/16", "172.16.5.128/25", "172.16.5.9"] {
        assert_eq!(paths(with_route(dst).unwrap_err()), ["wireguard.peer.office.allowed_ips[1]"], "{dst}");
    }
}

#[test]
fn wg_uplink() {
    // The office peer (it has an IPv4 endpoint) as the uplink for the LAN.
    let doc = WG_DOC.replace(
        "endpoint = \"198.51.100.7:51820\"\n",
        "endpoint = \"198.51.100.7:51820\"\nuplink = true\nuplink_networks = [\"lan\"]\n",
    );
    let c = parse(&doc).unwrap();
    let w = c.wireguard.as_ref().unwrap();
    let (phone, office) = (&w.peers[0], &w.peers[1]);
    assert!(office.uplink && office.uplinks("lan") && !office.uplinks("guest"));
    assert!(!phone.uplinks("lan"));
    assert_eq!(office.keepalive_secs(), 25, "the uplink's default");
    assert_eq!(phone.keepalive_secs(), 25, "as set");
    let toml = c.to_toml();
    assert!(toml.contains("uplink = true") && toml.contains("uplink_networks = [\"lan\"]"), "{toml}");
    assert_eq!(parse(&toml).unwrap(), c, "round trip");
    // Without uplink_networks: every network.
    let all = parse(&WG_DOC.replace("endpoint = \"198.51.100.7:51820\"\n", "endpoint = \"198.51.100.7:51820\"\nuplink = true\n")).unwrap();
    assert!(all.wireguard.as_ref().unwrap().peers[1].uplinks("anything"));
    // Refused: no endpoint, an IPv6 one, two uplinks, networks without
    // uplink, an unknown or repeated network.
    let bad = |f: &dyn Fn(&mut Wireguard)| {
        let mut c = parse(&doc).unwrap();
        f(c.wireguard.as_mut().unwrap());
        paths(parse(&c.to_toml()).unwrap_err())
    };
    assert_eq!(bad(&|w| w.peers[1].endpoint = None), ["wireguard.peer.office.endpoint"]);
    assert_eq!(bad(&|w| w.peers[1].endpoint = Some("[2001:db8::7]:51820".parse().unwrap())), ["wireguard.peer.office.endpoint"]);
    assert_eq!(
        bad(&|w| {
            w.peers[0].uplink = true;
            w.peers[0].endpoint = Some("198.51.100.8:51820".parse().unwrap());
        }),
        ["wireguard.peer.office.uplink"]
    );
    assert_eq!(bad(&|w| w.peers[0].uplink_networks = vec!["lan".into()]), ["wireguard.peer.phone.uplink_networks"]);
    assert_eq!(bad(&|w| w.peers[1].uplink_networks = vec!["iot".into()]), ["wireguard.peer.office.uplink_networks[0]"]);
    assert_eq!(bad(&|w| w.peers[1].uplink_networks = vec!["lan".into(), "lan".into()]), ["wireguard.peer.office.uplink_networks[1]"]);
}

#[test]
fn wg_client_address() {
    // The office peer is a VPN server that knows us as 172.16.5.10.
    let doc = WG_DOC.replace("\"10.99.0.3\", ", "").replace("endpoint = \"198", "address = \"172.16.5.10\"\nendpoint = \"198");
    let c = parse(&doc).unwrap();
    let office = &c.wireguard.as_ref().unwrap().peers[1];
    assert_eq!(office.address, Some(Ipv4Addr::new(172, 16, 5, 10)));
    assert!(office.kept_up() && !c.wireguard.as_ref().unwrap().peers[0].kept_up());
    assert_eq!(office.keepalive_secs(), 25, "kept up through NAT");
    assert_eq!(parse(&c.to_toml()).unwrap(), c, "round trip");
    // The CLI sets it and takes it away.
    let off = c.without("wireguard.peer.office.address").unwrap();
    assert_eq!(off.wireguard.as_ref().unwrap().peers[1].address, None);
    let on = off.with_assignment("wireguard.peer.office.address = \"172.16.5.10\"").unwrap();
    assert_eq!(on, c);
    let bad = |f: &dyn Fn(&mut Wireguard)| {
        let mut c = parse(&doc).unwrap();
        f(c.wireguard.as_mut().unwrap());
        paths(parse(&c.to_toml()).unwrap_err())
    };
    let at = "wireguard.peer.office.address";
    // In the tunnel, in a network, multicast.
    for a in ["10.99.0.50", "10.10.0.50", "224.0.0.9"] {
        assert_eq!(bad(&|w| w.peers[1].address = Some(a.parse().unwrap())), [at], "{a}");
    }
    // In another peer's network; the same at two servers.
    let clash = |w: &mut Wireguard| {
        w.peers[0].allowed_ips.push("172.16.9.0/24".parse().unwrap());
        w.peers[1].address = Some(Ipv4Addr::new(172, 16, 9, 4));
    };
    assert_eq!(bad(&clash), [at]);
    assert_eq!(
        bad(&|w| {
            w.peers[0].allowed_ips = vec!["172.16.9.0/24".parse().unwrap()];
            w.peers[0].endpoint = w.peers[1].endpoint.clone();
            w.peers[0].address = Some(Ipv4Addr::new(172, 16, 8, 4));
            w.peers[1].address = w.peers[0].address;
        }),
        [at]
    );
    // No endpoint, with uplink, nothing to reach, a network in our tunnel.
    assert_eq!(bad(&|w| w.peers[1].endpoint = None), ["wireguard.peer.office.endpoint"]);
    assert_eq!(bad(&|w| w.peers[1].uplink = true), [at]);
    assert_eq!(bad(&|w| w.peers[1].allowed_ips = vec!["fd00:5::/64".parse().unwrap()]), [at]);
    assert_eq!(bad(&|w| w.peers[1].allowed_ips.push("10.99.0.3".parse().unwrap())), ["wireguard.peer.office.allowed_ips[1]"]);
}

#[test]
fn wg_peer_zones() {
    let doc = format!("{WG_DOC}zone = \"vpn\"\n\n[[zone]]\nname = \"vpn\"\nforward_to = []\n");
    let mut c = parse(&doc).unwrap();
    assert!(c.validate().is_ok(), "{:?}", c.validate());
    let w = c.wireguard.as_ref().unwrap();
    assert_eq!(w.peers[1].zone.as_deref(), Some("vpn"), "the last peer (office)");
    assert_eq!(w.peers[0].zone_in(w), "lan");
    assert_eq!(w.peers[1].zone_in(w), "vpn");
    assert!(c.to_toml().contains("zone = \"vpn\""), "written back");
    assert_eq!(c.wg_views(), [(WG_VIEW, "lan"), (WG_VIEW + 1, "vpn")]);
    // The web interface listens on the tunnel for any peer's zone.
    assert!(c.wg_reaches_mgmt());
    let mut m = c.clone();
    m.zones.iter_mut().find(|z| z.name == "vpn").unwrap().input = Policy::Drop;
    let wg = m.wireguard.as_mut().unwrap();
    wg.zone = "vpn".into();
    wg.peers[0].zone = Some("lan".into());
    assert!(m.wg_reaches_mgmt(), "one peer's own zone");
    m.wireguard.as_mut().unwrap().peers[0].zone = None;
    assert!(!m.wg_reaches_mgmt(), "vpn alone does not");
    m.wireguard = None;
    assert!(!m.wg_reaches_mgmt());
    assert_eq!(c.wg_peer_view(&w.peers[0]), WG_VIEW);
    assert_eq!(c.wg_peer_view(&w.peers[1]), WG_VIEW + 1);
    assert_eq!(c.view_mask(WG_VIEW_NAME), Some(3 << WG_VIEW), "every tunnel bit");
    assert_eq!(c.view_mask("lan"), Some(1));
    // DNS views: the vpn peer (and its site) sees only its own names; the
    // LAN and the lan peers do not see it.
    const LAN: u32 = 1;
    const WG: u32 = 1 << WG_VIEW;
    const VPN: u32 = 1 << (WG_VIEW + 1);
    c.dns.views = DnsViews::Firewall;
    let v = c.name_visibility();
    assert_eq!(v.all_networks(), LAN | WG | VPN);
    assert_eq!(v.seen_by(ip(10, 10, 0, 20)), LAN | WG, "a LAN host");
    assert_eq!(v.seen_by(ip(10, 99, 0, 2)), LAN | WG, "the lan peer");
    assert_eq!(v.seen_by(ip(10, 99, 0, 3)), VPN, "the vpn peer");
    assert_eq!(v.seen_by(ip(172, 16, 5, 9)), VPN, "behind the vpn peer");
    // Its zone may reach the LAN: it sees the LAN's names.
    c.zones.last_mut().unwrap().forward_to = vec!["lan".into()];
    assert_eq!(c.name_visibility().seen_by(ip(10, 10, 0, 20)), LAN | WG | VPN);
    // `networks = ["wireguard"]`: every tunnel bit.
    c.dns.hosts.push(DnsHost { name: "nas".into(), ip: ip(10, 10, 0, 5), networks: vec![WG_VIEW_NAME.into()] });
    assert_eq!(c.local_hosts()[0].networks, Some(WG | VPN));
    // Peers in the tunnel's zone get no bit of their own.
    let mut same = parse(&doc).unwrap();
    same.wireguard.as_mut().unwrap().peers[1].zone = Some("lan".into());
    assert_eq!(same.wg_views(), [(WG_VIEW, "lan")]);
    // At most WG_EXTRA_VIEWS further zones.
    let mut many = parse(WG_DOC).unwrap();
    let w = many.wireguard.as_mut().unwrap();
    let base = w.peers[0].clone();
    w.peers.clear();
    for i in 0..=WG_EXTRA_VIEWS {
        let mut p = base.clone();
        p.name = format!("p{i}");
        p.public_key = WgKey(core::array::from_fn(|k| (k + 2 * i + 1) as u8));
        p.allowed_ips = vec![format!("10.99.0.{}", i + 2).parse().unwrap()];
        p.zone = Some(format!("z{i}"));
        w.peers.push(p);
    }
    for i in 0..=WG_EXTRA_VIEWS {
        many.zones.push(Zone { name: format!("z{i}"), input: Policy::Accept, allow: vec![], forward_to: vec![] });
    }
    let e = many.validate().unwrap_err();
    assert!(e.iter().any(|i| i.path == "wireguard.peer"), "{e:?}");
    assert_eq!(many.wg_views().len(), 1 + WG_EXTRA_VIEWS, "capped");
    many.wireguard.as_mut().unwrap().peers.pop();
    assert!(many.validate().is_ok(), "{:?}", many.validate());
}

#[test]
fn firewall_timeouts_parse_default_and_validate() {
    // Left out: defaults, and nothing written back.
    let c = parse(&lan_doc("192.168.1.1/24", "")).unwrap();
    assert!(c.firewall.timeouts.is_default());
    assert!(!c.to_toml().contains("timeouts"));
    assert_eq!(c.firewall.timeouts.seconds()[2], 7440);
    // Some set: those change, the rest keep the defaults; round trip.
    let doc = lan_doc("192.168.1.1/24", "[firewall.timeouts]\ntcp_established = 86400\nudp = 30\n");
    let c = parse(&doc).unwrap();
    let s = c.firewall.timeouts.seconds();
    assert_eq!((s[2], s[6], s[7], s[10]), (86400, 30, 300, 60));
    assert_eq!(parse(&c.to_toml()).unwrap(), c);
    // Out of range, and unknown names, refused.
    assert_eq!(
        invalid(|c| {
            c.firewall.timeouts.icmp = Some(4);
            c.firewall.timeouts.tcp_established = Some(604_801);
        }),
        ["firewall.timeouts.tcp_established", "firewall.timeouts.icmp"]
    );
    assert!(issues(|c| c.firewall.timeouts.udp = Some(5)).is_empty());
    assert!(parse(&lan_doc("192.168.1.1/24", "[firewall.timeouts]\ntcp_close_wait = 60\n")).is_err());
    // The CLI's `config set` / `config unset` by path.
    let c = parse(&lan_doc("192.168.1.1/24", "")).unwrap();
    let c = c.with_assignment("firewall.timeouts.udp = 600").unwrap();
    assert_eq!(c.firewall.timeouts.udp, Some(600));
    // Checked on save, as every value.
    assert!(parse(&c.with_assignment("firewall.timeouts.udp = 1").unwrap().to_toml()).is_err());
    assert!(c.without("firewall.timeouts.udp").unwrap().firewall.timeouts.is_default());
}

const MDNS_PROXY: &str = r#"
[[mdns.proxy]]
name = "iot-dns"
from = "iot"
to = ["lan", "guest"]
services = ["_ipp._tcp", "_hap._tcp"]
"#;

fn with_proxy() -> Config {
    let text = FULL_V2.replace(r#"allow = ["dhcp", "dns"]"#, r#"allow = ["dhcp", "dns", "mdns"]"#);
    parse(&(text + MDNS_PROXY)).unwrap()
}

fn proxy_issues(f: impl FnOnce(&mut Config)) -> Vec<String> {
    let mut c = with_proxy();
    f(&mut c);
    match c.validate() {
        Ok(()) => Vec::new(),
        Err(v) => v.into_iter().map(|i| i.path).collect(),
    }
}

#[test]
fn mdns_proxy_parses_and_round_trips() {
    let c = with_proxy();
    let p = &c.mdns.proxy[0];
    assert_eq!((p.name.as_str(), p.from.as_str(), p.enabled, p.domain.as_deref()), ("iot-dns", "iot", true, None));
    assert_eq!(p.domain_in(&c).as_deref(), Some("home"), "the network's domain (dns.domain here)");
    assert_eq!(parse(&c.to_toml()).unwrap(), c);
    assert_eq!(parse_json(&c.to_json()).unwrap(), c);
    assert!(!c.to_toml().contains("domain = \"home\"\nfrom"), "no domain written when unset");
    let mut d = c.clone();
    d.mdns.proxy[0].domain = Some("IoT.Home.".into());
    assert_eq!(d.mdns.proxy[0].domain_in(&d).as_deref(), Some("iot.home"));
    assert!(parse("version = 2\n[[mdns.proxy]]\nname = \"x\"\nfrom = \"iot\"\nto = []\nservices = []\nzone = \"x\"\n").is_err());
    // CLI paths by name; the domain can be unset.
    let e = c.with_assignment("mdns.proxy.iot-dns.domain = \"printers.home\"").unwrap();
    assert_eq!(e.mdns.proxy[0].domain.as_deref(), Some("printers.home"));
    assert_eq!(e.without("mdns.proxy.iot-dns.domain").unwrap().mdns.proxy[0].domain, None);
    assert!(c.without("mdns.proxy.iot-dns.domain").is_ok(), "unsetting an unset domain is fine");
}

#[test]
fn mdns_proxy_checks() {
    assert!(proxy_issues(|_| {}).is_empty());
    assert_eq!(proxy_issues(|c| c.mdns.proxy[0].from = "dmz".into()), ["mdns.proxy.iot-dns.from"]);
    assert_eq!(proxy_issues(|c| c.mdns.proxy[0].to.push("iot".into())), ["mdns.proxy.iot-dns.to[2]"], "itself");
    assert_eq!(proxy_issues(|c| c.mdns.proxy[0].to.push("lan".into())), ["mdns.proxy.iot-dns.to[2]"], "twice");
    assert_eq!(proxy_issues(|c| c.mdns.proxy[0].to.push("nope".into())), ["mdns.proxy.iot-dns.to[2]"]);
    // No [wireguard]: no tunnel to name.
    assert_eq!(proxy_issues(|c| c.mdns.proxy[0].to.push("wireguard".into())), ["mdns.proxy.iot-dns.to[2]"]);
    assert_eq!(proxy_issues(|c| c.mdns.proxy[0].to.clear()), ["mdns.proxy.iot-dns.to"]);
    assert_eq!(proxy_issues(|c| c.mdns.proxy[0].services[1] = "_ipp".into()), ["mdns.proxy.iot-dns.services[1]"]);
    assert_eq!(proxy_issues(|c| c.mdns.proxy[0].services.clear()), ["mdns.proxy.iot-dns.services"]);
    // The source zone must let mDNS reach the router.
    let issues = proxy_issues(|c| c.zones.iter_mut().find(|z| z.name == "iot").unwrap().allow.retain(|s| *s != Service::Mdns));
    assert_eq!(issues, ["mdns.proxy.iot-dns.from"]);
    // Domains: local (or under one), not special-use, valid.
    assert!(proxy_issues(|c| c.mdns.proxy[0].domain = Some("iot.home".into())).is_empty());
    for bad in ["example.com", "local", "printers.local", "bad_name.home", "home.arpa"] {
        assert_eq!(proxy_issues(|c| c.mdns.proxy[0].domain = Some(bad.into())), ["mdns.proxy.iot-dns.domain"], "{bad}");
    }
    // One domain per source network: a second entry from guest needs its own.
    let second = |c: &mut Config| {
        let mut e = c.mdns.proxy[0].clone();
        e.name = "guest-dns".into();
        e.from = "guest".into();
        e.to = vec!["lan".into()];
        c.mdns.proxy.push(e);
        c.zones.iter_mut().find(|z| z.name == "guest").unwrap().allow.push(Service::Mdns);
    };
    assert_eq!(proxy_issues(second), ["mdns.proxy.guest-dns.from"]);
    assert!(proxy_issues(|c| {
        second(c);
        c.mdns.proxy[1].domain = Some("guest.home".into());
    })
    .is_empty());
    assert!(proxy_issues(|c| {
        second(c);
        c.mdns.proxy[1].enabled = false;
    })
    .is_empty(), "disabled entries hold nothing");
    // Two entries from the same network may share it (other views).
    assert!(proxy_issues(|c| {
        let mut e = c.mdns.proxy[0].clone();
        e.name = "iot-dns-2".into();
        e.to = vec!["lan".into()];
        c.mdns.proxy.push(e);
    })
    .is_empty());
    assert_eq!(proxy_issues(|c| c.mdns.proxy.push(c.mdns.proxy[0].clone())), ["mdns.proxy[1].name"]);
}

#[test]
fn ntp_serve_defaults_on_and_is_written_only_when_off() {
    let c = Config::default();
    assert!(c.time.serve);
    assert!(!c.to_toml().contains("serve ="), "the default is not written (older kernels)");
    let off = c.with_assignment("time.serve = false").unwrap();
    assert!(!off.time.serve);
    let text = off.to_toml();
    assert!(text.contains("serve = false"), "{text}");
    assert_eq!(parse(&text).unwrap(), off);
    assert!(parse("[time]\nserve = true\n").unwrap().time.serve);
}

#[test]
fn cpu_mhz_is_written_only_when_set() {
    let c = Config::default();
    assert!(!c.to_toml().contains("[system]"), "the default is not written (older kernels)");
    let slow = c.with_assignment("system.cpu_mhz = 1000").unwrap();
    assert_eq!(slow.system.cpu_mhz, 1000);
    assert!(slow.to_toml().contains("[system]\ncpu_mhz = 1000"), "{}", slow.to_toml());
    assert_eq!(parse(&slow.to_toml()).unwrap(), slow);
    assert!(!slow.needs_trial(&c) && !slow.needs_reboot(&c), "live");
    assert_eq!(parse("[system]\ncpu_mhz = 0\n").unwrap(), c);
    for bad in ["99", "5001", "-1", "\"fast\""] {
        assert!(parse(&format!("[system]\ncpu_mhz = {bad}\n")).is_err(), "{bad}");
    }
}

#[test]
fn fan_percent_is_written_only_when_set() {
    let c = Config::default();
    // A clock setting alone stays readable for kernels without the fan's.
    let slow = c.with_assignment("system.cpu_mhz = 1000").unwrap();
    assert!(!slow.to_toml().contains("fan_percent"), "{}", slow.to_toml());
    let fan = c.with_assignment("system.fan_percent = 40").unwrap();
    assert_eq!(fan.system.fan_percent, 40);
    assert_eq!(parse(&fan.to_toml()).unwrap(), fan);
    // Nor the clock's 0 beside it: the web page has no such choice.
    assert!(!fan.to_toml().contains("cpu_mhz"), "{}", fan.to_toml());
    assert!(!serde_json::to_string(&fan).unwrap().contains("cpu_mhz"));
    assert!(!fan.needs_trial(&c) && !fan.needs_reboot(&c), "live");
    assert_eq!(parse("[system]\nfan_percent = 0\n").unwrap(), c);
    for bad in ["1", "19", "101", "-1", "\"auto\""] {
        assert!(parse(&format!("[system]\nfan_percent = {bad}\n")).is_err(), "{bad}");
    }
}

#[test]
fn connection_quality_is_off_and_written_only_when_set() {
    let c = Config::default();
    assert!(!c.connection_quality.enabled && !c.to_toml().contains("connection_quality"));
    let on = c.with_assignment("connection_quality.enabled = true").unwrap();
    assert!(on.to_toml().contains("[connection_quality]\nenabled = true\ntarget = \"1.1.1.1\""), "{}", on.to_toml());
    assert_eq!(parse(&on.to_toml()).unwrap(), on);
    assert!(!on.needs_trial(&c) && !on.needs_reboot(&c), "live");
    assert_eq!(on.without("connection_quality").unwrap(), c);
    for bad in ["0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255", "169.254.0.1", "example.org", "2001:db8::1"] {
        assert!(parse(&format!("[connection_quality]\ntarget = \"{bad}\"\n")).is_err(), "{bad}");
    }
    for bad in ["::", "::1", "fe80::1", "ff02::1", "fd00::1", "1.1.1.1"] {
        assert!(parse(&format!("[connection_quality]\ntarget6 = \"{bad}\"\n")).is_err(), "{bad}");
    }
}

#[test]
fn traffic_is_off_and_written_only_when_set() {
    let c = Config::default();
    assert!(!c.traffic.enabled && !c.to_toml().contains("traffic"));
    let on = c.with_assignment("traffic.enabled = true").unwrap();
    assert!(on.to_toml().contains("[traffic]\nenabled = true\n"), "{}", on.to_toml());
    assert_eq!(parse(&on.to_toml()).unwrap(), on);
    assert!(!on.needs_trial(&c) && !on.needs_reboot(&c), "live");
    assert_eq!(on.without("traffic").unwrap(), c);
    let net = "[[network]]\nname = \"guest\"\nvlan = 20\nipv4 = \"10.20.0.1/24\"\n";
    let with = |t: &str| parse(&format!("version = 2\n[traffic]\n{t}\n{net}"));
    assert_eq!(with("exclude = [\"guest\"]").unwrap().traffic.exclude, ["guest"]);
    for bad in ["exclude = [\"nosuch\"]", "exclude = [\"wireguard\"]", "exclude = [\"guest\", \"guest\"]", "keep_days = 0", "keep_days = 32"] {
        assert!(with(bad).is_err(), "{bad}");
    }
}

/// `max` entries are taken; one more is refused at `path`, saying how many
/// may be there.
fn at_most(path: &str, max: usize, doc: impl Fn(usize) -> String) {
    if let Err(e) = parse(&doc(max)) {
        panic!("{path}: {max} refused: {e}");
    }
    let Err(Error::Invalid(v)) = parse(&doc(max + 1)) else { panic!("{path}: {} taken", max + 1) };
    let want = format!("at most {max} ");
    assert!(v.iter().any(|i| i.path == path && i.msg.starts_with(&want)), "{path}: {v:?}");
}

/// The LAN on 10.10.0.1/24, `head`, then `entry(i)` for each of the entries.
fn entries(head: &str, entry: impl Fn(usize) -> String) -> impl Fn(usize) -> String {
    let head = lan_doc("10.10.0.1/24", head);
    move |n| (0..n).fold(head.clone(), |d, i| d + &entry(i))
}

#[test]
fn list_limits() {
    use crate::validate::*;
    at_most("network", MAX_NETWORKS, |n| {
        (0..n).map(|i| format!("[[network]]\nname = \"n{i}\"\nvlan = {i}\nipv4 = \"10.{i}.0.1/24\"\n")).collect()
    });
    at_most("zone", MAX_ZONES, entries("", |i| format!("[[zone]]\nname = \"z{i}\"\n")));
    at_most("firewall.rule", MAX_RULES, entries("", |i| {
        format!("[[firewall.rule]]\nname = \"r{i}\"\nfrom = \"any\"\nto = \"any\"\naction = \"accept\"\n")
    }));
    at_most("firewall.forward", MAX_FORWARDS, entries("", |i| {
        format!("[[firewall.forward]]\nname = \"f{i}\"\nwan_port = {}\nto = \"10.10.0.10\"\n", 20_000 + i)
    }));
    at_most("firewall.redirect", MAX_REDIRECTS, entries("", |i| {
        format!("[[firewall.redirect]]\nname = \"r{i}\"\nfrom = \"any\"\ndst_port = {}\nto = \"10.10.0.10\"\n", 1_000 + i)
    }));
    at_most("route", MAX_ROUTES, entries("", |i| {
        format!("[[route]]\nname = \"r{i}\"\ndst = \"10.50.{i}.0/24\"\nvia = \"10.10.0.2\"\n")
    }));
    at_most("dns.host", MAX_DNS_HOSTS, entries("", |i| format!("[[dns.host]]\nname = \"h{i}\"\nip = \"10.10.0.10\"\n")));
    at_most("dns.blocklist", MAX_DNS_BLOCKLISTS, entries("", |i| {
        format!("[[dns.blocklist]]\nurl = \"https://lists.example/{i}\"\n")
    }));
}

#[test]
fn list_limits_within_a_setting() {
    use crate::validate::*;
    let list = |n: usize, item: &dyn Fn(usize) -> String| {
        let v: Vec<String> = (0..n).map(|i| format!("\"{}\"", item(i))).collect();
        format!("[{}]", v.join(", "))
    };
    let addr = |i: usize| format!("192.0.2.{}", 10 + i);
    for what in ["allow", "deny"] {
        at_most(&format!("dns.block.{what}"), MAX_DNS_BLOCK_NAMES, |n| {
            format!("[dns.block]\n{what} = {}\n", list(n, &|i| format!("d{i}.example")))
        });
    }
    at_most("dns.upstreams", MAX_DNS_UPSTREAMS, |n| format!("[dns]\nupstreams = {}\n", list(n, &addr)));
    at_most("time.ntp_servers", MAX_NTP_SERVERS, |n| format!("[time]\nntp_servers = {}\n", list(n, &addr)));
    at_most("wan.static.dns", MAX_NTP_SERVERS, |n| {
        format!("[wan]\nmode = \"static\"\n[wan.static]\nipv4 = \"192.0.2.2/24\"\ngateway = \"192.0.2.1\"\ndns = {}\n", list(n, &addr))
    });
}

#[test]
fn wireguard_limits() {
    use crate::validate::*;
    let peer = |i: usize, ips: Vec<String>| WgPeer {
        name: format!("p{i}"),
        // Any 32 bytes are a public key.
        public_key: format!("{i:02}{}=", "A".repeat(41)).parse().unwrap(),
        allowed_ips: ips.iter().map(|a| a.parse().unwrap()).collect(),
        ..WgPeer { ..wg(&mut Config::default()).peers[0].clone() }
    };
    let doc = |peers: Vec<WgPeer>| {
        let mut c = Config::default();
        wg(&mut c).peers = peers;
        c.to_toml()
    };
    let ip = |i: usize| format!("10.99.0.{}", 2 + i);
    at_most("wireguard.peer", MAX_WG_PEERS, |n| doc((0..n).map(|i| peer(i, vec![ip(i)])).collect()));
    at_most("wireguard.peer.p0.allowed_ips", MAX_WG_ALLOWED_IPS, |n| doc(vec![peer(0, (0..n).map(ip).collect())]));
}

#[test]
fn a_subnet_with_host_bits_set_names_the_right_one() {
    let msg = |src: &str| {
        let doc = lan_doc("10.10.0.1/24", &format!(
            "[[firewall.forward]]\nname = \"nas\"\nwan_port = 8443\nto = \"10.10.0.10:443\"\nsrc = \"{src}\"\n"
        ));
        match parse(&doc) {
            Ok(_) => String::new(),
            Err(Error::Invalid(v)) => v.iter().map(|i| i.to_string()).collect::<Vec<_>>().join("; "),
            Err(e) => panic!("{e}"),
        }
    };
    assert_eq!(msg("198.51.100.0/24"), "");
    assert_eq!(msg("198.51.100.7/32"), "");
    assert_eq!(msg("198.51.100.7/24"), "firewall.forward.nas.src: host bits set: did you mean 198.51.100.0/24?");
}

#[test]
fn wan_values_out_of_range() {
    let with_static = |ip: &str, gw: core::net::Ipv4Addr| {
        issues(|c| {
            c.wan.mode = WanMode::Static;
            c.wan.static_ip = Some(WanStatic { ipv4: ip.parse().unwrap(), gateway: gw, dns: vec![] });
        })
    };
    let gw = ip(192, 0, 2, 1);
    assert!(with_static("192.0.2.2/24", gw).is_empty());
    assert!(with_static("192.0.2.2/30", gw).is_empty());
    assert_eq!(with_static("192.0.2.2/31", gw), ["wan.static.ipv4"]);
    assert_eq!(with_static("10.0.0.2/7", gw), ["wan.static.ipv4"]);
    assert_eq!(with_static("192.0.2.0/24", gw), ["wan.static.ipv4"], "the network's address");
    assert_eq!(with_static("192.0.2.255/24", gw), ["wan.static.ipv4"], "the broadcast address");
    assert_eq!(with_static("192.0.2.1/24", gw), ["wan.static.gateway"], "the router itself");
    assert_eq!(with_static("198.51.100.2/24", gw), ["wan.static.gateway"], "elsewhere");
    assert_eq!(issues(|c| c.wan.port = "wan 0".into()), ["wan.port"]);
    let echo = |s: u32| {
        issues(|c| {
            c.wan.mode = WanMode::Pppoe;
            c.wan.pppoe.lcp_echo_interval = s;
        })
    };
    assert!(echo(3600).is_empty());
    assert_eq!(echo(3601), ["wan.pppoe.lcp_echo_interval"]);
}

#[test]
fn unifi_is_off_and_written_only_when_set() {
    let c = Config::default();
    assert!(!c.unifi.enabled && !c.to_toml().contains("unifi"));
    let on = c.with_assignment("unifi.enabled = true").unwrap();
    assert!(on.to_toml().contains("[unifi]\nenabled = true\n"), "{}", on.to_toml());
    assert_eq!(parse(&on.to_toml()).unwrap(), on);
    assert_eq!(on.without("unifi").unwrap(), c);
    assert!(on.unifi_on(&on.networks[0]) && !c.unifi_on(&c.networks[0]));
}

#[test]
fn unifi_client_history_days() {
    let c = Config::default();
    assert_eq!(c.unifi.history_days(), 30);
    for (days, ok) in [(0, true), (31, true), (32, false)] {
        let valid = c.with_assignment(&format!("unifi.history_days = {days}")).is_ok_and(|c| c.unifi.history_days() == days && c.validate().is_ok());
        assert_eq!(valid, ok, "{days}");
    }
    assert_eq!(c.unifi.reconnect_below, None, "off");
    for (dbm, ok) in [(-90, true), (-60, true), (-91, false), (-59, false), (75, false)] {
        assert_eq!(c.with_assignment(&format!("unifi.reconnect_below = {dbm}")).is_ok_and(|c| c.validate().is_ok()), ok, "{dbm}");
    }
}

#[test]
fn unifi_firmware_check() {
    let c = Config::default();
    assert!(!c.unifi.firmware_check(), "without [unifi] nobody is asked");
    let on = c.with_assignment("unifi.enabled = true").unwrap();
    assert!(on.unifi.firmware_check());
    assert!(!on.to_toml().contains("firmware_check"), "an older kernel refuses it");
    let off = on.with_assignment("unifi.firmware_check = false").unwrap();
    assert!(!off.unifi.firmware_check() && off.validate().is_ok());
    assert_eq!(parse(&off.to_toml()).unwrap(), off);
    assert_eq!(off.without("unifi.firmware_check").unwrap(), on);
}

#[test]
fn unifi_choose_channels() {
    let c = Config::default();
    assert_eq!(c.unifi.choose_channels, None);
    assert!(!c.to_toml().contains("choose_channels"), "an older kernel refuses it");
    for (v, want) in [("automatic", Some(crate::ChooseChannels::Automatic)), ("all", Some(crate::ChooseChannels::All)), ("x", None)] {
        assert_eq!(c.with_assignment(&format!("unifi.choose_channels = \"{v}\"")).ok().and_then(|c| c.unifi.choose_channels), want, "{v}");
    }
}

#[test]
fn summer_time() {
    // 2026: 29 March and 25 October, 01:00 UTC; 2027: 28 March, 31 October.
    for (unix, cz) in [(1_774_745_999, 1), (1_774_746_000, 2), (1_792_889_999, 2), (1_792_890_000, 1), (1_806_195_599, 1), (1_806_195_600, 2), (1_824_944_399, 2), (1_824_944_400, 1), (1_798_207_200, 1)] {
        assert_eq!(crate::utc_offset("CZ", unix), cz * 3600, "{unix}");
        assert_eq!((crate::utc_offset("GB", unix), crate::utc_offset("FI", unix), crate::utc_offset("IS", unix)), ((cz - 1) * 3600, (cz + 1) * 3600, 0));
    }
}

#[test]
fn unifi_only_where_the_zone_allows_it() {
    let text = |allow: &str, more: &str| {
        format!(
            "version = 2\n[unifi]\nenabled = true\n[[network]]\nname = \"lan\"\nzone = \"iot\"\nipv4 = \"10.0.0.1/24\"\n\
             [[zone]]\nname = \"iot\"\ninput = \"drop\"\nallow = [{allow}]\n{more}"
        )
    };
    let c = parse(&text("\"dns\", \"unifi\"", "")).unwrap();
    assert!(c.unifi_on(&c.networks[0]));
    let e = format!("{:?}", parse(&text("\"dns\"", "")).unwrap_err());
    assert!(e.contains("unifi.enabled"), "{e}");
    // A redirect that would take the devices' reports away.
    let redirect = |ports: &str, more: &str| {
        text(
            "\"unifi\"",
            &format!(
                "[[firewall.redirect]]\nname = \"proxy\"\nfrom = \"any\"\nproto = \"tcp\"\ndst_port = {ports}\nto = \"10.0.0.5\"\n{more}"
            ),
        )
    };
    let e = format!("{:?}", parse(&redirect("\"8000-8100\"", "")).unwrap_err());
    assert!(e.contains("firewall.redirect.proxy.dst_port"), "{e}");
    assert!(parse(&redirect("\"8000-8100\"", "enabled = false\n")).is_ok());
    // Another protocol's port.
    assert!(parse(&redirect("10001", "")).is_ok());
}

#[test]
fn unifi_switch_ports() {
    let text = |ports: &str| {
        format!(
            "version = 2\n[[network]]\nname = \"lan\"\nipv4 = \"10.0.0.1/24\"\n[[network]]\nname = \"iot\"\nvlan = 20\nipv4 = \"10.0.1.1/24\"\n\
             [unifi]\nenabled = true\n[[unifi.device]]\nmac = \"02:00:00:00:00:08\"\nname = \"Office switch\"\n{ports}"
        )
    };
    let port = |l: &str| format!("[[unifi.device.port]]\n{l}\n");
    let good = text(&(port("port = 3\nname = \"TV (left)\"\nnetwork = \"iot\"\ntagged = []\nenabled = false") + &port("port = 4\ntagged = [\"iot\"]")));
    let c = parse(&good).unwrap();
    assert_eq!(parse(&c.to_toml()).unwrap(), c, "{}", c.to_toml());
    let p = &c.unifi.devices[0].ports;
    assert_eq!((p[0].network.as_deref(), p[0].tagged.as_deref()), (Some("iot"), Some(&[][..])));
    assert!(!p[0].enabled && p[1].enabled);
    assert_eq!((p[1].network.as_deref(), p[1].tagged.as_ref().unwrap().len()), (None, 1));
    for (l, path) in [
        ("port = 0", "port[0].port"),
        ("port = 65", "port[0].port"),
        ("port = 3\nnetwork = \"nope\"", "port[0].network"),
        ("port = 3\ntagged = [\"nope\"]", "port[0].tagged"),
        ("port = 3\ntagged = [\"iot\", \"iot\"]", "port[0].tagged"),
        ("port = 3\nnetwork = \"iot\"\ntagged = [\"iot\"]", "port[0].tagged"),
        ("port = 3\nname = \"a\\nswitch.status=disabled\"", "port[0].name"),
        ("port = 3\n[[unifi.device.port]]\nport = 3", "port[1].port"),
        ("[[unifi.device]]\nmac = \"02:00:00:00:00:08\"", "unifi.device[1].mac"),
        ("[[unifi.device]]\nmac = \"ff:ff:ff:ff:ff:ff\"", "unifi.device[1].mac"),
    ] {
        let t = if l.starts_with('[') { text(l) } else { text(&port(l)) };
        let e = parse(&t).unwrap_err().to_string();
        assert!(e.contains(path), "{l}: {e}");
    }
}

#[test]
fn unifi_ssh_password_is_a_secret() {
    let mut pool = auth::Pool::new(b"x");
    let old = Config::default();
    let mut c = old.with_assignment("unifi.ssh_password = \"correct horse\"").unwrap();
    assert!(!c.hash_new_password(&old, &mut pool), "no session ends for it");
    let hash = c.unifi.ssh_password_hash.clone().unwrap();
    assert!(auth::crypt::verify("correct horse", &hash));
    assert_eq!(c.unifi.ssh_password.as_deref(), Some("correct horse"), "kept, to be shown");
    c.validate().unwrap();
    assert_eq!(parse(&c.to_toml()).unwrap(), c);
    // In no config that is shown, and kept by a save that leaves it out.
    let shown = c.without_secrets();
    for text in [shown.to_toml(), shown.to_json(), flat_lines(&shown).join("\n")] {
        assert!(!text.contains("$6$") && !text.contains("horse"), "{text}");
    }
    let saved = |from: &Config, edit: &dyn Fn(&mut Unifi)| {
        let mut n = from.without_secrets();
        edit(&mut n.unifi);
        n.keep_secrets(from);
        n.hash_new_password(from, &mut auth::Pool::new(b"y"));
        n
    };
    assert_eq!(saved(&c, &|_| ()), c);
    assert_eq!(saved(&c, &|u| u.ssh_password = Some("correct horse".into())), c, "the same one: the same hash");
    let other = saved(&c, &|u| u.ssh_password = Some("battery staple".into())).unifi;
    assert!(auth::crypt::verify("battery staple", other.ssh_password_hash.as_deref().unwrap()));
    assert_eq!(saved(&c, &|u| u.ssh_password = Some(String::new())), old);
    // Kept as a hash only, as before: typed again it can be shown, and no
    // device is configured again.
    let mut before = c.clone();
    before.unifi.ssh_password = None;
    assert_eq!(saved(&before, &|_| ()), before);
    assert_eq!(saved(&before, &|u| u.ssh_password = Some("correct horse".into())), c);
    // Another hash: never shown with the password of the old one.
    let new = auth::crypt::sha512_crypt("elsewhere", &mut pool);
    let mut set = c.clone(); // as the console does: with the secrets
    set.unifi.ssh_password_hash = Some(new.clone());
    set.hash_new_password(&c, &mut pool);
    for n in [saved(&c, &|u| u.ssh_password_hash = Some(new.clone())), set] {
        assert_eq!((n.unifi.ssh_password, n.unifi.ssh_password_hash), (None, Some(new.clone())));
    }
    let mut gone = c.without("unifi.ssh_password_hash").unwrap();
    gone.hash_new_password(&c, &mut pool);
    assert_eq!(gone, old);
    assert!(is_secret_path("unifi.ssh_password") && is_secret_path("unifi.ssh_password_hash"));
    for bad in ["ssh_password = \"short\"", "ssh_password_hash = \"plain\"", "ssh_password_hash = \"$6$a$b\\nc\""] {
        assert!(parse(&format!("version = 2\n[unifi]\n{bad}\n")).is_err(), "{bad}");
    }
}

#[test]
fn unifi_management_network() {
    let text = |m: &str, more: &str| {
        format!(
            "version = 2\n[[network]]\nname = \"lan\"\nipv4 = \"10.0.0.1/24\"\n[[network]]\nname = \"mgmt\"\nvlan = 20\nipv4 = \"10.0.1.1/24\"\n{more}\n\
             [unifi]\nenabled = true\n[[unifi.device]]\nmac = \"02:00:00:00:00:08\"\nmanagement = \"{m}\"\n"
        )
    };
    let c = parse(&text("mgmt", "")).unwrap();
    assert_eq!(parse(&c.to_toml()).unwrap(), c);
    // Its own zone, without the internet.
    let zone = |allow: &str| format!("zone = \"mgmt\"\n[[zone]]\nname = \"mgmt\"\ninput = \"drop\"\nallow = [{allow}]\nforward_to = []");
    parse(&text("mgmt", &zone("\"dhcp\", \"dns\", \"unifi\""))).unwrap();
    for (m, more, why) in [
        ("nope", String::new(), "there is no network"),
        ("lan", String::new(), "with a VLAN"),
        ("mgmt", "[network.dhcp]\nenabled = false".into(), "no DHCP"),
        ("mgmt", zone("\"dhcp\""), "does not allow"),
    ] {
        let e = parse(&text(m, &more)).unwrap_err().to_string();
        assert!(e.contains("unifi.device[0].management") && e.contains(why), "{m} {more}: {e}");
    }
}

#[test]
fn unifi_wifi() {
    let text = |more: &str| {
        format!(
            "version = 2\n[[network]]\nname = \"lan\"\nipv4 = \"10.0.0.1/24\"\n[[network]]\nname = \"iot\"\nvlan = 20\nipv4 = \"10.0.1.1/24\"\n\
             [unifi]\nenabled = true\ncountry = \"CZ\"\n[[unifi.device]]\nmac = \"02:00:00:00:00:0c\"\n{more}"
        )
    };
    let wifi = "[[unifi.wifi]]\nssid = \"Things\"\npassword = \"correct horse\"\n";
    let good = text(&format!(
        "[[unifi.device.radio]]\nband = \"5\"\nchannel = 100\nwidth = 80\npower = \"low\"\n{wifi}network = \"iot\"\nbands = [\"2.4\"]\niot = true\n\
         devices = [\"02:00:00:00:00:0c\"]\n[unifi.mesh]\nssid = \"link\"\npassword = \"battery staple\"\n"
    ));
    let c = parse(&good).unwrap();
    assert_eq!(parse(&c.to_toml()).unwrap(), c, "{}", c.to_toml());
    // Shown to nobody, kept by a save that leaves them out, but not for another name.
    let mut shown = c.without_secrets();
    assert!(!shown.to_toml().contains("horse") && !shown.to_toml().contains("staple"));
    let mut renamed = parse(&shown.to_toml()).unwrap();
    shown.keep_secrets(&c);
    assert_eq!(shown, c);
    renamed.unifi.wifis[0].ssid = "Other".into();
    renamed.unifi.mesh.as_mut().unwrap().ssid = "other".into();
    renamed.keep_secrets(&c);
    assert_eq!((&renamed.unifi.wifis[0].password, &renamed.unifi.mesh.as_ref().unwrap().password), (&None, &None));
    // Every line that holds one is masked.
    let secret: Vec<String> = flat_lines(&c).into_iter().filter(|l| l.contains("horse") || l.contains("staple")).collect();
    assert_eq!(secret.len(), 2);
    assert!(secret.iter().all(|l| is_secret_path(l.split(" = ").next().unwrap())), "{secret:?}");
    assert!(!is_secret_path("unifi.wifi[0].ssid"));
    for (more, path) in [
        (format!("{wifi}{wifi}"), "wifi[1].ssid"),
        (wifi.replace("Things", ""), "wifi[0].ssid"),
        (wifi.replace("Things", "a\\nb"), "wifi[0].ssid"),
        (wifi.replace("correct horse", "short"), "wifi[0].password"),
        (wifi.replace("correct horse", ""), "wifi[0].password"),
        (wifi.replace("correct horse", &"x".repeat(64)), "wifi[0].password"),
        (format!("{wifi}network = \"nope\""), "wifi[0].network"),
        (format!("{wifi}bands = []"), "wifi[0].bands"),
        (format!("{wifi}bands = [\"5\", \"5\"]"), "wifi[0].bands"),
        ("[unifi.mesh]\nssid = \"\"".into(), "unifi.mesh.ssid"),
        (format!("{wifi}[unifi.mesh]\nssid = \"Things\""), "unifi.mesh.ssid"),
        ("[[unifi.device.radio]]\nband = \"5\"\nchannel = 140".into(), "radio[0].channel"),
        ("[[unifi.device.radio]]\nband = \"5\"\nchannel = 149\nwidth = 20".into(), "radio[0].channel"),
        ("[[unifi.device.radio]]\nband = \"2.4\"\nchannel = 14".into(), "radio[0].channel"),
        ("[[unifi.device.radio]]\nband = \"2.4\"\nwidth = 80".into(), "radio[0].width"),
        ("[[unifi.device.radio]]\nband = \"5\"\n[[unifi.device.radio]]\nband = \"5\"".into(), "radio[1].band"),
    ] {
        let e = parse(&text(&more)).unwrap_err().to_string();
        assert!(e.contains(path), "{more}: {e}");
    }
    let e = parse(&good.replace("country = \"CZ\"\n", "")).unwrap_err().to_string();
    assert!(e.contains("unifi.country"), "{e}");
    assert!(parse(&good.replace("CZ", "US")).is_err());
    assert_eq!((country_number("CZ"), country_number("cz")), (Some(203), None));
    assert_eq!((country_code(203), country_code(840)), (Some("CZ"), None));
}

#[test]
fn unifi_lights() {
    let text = |l: &str| format!("version = 2\n[unifi]\nenabled = true\n[[unifi.device]]\nmac = \"02:00:00:00:00:0c\"\n{l}");
    assert!(parse(&text("")).unwrap().unifi.devices[0].leds);
    let off = parse(&text("leds = false")).unwrap();
    assert!(!off.unifi.devices[0].leds);
    assert_eq!(parse(&off.to_toml()).unwrap(), off);
    // Left out while on: an older router reads the config then.
    assert!(!parse(&text("leds = true")).unwrap().to_toml().contains("leds"));
}

#[test]
fn unifi_spanning_tree() {
    let text = |l: &str| format!("version = 2\n[unifi]\nenabled = true\n[[unifi.device]]\nmac = \"02:00:00:00:00:0c\"\n{l}");
    let of = |l: &str| parse(&text(l)).map(|c| (c.unifi.devices[0].spanning_tree, c.unifi.devices[0].spanning_tree_priority));
    assert_eq!(of("").unwrap(), (true, None));
    assert!(!parse(&text("")).unwrap().to_toml().contains("spanning"), "an older router reads it");
    let c = parse(&text("spanning_tree = false\nspanning_tree_priority = 4096")).unwrap();
    assert_eq!(parse(&c.to_toml()).unwrap(), c);
    assert_eq!(of("spanning_tree_priority = 61440").unwrap(), (true, Some(61440)));
    for bad in ["1", "4097", "65536"] {
        let e = of(&format!("spanning_tree_priority = {bad}")).unwrap_err().to_string();
        assert!(e.contains("priority") || bad == "65536", "{e}");
    }
}

#[test]
fn unifi_clients_an_access_point_refuses() {
    let text = |list: &str| format!("version = 2\n[unifi]\nenabled = true\n[[unifi.device]]\nmac = \"02:00:00:00:00:0c\"\n{list}");
    let c = parse(&text("refuse = [\"02:00:00:00:01:01\", \"02:00:00:00:01:02\"]")).unwrap();
    assert_eq!(c.unifi.devices[0].refuse.len(), 2);
    assert_eq!(parse(&c.to_toml()).unwrap(), c);
    // Left out while empty: an older router reads the config then.
    assert!(!parse(&text("refuse = []")).unwrap().to_toml().contains("refuse"));
    let many: Vec<String> = (0..33).map(|i| format!("\"02:00:00:00:02:{i:02x}\"")).collect();
    for (list, why) in [("\"02:00:00:00:01:01\", \"02:00:00:00:01:01\"", "twice"), ("\"ff:ff:ff:ff:ff:ff\"", "not a client"), ("\"02:00:00:00:00:0c\"", "UniFi device"), (many.join(", ").as_str(), "at most 32")] {
        let e = parse(&text(&format!("refuse = [{list}]"))).unwrap_err().to_string();
        assert!(e.contains("refuse") && e.contains(why), "{list}: {e}");
    }
}

#[test]
fn unifi_mesh_link_is_made_up_once() {
    let mut pool = auth::Pool::new(b"m");
    let text = |more: &str| format!("version = 2\n[unifi]\nenabled = true\ncountry = \"CZ\"\n[[unifi.device]]\nmac = \"02:00:00:00:00:0c\"\n{more}");
    let mut c = parse(&text("")).unwrap();
    c.generate_mesh(&mut pool);
    assert_eq!(c.unifi.mesh, None, "nobody needs one");
    for flag in ["mesh_parent = true", "mesh_connect = true"] {
        let mut c = parse(&text(flag)).unwrap();
        c.generate_mesh(&mut pool);
        let m = c.unifi.mesh.clone().unwrap();
        assert!(m.ssid.starts_with("vwire-") && m.ssid.len() == 22 && m.password.as_ref().unwrap().len() == 32);
        assert_eq!(parse(&c.to_toml()).unwrap(), c);
        // Saved as shown, or with the section left out: the same one.
        for mut again in [c.without_secrets(), parse(&text(flag)).unwrap()] {
            again.keep_secrets(&c);
            again.generate_mesh(&mut pool);
            assert_eq!(again, c);
        }
    }
    let e = parse(&text("mesh_parent = true").replace("country = \"CZ\"\n", "")).unwrap_err().to_string();
    assert!(e.contains("unifi.country"), "{e}");
    let mgmt = "mesh_connect = true\nmanagement = \"mgmt\"\n[[network]]\nname = \"mgmt\"\nvlan = 20\nipv4 = \"10.0.1.1/24\"\n";
    let e = parse(&text(mgmt)).unwrap_err().to_string();
    assert!(e.contains("mesh_connect"), "{e}");
}

/// JSON within the limit whose TOML is not: the next boot refused it and
/// ran the defaults.
#[test]
fn a_config_too_long_for_the_next_boot_is_not_stored() {
    let hosts = |n: u32| {
        let one = |i: u32| alloc::format!(r#"{{"mac":"02:00:00:01:{:02x}:{:02x}","ip":"10.9.{}.{}"}}"#, i >> 8, i & 255, 1 + i / 250, 1 + i % 250);
        let all: Vec<String> = (0..n).map(one).collect();
        alloc::format!(r#"{{"version":2,"network":[{{"name":"lan","ipv4":"10.9.0.1/20","dhcp":{{"static":[{}]}}}}]}}"#, all.join(","))
    };
    let json = hosts(1000);
    assert!(json.len() < MAX_LEN);
    let c = parse_json(&json).unwrap();
    assert!(matches!(parse(&c.to_toml()), Err(Error::TooLarge { .. })), "control: it does not come back");
    assert!(matches!(c.to_stored(), Err(Error::TooLarge { .. })));
    let c = parse_json(&hosts(500)).unwrap();
    assert_eq!(parse(&c.to_stored().unwrap()).unwrap(), c);
}

// ---- what a save refuses and a stored config survives ----------------------

/// Paths a save refuses, of a config that still loads from the store (an
/// upgrade must not boot into the defaults for it).
fn not_saved(c: &Config) -> Vec<String> {
    assert_eq!(parse(&c.to_toml()).expect("still loads"), *c);
    c.unusable().into_iter().map(|i| i.path).collect()
}

fn changed(doc: &str, f: impl FnOnce(&mut Config)) -> Config {
    let mut c = parse(doc).unwrap();
    f(&mut c);
    c
}

/// The page never sends the private key back, so the check saw no key; the
/// next boot, with the key, refused the config and ran the defaults.
#[test]
fn the_routers_own_key_for_a_peer_is_not_saved_but_boots() {
    let stored = parse(WG_DOC).unwrap();
    let mut form = stored.without_secrets();
    form.wireguard.as_mut().unwrap().peers[0].public_key = WG_PUBLIC.parse().unwrap();
    let mut c = parse_json(&form.to_json()).unwrap();
    c.keep_secrets(&stored);
    assert_eq!(not_saved(&c), ["wireguard.peer.phone.public_key"]);
    assert!(not_saved(&stored).is_empty());
}

/// What the stored secrets add can break a config that was fine without.
#[test]
fn what_is_stored_was_checked_with_its_secrets() {
    let mut c = parse(WG_DOC).unwrap();
    c.wireguard.as_mut().unwrap().private_key = Some("short".into());
    assert!(matches!(c.to_stored(), Err(Error::Invalid(_))), "{:?}", c.to_stored());
}

#[test]
fn names_behind_a_site_in_the_tunnels_zone_are_hidden() {
    let guest = "[[network]]\nname = \"guest\"\nvlan = 20\nipv4 = \"10.20.0.1/24\"\nzone = \"guest\"\n[[zone]]\nname = \"guest\"\nforward_to = [\"wan\"]\n";
    let mut c = parse(&format!("{WG_DOC}\n{guest}")).unwrap();
    c.dns.views = DnsViews::Firewall;
    let v = c.name_visibility();
    assert_eq!(v.seen_by(ip(172, 16, 5, 9)), 1 | 1 << WG_VIEW, "the LAN and the peers, not the guests");
    assert_eq!(v.seen_by(ip(172, 16, 5, 9)), v.seen_by(ip(10, 99, 0, 3)), "as the peer itself");
    assert_eq!(v.seen_by(ip(8, 8, 8, 8)), v.all_networks(), "outside every network");
}

/// Errors go to the log, which others may read.
#[test]
fn syntax_errors_do_not_quote_values() {
    for (doc, line) in [
        ("[mgmt]\npassword = hunter2\n", 2),
        ("[mgmt]\n\npasword = \"hunter2\"\n", 3),
        ("[mgmt]\npassword = \"hunter2\n", 2),
        ("[wan.pppoe]\npassword = 48151623\n", 2),
        ("[wan.pppoe]\nusername = \"a\" password = \"hunter2\"\n", 2),
        ("[mgmt]\npassword = [\"hunter2\"]\n", 2),
        ("[mgmt]\npassword = \"hunter2\"\npassword = \"hunter2\"\n", 3),
    ] {
        let e = parse(doc).unwrap_err().to_string();
        assert!(!e.contains("hunter2") && !e.contains("48151623"), "{doc}: {e}");
        assert!(e.contains(&format!("line {line}")), "{doc}: {e}");
    }
    let e = parse_json(r#"{"version":2,"mgmt":{"password":48151623}}"#).unwrap_err().to_string();
    assert!(!e.contains("48151623") && e.contains("a string"), "{e}");
    for l in ["mgmt.password = hunter2", "mgmt.pasword = \"hunter2\"", "mgmt.password = 48151623"] {
        let e = Config::default().with_assignment(l).unwrap_err().to_string();
        assert!(!e.contains("hunter2") && !e.contains("48151623"), "{l}: {e}");
    }
    let e = parse("[mgmt]\non_wan = \"yes\"\n").unwrap_err().to_string();
    assert!(e.contains("invalid type: string, expected a boolean"), "still says what is wrong: {e}");
}

const CA: &str = "-----BEGIN CERTIFICATE-----
MIIBaDCCAQ6gAwIBAgIUbD/hFAKJodR5OMH5ieoUzIT+ctEwCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwOTGVhdE9TIHRlc3QgQ0EwIBcNMjYxMjI5MTMzMTEwWhgPMjEy
NjEyMDUxMzMxMTBaMBkxFzAVBgNVBAMMDkxlYXRPUyB0ZXN0IENBMFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAEQiGuUJS/Fh9hh0aira5xoUbXm47sVrbdKGRKXbI2
UAeZZRjZjUwDsDOgfRoOrQC6CKiqBlEV+ukOfQTsNnHe36MyMDAwHQYDVR0OBBYE
FJOlLbN2bk0NloiZgIvAmVXyP/uOMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0E
AwIDSAAwRQIhAOS3Dv28vMbhzcdrZTaZy75WLDWoH+O5qMv0mzbX7OcmAiBcOAqd
RlnOFIFhLH4+qVv1FH4B++Icc0Vp+ekQLUDWGg==
-----END CERTIFICATE-----
";

#[test]
fn a_damaged_trust_anchor_is_not_saved() {
    let ca = |pem: &str| not_saved(&changed("version = 2", |c| c.dns.tls_ca = Some(pem.into())));
    let pem = |b: &str| format!("-----BEGIN CERTIFICATE-----\n{b}\n-----END CERTIFICATE-----\n");
    assert!(ca(CA).is_empty());
    let lines: Vec<&str> = CA.lines().collect();
    assert_eq!(ca(&pem(&lines[1..4].join("\n"))), ["dns.tls_ca"], "cut short");
    assert_eq!(ca(&pem("AAAA")), ["dns.tls_ca"]);
    assert_eq!(ca(&format!("{CA}{}", pem("AAAA"))), ["dns.tls_ca"], "one of two");
}

const TWO: &str = "version = 2\n[[network]]\nname = \"lan\"\nipv4 = \"10.10.0.1/24\"\n[[network]]\nname = \"iot\"\nvlan = 20\nipv4 = \"10.20.0.1/24\"\n\
                   [ipv6]\nula_prefix = \"fd12:3456:789a::/48\"\n";

#[test]
fn ipv6_routes_take_no_part_of_a_network() {
    let route = |dst: &str| not_saved(&parse(&format!("{TWO}[[route]]\nname = \"r\"\ndst = \"{dst}\"\nvia = \"fd12:3456:789a:1::2\"\n")).unwrap());
    for dst in ["fd12:3456:789a:0:8000::/65", "fd12:3456:789a::/64", "fd12:3456:789a:1::/64", "fd12:3456:789a:1::9/128"] {
        assert_eq!(route(dst), ["route.r.dst"], "{dst}");
    }
    for dst in ["fd12:3456:789a:2::/64", "fd12:3456:789b::/64", "2001:db8::/32", "fd12:3456:789a::/48"] {
        assert!(route(dst).is_empty(), "{dst}: outside, or around them");
    }
    // Without `ula_prefix` the router's address in `via` tells it.
    let doc = TWO.replace("ula_prefix = \"fd12:3456:789a::/48\"\n", "");
    let c = parse(&format!("{doc}[[route]]\nname = \"r\"\ndst = \"fd12:3456:789a::/64\"\nvia = \"fd12:3456:789a:1::2\"\n")).unwrap();
    assert_eq!(not_saved(&c), ["route.r.dst"]);
}

#[test]
fn the_tunnel_takes_no_part_of_a_network() {
    let wg = |a6: &str, ip6: &str| {
        let peer = format!("[[wireguard.peer]]\nname = \"p\"\npublic_key = \"{PHONE_KEY}\"\nallowed_ips = [\"10.99.0.2\", \"{ip6}\"]\n");
        not_saved(&parse(&format!("{TWO}[wireguard]\naddress = \"10.99.0.1/24\"\naddress6 = \"{a6}\"\n{peer}")).unwrap())
    };
    assert_eq!(wg("fd12:3456:789a::5/64", "fd00:99::2"), ["wireguard.address6"]);
    assert_eq!(wg("fd12:3456:789a:1::5/120", "fd00:99::2"), ["wireguard.address6"]);
    assert_eq!(wg("fd00:99::1/64", "fd12:3456:789a:1::/64"), ["wireguard.peer.p.allowed_ips[1]"]);
    assert!(wg("fd12:3456:789a:63::1/64", "fd12:3456:789a:63::2").is_empty(), "no network's");
}

#[test]
fn wireguard_leaves_the_dhcp_clients_port() {
    let port = |p: u16, mode| {
        not_saved(&changed(WG_DOC, |c| {
            c.wireguard.as_mut().unwrap().listen_port = p;
            c.wan.mode = mode;
        }))
    };
    assert_eq!(port(68, WanMode::Dhcp), ["wireguard.listen_port"]);
    assert!(port(68, WanMode::Pppoe).is_empty() && port(67, WanMode::Dhcp).is_empty());
}

#[test]
fn closing_the_tunnels_zone_is_a_trial() {
    let zone = "[[zone]]\nname = \"vpn\"\ninput = \"accept\"\nforward_to = [\"lan\"]\n";
    let close = |c: &mut Config| c.zones.iter_mut().filter(|z| z.name == "vpn").for_each(|z| z.input = Policy::Drop);
    let all = changed(&format!("{WG_DOC}\n{zone}"), |c| c.wireguard.as_mut().unwrap().zone = "vpn".into());
    let one = changed(&format!("{WG_DOC}zone = \"vpn\"\n{zone}"), |_| {});
    for old in [all, one] {
        assert_eq!(old.validate(), Ok(()));
        let mut c = old.clone();
        close(&mut c);
        assert!(c.needs_trial(&old));
        let mut c = old.clone();
        c.zones[0].forward_to.clear();
        assert!(!c.needs_trial(&old), "says nothing about the router");
        assert!(!old.needs_trial(&c));
        let mut c = old.clone();
        c.wireguard = None;
        assert!(!c.needs_trial(&old), "`[wireguard]` itself: docs/wireguard.md §6");
    }
    // Nobody could reach the page through it.
    let shut = changed(&format!("{WG_DOC}zone = \"vpn\"\n{}", zone.replace("accept", "drop")), |_| {});
    let mut open = shut.clone();
    open.zones[0].input = Policy::Accept;
    assert!(!open.needs_trial(&shut));
}

#[test]
fn two_hosts_with_one_name_are_not_saved() {
    let res = |c: &mut Config, net: usize, host: u8, name: &str| {
        let a = c.networks[net].ipv4.addr.octets();
        c.networks[net].dhcp.statics.push(StaticLease { mac: Mac([2, 0, 0, 0, net as u8, host]), ip: ip(a[0], a[1], a[2], host), hostname: Some(name.into()) });
    };
    let both = changed(TWO, |c| {
        res(c, 0, 10, "printer");
        res(c, 1, 10, "Printer");
    });
    assert_eq!(not_saved(&both), ["network.iot.dhcp.static[0].hostname"]);
    let mut own = both.clone();
    own.networks[1].domain = Some("iot.home.arpa".into());
    assert!(not_saved(&own).is_empty(), "another domain");
    // Two zones that do not see each other's names: each finds its own.
    let mut apart = both.clone();
    apart.dns.views = DnsViews::Firewall;
    apart.networks[1].zone = "iot".into();
    apart.zones.push(Zone { name: "iot".into(), input: Policy::Accept, allow: vec![], forward_to: vec!["wan".into()] });
    assert!(not_saved(&apart).is_empty());
    let mut lan = apart.zone("lan").unwrap();
    lan.forward_to.push("iot".into());
    apart.zones.push(lan);
    assert_eq!(not_saved(&apart), ["network.iot.dhcp.static[0].hostname"], "the LAN sees both");
    // A peer's name is in `dns.domain` too, if it has an address in the tunnel.
    let peer = changed(WG_DOC, |c| res(c, 0, 10, "phone"));
    assert_eq!(not_saved(&peer), ["wireguard.peer.phone.name"]);
}

#[test]
fn an_unused_static_wan_is_in_nobodys_way() {
    let doc = |mode: &str, more: &str| format!("version = 2\n[[network]]\nname = \"lan\"\nipv4 = \"10.10.0.1/24\"\n[wan]\nmode = \"{mode}\"\n[wan.static]\nipv4 = \"198.51.100.2/24\"\ngateway = \"198.51.100.1\"\n{more}");
    let route = "[[route]]\nname = \"r\"\ndst = \"172.16.9.0/24\"\nvia = \"192.168.100.5\"\n";
    let inside = "[[route]]\nname = \"r\"\ndst = \"198.51.100.128/25\"\nvia = \"10.10.0.5\"\n";
    let net = "[[network]]\nname = \"b\"\nvlan = 5\nipv4 = \"198.51.100.65/26\"\n";
    let wg = "[wireguard]\naddress = \"198.51.100.65/26\"\n";
    for more in [route, inside, net, wg] {
        assert_eq!(parse(&doc("dhcp", more)).err(), None, "{more}");
        assert!(parse(&doc("static", more)).is_err(), "{more}");
    }
}

#[test]
fn networks_on_addresses_that_are_never_routed_are_not_saved() {
    let on = |a: &str| not_saved(&parse(&lan_doc(a, "")).unwrap());
    for a in ["127.20.0.1/24", "224.20.0.1/24", "169.254.7.1/24", "0.1.0.1/24"] {
        assert_eq!(on(a), ["network.lan.ipv4"], "{a}");
    }
    for a in ["10.0.0.1/8", "100.64.0.1/24", "192.168.1.1/24"] {
        assert!(on(a).is_empty(), "{a}");
    }
    let wan = |mode| {
        not_saved(&changed("version = 2", |c| {
            c.wan.mode = mode;
            c.wan.static_ip = Some(WanStatic { ipv4: "127.0.0.2/24".parse().unwrap(), gateway: ip(127, 0, 0, 1), dns: vec![] });
        }))
    };
    assert_eq!(wan(WanMode::Static), ["wan.static.ipv4"]);
    assert!(wan(WanMode::Dhcp).is_empty(), "not used");
}

#[test]
fn wifi_on_no_access_point_is_not_saved() {
    let on = |d: &str| {
        not_saved(&parse(&format!("version = 2\n[unifi]\nenabled = true\ncountry = \"CZ\"\n[[unifi.wifi]]\nssid = \"home\"\npassword = \"correct horse\"\n{d}")).unwrap())
    };
    assert!(on("").is_empty() && on("devices = [\"02:00:00:00:00:0c\"]").is_empty());
    for d in ["", "\"02:00:00:00:00:0c\", \"02:00:00:00:00:0C\"", "\"00:00:00:00:00:00\"", "\"01:00:5e:00:00:01\""] {
        assert_eq!(on(&format!("devices = [{d}]")), ["unifi.wifi[0].devices"], "{d}");
    }
}

#[test]
fn every_secret_setting_is_one_the_console_history_leaves_out() {
    for path in [
        "wan.pppoe.password",
        "mgmt.password",
        "mgmt.password_hash",
        "wireguard.private_key",
        "wireguard.peer.phone.preshared_key",
        "unifi.ssh_password",
        "unifi.ssh_password_hash",
        "unifi.mesh.password",
        "unifi.wifi.home.password",
    ] {
        assert!(is_secret_path(path), "{path}");
        assert!(may_hold_secret(&format!("config set {path} = \"x\"")), "{path}");
    }
    assert!(may_hold_secret("config set wireguard = { Private_Key = \"x\" }"));
    assert!(!may_hold_secret("config set dns.cache_entries = 5"));
}
