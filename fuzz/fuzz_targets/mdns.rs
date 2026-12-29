//! mDNS (`crates/proto-mdns`): multicast from any host on any network the
//! reflector serves. Raw messages through the parser (a parsed message
//! rebuilds and parses to the same message) and the reflector with rules
//! between three networks. Checks: the reflector only sends to networks a
//! rule allows from the source network, never back to the source, in the
//! family the message came in on.
//!
//! The same messages feed the discovery proxy (heard on a network, or
//! asked as unicast DNS from a view). Checks: its answers parse, are
//! responses with the query's ID, fit the client's transport, come only
//! for views a rule names; its questions go only to the rule's network.
//! Neither passes on a record that leads out of `.local` (SRV, CNAME); a
//! host name the zone knows is not answered; a config applied again
//! breaks nothing.
#![no_main]

use arbitrary::Arbitrary;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use libfuzzer_sys::fuzz_target;
use proto_mdns::{Config, Net, Proxy, ProxyAction, ProxyConfig, ProxyRule, Reflector, Rule, ServiceType};
use proto_mdns::wire::Name;
use proto_mdns::wire::Message;

#[derive(Arbitrary, Debug)]
struct Pkt {
    from: u8,
    src: u8,
    port: bool,
    /// Over IPv6: link-local (0), a network's ULA /64, or elsewhere.
    v6: Option<u8>,
    tick: u16,
    /// Asked as unicast DNS from view `view % 4` (over TCP if `tcp`).
    dns: bool,
    view: u8,
    tcp: bool,
    /// The config is applied again first (saved, unchanged or with one
    /// service less).
    save: Option<bool>,
    msg: Vec<u8>,
}

/// Network 1's IPP and AirPlay, browsable from views 0 and 2.
fn proxy_config() -> ProxyConfig {
    ProxyConfig {
        nets: config().nets,
        rules: vec![ProxyRule {
            from: 1,
            to: 0b101,
            services: vec![ServiceType::parse("_ipp._tcp").unwrap(), ServiceType::parse("_airplay._tcp").unwrap()],
            domain: Name::from_dotted("iot.home.arpa").unwrap(),
        }],
        browse: vec![Name::from_dotted("home.arpa").unwrap()],
    }
}

fn check_proxy(out: &[ProxyAction], query: Option<(&[u8], bool)>) {
    for a in out {
        match a {
            ProxyAction::Query { net, msg } => {
                assert_eq!(*net, 1, "asked on another network");
                Message::parse(msg).expect("our question parses");
            }
            ProxyAction::Reply { tcp, data, .. } => {
                let m = Message::parse(data).expect("our answer parses");
                assert!(m.is_response());
                assert!(data.len() <= if *tcp { 65_535 } else { 1232 });
                if let Some((q, qtcp)) = query {
                    assert_eq!(*tcp, qtcp);
                    assert_eq!(m.id, u16::from_be_bytes([q[0], q[1]]));
                }
            }
        }
    }
}

/// The zone has the hosts whose names start with `a`.
fn known(name: &Name, _view: u32) -> bool {
    name.labels().len() == 4 && name.labels()[0].first() == Some(&b'a')
}

fn config() -> Config {
    let net = |a, b| {
        let mut n = Net::v4(Ipv4Addr::new(192, 168, a, b), 24);
        n.addrs6 = [Some(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, u16::from(a))), Some(Ipv6Addr::new(0xfd00, 0, 0, u16::from(a), 0, 0, 0, 1)), None];
        Some(n)
    };
    Config {
        nets: vec![net(1, 1), net(20, 1), net(30, 1)],
        rules: vec![
            Rule { from: 1, to: vec![0], services: vec![ServiceType::parse("_ipp._tcp").unwrap()] },
            Rule { from: 0, to: vec![1, 2], services: vec![ServiceType::parse("_airplay._tcp").unwrap(), ServiceType::parse("_raop._tcp").unwrap()] },
        ],
    }
}

fuzz_target!(|pkts: Vec<Pkt>| {
    let mut r = Reflector::new(config());
    let mut proxy = Proxy::new(proxy_config());
    let client: SocketAddr = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 50), 40000).into();
    let rules = config().rules;
    let mut now = 0u64;
    for p in pkts.into_iter().take(50) {
        if let Ok(m) = Message::parse(&p.msg) {
            if let Ok(b) = m.to_bytes() {
                let again = Message::parse(&b).expect("a rebuilt message parses");
                assert_eq!(again, m, "rebuild changed the message");
            }
        }
        now += u64::from(p.tick);
        if let Some(less) = p.save {
            let (mut c, mut pc) = (config(), proxy_config());
            if less {
                c.rules[1].services.remove(0);
                pc.rules[0].services.remove(0);
            }
            r.reconfigure(c);
            proxy.reconfigure(pc);
        }
        let from = usize::from(p.from % 4);
        let third = [1, 20, 30, 40][from];
        let port = if p.port { 5353 } else { 40000 };
        let src: SocketAddr = match p.v6 {
            None => SocketAddrV4::new(Ipv4Addr::new(192, 168, third, p.src), port).into(),
            Some(k) => {
                let a = match k % 3 {
                    0 => Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, u16::from(p.src)),
                    1 => Ipv6Addr::new(0xfd00, 0, 0, u16::from(third), 0, 0, 0, u16::from(p.src)),
                    _ => Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(p.src)),
                };
                SocketAddr::new(a.into(), port)
            }
        };
        if p.dns {
            let view = 1u32 << (p.view % 4);
            let out = proxy.dns_query_asked(now, client, p.tcp, None, view, &known, &p.msg);
            if let Ok(m) = Message::parse(&p.msg) {
                let ours = m.questions.first().is_some_and(|q| known(&q.name, view));
                assert!(!ours || out.is_none(), "answered a name the zone knows");
            }
            if view & 0b101 == 0 {
                assert!(out.is_none(), "answered a view no rule names");
            }
            check_proxy(&out.unwrap_or_default(), Some((&p.msg, p.tcp)));
        } else {
            proxy.observe(now, from, src, &p.msg);
        }
        check_proxy(&proxy.poll_with(now, &known), None);
        assert!(proxy.stats().records <= proto_mdns::MAX_RECORDS as u64);
        for out in r.handle(now, from, src, &p.msg) {
            assert_eq!(out.v6, src.is_ipv6(), "another family");
            assert_ne!(out.net, from, "reflected back to its own network");
            assert!(rules.iter().any(|ru| ru.from == from && ru.to.contains(&out.net)), "no rule {from} -> {}", out.net);
            assert!(out.msg.len() <= proto_mdns::MAX_OUTPUT);
            let m = Message::parse(&out.msg).expect("a copy parses");
            for r in m.answers.iter().chain(&m.additional) {
                assert!(r.rtype != 5, "a CNAME passed");
                let to = r.rdata.name.as_ref().filter(|_| r.rtype == 33);
                assert!(to.is_none_or(|n| n.ends_with_ignore_case(&[b"local"])), "a service leads elsewhere");
            }
        }
    }
});
