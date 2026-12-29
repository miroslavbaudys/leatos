//! The discovery proxy (docs/mdns.md §9).

use alloc::vec;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};

use crate::tests::{IOT, LAN, PHONE, SPEAKER, a, aaaa, announcement, bytes, from, n, ptr, response, rr, srv, svc, txt};
use crate::wire::*;
use crate::*;

/// DNS view bits as the kernel numbers them: network k = bit k, the
/// tunnel bit 16.
const V_LAN: u32 = 1 << LAN;
const V_GUEST: u32 = 1 << 2;
const V_WG: u32 = 1 << 16;
const PEER: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 2);

fn config() -> ProxyConfig {
    let net = |a: [u8; 4]| Some(Net::v4(Ipv4Addr::from(a), 24));
    // The IoT network also has 2001:db8::/64 (the speaker's global address).
    let mut iot = Net::v4(Ipv4Addr::new(10, 30, 0, 1), 24);
    iot.addrs6 = [None, None, Some(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x100))];
    ProxyConfig {
        nets: vec![net([10, 10, 0, 1]), Some(iot), net([10, 20, 0, 1])],
        rules: vec![ProxyRule {
            from: IOT,
            to: V_LAN | V_WG,
            services: vec![svc("_airplay._tcp"), svc("_ipp._tcp")],
            domain: n("iot.home.arpa"),
        }],
        browse: vec![n("home.arpa"), n("0.10.10.in-addr.arpa")],
    }
}

fn client() -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(PHONE, 40000))
}

fn dns_query(name: &str, qtype: u16, id: u16) -> Vec<u8> {
    Message {
        id,
        flags: FLAG_RD,
        questions: vec![Question { name: n(name), qtype, qclass: CLASS_IN }],
        ..Default::default()
    }
    .to_bytes_unicast()
    .unwrap()
}

fn with_edns(name: &str, qtype: u16, size: u16) -> Vec<u8> {
    let mut m = Message::parse(&dns_query(name, qtype, 7)).unwrap();
    m.additional.push(Record { name: Name::default(), rtype: TYPE_OPT, rclass: size, ttl: 0, rdata: Rdata::raw(&[]) });
    m.to_bytes_unicast().unwrap()
}

/// The replies among `out`, parsed.
fn replies(out: &[ProxyAction]) -> Vec<Message> {
    out.iter()
        .filter_map(|a| match a {
            ProxyAction::Reply { data, .. } => Some(Message::parse(data).unwrap()),
            _ => None,
        })
        .collect()
}

fn queries(out: &[ProxyAction]) -> Vec<(NetId, Message)> {
    out.iter()
        .filter_map(|a| match a {
            ProxyAction::Query { net, msg } => Some((*net, Message::parse(msg).unwrap())),
            _ => None,
        })
        .collect()
}

fn reply(out: &[ProxyAction]) -> Message {
    let r = replies(out);
    assert_eq!(r.len(), 1, "{out:?}");
    r.into_iter().next().unwrap()
}

fn names(rs: &[Record]) -> Vec<(alloc::string::String, u16)> {
    rs.iter()
        .map(|r| {
            let s: Vec<&str> = r.name.labels().iter().map(|l| core::str::from_utf8(l).unwrap()).collect();
            (s.join("."), r.rtype)
        })
        .collect()
}

fn target(r: &Record) -> alloc::string::String {
    let s: Vec<&str> = r.rdata.name.as_ref().unwrap().labels().iter().map(|l| core::str::from_utf8(l).unwrap()).collect();
    s.join(".")
}

/// A proxy that heard the speaker's announcement at t = 0.
fn heard() -> Proxy {
    let mut p = Proxy::new(config());
    p.observe(0, IOT, from(SPEAKER), &bytes(&announcement()));
    p
}

#[test]
fn browse_domains_for_allowed_views() {
    let mut p = Proxy::new(config());
    for parent in ["home.arpa", "0.10.10.in-addr.arpa"] {
        for label in ["b", "db", "lb"] {
            let out = p.dns_query(0, client(), false, V_LAN, &dns_query(&alloc::format!("{label}._dns-sd._udp.{parent}"), TYPE_PTR, 1));
            let m = reply(&out.unwrap());
            assert_eq!(m.answers.len(), 1);
            assert_eq!(target(&m.answers[0]), "iot.home.arpa");
            assert_eq!(m.answers[0].ttl, MAX_TTL);
        }
    }
    // A view no rule names, an unknown parent, a registration domain:
    // the resolver's.
    assert!(p.dns_query(0, client(), false, V_GUEST, &dns_query("lb._dns-sd._udp.home.arpa", TYPE_PTR, 1)).is_none());
    assert!(p.dns_query(0, client(), false, V_LAN, &dns_query("lb._dns-sd._udp.example.com", TYPE_PTR, 1)).is_none());
    assert!(p.dns_query(0, client(), false, V_LAN, &dns_query("r._dns-sd._udp.home.arpa", TYPE_PTR, 1)).is_none());
    // Another type: no data, with a SOA.
    let m = reply(&p.dns_query(0, client(), false, V_WG, &dns_query("lb._dns-sd._udp.home.arpa", TYPE_A, 1)).unwrap());
    assert!(m.answers.is_empty());
    assert_eq!(names(&m.authority), vec![("home.arpa".into(), TYPE_SOA)]);
}

#[test]
fn browse_answered_from_cache() {
    let mut p = heard();
    let out = p.dns_query(1000, client(), false, V_LAN, &dns_query("_airplay._tcp.iot.home.arpa", TYPE_PTR, 0x1234)).unwrap();
    let m = reply(&out);
    assert_eq!(m.id, 0x1234);
    assert!(m.is_response());
    assert_ne!(m.flags & FLAG_AA, 0);
    assert_ne!(m.flags & FLAG_RD, 0);
    assert_eq!(m.questions[0].name, n("_airplay._tcp.iot.home.arpa"));
    assert_eq!(names(&m.answers), vec![("_airplay._tcp.iot.home.arpa".into(), TYPE_PTR)]);
    assert_eq!(target(&m.answers[0]), "Living Room._airplay._tcp.iot.home.arpa");
    // The instance's SRV and TXT, the target's routable addresses only.
    let extra = names(&m.additional);
    assert!(extra.contains(&("Living Room._airplay._tcp.iot.home.arpa".into(), TYPE_SRV)), "{extra:?}");
    assert!(extra.contains(&("Living Room._airplay._tcp.iot.home.arpa".into(), TYPE_TXT)));
    assert_eq!(extra.iter().filter(|e| e.1 == TYPE_A).count(), 1);
    assert_eq!(extra.iter().filter(|e| e.1 == TYPE_AAAA).count(), 1);
    let srv = m.additional.iter().find(|r| r.rtype == TYPE_SRV).unwrap();
    assert_eq!(target(srv), "speaker.iot.home.arpa");
    let a = m.additional.iter().find(|r| r.rtype == TYPE_A).unwrap();
    assert_eq!(a.ipv4(), Some(SPEAKER));
    for r in m.answers.iter().chain(&m.additional) {
        assert!(r.ttl <= MAX_TTL && r.ttl > 0);
        assert_eq!(r.rclass, CLASS_IN, "cache-flush bit stays on the link");
    }
    // A background question goes out (never asked before), without known
    // answers.
    let q = queries(&out);
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].0, IOT);
    assert_eq!(q[0].1.questions[0].name, n("_airplay._tcp.local"));
    assert!(q[0].1.answers.is_empty());
    // The next client within REQUERY_MS: answered, nothing asked.
    let out = p.dns_query(2000, client(), false, V_WG, &dns_query("_airplay._tcp.iot.home.arpa", TYPE_PTR, 1)).unwrap();
    assert_eq!(reply(&out).answers.len(), 1);
    assert!(queries(&out).is_empty());
}

#[test]
fn only_allowed_names_and_views() {
    let mut p = heard();
    // A service no rule names, a host only it uses, the router's DHCP
    // names, the domain itself: the resolver's.
    for (name, t) in [
        ("_ssh._tcp.iot.home.arpa", TYPE_PTR),
        ("other.iot.home.arpa", TYPE_A),
        ("printer.iot.home.arpa", TYPE_A),
        ("iot.home.arpa", TYPE_SOA),
        ("_airplay._tcp.home.arpa", TYPE_PTR),
    ] {
        assert!(p.dns_query(1000, client(), false, V_LAN, &dns_query(name, t, 1)).is_none(), "{name}");
    }
    // A view the rule does not name.
    assert!(p.dns_query(1000, client(), false, V_GUEST, &dns_query("_airplay._tcp.iot.home.arpa", TYPE_PTR, 1)).is_none());
    // The SRV target is a learned host: its addresses, link-local removed.
    let m = reply(&p.dns_query(1000, client(), false, V_LAN, &dns_query("Speaker.IOT.home.arpa", TYPE_A, 1)).unwrap());
    assert_eq!(m.answers.len(), 1);
    assert_eq!(m.answers[0].ipv4(), Some(SPEAKER));
}

#[test]
fn host_outlives_its_srv_ttl() {
    // The speaker's SRV has TTL 120: its host stays allowed for 75 min
    // (a client holding the service resolves it later), asked on the
    // network once its A is gone from the cache; an address answer keeps
    // it for 75 min more.
    let mut p = heard();
    let ask = |p: &mut Proxy, t: u64| p.dns_query(t, client(), false, V_LAN, &dns_query("speaker.iot.home.arpa", TYPE_A, 1));
    let q = queries(&ask(&mut p, 600_000).unwrap());
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].1.questions[0].name, n("speaker.local"));
    p.observe(601_000, IOT, from(SPEAKER), &bytes(&response(vec![a("speaker.local", SPEAKER)], vec![])));
    assert!(ask(&mut p, 4_501_000).is_some());
    assert!(ask(&mut p, 5_101_001).is_none());
}

#[test]
fn miss_asks_and_holds_until_answers_settle() {
    let mut p = Proxy::new(config());
    let router: core::net::IpAddr = "fd00:1::1".parse().unwrap();
    let out = p.dns_query_asked(0, client(), false, Some(router), V_LAN, &|_, _| false, &dns_query("_ipp._tcp.iot.home.arpa", TYPE_PTR, 9)).unwrap();
    assert!(replies(&out).is_empty(), "held");
    let q = queries(&out);
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].1.questions[0], Question { name: n("_ipp._tcp.local"), qtype: TYPE_PTR, qclass: CLASS_IN });
    assert_eq!(p.next_deadline(), Some(HOLD_MS));
    assert!(p.poll(100).is_empty());
    // The printer answers at 120 ms: the client gets it GATHER_MS later.
    let inst = "Office._ipp._tcp.local";
    let resp = response(vec![ptr("_ipp._tcp.local", inst)], vec![srv(inst, 120, "prn.local"), a("prn.local", Ipv4Addr::new(10, 30, 0, 9))]);
    p.observe(120, IOT, from(Ipv4Addr::new(10, 30, 0, 9)), &bytes(&resp));
    assert_eq!(p.next_deadline(), Some(120 + GATHER_MS));
    assert!(p.poll(200).is_empty());
    let out = p.poll(120 + GATHER_MS);
    assert!(matches!(&out[..], [ProxyAction::Reply { from: Some(f), view: V_LAN, .. }] if *f == router), "as it was asked");
    let m = reply(&out);
    assert_eq!(m.id, 9);
    assert_eq!(target(&m.answers[0]), "Office._ipp._tcp.iot.home.arpa");
    assert_eq!(m.additional.iter().filter(|r| r.rtype == TYPE_A).count(), 1);
    assert_eq!(p.stats().held, 1);
    assert_eq!(p.next_deadline(), None);
}

#[test]
fn miss_without_answer_is_no_data_and_not_asked_again_soon() {
    let mut p = Proxy::new(config());
    let out = p.dns_query(0, client(), false, V_LAN, &dns_query("Gone._ipp._tcp.iot.home.arpa", TYPE_SRV, 1)).unwrap();
    assert_eq!(queries(&out).len(), 1);
    let m = reply(&p.poll(HOLD_MS));
    assert!(m.answers.is_empty());
    assert_eq!(m.rcode(), 0);
    assert_eq!(names(&m.authority), vec![("iot.home.arpa".into(), TYPE_SOA)]);
    // Asked again within REQUERY_MS: no question, answered at once.
    let out = p.dns_query(3000, client(), false, V_LAN, &dns_query("Gone._ipp._tcp.iot.home.arpa", TYPE_SRV, 2)).unwrap();
    assert!(queries(&out).is_empty());
    assert!(reply(&out).answers.is_empty());
    // A second client while the first question is under way waits with it.
    let out = p.dns_query(REQUERY_MS, client(), false, V_LAN, &dns_query("Gone._ipp._tcp.iot.home.arpa", TYPE_SRV, 3)).unwrap();
    assert_eq!(queries(&out).len(), 1);
    let out = p.dns_query(REQUERY_MS + 400, client(), false, V_LAN, &dns_query("Gone._ipp._tcp.iot.home.arpa", TYPE_SRV, 4)).unwrap();
    assert!(out.is_empty());
    assert_eq!(p.poll(REQUERY_MS + HOLD_MS).len(), 2);
}

#[test]
fn goodbye_and_cache_flush() {
    let mut p = heard();
    // Goodbye for the AirPlay instance: gone after a second.
    let inst = "Living Room._airplay._tcp.local";
    let mut bye = ptr("_airplay._tcp.local", inst);
    bye.ttl = 0;
    p.observe(5000, IOT, from(SPEAKER), &bytes(&response(vec![bye], vec![])));
    // Under a second left is not answered: a miss, asked on the network.
    let out = p.dns_query(5000, client(), false, V_LAN, &dns_query("_airplay._tcp.iot.home.arpa", TYPE_PTR, 1)).unwrap();
    assert!(replies(&out).is_empty());
    assert_eq!(queries(&out).len(), 1);
    assert!(reply(&p.poll(5000 + HOLD_MS)).answers.is_empty());
    // A new address with cache-flush: the old one goes (received > 1 s ago).
    p.observe(6000, IOT, from(SPEAKER), &bytes(&response(vec![a("speaker.local", Ipv4Addr::new(10, 30, 0, 99))], vec![])));
    let m = reply(&p.dns_query(7000, client(), false, V_LAN, &dns_query("speaker.iot.home.arpa", TYPE_A, 1)).unwrap());
    let ips: Vec<_> = m.answers.iter().filter_map(Record::ipv4).collect();
    assert_eq!(ips, vec![Ipv4Addr::new(10, 30, 0, 99)]);
}

#[test]
fn passive_failure_drops_silent_records() {
    let mut p = heard();
    let ask = |p: &mut Proxy, t: u64| p.dns_query(t, client(), false, V_LAN, &dns_query("Living Room._airplay._tcp.iot.home.arpa", TYPE_SRV, 1)).unwrap();
    // Answered from the cache, asked in the background; nobody answers.
    let out = ask(&mut p, 1000);
    assert_eq!(reply(&out).answers.len(), 1);
    assert_eq!(queries(&out).len(), 1);
    assert_eq!(p.next_deadline(), Some(1000 + POOF_MS));
    p.poll(1000 + POOF_MS);
    assert_eq!(p.stats().purged, 0, "one miss is not enough");
    // Still cached: a SRV has TTL 120; the second unanswered question drops it.
    let t = 1000 + REQUERY_MS;
    let out = ask(&mut p, t);
    assert_eq!(reply(&out).answers.len(), 1);
    assert_eq!(queries(&out).len(), 1);
    p.poll(t + POOF_MS);
    assert_eq!(p.stats().purged, 1);
    // Now a miss: asked again later, held.
    let out = ask(&mut p, t + REQUERY_MS);
    assert!(replies(&out).is_empty());
}

#[test]
fn answer_resets_failure_count() {
    let mut p = heard();
    let inst = "Living Room._airplay._tcp.local";
    let ask = |p: &mut Proxy, t: u64| p.dns_query(t, client(), false, V_LAN, &dns_query("Living Room._airplay._tcp.iot.home.arpa", TYPE_SRV, 1)).unwrap();
    ask(&mut p, 1000);
    p.poll(1000 + POOF_MS);
    let t = 1000 + REQUERY_MS;
    ask(&mut p, t);
    p.observe(t + 50, IOT, from(SPEAKER), &bytes(&response(vec![srv(inst, 120, "speaker.local")], vec![])));
    p.poll(t + POOF_MS);
    assert_eq!(p.stats().purged, 0);
}

#[test]
fn ignores_foreign_sources_and_queries() {
    let mut p = Proxy::new(config());
    let msg = bytes(&announcement());
    p.observe(0, IOT, SocketAddrV4::new(SPEAKER, 5354), &msg);
    p.observe(0, IOT, from(Ipv4Addr::new(10, 31, 0, 5)), &msg);
    p.observe(0, IOT, from(Ipv4Addr::new(10, 30, 0, 1)), &msg);
    p.observe(0, LAN, from(PHONE), &msg);
    let mut q = announcement();
    q.flags = 0;
    p.observe(0, IOT, from(SPEAKER), &bytes(&q));
    assert_eq!(p.stats().records, 0);
    // Only what a rule allows is kept: AirPlay + IPP and the host's two
    // routable addresses (not _ssh, other.local, link-local ones).
    p.observe(0, IOT, from(SPEAKER), &msg);
    assert_eq!(p.stats().records, 7);
}

#[test]
fn addresses_outside_the_source_network_are_dropped() {
    // A device on the IoT network names a host on the LAN (10.10.0.5), one
    // in another IPv6 /64, and sends a malformed A record: none is kept or
    // answered, while its own addresses are.
    let mut p = Proxy::new(config());
    let inst = "Printer._ipp._tcp.local";
    let mut bad = rr("printer.local", TYPE_A, 120, Rdata::raw(&[10, 30, 0]));
    bad.rclass |= 0x8000;
    let msg = response(
        vec![
            ptr("_ipp._tcp.local", inst),
            srv(inst, 120, "printer.local"),
            a("printer.local", Ipv4Addr::new(10, 10, 0, 5)),
            a("printer.local", Ipv4Addr::new(10, 30, 0, 30)),
            aaaa("printer.local", [0x20, 0x01, 0x0d, 0xb8, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            aaaa("printer.local", [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x30]),
            bad,
        ],
        vec![],
    );
    p.observe(0, IOT, from(SPEAKER), &bytes(&msg));
    assert_eq!(p.stats().foreign_addresses, 3);
    let out = p.dns_query(1, client(), false, V_LAN, &dns_query("printer.iot.home.arpa", TYPE_ANY, 9)).unwrap();
    let m = reply(&out);
    let addrs: Vec<_> = m.answers.iter().filter_map(Record::address).collect();
    assert_eq!(
        addrs,
        vec![
            core::net::IpAddr::V4(Ipv4Addr::new(10, 30, 0, 30)),
            core::net::IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x30)),
        ]
    );
}

#[test]
fn bounded_cache() {
    let mut p = Proxy::new(config());
    for i in 0..(MAX_RECORDS as u32 + 50) {
        let inst = alloc::format!("p{i}._ipp._tcp.local");
        let mut r = ptr("_ipp._tcp.local", &inst);
        r.ttl = 1000 + i;
        // Many devices, 20 ms apart (the rate limit).
        let who = Ipv4Addr::new(10, 30, 0, 100 + (i % 100) as u8);
        p.observe(u64::from(i) * 20, IOT, from(who), &bytes(&response(vec![r], vec![])));
    }
    assert_eq!(p.stats().records, MAX_RECORDS as u64);
}

#[test]
fn edns_and_truncation() {
    let mut p = Proxy::new(config());
    let mut answers = Vec::new();
    for i in 0..25 {
        answers.push(ptr("_ipp._tcp.local", &alloc::format!("A long printer name number {i}._ipp._tcp.local")));
    }
    p.observe(0, IOT, from(SPEAKER), &bytes(&response(answers, vec![])));
    // No EDNS: 512 bytes, TC and only the question.
    let m = reply(&p.dns_query(1000, client(), false, V_LAN, &dns_query("_ipp._tcp.iot.home.arpa", TYPE_PTR, 1)).unwrap());
    assert_ne!(m.flags & FLAG_TC, 0);
    assert!(m.answers.is_empty() && m.additional.is_empty());
    // EDNS 4096 (capped at one datagram): whole, with our OPT.
    let out = p.dns_query(1000, client(), false, V_LAN, &with_edns("_ipp._tcp.iot.home.arpa", TYPE_PTR, 4096)).unwrap();
    let ProxyAction::Reply { data, .. } = &out[0] else { panic!() };
    assert!(data.len() <= 1472);
    let m = Message::parse(data).unwrap();
    assert_eq!(m.flags & FLAG_TC, 0);
    assert_eq!(m.answers.len(), 25);
    assert_eq!(m.additional.last().unwrap().rtype, TYPE_OPT);
    // Over TCP: whole.
    let m = reply(&p.dns_query(1000, client(), true, V_LAN, &dns_query("_ipp._tcp.iot.home.arpa", TYPE_PTR, 1)).unwrap());
    assert_eq!(m.answers.len(), 25);
    assert_eq!(p.stats().truncated, 1);
}

#[test]
fn a_udp_answer_fits_every_link() {
    // IPv6 leaves 1452 bytes at MTU 1500, a WireGuard tunnel 1372: a larger
    // answer must say it is cut, so that the client asks over TCP.
    let (mut whole, mut cut) = (0, 0);
    for n in 20..40 {
        let mut p = Proxy::new(config());
        let answers = (0..n).map(|i| ptr("_ipp._tcp.local", &alloc::format!("A long printer name number {i}._ipp._tcp.local")));
        p.observe(0, IOT, from(SPEAKER), &bytes(&response(answers.collect(), vec![])));
        let out = p.dns_query(1000, client(), false, V_LAN, &with_edns("_ipp._tcp.iot.home.arpa", TYPE_PTR, 4096)).unwrap();
        let ProxyAction::Reply { data, .. } = &out[0] else { panic!() };
        assert!(data.len() <= 1232, "{n} answers: {} bytes", data.len());
        let m = Message::parse(data).unwrap();
        if m.flags & FLAG_TC == 0 {
            assert_eq!(m.answers.len(), n);
            whole += 1;
        } else {
            assert!(m.answers.is_empty());
            cut += 1;
        }
    }
    assert!(whole > 0 && cut > 0, "both sides of the limit: {whole} {cut}");
}

#[test]
fn srv_target_uncompressed_in_unicast() {
    let mut p = heard();
    let out = p.dns_query(1000, client(), false, V_LAN, &dns_query("Living Room._airplay._tcp.iot.home.arpa", TYPE_SRV, 1)).unwrap();
    let ProxyAction::Reply { data, .. } = &out[0] else { panic!() };
    // The target written in full after priority/weight/port 7000.
    let full = b"\x00\x00\x00\x00\x1b\x58\x07speaker\x03iot\x04home\x04arpa\x00";
    assert!(data.windows(full.len()).any(|w| w == full));
}

#[test]
fn services_enumeration() {
    let mut p = heard();
    let out = p.dns_query(1000, client(), false, V_LAN, &dns_query("_services._dns-sd._udp.iot.home.arpa", TYPE_PTR, 1)).unwrap();
    let m = reply(&out);
    let mut t: Vec<_> = m.answers.iter().map(target).collect();
    t.sort();
    assert_eq!(t, vec!["_airplay._tcp.iot.home.arpa", "_ipp._tcp.iot.home.arpa"]);
}

#[test]
fn reconfigure_keeps_counters_and_forgets_other_networks() {
    let mut p = heard();
    p.dns_query(1000, client(), false, V_LAN, &dns_query("_airplay._tcp.iot.home.arpa", TYPE_PTR, 1));
    // Another subnet: other devices.
    let mut c = config();
    c.nets[IOT].as_mut().unwrap().addr = Ipv4Addr::new(10, 31, 0, 1);
    p.reconfigure(c);
    assert_eq!(p.stats().records, 0);
    assert_eq!(p.stats().queries, 1);
    assert!(p.takes_part(IOT) && !p.takes_part(LAN));
}

#[test]
fn not_ours() {
    let mut p = heard();
    // Responses, other opcodes, two questions, other classes.
    let mut m = Message::parse(&dns_query("_airplay._tcp.iot.home.arpa", TYPE_PTR, 1)).unwrap();
    m.flags |= FLAG_QR;
    assert!(p.dns_query(0, client(), false, V_LAN, &m.to_bytes().unwrap()).is_none());
    let mut m = Message::parse(&dns_query("_airplay._tcp.iot.home.arpa", TYPE_PTR, 1)).unwrap();
    m.questions.push(m.questions[0].clone());
    assert!(p.dns_query(0, client(), false, V_LAN, &m.to_bytes().unwrap()).is_none());
    let mut m = Message::parse(&dns_query("_airplay._tcp.iot.home.arpa", TYPE_PTR, 1)).unwrap();
    m.questions[0].qclass = 3;
    assert!(p.dns_query(0, client(), false, V_LAN, &m.to_bytes().unwrap()).is_none());
    assert!(p.dns_query(0, client(), false, V_LAN, b"\x00\x01").is_none());
    let _ = (rr("x.local", TYPE_A, 1, Rdata::raw(&[1, 2, 3, 4])), txt("x.local"), PEER);
}

// ---- what a device on either side may not do; quick negative answers ----

const ROGUE: Ipv4Addr = Ipv4Addr::new(10, 30, 0, 66);
const FE80: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];

fn nsec(name: &str, types: &[u16]) -> Record {
    rr(name, TYPE_NSEC, 120, Rdata { pre: vec![], name: Some(n(name)), post: nsec_bitmap(types) })
}

#[test]
fn a_learned_host_opens_no_service() {
    let mut p = Proxy::new(config());
    let lure = response(vec![srv("x._ipp._tcp.local", 120, "_ssh._tcp.local")], vec![]);
    p.observe(0, IOT, from(ROGUE), &bytes(&lure));
    let ssh = response(vec![ptr("_ssh._tcp.local", "x._ssh._tcp.local")], vec![]);
    p.observe(100, IOT, from(ROGUE), &bytes(&ssh));
    assert!(p.dns_query(1000, client(), false, V_LAN, &dns_query("_ssh._tcp.iot.home.arpa", TYPE_PTR, 1)).is_none());
    assert_eq!(p.stats().records, 0);
}

#[test]
fn a_service_leads_nowhere_else() {
    // Targets outside `.local` would reach the client as they are.
    let mut p = Proxy::new(config());
    let bad = response(vec![srv("x._ipp._tcp.local", 120, "nas.home.arpa"), ptr("_ipp._tcp.local", "nas._ssh._tcp.home.arpa")], vec![]);
    p.observe(0, IOT, from(ROGUE), &bytes(&bad));
    assert_eq!(p.stats().records, 0);
}

#[test]
fn a_saved_config_keeps_the_cache_and_waiting_clients() {
    let mut p = heard();
    let records = p.stats().records;
    p.dns_query(500, client(), false, V_LAN, &dns_query("Living Room._ipp._tcp.iot.home.arpa", TYPE_TXT, 9)).unwrap();
    assert!(p.next_deadline().is_some());
    p.reconfigure(config());
    assert_eq!(p.stats().records, records);
    assert_eq!(reply(&p.poll(1600)).id, 9, "the client that waited is answered");
    let mut c = config();
    c.rules[0].services.insert(0, svc("_hap._tcp"));
    p.reconfigure(c.clone());
    let m = reply(&p.dns_query(2000, client(), false, V_LAN, &dns_query("speaker.iot.home.arpa", TYPE_A, 1)).unwrap());
    assert_eq!(m.answers.len(), 1);
    // A service taken out: its records go, the host stays by the other.
    c.rules[0].services = vec![svc("_ipp._tcp")];
    p.reconfigure(c);
    assert!(p.dns_query(3000, client(), false, V_LAN, &dns_query("_airplay._tcp.iot.home.arpa", TYPE_PTR, 1)).is_none());
    assert!(p.stats().records < records && p.stats().records > 0);
}

#[test]
fn no_ipv6_address_is_a_quick_answer() {
    // The device answers an AAAA question by saying it has none: an NSEC,
    // or its link-local address alone. The client gets that at once, and
    // so does the next one.
    for says in [response(vec![nsec("speaker.local", &[TYPE_A])], vec![]), response(vec![aaaa("speaker.local", FE80)], vec![])] {
        let mut p = Proxy::new(config());
        let all = response(vec![srv("x._ipp._tcp.local", 120, "speaker.local"), a("speaker.local", SPEAKER)], vec![]);
        p.observe(0, IOT, from(SPEAKER), &bytes(&all));
        let ask = |p: &mut Proxy, t: u64, qtype: u16| p.dns_query(t, client(), false, V_LAN, &dns_query("speaker.iot.home.arpa", qtype, 1)).unwrap();
        assert_eq!(queries(&ask(&mut p, 1000, TYPE_AAAA)).len(), 1);
        p.observe(1040, IOT, from(SPEAKER), &bytes(&says));
        let m = reply(&p.poll(1040));
        assert!(m.answers.is_empty() && m.authority[0].rtype == TYPE_SOA);
        let out = ask(&mut p, 15_000, TYPE_AAAA);
        assert!(reply(&out).answers.is_empty(), "no wait");
        assert_eq!(queries(&out).len(), 1, "asked again behind it");
        assert_eq!(reply(&ask(&mut p, 16_000, TYPE_A)).answers.len(), 1, "its A is not denied");
        // An address it has after all.
        let mut six = [0u8; 16];
        six[..4].copy_from_slice(&[0x20, 1, 0xd, 0xb8]);
        p.observe(17_000, IOT, from(SPEAKER), &bytes(&response(vec![aaaa("speaker.local", six)], vec![])));
        assert_eq!(reply(&ask(&mut p, 18_000, TYPE_AAAA)).answers.len(), 1);
    }
}

#[test]
fn a_large_answer_leaves_out_the_extra_records_first() {
    let mut p = Proxy::new(config());
    for i in 0..6 {
        let inst = alloc::format!("Lamp in room number {i}._ipp._tcp.local");
        let host = alloc::format!("lamp-{i}.local");
        let ip = Ipv4Addr::new(10, 30, 0, 100 + i);
        let m = response(vec![ptr("_ipp._tcp.local", &inst), srv(&inst, 120, &host), txt(&inst), a(&host, ip)], vec![]);
        p.observe(0, IOT, from(ip), &bytes(&m));
    }
    let out = p.dns_query(1000, client(), false, V_LAN, &dns_query("_ipp._tcp.iot.home.arpa", TYPE_PTR, 1)).unwrap();
    let ProxyAction::Reply { data, .. } = &out[0] else { panic!() };
    assert!(data.len() <= 512);
    let m = Message::parse(data).unwrap();
    assert_eq!((m.answers.len(), m.flags & FLAG_TC), (6, 0), "every lamp, and no reason to ask over TCP");
    assert!(!m.additional.is_empty(), "as many of the others as fit");
}

#[test]
fn one_device_cannot_push_out_the_others_records() {
    let mut p = heard();
    let records = p.stats().records as u32;
    for i in 0..40u32 {
        let fake = (0..25).map(|k| {
            let mut r = ptr("_ipp._tcp.local", &alloc::format!("f{i}-{k}._ipp._tcp.local"));
            r.ttl = u32::MAX;
            r
        });
        p.observe(1000 + u64::from(i) * 100, IOT, from(ROGUE), &bytes(&response(fake.collect(), vec![])));
    }
    assert!(p.stats().records as u32 > records);
    let m = reply(&p.dns_query(10_000, client(), false, V_LAN, &dns_query("speaker.iot.home.arpa", TYPE_A, 1)).unwrap());
    assert_eq!(m.answers.len(), 1, "the speaker is still known");
    // A TTL of 136 years: gone after 75 minutes.
    p.poll(4_600_000);
    assert_eq!(p.stats().records, 0);
}

#[test]
fn a_flood_of_answers_is_limited() {
    let mut p = Proxy::new(config());
    for i in 0..500 {
        let m = response(vec![ptr("_ipp._tcp.local", &alloc::format!("f{i}._ipp._tcp.local"))], vec![]);
        p.observe(0, IOT, from(ROGUE), &bytes(&m));
    }
    assert!(p.stats().records <= BURST, "{} of 500 taken", p.stats().records);
    // The network is heard again afterwards.
    p.observe(5000, IOT, from(SPEAKER), &bytes(&announcement()));
    assert!(p.dns_query(6000, client(), false, V_LAN, &dns_query("speaker.iot.home.arpa", TYPE_A, 1)).is_some());
}

#[test]
fn a_client_cannot_make_the_router_flood_a_network() {
    let mut p = heard();
    let ask = |p: &mut Proxy, who: SocketAddr, i: usize| p.dns_query(1000, who, false, V_LAN, &dns_query(&alloc::format!("n{i}._ipp._tcp.iot.home.arpa"), TYPE_SRV, 1)).unwrap();
    let sent: usize = (0..500).map(|i| queries(&ask(&mut p, client(), i)).len()).sum();
    assert!((20..=100).contains(&sent), "{sent} questions for 500 names");
    // Another client's question is still asked, and waited for.
    let other = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 10, 0, 51), 40000));
    let out = ask(&mut p, other, 1000);
    assert_eq!((queries(&out).len(), replies(&out).len()), (1, 0));
}

#[test]
fn a_name_the_zone_knows_is_the_resolvers() {
    // `speaker` is also a DHCP client's name, for the LAN's view.
    let known = |name: &Name, view: u32| view == V_LAN && name.eq_ignore_case(&n("speaker.iot.home.arpa"));
    let mut p = heard();
    let ask = |p: &mut Proxy, view: u32, name: &str, qtype: u16| p.dns_query_asked(1000, client(), false, None, view, &known, &dns_query(name, qtype, 1));
    for qtype in [TYPE_A, TYPE_AAAA, TYPE_ANY] {
        assert!(ask(&mut p, V_LAN, "Speaker.iot.home.arpa", qtype).is_none());
    }
    // Its services are browsable, without mDNS's idea of its address.
    let m = reply(&ask(&mut p, V_LAN, "_airplay._tcp.iot.home.arpa", TYPE_PTR).unwrap());
    let extra = names(&m.additional);
    assert!(extra.iter().any(|e| e.1 == TYPE_SRV) && !extra.iter().any(|e| matches!(e.1, TYPE_A | TYPE_AAAA)), "{extra:?}");
    // Another view does not see the zone's name: mDNS answers.
    assert_eq!(reply(&ask(&mut p, V_WG, "speaker.iot.home.arpa", TYPE_A).unwrap()).answers.len(), 1);
}

#[test]
fn a_hosts_name_has_addresses_only() {
    // Safari asks for HTTPS too: no data at once, nothing asked.
    let mut p = heard();
    let out = p.dns_query(1000, client(), false, V_LAN, &dns_query("speaker.iot.home.arpa", 65, 1)).unwrap();
    let m = reply(&out);
    assert!(m.answers.is_empty() && m.authority[0].rtype == TYPE_SOA && queries(&out).is_empty());
}

#[test]
fn extra_record_sets_are_whole() {
    // A host with many addresses: all of them, or none, never a part.
    let (mut with, mut without) = (0, 0);
    for k in 1..40u8 {
        let mut p = Proxy::new(config());
        let mut m = response(vec![srv("x._ipp._tcp.local", 120, "h.local")], vec![]);
        m.answers.extend((0..k).map(|i| a("h.local", Ipv4Addr::new(10, 30, 0, 100 + i))));
        p.observe(0, IOT, from(SPEAKER), &bytes(&m));
        let m = reply(&p.dns_query(1000, client(), false, V_LAN, &dns_query("x._ipp._tcp.iot.home.arpa", TYPE_SRV, 1)).unwrap());
        assert_eq!((m.answers.len(), m.flags & FLAG_TC), (1, 0));
        match m.additional.len() {
            0 => without += 1,
            l if l == usize::from(k) => with += 1,
            l => panic!("{l} of {k} addresses"),
        }
    }
    assert!(with > 0 && without > 0, "{with} {without}");
}
