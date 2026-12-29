use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4};

use crate::wire::*;
use crate::*;

pub(crate) const LAN: NetId = 0;
pub(crate) const IOT: NetId = 1;
pub(crate) const GUEST: NetId = 2;
pub(crate) const PHONE: Ipv4Addr = Ipv4Addr::new(10, 10, 0, 50);
pub(crate) const SPEAKER: Ipv4Addr = Ipv4Addr::new(10, 30, 0, 20);
pub(crate) const GUEST_HOST: Ipv4Addr = Ipv4Addr::new(10, 20, 0, 77);

pub(crate) fn n(s: &str) -> Name {
    Name::from_dotted(s).unwrap()
}

pub(crate) fn svc(s: &str) -> ServiceType {
    ServiceType::parse(s).unwrap()
}

pub(crate) fn config() -> Config {
    let net = |a: [u8; 4]| Some(Net::v4(Ipv4Addr::from(a), 24));
    // The IoT network also has 2001:db8::/64 (the speaker's global address).
    let mut iot = Net::v4(Ipv4Addr::new(10, 30, 0, 1), 24);
    iot.addrs6 = [None, None, Some(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x100))];
    Config {
        nets: vec![net([10, 10, 0, 1]), Some(iot), net([10, 20, 0, 1])],
        rules: vec![Rule { from: IOT, to: vec![LAN], services: vec![svc("_airplay._tcp"), svc("_ipp._tcp")] }],
    }
}

pub(crate) fn from(ip: Ipv4Addr) -> SocketAddrV4 {
    SocketAddrV4::new(ip, PORT)
}

pub(crate) fn q(name: &str, qtype: u16) -> Question {
    Question { name: n(name), qtype, qclass: CLASS_IN }
}

pub(crate) fn qu(name: &str, qtype: u16) -> Question {
    Question { name: n(name), qtype, qclass: CLASS_IN | CLASS_TOP_BIT }
}

pub(crate) fn rr(name: &str, rtype: u16, ttl: u32, rdata: Rdata) -> Record {
    Record { name: n(name), rtype, rclass: CLASS_IN | CLASS_TOP_BIT, ttl, rdata }
}

pub(crate) fn ptr(name: &str, target: &str) -> Record {
    Record { rclass: CLASS_IN, ..rr(name, TYPE_PTR, 4500, Rdata { pre: vec![], name: Some(n(target)), post: vec![] }) }
}

pub(crate) fn srv(name: &str, ttl: u32, target: &str) -> Record {
    rr(name, TYPE_SRV, ttl, Rdata { pre: vec![0, 0, 0, 0, 0x1b, 0x58], name: Some(n(target)), post: vec![] })
}

pub(crate) fn txt(name: &str) -> Record {
    rr(name, TYPE_TXT, 4500, Rdata::raw(b"\x05ver=1"))
}

pub(crate) fn a(name: &str, ip: Ipv4Addr) -> Record {
    rr(name, TYPE_A, 120, Rdata::raw(&ip.octets()))
}

pub(crate) fn aaaa(name: &str, b: [u8; 16]) -> Record {
    rr(name, TYPE_AAAA, 120, Rdata::raw(&b))
}

pub(crate) fn query(questions: Vec<Question>) -> Message {
    Message { questions, ..Default::default() }
}

pub(crate) fn response(answers: Vec<Record>, additional: Vec<Record>) -> Message {
    Message { flags: FLAG_QR | FLAG_AA, answers, additional, ..Default::default() }
}

pub(crate) fn bytes(m: &Message) -> Vec<u8> {
    m.to_bytes().unwrap()
}

pub(crate) fn one(out: &[Output]) -> (NetId, Message) {
    assert_eq!(out.len(), 1, "{out:?}");
    (out[0].net, Message::parse(&out[0].msg).unwrap())
}

/// The speaker's full announcement: two allowed services, one not, its
/// host's addresses (one link-local each).
pub(crate) fn announcement() -> Message {
    let inst = "Living Room._airplay._tcp.local";
    response(
        vec![
            ptr("_airplay._tcp.local", inst),
            srv(inst, 120, "speaker.local"),
            txt(inst),
            ptr("_ipp._tcp.local", "Living Room._ipp._tcp.local"),
            srv("Living Room._ipp._tcp.local", 120, "speaker.local"),
            ptr("_ssh._tcp.local", "speaker._ssh._tcp.local"),
            srv("speaker._ssh._tcp.local", 120, "speaker.local"),
            a("speaker.local", SPEAKER),
            a("speaker.local", Ipv4Addr::new(169, 254, 3, 4)),
            aaaa("speaker.local", [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]),
            aaaa("speaker.local", [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            a("other.local", Ipv4Addr::new(10, 30, 0, 21)),
        ],
        vec![],
    )
}

// ---- wire ----

#[test]
fn compressed_names_parse() {
    // PTR _ipp._tcp.local → "Pr.nter" (a dot inside a label) + pointer.
    let mut b = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    b.extend_from_slice(b"\x04_ipp\x04_tcp\x05local\x00");
    b.extend_from_slice(&[0, 12, 0, 1, 0, 0, 0x11, 0x94, 0, 9]);
    b.extend_from_slice(b"\x06Pr.nte\xc0\x0c");
    let m = Message::parse(&b).unwrap();
    assert!(m.is_response());
    let r = &m.answers[0];
    assert_eq!(r.name, n("_ipp._tcp.local"));
    assert_eq!((r.rtype, r.ttl), (TYPE_PTR, 4500));
    let target = r.rdata.name.as_ref().unwrap();
    assert_eq!(target.labels()[0], b"Pr.nte");
    assert!(target.ends_with_ignore_case(&[b"_IPP", b"_tcp", b"LOCAL"]));
    // Written back compressed, it parses to the same message.
    let again = bytes(&m);
    assert!(again.len() <= b.len());
    assert_eq!(Message::parse(&again).unwrap(), m);
}

#[test]
fn bad_pointers_are_refused() {
    let head = [0u8, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    // A name pointing at itself.
    let mut b = head.to_vec();
    b.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
    assert_eq!(Message::parse(&b), Err(Error::BadName));
    // Pointing forwards.
    let mut b = head.to_vec();
    b.extend_from_slice(&[0xc0, 14, 0, 0, 1, 0, 1]);
    assert_eq!(Message::parse(&b), Err(Error::BadName));
    // Into the middle of its own labels.
    let mut b = head.to_vec();
    b.extend_from_slice(b"\x01a\xc0\x0c\x00\x01\x00\x01");
    assert_eq!(Message::parse(&b), Err(Error::BadName));
    // Reserved label type.
    let mut b = head.to_vec();
    b.extend_from_slice(&[0x40, 0, 0, 1, 0, 1]);
    assert_eq!(Message::parse(&b), Err(Error::BadName));
}

#[test]
fn rdata_name_stays_inside_rdata() {
    // A PTR whose rdata length (2) ends inside its target name.
    let mut b = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    b.extend_from_slice(b"\x01x\x00");
    b.extend_from_slice(&[0, 12, 0, 1, 0, 0, 0, 1, 0, 2]);
    b.extend_from_slice(b"\x03abc\x00");
    assert!(Message::parse(&b).is_err());
}

#[test]
fn absurd_counts_and_sizes() {
    let b = [0u8, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0];
    assert_eq!(Message::parse(&b), Err(Error::Truncated));
    assert_eq!(Message::parse(&[0; 11]), Err(Error::Truncated));
    assert_eq!(Message::parse(&vec![0; MAX_MESSAGE + 1]), Err(Error::TooLarge));
    assert_eq!(Name::new(vec![vec![b'a'; 64]]), Err(Error::BadName));
    assert_eq!(Name::new(vec![vec![b'a'; 63]; 4]), Err(Error::BadName), "256 bytes on the wire");
}

#[test]
fn roundtrip_and_compression() {
    let m = announcement();
    let b = bytes(&m);
    assert_eq!(Message::parse(&b).unwrap(), m);
    let plain: usize = m.answers.iter().map(|r| r.name.wire_len() + 10 + r.rdata.pre.len() + r.rdata.name.as_ref().map_or(0, |x| x.wire_len())).sum();
    assert!(b.len() < plain * 3 / 5, "compressed {} vs {}", b.len(), plain);
}

#[test]
fn nsec_name_not_compressed() {
    let r = rr("speaker.local", TYPE_NSEC, 120, Rdata { pre: vec![], name: Some(n("speaker.local")), post: vec![0, 4, 0x40, 0, 0, 8] });
    let b = bytes(&response(vec![a("speaker.local", SPEAKER), r], vec![]));
    assert!(b.windows(16).any(|w| w == b"\x07speaker\x05local\x00\x00"), "NSEC next name written in full");
    assert_eq!(Message::parse(&b).unwrap().answers[1].rdata.post, [0, 4, 0x40, 0, 0, 8]);
}

#[test]
fn mutated_input_never_panics() {
    let good = bytes(&announcement());
    let mut r = Reflector::new(config());
    for len in 0..good.len() {
        let _ = Message::parse(&good[..len]);
        let _ = r.handle(len as u64 * 1000, IOT, from(SPEAKER), &good[..len]);
    }
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut rnd = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for i in 0..5000 {
        let mut b = good.clone();
        for _ in 0..1 + rnd() % 8 {
            let at = (rnd() as usize) % b.len();
            b[at] = rnd() as u8;
        }
        if let Ok(m) = Message::parse(&b) {
            // Whatever parses writes back and parses to the same.
            if let Ok(w) = m.to_bytes() {
                assert_eq!(Message::parse(&w).unwrap(), m);
            }
        }
        let net = if i % 2 == 0 { IOT } else { LAN };
        let _ = r.handle(i * 1000, net, from(if net == IOT { SPEAKER } else { PHONE }), &b);
    }
}

// ---- service types ----

#[test]
fn service_type_parse() {
    for ok in ["_ipp._tcp", "_airplay._TCP", "_googlecast._tcp", "_sleep-proxy._udp", "_a._udp", "_x1._tcp"] {
        assert!(ServiceType::parse(ok).is_some(), "{ok}");
    }
    for bad in ["ipp._tcp", "_ipp", "_ipp._sctp", "_._tcp", "_-ipp._tcp", "_ipp-._tcp", "_123._tcp", "_a.b._tcp", "_abcdefghijklmnop._tcp", "_ipp._tcp.local", "_i p._tcp"] {
        assert!(ServiceType::parse(bad).is_none(), "{bad}");
    }
    assert_eq!(svc("_AirPlay._Tcp").to_string(), "_airplay._tcp");
}

// ---- reflector ----

#[test]
fn browse_query_goes_to_the_service_network() {
    let mut r = Reflector::new(config());
    let out = r.handle(0, LAN, from(PHONE), &bytes(&query(vec![qu("_airplay._tcp.local", TYPE_PTR)])));
    let (net, m) = one(&out);
    assert_eq!(net, IOT);
    assert_eq!(m.questions, [q("_airplay._tcp.local", TYPE_PTR)], "QU bit cleared");
    assert_eq!((r.stats(LAN).received, r.stats(IOT).sent), (1, 1));
}

#[test]
fn queries_filtered_by_rule_and_direction() {
    let mut r = Reflector::new(config());
    // Not an allowed type.
    assert!(r.handle(0, LAN, from(PHONE), &bytes(&query(vec![q("_ssh._tcp.local", TYPE_PTR)]))).is_empty());
    // The meta-query would list everything: not reflected.
    assert!(r.handle(1, LAN, from(PHONE), &bytes(&query(vec![q("_services._dns-sd._udp.local", TYPE_PTR)]))).is_empty());
    // Wrong direction: the rule shows IoT's services on the LAN, not back.
    assert!(r.handle(2, IOT, from(SPEAKER), &bytes(&query(vec![q("_airplay._tcp.local", TYPE_PTR)]))).is_empty());
    // A network without a rule.
    assert!(r.handle(3, GUEST, from(GUEST_HOST), &bytes(&query(vec![q("_airplay._tcp.local", TYPE_PTR)]))).is_empty());
    assert_eq!(r.stats(LAN).filtered, 2);
    assert_eq!(r.stats(IOT).sent, 0);
    // Mixed: only the allowed question goes.
    let out = r.handle(4, LAN, from(PHONE), &bytes(&query(vec![q("_ssh._tcp.local", TYPE_PTR), q("Office._ipp._tcp.local", TYPE_SRV)])));
    assert_eq!(one(&out).1.questions, [q("Office._ipp._tcp.local", TYPE_SRV)]);
}

#[test]
fn addresses_outside_the_source_network_are_not_reflected() {
    // A device on the IoT network names a host on the LAN (10.10.0.5), one
    // in another IPv6 /64, and sends a malformed A record: the copy for the
    // LAN carries only its own addresses, and the three are counted.
    let mut r = Reflector::new(config());
    let inst = "Printer._ipp._tcp.local";
    let msg = response(
        vec![
            ptr("_ipp._tcp.local", inst),
            srv(inst, 120, "printer.local"),
            a("printer.local", Ipv4Addr::new(10, 10, 0, 5)),
            a("printer.local", Ipv4Addr::new(10, 30, 0, 30)),
            aaaa("printer.local", [0x20, 0x01, 0x0d, 0xb8, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            aaaa("printer.local", [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x30]),
            rr("printer.local", TYPE_A, 120, Rdata::raw(&[10, 30, 0])),
        ],
        vec![],
    );
    let out = r.handle(0, IOT, from(SPEAKER), &bytes(&msg));
    let (net, m) = one(&out);
    assert_eq!(net, LAN);
    let addrs: Vec<IpAddr> = m.answers.iter().filter_map(Record::address).collect();
    assert_eq!(
        addrs,
        vec![IpAddr::V4(Ipv4Addr::new(10, 30, 0, 30)), IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x30))]
    );
    assert_eq!(r.stats(IOT).foreign_addresses, 3);
}

#[test]
fn announcement_rebuilt_with_allowed_parts_only() {
    let mut r = Reflector::new(config());
    let out = r.handle(0, IOT, from(SPEAKER), &bytes(&announcement()));
    let (net, m) = one(&out);
    assert_eq!(net, LAN);
    let inst = "Living Room._airplay._tcp.local";
    assert_eq!(
        m.answers,
        [
            ptr("_airplay._tcp.local", inst),
            srv(inst, 120, "speaker.local"),
            txt(inst),
            ptr("_ipp._tcp.local", "Living Room._ipp._tcp.local"),
            srv("Living Room._ipp._tcp.local", 120, "speaker.local"),
            a("speaker.local", SPEAKER),
            aaaa("speaker.local", [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        ],
        "no _ssh, no link-local addresses, no unrelated host"
    );
    assert!(m.is_response());
    // Guest has no rule: nothing went there.
    assert_eq!(r.stats(GUEST).sent, 0);
}

#[test]
fn additional_records_follow_the_same_filter() {
    let mut r = Reflector::new(config());
    let inst = "Office._ipp._tcp.local";
    let m = response(
        vec![ptr("_ipp._tcp.local", inst)],
        vec![srv(inst, 120, "printer.local"), a("printer.local", Ipv4Addr::new(10, 30, 0, 9)), a("nas.local", Ipv4Addr::new(10, 30, 0, 10))],
    );
    let (_, out) = one(&r.handle(0, IOT, from(SPEAKER), &bytes(&m)));
    assert_eq!(out.additional, [srv(inst, 120, "printer.local"), a("printer.local", Ipv4Addr::new(10, 30, 0, 9))]);
    // Only additional records allowed, no answer: nothing to send.
    let m = response(vec![ptr("_ssh._tcp.local", "x._ssh._tcp.local")], vec![a("printer.local", Ipv4Addr::new(10, 30, 0, 9))]);
    assert!(r.handle(1, IOT, from(SPEAKER), &bytes(&m)).is_empty());
}

#[test]
fn hosts_learned_from_srv_records() {
    let mut r = Reflector::new(config());
    let host_q = || bytes(&query(vec![q("speaker.local", TYPE_A)]));
    let host_a = || bytes(&response(vec![a("speaker.local", SPEAKER)], vec![]));
    // Unknown host: not reflected either way.
    assert!(r.handle(0, LAN, from(PHONE), &host_q()).is_empty());
    assert!(r.handle(1, IOT, from(SPEAKER), &host_a()).is_empty());
    // An _ssh SRV teaches nothing (not allowed), a goodbye SRV neither.
    r.handle(2, IOT, from(SPEAKER), &bytes(&response(vec![srv("s._ssh._tcp.local", 120, "speaker.local")], vec![])));
    r.handle(3, IOT, from(SPEAKER), &bytes(&response(vec![srv("s._ipp._tcp.local", 0, "speaker.local")], vec![])));
    assert!(r.handle(4, LAN, from(PHONE), &host_q()).is_empty());
    // An allowed SRV does, for 75 min whatever its own TTL (10 s here).
    r.handle(5, IOT, from(SPEAKER), &bytes(&response(vec![srv("s._ipp._tcp.local", 10, "Speaker.local")], vec![])));
    assert_eq!(one(&r.handle(1000, LAN, from(PHONE), &host_q())).0, IOT);
    // Its address answer passes and keeps it: 75 min from now.
    assert_eq!(one(&r.handle(2000, IOT, from(SPEAKER), &host_a())).0, LAN);
    // Only on the network it was learned on.
    let guest_host = bytes(&response(vec![a("speaker.local", GUEST_HOST)], vec![]));
    assert!(r.handle(3000, GUEST, from(GUEST_HOST), &guest_host).is_empty());
    // Long past the SRV's TTL.
    assert_eq!(one(&r.handle(60_000, LAN, from(PHONE), &host_q())).0, IOT);
    // Past 75 min after the SRV, still kept by the address answer.
    assert_eq!(one(&r.handle(4_501_000, LAN, from(PHONE), &host_q())).0, IOT);
    // Expired 75 min after that answer.
    assert!(r.handle(4_502_001, LAN, from(PHONE), &host_q()).is_empty());
}

#[test]
fn host_outlives_its_srv_ttl() {
    // The robot on the apu4: SRV and A with TTL 120. Safari on the LAN
    // asked for its A minutes later, and nothing passed the question.
    let mut r = Reflector::new(config());
    learn_robot(&mut r);
    let host_q = bytes(&query(vec![q("robot.local", TYPE_A)]));
    assert_eq!(one(&r.handle(300_000, LAN, from(PHONE), &host_q)).0, IOT);
    let host_a = bytes(&response(vec![a("robot.local", Ipv4Addr::new(10, 30, 0, 55))], vec![]));
    assert_eq!(one(&r.handle(300_100, IOT, from(SPEAKER), &host_a)).0, LAN);
}

#[test]
fn learned_hosts_are_bounded() {
    let mut r = Reflector::new(config());
    for i in 0..MAX_HOSTS as u64 + 10 {
        let host = alloc::format!("h{i}.local");
        let m = response(vec![srv(&alloc::format!("i{i}._ipp._tcp.local"), 100 + i as u32, &host)], vec![]);
        // 10 s apart, so the rate limit never bites.
        let who = Ipv4Addr::new(10, 30, 0, 100 + (i % 100) as u8);
        r.handle(i * 10_000, IOT, from(who), &bytes(&m));
    }
    let now = (MAX_HOSTS as u64 + 10) * 10_000;
    // The first ones were evicted (they expire first), the last are kept.
    let ask = |r: &mut Reflector, t: u64, i: u64| r.handle(now + t, LAN, from(PHONE), &bytes(&query(vec![q(&alloc::format!("h{i}.local"), TYPE_A)])));
    assert!(ask(&mut r, 0, 0).is_empty());
    assert!(!ask(&mut r, 10, MAX_HOSTS as u64 + 9).is_empty());
}

#[test]
fn probes_lose_authority_and_known_answers_are_filtered() {
    let mut r = Reflector::new(config());
    let inst = "Living Room._airplay._tcp.local";
    let probe = Message {
        questions: vec![qu(inst, TYPE_ANY)],
        authority: vec![srv(inst, 120, "phone.local")],
        additional: vec![a("phone.local", PHONE)],
        ..Default::default()
    };
    let (_, m) = one(&r.handle(0, LAN, from(PHONE), &bytes(&probe)));
    assert_eq!(m.questions, [q(inst, TYPE_ANY)]);
    assert!(m.authority.is_empty() && m.additional.is_empty());
    // Known answers: kept for allowed names, dropped otherwise.
    let ka = Message {
        questions: vec![q("_airplay._tcp.local", TYPE_PTR)],
        answers: vec![ptr("_airplay._tcp.local", inst), ptr("_ssh._tcp.local", "x._ssh._tcp.local")],
        ..Default::default()
    };
    let (_, m) = one(&r.handle(1000, LAN, from(PHONE), &bytes(&ka)));
    assert_eq!(m.answers, [ptr("_airplay._tcp.local", inst)]);
}

#[test]
fn foreign_sources_are_ignored() {
    let mut r = Reflector::new(config());
    let msg = bytes(&query(vec![q("_ipp._tcp.local", TYPE_PTR)]));
    // Legacy unicast query (source port not 5353).
    assert!(r.handle(0, LAN, SocketAddrV4::new(PHONE, 40000), &msg).is_empty());
    // Outside the network's subnet.
    assert!(r.handle(1, LAN, from(SPEAKER), &msg).is_empty());
    // The router itself, on this network or another.
    assert!(r.handle(2, LAN, from(Ipv4Addr::new(10, 10, 0, 1)), &msg).is_empty());
    assert_eq!(r.stats(LAN).foreign, 3);
    // A network not taking part.
    let mut cfg = config();
    cfg.nets[LAN] = None;
    let mut r = Reflector::new(cfg);
    assert!(r.handle(3, LAN, from(PHONE), &msg).is_empty());
    assert_eq!(r.stats(LAN).received, 0);
}

#[test]
fn echoes_of_sent_messages_are_dropped() {
    let mut r = Reflector::new(config());
    let out = r.handle(0, IOT, from(SPEAKER), &bytes(&announcement()));
    let sent = out[0].msg.clone();
    // Another reflector on the LAN sends our copy back.
    let other = Ipv4Addr::new(10, 10, 0, 2);
    assert!(r.handle(500, LAN, from(other), &sent).is_empty());
    assert_eq!(r.stats(LAN).duplicate, 1);
    // Outside the window it is a new message (a response: no rule from the
    // LAN, so filtered, not duplicate).
    assert!(r.handle(500 + DUP_WINDOW_MS + 1, LAN, from(other), &sent).is_empty());
    assert_eq!((r.stats(LAN).duplicate, r.stats(LAN).filtered), (1, 1));
}

#[test]
fn rate_limit_per_network() {
    let mut r = Reflector::new(config());
    let msg = bytes(&query(vec![q("_ipp._tcp.local", TYPE_PTR)]));
    // Distinct messages (the id differs) so duplicates do not interfere.
    let ask = |r: &mut Reflector, t: u64, id: u16| {
        let mut b = msg.clone();
        b[..2].copy_from_slice(&id.to_be_bytes());
        !r.handle(t, LAN, from(PHONE), &b).is_empty()
    };
    let passed = (0..BURST as u16 + 20).filter(|&i| ask(&mut r, 0, i)).count();
    assert_eq!(passed as u64, BURST);
    assert_eq!(r.stats(LAN).rate_limited, 20);
    // Refills at RATE_PER_SEC.
    let later = (0..RATE_PER_SEC as u16 + 5).filter(|&i| ask(&mut r, 1000, 1000 + i)).count();
    assert_eq!(later as u64, RATE_PER_SEC);
    // Another network has its own bucket.
    let m = bytes(&response(vec![ptr("_ipp._tcp.local", "x._ipp._tcp.local")], vec![]));
    assert!(!r.handle(1000, IOT, from(SPEAKER), &m).is_empty());
}

#[test]
fn oversize_copies_are_dropped() {
    let mut r = Reflector::new(config());
    // 40 printers with distinct hosts: under MAX_MESSAGE, over MAX_OUTPUT.
    let mut answers = Vec::new();
    for i in 0..40 {
        let inst = alloc::format!("A printer with a long name number {i}._ipp._tcp.local");
        answers.push(ptr("_ipp._tcp.local", &inst));
        answers.push(srv(&inst, 120, &alloc::format!("printer-{i}.local")));
    }
    let b = bytes(&response(answers, vec![]));
    assert!(b.len() > MAX_OUTPUT && b.len() <= MAX_MESSAGE);
    assert!(r.handle(0, IOT, from(SPEAKER), &b).is_empty());
    assert_eq!(r.stats(IOT).oversize, 1);
}

#[test]
fn several_rules_and_targets() {
    let mut cfg = config();
    // Printers on IoT are visible to the guests too; guests' casts to the LAN.
    cfg.rules.push(Rule { from: IOT, to: vec![GUEST], services: vec![svc("_ipp._tcp")] });
    cfg.rules.push(Rule { from: GUEST, to: vec![LAN], services: vec![svc("_googlecast._tcp")] });
    let mut r = Reflector::new(cfg);
    assert!(r.takes_part(GUEST) && r.takes_part(LAN));
    let out = r.handle(0, IOT, from(SPEAKER), &bytes(&announcement()));
    assert_eq!(out.iter().map(|o| o.net).collect::<Vec<_>>(), [LAN, GUEST]);
    let guest = Message::parse(&out[1].msg).unwrap();
    assert!(guest.answers.iter().all(|r| !r.name.ends_with_ignore_case(&[b"_airplay", b"_tcp", b"local"])), "guests see printers only");
    assert!(guest.answers.iter().any(|r| r.rtype == TYPE_A), "the printer's host");
    // A LAN query for casts goes to the guests only, for printers to IoT only.
    let out = r.handle(1, LAN, from(PHONE), &bytes(&query(vec![q("_googlecast._tcp.local", TYPE_PTR)])));
    assert_eq!(one(&out).0, GUEST);
    // The guest asking for printers: to IoT.
    let out = r.handle(2, GUEST, from(GUEST_HOST), &bytes(&query(vec![q("_ipp._tcp.local", TYPE_PTR), q("_airplay._tcp.local", TYPE_PTR)])));
    let (net, m) = one(&out);
    assert_eq!((net, m.questions.len()), (IOT, 1));
}

#[test]
fn bad_opcode_or_rcode_is_malformed() {
    let mut r = Reflector::new(config());
    let mut m = query(vec![q("_ipp._tcp.local", TYPE_PTR)]);
    m.flags = 0x2800; // opcode 5 (update)
    assert!(r.handle(0, LAN, from(PHONE), &bytes(&m)).is_empty());
    m.flags = FLAG_QR | 3;
    assert!(r.handle(1, LAN, from(PHONE), &bytes(&m)).is_empty());
    assert_eq!(r.stats(LAN).malformed, 2);
}

#[test]
fn reconfigure_keeps_counters() {
    let mut r = Reflector::new(config());
    r.handle(0, IOT, from(SPEAKER), &bytes(&announcement()));
    assert_eq!(r.stats(LAN).sent, 1);
    r.reconfigure(config());
    assert_eq!(r.stats(LAN).sent, 1);
    // No rules: nothing reflected, no network takes part.
    r.reconfigure(Config { rules: vec![], ..config() });
    assert!(!r.takes_part(LAN));
    assert!(r.handle(2, LAN, from(PHONE), &bytes(&query(vec![q("_ipp._tcp.local", TYPE_PTR)]))).is_empty());
}

fn config6() -> Config {
    let mut c = config();
    for (k, x) in [(0u16, 0u16), (1, 1), (2, 2)] {
        if let Some(n) = c.nets[usize::from(k)].as_mut() {
            n.addrs6 = [
                Some(core::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1 + x)),
                Some(core::net::Ipv6Addr::new(0xfd00, 1, 2, x, 0, 0, 0, 1)),
                Some(core::net::Ipv6Addr::new(0x2001, 0xdb8, 0x100, x, 0, 0, 0, 1)),
            ];
        }
    }
    c
}

fn from6(s: &str) -> core::net::SocketAddr {
    core::net::SocketAddr::new(s.parse::<core::net::Ipv6Addr>().unwrap().into(), PORT)
}

#[test]
fn ipv6_messages_are_reflected_over_ipv6() {
    let mut r = Reflector::new(config6());
    // From a device's link-local address on iot: out to lan, over IPv6.
    let out = r.handle(0, IOT, from6("fe80::1234"), &bytes(&announcement()));
    assert_eq!(out.len(), 1);
    assert_eq!((out[0].net, out[0].v6), (LAN, true));
    // The same rules: the IPv4 copy of it goes out over IPv4.
    let out = r.handle(2000, IOT, from(SPEAKER), &bytes(&announcement()));
    assert_eq!((out[0].net, out[0].v6), (LAN, false));
    // From the network's /64s too; not from another network's, not from
    // the router's own addresses.
    assert!(!r.handle(4000, IOT, from6("fd00:1:2:1::50"), &bytes(&announcement())).is_empty());
    let before = r.stats(IOT).foreign;
    assert!(r.handle(6000, IOT, from6("fd00:1:2:0::50"), &bytes(&announcement())).is_empty(), "lan's /64");
    assert!(r.handle(8000, IOT, from6("fe80::2"), &bytes(&announcement())).is_empty(), "the router (iot)");
    assert!(r.handle(9000, IOT, from6("2001:db8:999::5"), &bytes(&announcement())).is_empty());
    assert_eq!(r.stats(IOT).foreign, before + 3);
}

#[test]
fn ipv4_only_networks_take_link_local_ipv6_only() {
    // Without IPv6 addresses a network still accepts link-local sources
    // (the device is on the link) but no global ones.
    let mut c = config();
    c.nets[IOT].as_mut().unwrap().addrs6 = [None; 3];
    let mut r = Reflector::new(c);
    assert!(!r.handle(0, IOT, from6("fe80::1234"), &bytes(&announcement())).is_empty());
    assert!(r.handle(2000, IOT, from6("2001:db8::5"), &bytes(&announcement())).is_empty());
}

// ---- negative answers for addresses left out ----

fn nsec(name: &str, ttl: u32, types: &[u16]) -> Record {
    rr(name, TYPE_NSEC, ttl, Rdata { pre: vec![], name: Some(n(name)), post: nsec_bitmap(types) })
}

const FE80: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];

/// Teach the reflector `robot.local` (an allowed SRV).
fn learn_robot(r: &mut Reflector) {
    r.handle(0, IOT, from(SPEAKER), &bytes(&response(vec![srv("Robot._ipp._tcp.local", 120, "robot.local")], vec![])));
}

#[test]
fn nsec_bitmap_roundtrip() {
    assert_eq!(nsec_bitmap(&[TYPE_A, TYPE_AAAA]), [0, 4, 0x40, 0, 0, 8]);
    assert_eq!(nsec_bitmap(&[]), Vec::<u8>::new());
    let types = [TYPE_A, TYPE_TXT, TYPE_AAAA, TYPE_SRV, TYPE_NSEC, 256, 65535];
    assert_eq!(nsec_types(&nsec_bitmap(&types)), types);
    // Malformed windows end the list.
    assert_eq!(nsec_types(&[0, 1, 0x40, 0, 0]), [TYPE_A]);
    assert_eq!(nsec_types(&[0, 33, 0x40]), Vec::<u16>::new());
    assert_eq!(nsec_types(&[0, 4, 0x40]), Vec::<u16>::new());
}

#[test]
fn only_link_local_aaaa_becomes_nsec() {
    // A device on a network without IPv6 answers an AAAA question with its
    // link-local address: the copy says "no AAAA" instead of being dropped
    // (a Mac waited 5 s for it).
    let mut r = Reflector::new(config());
    learn_robot(&mut r);
    let m = response(vec![aaaa("robot.local", FE80)], vec![a("robot.local", Ipv4Addr::new(10, 30, 0, 55))]);
    let (net, out) = one(&r.handle(2000, IOT, from(SPEAKER), &bytes(&m)));
    assert_eq!(net, LAN);
    assert_eq!(out.answers, [nsec("robot.local", 120, &[TYPE_A])]);
    assert_eq!(out.additional, [a("robot.local", Ipv4Addr::new(10, 30, 0, 55))]);
    // An announcement: A in, link-local AAAA out, NSEC alongside.
    let m = response(vec![a("robot.local", Ipv4Addr::new(10, 30, 0, 55)), aaaa("robot.local", FE80)], vec![]);
    let (_, out) = one(&r.handle(4000, IOT, from(SPEAKER), &bytes(&m)));
    assert_eq!(out.answers, [a("robot.local", Ipv4Addr::new(10, 30, 0, 55)), nsec("robot.local", 120, &[TYPE_A])]);
}

#[test]
fn nsec_keeps_a_of_an_ipv4_sender() {
    // What the robot on the apu4 sends to an AAAA question: its link-local
    // address alone, no A in the message. The NSEC must still list A (it
    // answered over IPv4), else a client drops the A it holds. Over IPv6
    // too: nothing says it has none (nsec_over_ipv6_does_not_deny_a).
    let mut r = Reflector::new(config());
    learn_robot(&mut r);
    let m = response(vec![aaaa("robot.local", FE80)], vec![]);
    let (_, out) = one(&r.handle(2000, IOT, from(SPEAKER), &bytes(&m)));
    assert_eq!(out.answers, [nsec("robot.local", 120, &[TYPE_A])]);
    let (_, out) = one(&r.handle(4000, IOT, from6("fe80::1234"), &bytes(&m)));
    assert_eq!(out.answers, [nsec("robot.local", 120, &[TYPE_A])]);
}

#[test]
fn nsec_only_where_needed() {
    let mut r = Reflector::new(config());
    learn_robot(&mut r);
    // Another AAAA survives: no NSEC (the announcement test covers A too).
    let global = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x55];
    let m = response(vec![aaaa("robot.local", FE80), aaaa("robot.local", global)], vec![]);
    let (_, out) = one(&r.handle(2000, IOT, from(SPEAKER), &bytes(&m)));
    assert_eq!(out.answers, [aaaa("robot.local", global)]);
    // A goodbye is not negated.
    let m = response(vec![rr("robot.local", TYPE_AAAA, 0, Rdata::raw(&FE80))], vec![]);
    assert!(r.handle(4000, IOT, from(SPEAKER), &bytes(&m)).is_empty());
    // A host nobody learned gets nothing either.
    let m = response(vec![aaaa("stranger.local", FE80)], vec![]);
    assert!(r.handle(6000, IOT, from(SPEAKER), &bytes(&m)).is_empty());
}

#[test]
fn foreign_address_negated_and_device_nsec_merged() {
    // Its only A names a host on the LAN, and it sends its own NSEC (A,
    // AAAA, TXT): the copy keeps the AAAA, and one NSEC without A.
    let mut r = Reflector::new(config());
    learn_robot(&mut r);
    let global = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x55];
    let m = response(
        vec![a("robot.local", Ipv4Addr::new(10, 10, 0, 5))],
        vec![aaaa("robot.local", global), nsec("robot.local", 4500, &[TYPE_A, TYPE_TXT, TYPE_AAAA])],
    );
    let (_, out) = one(&r.handle(2000, IOT, from(SPEAKER), &bytes(&m)));
    assert_eq!(out.answers, [nsec("robot.local", 120, &[TYPE_TXT, TYPE_AAAA])]);
    assert_eq!(out.additional, [aaaa("robot.local", global)]);
    assert_eq!(r.stats(IOT).foreign_addresses, 1);
}

// ---- what a hostile device on the source network may not do ----

const NAS: Ipv4Addr = Ipv4Addr::new(10, 10, 0, 5);
const ROGUE: Ipv4Addr = Ipv4Addr::new(10, 30, 0, 66);

#[test]
fn a_host_name_opens_no_service() {
    // An allowed SRV whose target is a service name: `_ssh._tcp.local`
    // stays unknown, asked or announced.
    let mut r = Reflector::new(config());
    let lure = response(vec![srv("x._ipp._tcp.local", 120, "_ssh._tcp.local"), srv("y._ipp._tcp.local", 120, "x._ssh._tcp.local")], vec![]);
    assert!(r.handle(0, IOT, from(ROGUE), &bytes(&lure)).is_empty(), "an SRV that leads to no host");
    for (t, name) in [(100, "_ssh._tcp.local"), (200, "x._ssh._tcp.local")] {
        assert!(r.handle(t, LAN, from(PHONE), &bytes(&query(vec![q(name, TYPE_PTR)]))).is_empty(), "{name}");
    }
    let ssh = response(vec![ptr("_ssh._tcp.local", "x._ssh._tcp.local"), srv("x._ssh._tcp.local", 120, "speaker.local")], vec![]);
    assert!(r.handle(300, IOT, from(ROGUE), &bytes(&ssh)).is_empty());
    // A learned host: its addresses, no other type.
    learn_robot(&mut r);
    let m = response(vec![a("robot.local", ROGUE), txt("robot.local"), srv("robot.local", 120, "speaker.local")], vec![]);
    let (_, out) = one(&r.handle(400, IOT, from(ROGUE), &bytes(&m)));
    assert_eq!(out.answers, [a("robot.local", ROGUE)]);
}

#[test]
fn a_service_leads_to_a_host_of_its_own_network() {
    let mut r = Reflector::new(config());
    let inst = "x._ipp._tcp.local";
    let cname = |to: &str| rr(inst, TYPE_CNAME, 120, Rdata { pre: vec![], name: Some(n(to)), post: vec![] });
    let bad = response(
        vec![
            srv(inst, 120, "nas.home.arpa"),
            srv(inst, 120, "local"),
            ptr("_ipp._tcp.local", "nas._ssh._tcp.local"),
            ptr("_ipp._tcp.local", "x._ipp._tcp.home.arpa"),
            cname("nas.home.arpa"),
        ],
        vec![],
    );
    let out = r.handle(0, IOT, from(ROGUE), &bytes(&bad));
    assert!(out.is_empty(), "{:?}", out.iter().map(|o| Message::parse(&o.msg).unwrap().answers).collect::<Vec<_>>());
    // The same records with names of the network pass.
    let good = response(vec![ptr("_ipp._tcp.local", inst), srv(inst, 120, "x.local")], vec![]);
    assert_eq!(one(&r.handle(100, IOT, from(ROGUE), &bytes(&good))).1.answers.len(), 2);
}

#[test]
fn a_name_in_use_on_the_target_network_stays_there() {
    let mut r = Reflector::new(config());
    // The NAS on the LAN said its name once.
    r.handle(0, LAN, from(NAS), &bytes(&response(vec![a("NAS.local", NAS)], vec![])));
    let take = response(
        vec![srv("x._ipp._tcp.local", 120, "nas.local"), a("nas.local", ROGUE), aaaa("nas.local", FE80), nsec("nas.local", 120, &[TYPE_A])],
        vec![],
    );
    assert!(r.handle(100, IOT, from(ROGUE), &bytes(&take)).is_empty());
    assert!(r.handle(200, IOT, from(ROGUE), &bytes(&response(vec![a("nas.local", ROGUE)], vec![]))).is_empty());
    // The LAN's question for it is not passed on either.
    assert!(r.handle(300, LAN, from(PHONE), &bytes(&query(vec![q("nas.local", TYPE_A)]))).is_empty());
    // Other names of that device pass.
    let own = response(vec![srv("x._ipp._tcp.local", 120, "rogue.local"), a("rogue.local", ROGUE)], vec![]);
    assert_eq!(one(&r.handle(400, IOT, from(ROGUE), &bytes(&own))).1.answers.len(), 2);
    // Said goodbye on the LAN: the name is free (a device that moved).
    r.handle(500, LAN, from(NAS), &bytes(&response(vec![Record { ttl: 0, ..a("nas.local", NAS) }], vec![])));
    assert_eq!(one(&r.handle(1600, IOT, from(ROGUE), &bytes(&take))).1.answers.len(), 3);
}

#[test]
fn a_saved_config_keeps_the_learned_hosts() {
    let mut r = Reflector::new(config());
    learn_robot(&mut r);
    r.handle(10, LAN, from(NAS), &bytes(&response(vec![a("nas.local", NAS)], vec![])));
    let host_q = || bytes(&query(vec![q("robot.local", TYPE_A)]));
    // The same config; a new IPv6 prefix; other rules in front.
    let mut c = config();
    r.reconfigure(c.clone());
    assert_eq!(one(&r.handle(2000, LAN, from(PHONE), &host_q())).0, IOT);
    c.nets[IOT].as_mut().unwrap().addrs6[2] = Some("2001:db8:5::1".parse().unwrap());
    c.rules.insert(0, Rule { from: IOT, to: vec![LAN], services: vec![svc("_hap._tcp")] });
    r.reconfigure(c.clone());
    assert_eq!(one(&r.handle(4000, LAN, from(PHONE), &host_q())).0, IOT);
    let take = response(vec![srv("x._ipp._tcp.local", 120, "nas.local")], vec![]);
    assert!(r.handle(5000, IOT, from(ROGUE), &bytes(&take)).is_empty(), "the LAN's names too");
    // Its service is no longer allowed: gone, also when it is again.
    let mut none = c.clone();
    none.rules = vec![Rule { from: IOT, to: vec![LAN], services: vec![svc("_hap._tcp")] }];
    r.reconfigure(none);
    r.reconfigure(c.clone());
    assert!(r.handle(6000, LAN, from(PHONE), &host_q()).is_empty());
    // Another subnet: other devices.
    learn_robot(&mut r);
    c.nets[IOT].as_mut().unwrap().addr = Ipv4Addr::new(10, 31, 0, 1);
    r.reconfigure(c);
    assert!(r.handle(8000, LAN, from(PHONE), &host_q()).is_empty());
}

#[test]
fn nsec_over_ipv6_does_not_deny_a() {
    // The device answered an AAAA question over IPv6 with fe80 alone.
    // Whether it has an A nobody said: the NSEC must not say it has none.
    let mut r = Reflector::new(config());
    learn_robot(&mut r);
    let m = response(vec![aaaa("robot.local", FE80)], vec![]);
    let (_, out) = one(&r.handle(2000, IOT, from6("fe80::1234"), &bytes(&m)));
    assert_eq!(out.answers, [nsec("robot.local", 120, &[TYPE_A])]);
    // Its own NSEC says so: no A.
    let m = response(vec![aaaa("robot.local", FE80)], vec![nsec("robot.local", 120, &[TYPE_AAAA])]);
    let (_, out) = one(&r.handle(4000, IOT, from6("fe80::1234"), &bytes(&m)));
    assert_eq!(out.answers, [nsec("robot.local", 120, &[])]);
}

#[test]
fn one_device_cannot_push_out_the_others_hosts() {
    let mut r = Reflector::new(config());
    learn_robot(&mut r);
    for i in 0..3 * MAX_HOSTS as u64 {
        let m = response(vec![srv(&alloc::format!("i{i}._ipp._tcp.local"), 120, &alloc::format!("h{i}.local"))], vec![]);
        r.handle(1000 + i * 100, IOT, from(ROGUE), &bytes(&m));
    }
    assert!(!r.handle(60_000, LAN, from(PHONE), &bytes(&query(vec![q("robot.local", TYPE_A)]))).is_empty());
}
