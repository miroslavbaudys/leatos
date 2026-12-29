//! The DNS forwarder (`crates/proto-dns`): queries from LAN clients (UDP
//! and TCP, per view) and answers from upstream servers, which the
//! internet controls. Upstream answers are built for the resolver's own
//! last upstream query (so they match its pending state: cache, prefetch,
//! serve-stale, rebind protection, truncation), damaged copies of them, or
//! raw bytes, over UDP or a stream (the TCP retry of a truncated answer,
//! or its failure), with names blocked for one view. Also every `wire`
//! helper and `special::lookup` on raw input. Checks: replies go to the
//! client that asked; no answer whose CNAME leads to a blocked name
//! reaches the view that blocks it; no upstream answer with a private
//! address reaches anyone (rebind protection); a reply to a UDP query fits
//! one datagram; upstream queries are our own (one question, one plain OPT
//! record), whatever the client sent.
#![no_main]

use arbitrary::Arbitrary;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::collections::BTreeMap;
use libfuzzer_sys::fuzz_target;
use proto_dns::block::{BlockSet, HashKey, ListBuilder};
use proto_dns::resolver::{Action, Config, MAX_UDP_REPLY, Resolver};
use proto_dns::special;
use proto_dns::upstream::Order;
use proto_dns::wire::{self, Rdata};
use proto_dns::zone::{Source, View, Zone};
use leatos_fuzz::{Addr, damage};

const UP: [Ipv4Addr; 3] = [Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 4, 4)];
const NAMES: &[&str] = &[
    "example.com",
    "www.example.com",
    "nas.lan",
    "router.lan",
    "x.guest.lan",
    "peer6.lan",
    "7.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.9.9.0.0.0.0.d.f.ip6.arpa",
    "10.1.168.192.in-addr.arpa",
    "1.0.0.10.in-addr.arpa",
    "lan",
    "",
    "a.b.c.d.e.f.g.h.example",
    "localhost",
    "x.onion",
    "5.0.31.172.in-addr.arpa",
    "7.0.168.192.in-addr.arpa",
    "168.192.in-addr.arpa",
    "b._dns-sd._udp.0.1.168.192.in-addr.arpa",
    "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
    "_dns.resolver.arpa",
];

/// An AAAA address: one rebind protection must refuse or let through, or any.
#[derive(Arbitrary, Debug, Clone, Copy)]
enum Addr6 {
    Pick(u8),
    Any(u128),
}

const ADDRS6: &[&str] = &["::1", "::", "fe80::1", "fd00::53", "::ffff:192.168.1.10", "::ffff:8.8.8.8", "2001:db8::1", "fec0::1"];

impl Addr6 {
    fn get(self) -> Ipv6Addr {
        match self {
            Addr6::Pick(i) => ADDRS6[i as usize % ADDRS6.len()].parse().unwrap(),
            Addr6::Any(v) => Ipv6Addr::from(v),
        }
    }
}

#[derive(Arbitrary, Debug)]
enum Op {
    /// `to`: the address asked (`handle_query_asked` / `handle_query_tcp_on`:
    /// a redirect to the router, or a TCP connection's local address).
    Query { client: u8, view: u8, tcp: bool, id: u16, name: u8, qtype: u16, edns: bool, noise: Option<Vec<u8>>, to: Option<u8> },
    RawQuery { client: u8, tcp: bool, data: Vec<u8> },
    /// Answer the resolver's last upstream query.
    Answer { rcode: u8, answers: Vec<(Addr, u32)>, aaaa: Vec<(Addr6, u32)>, ptr: Option<u8>, cname: Option<u8>, wrong_server: bool, truncated: bool, stream: bool, noise: Option<Vec<u8>> },
    RawUpstream { server: bool, stream: bool, data: Vec<u8> },
    /// The TCP retry of the last upstream query (or of another ID) failed.
    TcpFailed { server: bool, other_id: Option<u16> },
    /// Answer an earlier upstream query (a hedge's loser, a copy, late).
    Earlier { back: u8, rcode: u8 },
    /// A server's connection failed or closed, or is being opened.
    Failed { server: u8, down: bool },
    Connecting(u8),
    /// No address to send from.
    Unsent(u8),
    WanChanged,
    Order(u8),
    Tick(u16),
    WireHelpers(Vec<u8>),
}

/// Addresses a client may ask: the router's, and outside servers'.
const ASKED: [Ipv4Addr; 3] = [Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(1, 1, 1, 1)];

fn client(n: u8) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 100 + n % 4), 40000 + u16::from(n)))
}

fn wire_helpers(b: &[u8]) {
    let _ = wire::parse_query(b);
    if let Ok(recs) = wire::records(b) {
        let _ = wire::answer_ipv4s(b, &recs);
        let _ = wire::answer_ipv6s(b, &recs);
    }
    assert!(wire::answer_cnames(b).len() <= wire::MAX_CNAMES);
    let _ = wire::error_response(b, wire::RCODE_FORMERR);
    let _ = wire::udp_limit(b, 1232);
    let _ = (wire::dnssec_ok(b), wire::has_edns(b), wire::ede_codes(b), wire::is_truncated(b));
    let _ = wire::add_ede(&mut b.to_vec(), 22, "fuzz", false);
    let _ = wire::with_edns_size(b);
    let _ = (wire::answer_ips(b), wire::edns_version(b), wire::has_extended_rcode(b), wire::badvers_response(b));
    let mut own = b.to_vec();
    wire::answer_to(&mut own, b);
    assert_eq!(own, b, "an answer to itself");
    let p = wire::pad(b, wire::QUERY_PAD_BLOCK);
    if p != b {
        assert_eq!(p.len() % wire::QUERY_PAD_BLOCK, 0, "padded to a block");
        assert_eq!(wire::parse_query(&p).ok().map(|q| q.1), wire::parse_query(b).ok().map(|q| q.1), "padding kept the question");
    }
    let mut n = b.to_vec();
    if wire::records(b).is_ok() && wire::add_soa(&mut n, "fuzz.example", 60) {
        assert!(wire::records(&n).is_ok(), "SOA added to a message records() cannot walk");
    }
    let mut u = b.to_vec();
    if wire::strip_padding(&mut u) {
        assert!(u.len() < b.len(), "nothing removed");
        assert_eq!(wire::records(&u).map(|r| r.len()).ok(), wire::records(b).map(|r| r.len()).ok(), "records lost");
        assert_eq!(wire::ede_codes(&u), wire::ede_codes(b), "other options lost");
        assert!(!wire::strip_padding(&mut u.clone()), "padding left");
    } else {
        assert_eq!(u, b, "changed without padding removed");
    }
    let mut s = b.to_vec();
    if wire::strip_opt(&mut s) {
        assert!(!wire::has_edns(&s), "OPT left after strip_opt");
    }
    if let Ok((name, _)) = wire::read_name(b, 12) {
        let qtype = b.first().map_or(1, |&t| u16::from(t));
        let _ = special::lookup(&name, qtype, &[(Ipv4Addr::new(192, 168, 0, 7), b.len() as u8)]);
    }
    let _ = special::lookup(&String::from_utf8_lossy(b), 12, &[]);
}

fuzz_target!(|ops: Vec<Op>| {
    let mut z = Zone::new("lan", Ipv4Addr::new(192, 168, 1, 1), (Ipv4Addr::new(192, 168, 1, 0), 24));
    z.add("nas", Ipv4Addr::new(192, 168, 1, 10), Source::Static);
    z.add_in("guest.lan", "x", Ipv4Addr::new(192, 168, 20, 5), Source::Dhcp, View(0b10));
    z.add_override("files.example.com", Ipv4Addr::new(192, 168, 1, 10), View(0b01));
    // A name with an IPv6 address only (a WireGuard peer), seen by one view.
    let peer6 = core::net::Ipv6Addr::new(0xfd00, 0x99, 0, 0, 0, 0, 0, 7);
    z.add_subnet6(peer6);
    z.add_host6_in("lan", "peer6", peer6, View(0b01));
    let r_cfg = Config { cache_entries: 32, max_pending: 8, max_stale_secs: 600, ..Config::default() };
    let mut r = Resolver::new(r_cfg.clone(), z, 0x5eed);
    r.set_upstreams(&UP);
    // The WAN's subnet: its private reverse names are forwarded.
    r.set_forwarded_reverse(&[(Ipv4Addr::new(192, 168, 0, 2), 24)]);
    // Blocked names for view 0b10 (docs/dns-blocklists.md): one exact, one
    // with subdomains, an allowed name under it, and a local name (the
    // zone wins); the reply mode from the first op's parity.
    let key = HashKey::new([9; 16]);
    let mut b = ListBuilder::new(key, 16);
    for (n, sub, allow) in [("www.example.com", false, false), ("d.e.f.g.h.example", true, false), ("f.g.h.example", true, true), ("nas.lan", false, false)] {
        b.add(n, sub, allow).unwrap();
    }
    r.set_block(Some(BlockSet::new(key, vec![(View(0b10), b.finish().unwrap())])));
    if ops.len() % 2 == 1 {
        r.reconfigure(Config { block_nxdomain: true, ..r_cfg.clone() });
    }
    let mut now = 1_000u64;
    let mut last_up: Option<(core::net::IpAddr, Vec<u8>)> = None;
    let mut asked: Vec<SocketAddr> = Vec::new();
    let mut sent: Vec<(core::net::IpAddr, Vec<u8>)> = Vec::new();
    let mut replies = 0usize;
    // Every view a client asked from.
    let mut views: BTreeMap<SocketAddr, u32> = BTreeMap::new();
    for op in ops.into_iter().take(150) {
        let actions = match op {
            Op::Query { client: c, view, tcp, id, name, qtype, edns, noise, to } => {
                let name = NAMES[name as usize % NAMES.len()];
                let qtype = [wire::TYPE_A, wire::TYPE_AAAA, wire::TYPE_PTR, wire::TYPE_SOA, qtype][qtype as usize % 5];
                let mut q = wire::build_query(id, name, qtype);
                if edns {
                    q = wire::with_edns_size(&q);
                }
                if let Some(n) = &noise {
                    damage(&mut q, n);
                }
                asked.push(client(c));
                let view = View(1 << (view % 3));
                *views.entry(client(c)).or_default() |= view.0;
                let to = to.map(|t| core::net::IpAddr::V4(ASKED[t as usize % ASKED.len()]));
                match (tcp, to) {
                    (true, Some(a)) => r.handle_query_tcp_on(now, client(c), a, view, &q),
                    (true, None) => r.handle_query_tcp(now, client(c), view, &q),
                    (false, Some(a)) => r.handle_query_asked(now, client(c), a, view, &q),
                    (false, None) => r.handle_query_in(now, client(c), view, &q),
                }
            }
            Op::RawQuery { client: c, tcp, data } => {
                asked.push(client(c));
                *views.entry(client(c)).or_default() |= u32::MAX;
                if tcp {
                    r.handle_query_tcp(now, client(c), View(1), &data)
                } else {
                    r.handle_query(now, client(c), &data)
                }
            }
            Op::Answer { rcode, answers, aaaa, ptr, cname, wrong_server, truncated, stream, noise } => {
                let Some((server, q)) = &last_up else { continue };
                let Ok((_, _, end)) = wire::parse_query(q) else { continue };
                let mut recs: Vec<(Rdata, u32)> = answers.iter().take(20).map(|(a, ttl)| (Rdata::A(a.get()), *ttl % 100_000)).collect();
                recs.extend(aaaa.iter().take(20).map(|(a, ttl)| (Rdata::Aaaa(a.get()), *ttl % 100_000)));
                if let Some(p) = ptr {
                    recs.push((Rdata::Ptr(NAMES[p as usize % NAMES.len()].into()), 60));
                }
                if let Some(c) = cname {
                    recs.push((Rdata::Cname(NAMES[c as usize % NAMES.len()].into()), 60));
                }
                let mut resp = wire::build_response(q, end, rcode % 6, &recs, false);
                if truncated {
                    resp[2] |= 0x02;
                }
                if let Some(n) = &noise {
                    damage(&mut resp, n);
                }
                let from = if wrong_server { core::net::IpAddr::V4(Ipv4Addr::new(6, 6, 6, 6)) } else { *server };
                if stream { r.handle_upstream_tcp(now, from, &resp) } else { r.handle_upstream(now, from, &resp) }
            }
            Op::RawUpstream { server, stream, data } => {
                let from = UP[usize::from(server)];
                if stream { r.handle_upstream_tcp(now, from, &data) } else { r.handle_upstream(now, from, &data) }
            }
            Op::TcpFailed { server, other_id } => {
                let id = match (other_id, &last_up) {
                    (Some(id), _) => id,
                    (None, Some((_, q))) => wire::Header::parse(q).map_or(0, |h| h.id),
                    (None, None) => 0,
                };
                r.upstream_tcp_failed(now, core::net::IpAddr::V4(UP[usize::from(server)]), id)
            }
            Op::Earlier { back, rcode } => {
                let Some((server, q)) = sent.iter().rev().nth(back as usize) else { continue };
                let Ok((_, _, end)) = wire::parse_query(q) else { continue };
                let resp = wire::build_response(q, end, rcode % 6, &[(Rdata::A(Ipv4Addr::new(93, 1, 2, 3)), 60)], false);
                r.handle_upstream(now, *server, &resp)
            }
            Op::Failed { server, down } => r.upstream_failed(now, core::net::IpAddr::V4(UP[server as usize % UP.len()]), down),
            Op::Connecting(server) => {
                r.upstream_connecting(core::net::IpAddr::V4(UP[server as usize % UP.len()]));
                continue;
            }
            Op::Unsent(s) => r.upstream_unsent(now, UP[s as usize % UP.len()].into()),
            Op::WanChanged => r.upstreams_reset(now),
            Op::Order(o) => {
                let order = [Order::Adaptive, Order::Strict, Order::Fixed][o as usize % 3];
                r.reconfigure(Config { order, ..r_cfg.clone() });
                continue;
            }
            Op::Tick(ms) => {
                now += u64::from(ms) * 10;
                r.poll(now)
            }
            Op::WireHelpers(b) => {
                wire_helpers(&b);
                continue;
            }
        };
        // The cache's fill adds up, and its byte count follows every
        // insert and removal (a missed one underflows or stays above 0).
        let f = r.cache_fill(now);
        assert_eq!(f.total(), r.cache_len(), "{f:?}");
        assert!(f.total() <= f.limit, "{f:?}");
        assert_eq!(f.bytes == 0, f.total() == 0, "{f:?}");
        assert!(f.evicted_live <= f.evicted, "{f:?}");
        for a in actions {
            match a {
                Action::Upstream { server, data } => {
                    assert!(matches!(server, core::net::IpAddr::V4(a) if UP.contains(&a)), "query to a server that is not an upstream: {server}");
                    let (h, _, end) = wire::parse_query(&data).expect("an upstream query");
                    assert!(h.recursion_desired() && !h.is_response() && h.opcode() == 0);
                    assert_eq!((h.ancount, h.nscount, h.arcount, data.len()), (0, 0, 1, end + 11));
                    assert_eq!(wire::edns_version(&data), Some(0));
                    sent.push((server, data.clone()));
                    last_up = Some((server, data));
                }
                Action::UpstreamTcp { server, data } => {
                    assert!(matches!(server, core::net::IpAddr::V4(a) if UP.contains(&a)), "TCP retry to a server that is not an upstream: {server}");
                    last_up = Some((server, data));
                }
                Action::Reply { to, data, tcp, from, view } => {
                    assert!(views.get(&to).is_some_and(|&v| view.0 & !v == 0), "a reply for a view {to} never asked from");
                    replies += 1;
                    assert!(replies <= asked.len(), "more replies than queries");
                    assert!(asked.contains(&to), "reply to {to}, who never asked");
                    assert!(from.is_none_or(|f| ASKED.iter().any(|&a| core::net::IpAddr::V4(a) == f)), "reply from {from:?}, never asked");
                    assert!(tcp || data.len() <= MAX_UDP_REPLY);
                    // Authoritative answers are our own (local names may be
                    // private); 0.0.0.0 and :: stand for blocked names.
                    if data[2] & 0x04 == 0
                        && let Ok((_, q, _)) = wire::parse_query(&data)
                        && q.name != "lan"
                        && !q.name.ends_with(".lan")
                    {
                        for ip in wire::answer_ips(&data) {
                            let private = match ip {
                                core::net::IpAddr::V4(a) => a.is_private() || a.is_loopback() || a.is_link_local(),
                                core::net::IpAddr::V6(a) => a.is_loopback() || a.is_unique_local() || a.is_unicast_link_local(),
                            };
                            assert!(!private, "{} is {ip}", q.name);
                        }
                    }
                    // Clients of the network with the list never get an
                    // answer whose CNAME leads to a blocked name.
                    if views.get(&to) == Some(&0b10)
                        && let Ok((_, q, _)) = wire::parse_query(&data)
                    {
                        let cnames = wire::answer_cnames(&data);
                        let hit = r.block().and_then(|s| s.check_cnames(&q.name, &cnames, View(0b10)));
                        assert!(hit.is_none(), "{} leads to {hit:?}", q.name);
                    }
                }
            }
        }
    }
    // Nobody answers any more: every question ends, within the tries.
    for _ in 0..200 {
        let Some(t) = r.next_deadline() else { break };
        now = now.max(t);
        r.poll(now);
    }
    assert_eq!(r.next_deadline(), None, "a question never ended");
    assert_eq!(r.server_status(now).iter().filter(|s| s.preferred).count(), 1);
});
